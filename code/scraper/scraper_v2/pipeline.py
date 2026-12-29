"""
scraper_v2.pipeline — the per-site state machine.

STATES (each emits structured provenance; later requirements add stages between
``fetch_home`` and ``record`` without touching the ones here):

    load -> quarantine_check -> preflight_resolve -> fetch_home
         -> consent_capture (P0-2, default ON) -> record

  * quarantine_check : read-only check against quarantine.json (carry-forward
    (d)). A quarantined site SHORT-CIRCUITS: status=quarantined, NO fetch.
  * preflight_resolve: resolve the home host ONCE (matrix PRE-FLIGHT). No IPs =>
    status=dns_fail, SKIP all browser engines.
  * fetch_home       : run the FND-1 engine chain (engines.run_chain) and fold
    its attempts/transitions into a DocumentRecord with full provenance. The chain
    is UNCHANGED for plain fetches (regression criterion 5).
  * consent_capture  : (P0-2, DEFAULT ON) one real browser session — load with
    images enabled, capture third-party network+cookies PRE-consent, click the CMP
    accept, scroll, RE-capture POST-consent. Attaches a schema.ConsentCapture.
    Toggled off via ``cfg`` / ``consent_capture=False`` for the plain-fetch path
    and for the no-browser pytest suite (injected ``capture_fn``).
  * record           : assemble the SiteRecord, hash raw text, attach jurisdiction
    + vantage + doc_type, validate against schema, hand to the caller to write.

The pipeline NEVER writes files itself — it returns a validated SiteRecord; the
harness (io.ShardWriter) owns durability. This keeps the state machine pure and
unit-testable with a stubbed engine runner.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Callable, Dict, List, Optional

import msgspec

try:
    from scraper_v2 import (archivesource, companions, discovery, docdates, docvalidate,
                            engines, entitynorm, escalate, extractcache, io, jurisdiction,
                            langid, resolver, schema, segment, textclean, vendormap)
except ImportError:  # pragma: no cover
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from scraper_v2 import (archivesource, companions, docdates, docvalidate, engines,  # type: ignore
                            entitynorm, escalate, extractcache, io, jurisdiction, langid,
                            resolver, schema, segment, textclean, vendormap)


# --------------------------------------------------------------------------- #
# Crawl-context defaults (P0-7 criterion 2). The SINGLE physical vantage; the
# Accept-Language / locale / timezone we actually send. Multi-vantage is deferred
# (criterion 5) — these record the ONE real egress honestly.
# --------------------------------------------------------------------------- #
DEFAULT_VANTAGE = "eu-datacenter"
DEFAULT_ACCEPT_LANGUAGE = "en-GB,en;q=0.9"
DEFAULT_BROWSER_LOCALE = "en-GB"
DEFAULT_BROWSER_TIMEZONE = "Europe/Paris"


# --------------------------------------------------------------------------- #
# Language filter — the SINGLE config-driven point (P1-4 criterion 3, F23/F46).
# --------------------------------------------------------------------------- #
# The research scope is English-only (the study compares English privacy policies),
# so research_languages defaults to {"en"}. This is the ONE place the filter scope is
# defined; the filter is applied to FP, companion AND vendor documents through the SAME
# ``apply_language_filter`` function (consistency the records prove). Critically, the
# filter is METADATA: it MARKS a document language_filtered=True; it NEVER drops it (the
# v1 defect F23: 877 found policies wrongly DROPPED). The full population — every
# captured document, filtered or not — survives in the records so the population-mix
# report is computable (criterion 4).
DEFAULT_RESEARCH_LANGUAGES = frozenset({"en"})


class LanguageFilterConfig(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """Config for the single-point language filter (P1-4 criterion 3).

      * ``research_languages`` — the language codes IN SCOPE for the research. A doc whose
        detected language is NOT in this set is MARKED language_filtered=True (never dropped).
      * ``keep_unknown`` — when True (default), an ``unknown`` language is NOT filtered out
        (we do not penalise a doc for being un-detectable; the honest residual stays in scope
        and is reported as unknown in the mix). When False, unknown is treated as out-of-scope.
      * ``min_confidence`` — a NON-unknown language below this confidence is treated as
        unknown for filtering purposes (do not filter on a low-confidence tag).
    """
    research_languages: frozenset = DEFAULT_RESEARCH_LANGUAGES
    keep_unknown: bool = True
    min_confidence: float = 0.0


DEFAULT_LANGUAGE_FILTER = LanguageFilterConfig()


def apply_language_filter(doc: "schema.DocumentRecord",
                          cfg: LanguageFilterConfig = DEFAULT_LANGUAGE_FILTER
                          ) -> "schema.DocumentRecord":
    """THE single-point language filter (P1-4 criterion 3). MARKS, never drops.

    Sets ``doc.language_filtered`` + ``doc.language_filter_reason`` from the document's
    DETECTED language (``doc.language`` / ``doc.language_confidence``) against the run's
    research_languages scope. Called identically on FP, companion AND vendor documents —
    this is the ONE place the filter verdict is computed, so the records PROVE consistency
    (F23: v1 applied the filter inconsistently across the main + rediscovery paths). The
    document is NEVER removed; the marking is metadata the population-mix report reads.
    """
    lang = (doc.language or "unknown")
    conf = doc.language_confidence or 0.0
    # a low-confidence non-unknown tag is treated as unknown for FILTERING (do not filter
    # a doc out on a tag we are not confident in — that would re-introduce the F23 drop risk).
    effective = lang
    if lang != langid.UNKNOWN and conf < cfg.min_confidence:
        effective = langid.UNKNOWN

    if effective == langid.UNKNOWN:
        if cfg.keep_unknown:
            doc.language_filtered = False
            doc.language_filter_reason = (
                f"in_scope: language=unknown kept (keep_unknown=True); "
                f"detected={lang}@{conf:.2f}")
        else:
            doc.language_filtered = True
            doc.language_filter_reason = (
                f"filtered: language=unknown out-of-scope (keep_unknown=False)")
        return doc

    if effective in cfg.research_languages:
        doc.language_filtered = False
        doc.language_filter_reason = (
            f"in_scope: language={effective} in research_languages={sorted(cfg.research_languages)}")
    else:
        doc.language_filtered = True
        doc.language_filter_reason = (
            f"filtered: language={effective}@{conf:.2f} NOT in research_languages="
            f"{sorted(cfg.research_languages)} (MARKED, not dropped)")
    return doc


def detect_and_count(doc: "schema.DocumentRecord", cleaned_text: Optional[str],
                     filter_cfg: LanguageFilterConfig = DEFAULT_LANGUAGE_FILTER
                     ) -> "schema.DocumentRecord":
    """Detect language + count words on a document's cleaned text, then mark the filter.

    The ONE helper every document-building path calls (criterion 1+2+3 together). Runs
    ``langid.detect`` on the SAME cleaned text downstream consumes, populates
    language/language_confidence/language_method/word_count, then applies the single-point
    language filter. A doc with no text gets language=unknown + word_count=0 (honest).
    """
    res = langid.detect(cleaned_text or "")
    doc.language = res.language
    doc.language_confidence = res.confidence
    doc.language_method = res.method
    doc.word_count = res.word_count
    return apply_language_filter(doc, filter_cfg)


def default_crawl_context(
    *, vantage: str = DEFAULT_VANTAGE, url: Optional[str] = None,
    variant_mechanism: Optional[str] = None, variant_of: Optional[str] = None,
    variant_label: Optional[str] = None, region_params_used: Optional[dict] = None,
) -> schema.CrawlContext:
    """Build the crawl-context envelope recorded on every fetch (criterion 2).

    Records WHAT we sent (Accept-Language, locale, timezone) from WHERE (vantage) and,
    when the URL exposes a region-variant mechanism, WHICH variant this fetch requested.
    The variant_mechanism defaults to what the URL itself exposes (gl_param / locale_path
    / cctld / none) so even a single-variant fetch records the mechanism honestly.
    """
    if variant_mechanism is None:
        variant_mechanism = jurisdiction.detect_variant_mechanism(url or "")
    params = dict(region_params_used or {})
    if not params and url:
        params = jurisdiction.url_region_signals(url)[2]
    return schema.CrawlContext(
        crawl_vantage=vantage,
        accept_language=DEFAULT_ACCEPT_LANGUAGE,
        browser_locale=DEFAULT_BROWSER_LOCALE,
        browser_timezone=DEFAULT_BROWSER_TIMEZONE,
        region_params_used=params,
        variant_mechanism=variant_mechanism or "none",
        variant_of=variant_of,
        variant_label=variant_label,
    )


# --------------------------------------------------------------------------- #
# Quarantine (read-only — supervisor owns the file)
# --------------------------------------------------------------------------- #

def load_quarantine(path: Path) -> Dict[str, str]:
    """Load quarantine.json -> {site: reason}. Read-only; never mutated here."""
    try:
        data = json.loads(Path(path).read_text())
    except Exception:
        return {}
    out: Dict[str, str] = {}
    for entry in data.get("sites", []):
        site = (entry.get("site") or "").strip().lower()
        if site:
            out[site] = entry.get("reason", "quarantined")
    return out


# --------------------------------------------------------------------------- #
# Jurisdiction hint (best-effort, no external dep — F25-F28)
# --------------------------------------------------------------------------- #

# ccTLD -> ISO-ish jurisdiction hint. Deliberately small + explicit; a later
# requirement can replace this with a real geo/redirect-based classifier. The
# SLOT (schema.jurisdiction) is what matters now; this just seeds it.
_CCTLD_JURISDICTION = {
    "uk": "GB", "de": "DE", "fr": "FR", "nl": "NL", "be": "BE", "ch": "CH",
    "es": "ES", "it": "IT", "pt": "PT", "ie": "IE", "se": "SE", "no": "NO",
    "dk": "DK", "fi": "FI", "pl": "PL", "at": "AT", "jp": "JP", "kr": "KR",
    "cn": "CN", "in": "IN", "br": "BR", "ca": "CA", "au": "AU", "mx": "MX",
    "ru": "RU", "tr": "TR", "za": "ZA", "id": "ID", "ma": "MA",
}
_GENERIC_TLDS = {"com", "org", "net", "io", "gov", "edu", "info", "co"}


def jurisdiction_hint(site: str, final_host: Optional[str] = None) -> Optional[str]:
    """Best-effort jurisdiction from the (possibly redirected) host's TLD.

    Prefers the FINAL host (captures geo-redirects like philips.com->philips.ma,
    finding F25/F26). Falls back to the requested host. Returns an ISO-ish code,
    or None for generic gTLDs where the TLD carries no jurisdiction signal.
    """
    host = (final_host or site or "").strip().lower().rstrip(".")
    if not host:
        return None
    tld = host.rsplit(".", 1)[-1]
    if tld in _CCTLD_JURISDICTION:
        return _CCTLD_JURISDICTION[tld]
    if tld in _GENERIC_TLDS:
        return None  # gTLD: no jurisdiction signal from the name alone
    return tld.upper()


def _home_url(site: str) -> str:
    site = site.strip().lower()
    if site.startswith(("http://", "https://")):
        return site
    return f"https://{site}/"


def _classify_doc_type(content_type: Optional[str], status: Optional[int],
                       ok: bool, role: str) -> str:
    if status is not None and status >= 400:
        return "error"
    if content_type:
        ct = content_type.lower()
        if "pdf" in ct:
            return "pdf"
        if "html" in ct or "xml" in ct or "text" in ct:
            return "html"
    return "html" if ok else ("redirect" if status and 300 <= status < 400 else "error")


# --------------------------------------------------------------------------- #
# PDF capture (P0-6) — BOTH first-party and third-party paths route here.
# --------------------------------------------------------------------------- #

def fetch_document(
    url: str,
    *,
    role: str = "policy",
    cfg: engines.EngineConfig = engines.DEFAULT_CONFIG,
    binary_fetch_fn: Optional[Callable] = None,
    validate_docs: bool = True,
    engine_runner: Optional[Callable] = None,
    resolved_ips: Optional[List[str]] = None,
) -> schema.DocumentRecord:
    """Shared document-fetch unit: ANY caller/role gets HTML+PDF routing for free.

    This is the single entry point for fetching a document by URL regardless of
    whether it originates from a first-party policy URL, a third-party/vendor URL,
    or a COMPANION URL (P0-5).  Routing (criterion 2 — HTML and PDF both route here):

      1. Try the binary-safe PDF fast-path (build_pdf_document).  MAGIC WINS: a
         response that IS a PDF (regardless of extension / Content-Type) is
         classified, extracted, cleaned and verdicted as a PDF DocumentRecord.
      2. If the body is NOT a PDF (no %PDF magic — the common companion case: an
         HTML cookie/CCPA/children page), route through the FND-1 engine chain and
         produce a COMPLETE HTML DocumentRecord: engine-chain fetch -> textclean
         (P0-3) -> docvalidate verdict (P0-4).  This is the same processing the
         home/policy pages get, so a companion's doc_verdict is populated and the
         P0-5 role-acceptance mapping can judge it.

    The PDF path is byte-for-byte unchanged (P0-6 regression).  ``engine_runner`` /
    ``resolved_ips`` are injectable so the HTML path is unit-testable with no
    browser/network (pytest feeds a stub runner).
    """
    # Fast-path PDF probe first (magic-wins). Cheap curl fetch; if it IS a PDF we are
    # done. If it is NOT a PDF, complete the HTML path through the engine chain.
    pdoc = build_pdf_document(
        url, role=role, cfg=cfg, binary_fetch_fn=binary_fetch_fn,
        validate_docs=validate_docs)
    if pdoc.doc_type == "pdf":
        return pdoc
    # If the PDF fast-path FAILED to fetch entirely (conn/timeout), still try the
    # engine chain — a browser engine may succeed where the static curl probe didn't.
    # (The pdoc here is either a "mislabeled HTML" stub or a fetch-failure stub.)
    return _fetch_html_document(
        url, role=role, cfg=cfg, validate_docs=validate_docs,
        engine_runner=engine_runner, resolved_ips=resolved_ips,
        pdf_probe_note=(pdoc.error or "pdf-probe: not a PDF -> HTML path"))


def _fetch_html_document(
    url: str,
    *,
    role: str,
    cfg: engines.EngineConfig,
    validate_docs: bool,
    engine_runner: Optional[Callable] = None,
    resolved_ips: Optional[List[str]] = None,
    pdf_probe_note: str = "",
) -> schema.DocumentRecord:
    """Run the engine chain for an HTML URL and fold it into a complete DocumentRecord.

    Reuses ``_chain_to_document`` (the exact home/policy processing: clean + verdict),
    then re-stamps the requested role and notes the PDF-probe outcome in the stage_log.
    """
    chain = engines.run_chain(url, cfg=cfg, role="home",  # role=home => full browser chain
                              resolved_ips=resolved_ips, engine_runner=engine_runner)
    doc = _chain_to_document(chain, url, role=role, validate_docs=validate_docs)
    if pdf_probe_note:
        doc.provenance.stage_log = [f"fetch_document: {pdf_probe_note}"] + list(
            doc.provenance.stage_log)
    return doc


def looks_like_pdf_url(url: str) -> bool:
    """Cheap pre-check: does the URL path leaf look like a PDF? (a HINT, not a gate).

    Used only to decide whether to TRY the PDF fast-path first. The real decision is
    pdfextract.detect_pdf (magic bytes win): a ``.pdf`` URL that serves HTML is
    detected as NOT a PDF and routed to the HTML path; an HTML-looking URL that
    serves ``%PDF-`` bytes is detected as a PDF. So this only affects WHICH fetch we
    attempt first, never the final classification.
    """
    from urllib.parse import urlparse  # noqa: PLC0415
    path = (urlparse(url).path or "").lower()
    return path.endswith(".pdf") or ".pdf?" in url.lower() or "/pdf/" in path


def build_pdf_document(
    url: str,
    *,
    role: str = "policy",
    cfg: engines.EngineConfig = engines.DEFAULT_CONFIG,
    binary_fetch_fn: Optional[Callable] = None,
    validate_docs: bool = True,
    archive_cfg: "Optional[io.ArchiveConfig]" = None,
    language_filter_cfg: LanguageFilterConfig = DEFAULT_LANGUAGE_FILTER,
) -> schema.DocumentRecord:
    """Fetch a PDF via the curl_cffi fast-path, extract, and build a DocumentRecord.

    This is the BOTH-PATHS entry: a first-party policy fetch or a third-party/vendor
    policy fetch that resolves to a PDF calls this. Steps (criterion 3):

      1. fetch RAW bytes via the binary-safe curl_cffi fast-path (engines.fetch_pdf_bytes);
      2. detect_pdf on the bytes (MAGIC WINS): if the bytes are NOT a PDF (e.g. a
         ``.pdf`` URL that served HTML), return a DocumentRecord flagged so the caller
         re-routes to the normal HTML path (doc_type from content, a note in stage_log);
      3. pdfextract.extract -> cleaned text (P0-3 conventions) + structure + flags;
      4. DocumentRecord: doc_type="pdf", raw_sha256 over the PDF BYTES, raw_bytes =
         byte length, cleaned_* from the extraction, needs_ocr/is_encrypted/
         failure_class folded into warnings/provenance, doc_verdict on extracted text.

    ``binary_fetch_fn(url, cfg) -> engines.BinaryFetchResult`` is injectable for
    pytest (no network). Defaults to engines.fetch_pdf_bytes.
    """
    from scraper_v2 import pdfextract  # noqa: PLC0415

    fetch = binary_fetch_fn or engines.fetch_pdf_bytes
    bfr = fetch(url, cfg)
    stage_log = [
        f"pdf_fast_path: engine={bfr.engine} status={bfr.status} bytes={bfr.n_bytes} "
        f"ct={bfr.content_type!r} elapsed={bfr.elapsed_s}s"
    ]

    # ---- fetch failure: record honestly (criterion: JS-gated/failed -> honest) -- #
    if not bfr.ok or not bfr.body:
        return schema.DocumentRecord(
            role=role, url_requested=url, url_final=bfr.final_url,
            status=schema.STATUS_FAILED, http_status=bfr.status,
            doc_type="error", content_type=bfr.content_type,
            raw_bytes=bfr.n_bytes or None,
            language="unknown", word_count=0,   # v12/P1-4: no-text failure -> word_count=0
            failure_class=bfr.failure_class or schema.FAILURE_ERROR,
            error=bfr.error or "pdf fast-path: empty/failed fetch",
            fetch_evidence=schema.FetchEvidence(
                fetch_ts=schema.utc_now_iso(), content_type=bfr.content_type,
                http_last_modified=bfr.http_last_modified, http_etag=bfr.http_etag),
            provenance=schema.Provenance(
                engine_used=None, dns_path=bfr.dns_path,
                redirect_chain=bfr.redirect_hosts,
                candidates_tried=[schema.Candidate(
                    url=url, role=role, source=schema.CAND_SRC_PATH_PROBE,
                    rejection_reason=bfr.failure_class or "fetch_failed")],
                stage_log=stage_log + ["pdf fetch failed — not captured"]),
        )

    # ---- magic-wins detection ------------------------------------------------ #
    is_pdf = pdfextract.detect_pdf_bytes(bfr.body, bfr.content_type)
    raw_sha = io.sha256_bytes(bfr.body)  # hash over the PDF BYTES (criterion 3)

    if not is_pdf:
        # mislabeled: a .pdf URL that served HTML. Route to HTML: classify by content,
        # record the bytes' hash + a note so the caller can re-fetch via HTML path.
        ct = bfr.content_type
        return schema.DocumentRecord(
            role=role, url_requested=url, url_final=bfr.final_url,
            status=schema.STATUS_OK, http_status=bfr.status,
            doc_type=_classify_doc_type(ct, bfr.status, True, role),
            content_type=ct, raw_bytes=bfr.n_bytes, raw_sha256=raw_sha,
            fetch_evidence=schema.FetchEvidence(
                fetch_ts=schema.utc_now_iso(), content_type=ct,
                http_last_modified=bfr.http_last_modified, http_etag=bfr.http_etag),
            provenance=schema.Provenance(
                engine_used=bfr.engine, dns_path=bfr.dns_path,
                redirect_chain=bfr.redirect_hosts,
                candidates_tried=[schema.Candidate(url=url, role=role, selected=True,
                                                   source=schema.CAND_SRC_PATH_PROBE)],
                stage_log=stage_log + [
                    "detect_pdf=False (no %PDF magic) -> NOT a PDF; "
                    "route to HTML path (mislabeled .pdf URL)"]),
            error=None,
        )

    # ---- extract (graceful on encrypted/corrupt/scanned) -------------------- #
    res = pdfextract.extract(bfr.body, url)
    cleaned_text = res.text or ""
    cleaned_sha = io.sha256_text(cleaned_text) if cleaned_text else None
    cleaned_len = len(cleaned_text) if cleaned_text else 0

    pdf_failed = res.failure_class is not None
    doc_status = schema.STATUS_FAILED if pdf_failed else schema.STATUS_OK

    # ---- PRIVACY-PORTION SEGMENTATION (v20 / P2-4 F57) on the extracted PDF text.
    # A PDF policy hub (a bundled "legal" PDF) is segmented to its privacy portion
    # exactly like the HTML path; the full extracted text is preserved (raw_sha256 is
    # over the PDF BYTES, so the original is always recoverable). doc_verdict + hashes
    # below reflect the segment when one is isolated.
    seg_info = None
    if cleaned_text.strip():
        seg_info = segment.segment_privacy(
            cleaned_text, title=_doc_title_hint(cleaned_text))
        if seg_info.segmented:
            cleaned_text = seg_info.segment_text
            cleaned_sha = io.sha256_text(cleaned_text) if cleaned_text else None
            cleaned_len = len(cleaned_text) if cleaned_text else 0

    # doc_verdict on the EXTRACTED text (criterion 3). Skip when extraction failed /
    # text empty (a scanned/encrypted PDF has no text to validate).
    doc_verdict = None
    if validate_docs and cleaned_text.strip():
        doc_verdict = docvalidate.classify(
            url=bfr.final_url or url,
            title=_doc_title_hint(cleaned_text),
            text=cleaned_text,
            http_status=bfr.status,
            content_type=bfr.content_type or "application/pdf",
            language_hint=None,
        )

    stage_log += [
        f"pdfextract: extractor={res.extractor} pages={res.n_pages} "
        f"raw_chars={res.raw_chars} alnum={res.alnum_chars} "
        f"needs_ocr={res.needs_ocr} encrypted={res.is_encrypted} "
        f"headings={res.headings_found} bullets={res.bullets_found} "
        f"tables={res.table_like_lines} failure_class={res.failure_class}"
    ]
    warnings = list(res.warnings)

    # ---- JURISDICTION DETECTION on the EXTRACTED PDF text (v7 / P0-7) -------- #
    pdf_url = bfr.final_url or url
    pdf_lang = (doc_verdict.language_hint if doc_verdict else None)
    pdf_jscope = jurisdiction.detect_jurisdiction(
        cleaned_text or "", url=pdf_url,
        language_hint=pdf_lang) if cleaned_text.strip() else None
    pdf_crawl_ctx = default_crawl_context(url=pdf_url)

    # ---- EFFECTIVE-DATE EXTRACTION on the EXTRACTED PDF text (v8 / P0-9) ----- #
    pdf_de = docdates.extract_effective_date(cleaned_text or "", language_hint=pdf_lang)

    # ---- ARCHIVE the RAW PDF BYTES (v8 / P0-9 criterion 1) ------------------ #
    pdf_arch_ref = pdf_arch_enc = None
    pdf_arch_stored = False
    if archive_cfg is not None and bfr.body:
        ares = io.archive_bytes(bfr.body, archive_cfg,
                                content_type=bfr.content_type or "application/pdf")
        pdf_arch_ref = ares.archive_ref
        pdf_arch_enc = ares.encoding if ares.stored_path else None
        pdf_arch_stored = bool(ares.stored_path) or ares.deduped

    # ---- WEB-ARCHIVE SOURCE CLASS (v13 / P1-10) on the PDF path too ---------- #
    pdf_arch_cls = archivesource.classify_url(
        url, final_url=bfr.final_url, redirect_chain=bfr.redirect_hosts)
    if pdf_arch_cls.is_archive:
        stage_log = stage_log + [
            f"archive_source: source_type={pdf_arch_cls.source_type} "
            f"service={pdf_arch_cls.archive_service} snapshot_date={pdf_arch_cls.snapshot_date} "
            f"matched_on={pdf_arch_cls.matched_on}"]

    pdf_doc = schema.DocumentRecord(
        role=role,
        url_requested=url,
        url_final=bfr.final_url,
        status=doc_status,
        http_status=bfr.status,
        doc_type="pdf",                       # criterion 3: doc_type=pdf
        content_type=bfr.content_type or "application/pdf",
        raw_bytes=bfr.n_bytes,                # PDF byte length
        raw_text_len=res.raw_chars,           # chars in the RAW extraction
        raw_sha256=raw_sha,                   # sha256 over the PDF BYTES (criterion 3)
        cleaned_text_len=cleaned_len,         # chars in the cleaned text
        cleaned_sha256=cleaned_sha,           # sha256 over the cleaned extracted text
        cleaning_applied=bool(cleaned_text),
        fetch_evidence=schema.FetchEvidence(
            fetch_ts=schema.utc_now_iso(),
            content_type=bfr.content_type or "application/pdf",
            http_last_modified=bfr.http_last_modified,
            http_etag=bfr.http_etag,
            effective_date=pdf_de["effective_date"],   # v8/P0-9
            date_kind=pdf_de["date_kind"],
            date_confidence=pdf_de["confidence"],
            date_ambiguous=pdf_de["ambiguous"],
            date_evidence=pdf_de["evidence_snippet"],
        ),
        provenance=schema.Provenance(
            engine_used=bfr.engine,           # curl_cffi fast-path
            dns_path=bfr.dns_path,
            redirect_chain=bfr.redirect_hosts,
            candidates_tried=[schema.Candidate(
                url=url, role=role, selected=not pdf_failed,
                http_status=bfr.status, source=schema.CAND_SRC_PATH_PROBE,
                rejection_reason=res.failure_class if pdf_failed else None)],
            stage_log=stage_log + ([f"pdf_warnings: {w}" for w in warnings]),
        ),
        failure_class=res.failure_class,      # set ONLY on graceful PDF failure
        error=(f"pdf {res.failure_class}" if pdf_failed else None),
        doc_verdict=doc_verdict,
        jurisdiction_scope=pdf_jscope,        # v7: jurisdiction scopes (extracted text)
        crawl_context=pdf_crawl_ctx,          # v7: vantage + variant provenance
        archive_ref=pdf_arch_ref,             # v8/P0-9: archived raw PDF bytes
        archive_encoding=pdf_arch_enc,
        archive_stored=pdf_arch_stored,
        source_type=pdf_arch_cls.source_type,            # v13/P1-10
        snapshot_date=pdf_arch_cls.snapshot_date,
        archive_service=pdf_arch_cls.archive_service,
        archive_original_url=pdf_arch_cls.original_url,
        segment_info=seg_info,                # v20/P2-4: privacy-portion segmentation
    )
    # v12/P1-4: language + word_count + single-point filter on the EXTRACTED PDF text.
    detect_and_count(pdf_doc, cleaned_text or "", language_filter_cfg)
    return pdf_doc


# --------------------------------------------------------------------------- #
# P2-1 — robust first-party PRIMARY-policy discovery (F43/F44/F45/F68/F69).
# The first-party policy that P0-5 (companions) and downstream ASSUMED-GIVEN is now
# BUILT here: discovery.py proposes ranked candidates from the (JS-awaited) home DOM's
# footer SHAPES + multilingual/non-Latin common paths; the pipeline fetches the
# best-of-N through the SHARED fetch_document unit and lets docvalidate pick the real
# privacy policy. A site with no validatable candidate stays not-found (honest guard).
# --------------------------------------------------------------------------- #

def discover_primary_policy(
    home_doc: schema.DocumentRecord,
    *,
    site: str,
    cfg: engines.EngineConfig = engines.DEFAULT_CONFIG,
    budget: "Optional[discovery.DiscoveryBudget]" = None,
    validate_docs: bool = True,
    html_fetch_fn: Optional[Callable] = None,
    fetch_document_fn: Optional[Callable] = None,
    static_probe_fn: Optional[Callable] = None,
    prefilter_probes: bool = True,
    engine_runner: Optional[Callable] = None,
    resolved_ips: Optional[List[str]] = None,
    escalate_stubs: bool = True,
    render_fn: Optional[Callable] = None,
    max_escalations: int = 2,
) -> "tuple[Optional[schema.DocumentRecord], List[schema.Candidate], List[str]]":
    """Discover the first-party PRIMARY privacy policy (P2-1: F43/F44/F45/F68/F69).

    Steps (all reuse the verified substrate; NO site keys):
      1. fetch the home page RAW HTML with the JS footer AWAITED + scrolled by DEFAULT
         (F44) — ``discovery.fetch_home_html_js_aware`` delegates to the verified
         ``companions.fetch_html(prefer_dynamic, scroll_footer)`` machinery (no fork);
      2. mine ranked primary-policy candidates across EVERY footer SHAPE (F43) +
         multilingual/non-Latin common paths (F68) — ``discovery.discover_primary_candidates``;
      3. FETCH the best-of-N (F69) through the SHARED ``fetch_document`` unit (so HTML +
         PDF both route correctly, and each candidate gets a docvalidate verdict);
      4. PICK the winner: the highest-confidence candidate whose verdict
         ``is_privacy_policy`` is True. If NONE validate, return ``None`` — the honest
         not-found (docvalidate guards against forcing a wrong doc).

    P2-1 ITER-2 (the criterion-5 fix): discovery RELIABLY finds the policy LINK, but the
    downstream FETCH of that link can land on a JS-walled / accordion-collapsed policy page
    that docvalidate rejects (the joongang.co.kr footer /privacy fetched to sections=0). So
    BEFORE the keep/reject decision, a fetched candidate that is STUB-SUSPECT by
    ``escalate.is_stub_suspect`` (thin text / collapsed-DOM / JS-wall markers / low-confidence)
    is ESCALATED through the EXISTING P1-9 ``escalate.escalate_document`` render+expand path
    (the SAME one the vendor stub path uses — NOT a new renderer). The rendered text is adopted
    only when it strictly improves (P1-9's no-fabrication rule); the escalation is recorded on
    the candidate's fetched doc (``doc.escalation``) and in the trail. ``escalate_stubs`` toggles
    it; ``render_fn`` is injectable for the offline pytest path (production uses the lazy browser
    render). When an OFFLINE ``fetch_document_fn`` stub is injected WITHOUT a render_fn, escalation
    is skipped (no browser in the no-network path), mirroring the vendor path exactly.

    Returns ``(policy_doc_or_None, candidate_trail, stage_log)``. Every candidate
    (winner + every loser, each with its fetched doc_verdict) is in the trail (P1-8
    criterion 4). The budget (caps + timeouts) is RECORDED in the stage_log (criterion 3).
    ``html_fetch_fn`` / ``fetch_document_fn`` are injectable for pytest (no browser/network).
    """
    budget = budget or discovery.DEFAULT_BUDGET
    fetch_doc = fetch_document_fn or (lambda u, role: fetch_document(
        u, role=role, cfg=cfg, validate_docs=validate_docs,
        engine_runner=engine_runner, resolved_ips=resolved_ips))
    # P2-1 iter-2: escalation needs the fetched candidate's cleaned TEXT + served RAW HTML
    # (the stub-suspect trigger reads collapsed-DOM markers off the markup). The shared
    # fetch_document stores only the text sha/len, so the PRODUCTION path re-derives them via
    # the SAME companion text-capturing fetch the vendor escalation uses. An OFFLINE stub
    # (injected fetch_document_fn) returns a bare doc; we then best-effort the text from the
    # verdict signals and escalate ONLY when a render_fn is explicitly injected (no browser
    # otherwise) — the vendor-path discipline, verbatim.
    offline_stub = fetch_document_fn is not None
    can_render = (render_fn is not None) or (not offline_stub)

    def _fetch_with_text(u: str, role: str):
        """Return (doc, cleaned_text, raw_html) for a discovery candidate fetch.

        Production (no injected fetch): reuse _fetch_companion_with_text so we get the cleaned
        text AND the served raw HTML — the exact inputs escalate.escalate_document/is_stub_suspect
        consume. Offline stub: call the injected fetch_document_fn (bare doc), derive a thin text
        proxy from the verdict signals so the trigger can still see the doc is thin, raw_html=None.
        """
        if offline_stub:
            doc = fetch_doc(u, role)
            text = ""
            vd = getattr(doc, "doc_verdict", None)
            if vd is not None and getattr(vd, "signals", None):
                text = " ".join(vd.signals)
            return doc, text, None
        doc, text, raw_html = _fetch_companion_with_text(
            u, role=role, cfg=cfg, binary_fetch_fn=None, validate_docs=validate_docs,
            engine_runner=engine_runner, resolved_ips=resolved_ips, return_raw_html=True)
        return doc, text, raw_html
    trail_log: List[str] = [budget.provenance()]  # criterion 3: budget recorded
    home_url = (home_doc.url_final or home_doc.url_requested) if home_doc else f"https://{site}/"

    # ---- 1. JS-aware home HTML (F44) -------------------------------------- #
    home_html = ""
    try:
        hf = discovery.fetch_home_html_js_aware(
            home_url, cfg=cfg, budget=budget, html_fetch_fn=html_fetch_fn, site=site)
        if getattr(hf, "ok", False) and getattr(hf, "html", ""):
            home_html = hf.html
        trail_log.append(
            f"discovery_home_html: ok={getattr(hf,'ok',None)} engine={getattr(hf,'engine','')} "
            f"len={len(getattr(hf,'html','') or '')} await_scroll={budget.await_scroll} "
            f"err={getattr(hf,'error',None)}")
    except Exception as e:
        trail_log.append(f"discovery_home_html raised: {type(e).__name__}: {e}")

    # ---- 2. mine ranked candidates (F43 + F68 + F69) ---------------------- #
    cands = discovery.discover_primary_candidates(
        home_html, home_url, site=site, cfg=budget)
    to_fetch = discovery.selected(cands)
    # per-shape evidence (criterion 2): which footer shapes / paths produced candidates.
    by_source: Dict[str, int] = {}
    for c in cands:
        by_source[c.source or "?"] = by_source.get(c.source or "?", 0) + 1
    trail_log.append(
        f"discovery_candidates: total={len(cands)} selected={len(to_fetch)} "
        f"by_source={by_source}")

    # ---- 2b. CHEAP static pre-filter of path-probe candidates (F45 budget) -- #
    # A path-probe (/privacy, /datenschutz, /en/privacy ...) is MOSTLY a 404 — running
    # each through the full browser engine chain is slow + wasteful. One cheap curl GET
    # tells us if the path EXISTS before we spend the validating fetch. DOM-mined footer
    # candidates (already proven present in the rendered page) SKIP the pre-filter. This
    # never changes WHICH doc validates (docvalidate still decides) — it only avoids
    # browser fetches on dead probe paths so the live budget is spent where it matters.
    cand_by_key = {discovery.norm_url(c.url): c for c in cands}
    if prefilter_probes:
        kept_fetch = []
        dropped = 0
        for c in to_fetch:
            if c.source != schema.CAND_SRC_PATH_PROBE:
                kept_fetch.append(c)  # DOM candidate -> always fetch+validate
                continue
            try:
                exists, status, final_url = discovery.static_path_exists(
                    c.url, cfg=budget, static_fetch_fn=static_probe_fn)
            except Exception:
                exists, status, final_url = True, None, c.url  # on probe error, keep it
            if exists:
                kept_fetch.append(c)
            else:
                c.selected = False
                c.http_status = status
                c.rejection_reason = f"path_probe_absent(status={status})"
                dropped += 1
        trail_log.append(
            f"discovery_prefilter: path-probes dropped={dropped} "
            f"kept_to_fetch={len(kept_fetch)} (DOM candidates always fetched)")
        to_fetch = kept_fetch

    # ---- 3/4. fetch the best-of-N, validate, pick the winner -------------- #
    winner_doc: Optional[schema.DocumentRecord] = None
    winner_cand: Optional[schema.Candidate] = None
    winner_conf = -1.0
    # legal-hub pages (a fetched candidate that validates as nav/other/tos, i.e. a "Legal
    # Notices"/"Policies" hub that may LINK to the privacy policy) -> one-hop hub-follow.
    hub_pages: List[tuple] = []   # (cand, doc) of fetched non-privacy legal-hub pages

    site_e1 = discovery.etld1(site) if site else discovery.etld1(discovery.host_of(home_url))
    esc_budget = {"used": 0}   # P2-1 iter-2: cap escalations/site (keep LIVE jobs short)

    def _maybe_escalate(c, doc, cleaned_text, raw_html, *, source_label: str):
        """P2-1 iter-2: reuse the P1-9 render+expand path on a STUB-SUSPECT discovered-policy
        fetch BEFORE docvalidate's keep/reject. The exact joongang case: discovery FOUND the
        footer /privacy link, but the fetched page is JS-walled (sections=0 / thin text), so
        docvalidate would reject it. escalate.escalate_document renders + expands and ADOPTS
        the rendered text ONLY when it strictly improves (no fabrication); doc.escalation +
        the trail record the decision. Skipped on non-HTML, when escalation is off, or when no
        render is available (offline stub without an injected render_fn) — the vendor-path rule.

        Capped at ``max_escalations`` renders per site so one JS-walled site cannot starve the
        LIVE shard with a string of slow browser renders (the SHORT-job mandate).
        """
        if not (escalate_stubs and can_render and doc is not None and doc.doc_type != "pdf"):
            return doc, cleaned_text
        if esc_budget["used"] >= max_escalations:
            trail_log.append(
                f"discovery_escalate[{source_label}] {c.url}: escalation budget exhausted "
                f"({esc_budget['used']}/{max_escalations}) — skipping render (job-time cap)")
            return doc, cleaned_text
        try:
            fire, reasons = escalate.is_stub_suspect(
                cleaned_text=cleaned_text, doc_verdict=doc.doc_verdict,
                http_status=doc.http_status, raw_html=raw_html, role="policy")
            if not fire:
                return doc, cleaned_text
            esc_budget["used"] += 1
            trail_log.append(
                f"discovery_escalate[{source_label}] {c.url}: stub-suspect reasons={reasons} "
                f"-> render+expand (P1-9) [{esc_budget['used']}/{max_escalations}]")
            before_len = len(cleaned_text or "")
            doc, cleaned_text = escalate.escalate_document(
                doc, cleaned_text=cleaned_text or "", raw_html=raw_html,
                role="policy", render_fn=render_fn)
            esc = getattr(doc, "escalation", None)
            if esc is not None:
                trail_log.append(
                    f"discovery_escalate[{source_label}] {c.url}: outcome={esc.outcome} "
                    f"adopted={esc.adopted} {before_len}->{esc.after_text_len} chars "
                    f"verdict={esc.after_doc_class}")
                # when the render ADOPTED a better text, re-detect language/word_count on the
                # adopted text (the BEFORE values stamped in _chain_to_document are now stale) —
                # F19 parity with the vendor escalation path.
                if esc.adopted:
                    detect_and_count(doc, cleaned_text or "")
        except Exception as e:
            # escalation is best-effort: a failure NEVER kills discovery. Record it and keep
            # the original fetched doc (no fabrication, honest fall-through to docvalidate).
            trail_log.append(
                f"discovery_escalate[{source_label}] {c.url}: raised {type(e).__name__}: {e}")
            if doc is not None and getattr(doc, "escalation", None) is None:
                doc.escalation = schema.EscalationProvenance(
                    triggered=False, outcome=schema.ESC_RENDER_FAILED,
                    error=f"discovery escalate raised: {type(e).__name__}: {e}",
                    before_text_len=len(cleaned_text or ""),
                    after_text_len=len(cleaned_text or ""))
        return doc, cleaned_text

    def _consider_fetch(c, doc, *, source_label: str, cleaned_text="", raw_html=None):
        nonlocal winner_doc, winner_cand, winner_conf
        # P2-1 iter-2: escalate a stub-suspect fetch (JS-walled discovered policy) through the
        # existing P1-9 path BEFORE the docvalidate keep/reject decision below. The escalated
        # doc carries the (possibly adopted) rendered verdict the decision then reads.
        doc, cleaned_text = _maybe_escalate(
            c, doc, cleaned_text, raw_html, source_label=source_label)
        ck = discovery.norm_url(c.url)
        trail_c = cand_by_key.get(ck, c)
        trail_c.http_status = doc.http_status
        trail_c.doc_verdict = doc.doc_verdict
        verdict = doc.doc_verdict
        is_pp = bool(verdict and verdict.is_privacy_policy)
        conf = float(verdict.confidence) if verdict else 0.0
        esc_note = ""
        if getattr(doc, "escalation", None) is not None and doc.escalation.triggered:
            esc_note = f" escalated={doc.escalation.outcome}/adopted={doc.escalation.adopted}"
        trail_log.append(
            f"discovery_fetch[{source_label}] {c.url}: status={doc.http_status} "
            f"doc_class={(verdict.doc_class if verdict else None)} is_pp={is_pp} conf={conf}"
            f"{esc_note}")
        # FIRST-PARTY GUARD (honesty / no forced-wrong-doc): a candidate whose FETCH
        # RESOLVED to a DIFFERENT eTLD+1 than the site is almost always an unrelated party's
        # policy (a /privacy path that 30x-redirects to an ad/CMP vendor — artic.edu/privacy
        # -> nextroll.com/privacy; or a hub-page BODY link to a vendor). It IS a real privacy
        # policy (docvalidate passes) but it is NOT THIS site's policy. Reject it as the
        # primary — UNLESS the link was placed in the ORIGINAL HOME's own footer/header (the
        # site vouched for a legitimate cross-corp canonical, pytorch.org -> lfprojects.org).
        # A HUB-followed candidate is NOT trusted cross-host: a legal/terms page's body link
        # to a vendor is not the SITE vouching for its own policy (the artic.edu trap).
        final_host = discovery.host_of(doc.url_final or c.url)
        final_e1 = discovery.etld1(final_host)
        home_footer_placed = (source_label == "direct"
                              and c.source in (schema.CAND_SRC_FOOTER, schema.CAND_SRC_HEADER))
        cross_host = bool(final_e1 and site_e1 and final_e1 != site_e1)
        if is_pp and cross_host and not home_footer_placed:
            trail_c.rejection_reason = (
                f"cross_host_not_first_party(resolved={final_e1}!=site={site_e1})")
            trail_log.append(
                f"discovery_REJECT_cross_host {c.url} -> {doc.url_final}: "
                f"{final_e1} != site {site_e1} (a blind probe redirected off-site; not the "
                f"site's own policy — honest guard)")
            return trail_c
        if is_pp and conf > winner_conf:
            if winner_cand is not None:
                winner_cand.selected = False
                winner_cand.rejection_reason = "outranked_by_higher_confidence_policy"
            winner_doc, winner_cand, winner_conf = doc, trail_c, conf
        elif not is_pp:
            trail_c.rejection_reason = (
                f"docvalidate_not_privacy({verdict.doc_class if verdict else 'no_verdict'})")
            # a legal-hub-ish page (nav/other/tos) is a HUB-FOLLOW candidate.
            if verdict and verdict.doc_class in (
                    docvalidate.DC_NAV, docvalidate.DC_HOMEPAGE, docvalidate.DC_OTHER,
                    docvalidate.DC_TOS):
                hub_pages.append((trail_c, doc))
        return trail_c

    for c in to_fetch:
        try:
            doc, cleaned_text, raw_html = _fetch_with_text(c.url, "policy")
        except Exception as e:
            c.rejection_reason = f"fetch_raised:{type(e).__name__}"
            trail_log.append(f"discovery_fetch {c.url}: raised {type(e).__name__}: {e}")
            continue
        _consider_fetch(c, doc, source_label="direct",
                        cleaned_text=cleaned_text, raw_html=raw_html)

    # ---- 4b. HUB-FOLLOW (F43/F69 depth-1): no privacy winner yet, but a legal-hub page
    # was fetched -> mine ITS DOM for privacy links and fetch the best of those. This is the
    # colorado.gov pattern (the footer "Legal Notices" hub LINKS to the privacy notice). One
    # hop only (visited set, depth cap 1); docvalidate still validates the followed doc. ---
    if winner_doc is None and hub_pages and prefilter_probes is not None:
        visited = {discovery.norm_url(home_url)}
        visited.update(discovery.norm_url(c.url) for c in cands)
        hub_followed = 0
        for hub_cand, hub_doc in hub_pages[:2]:   # at most 2 hubs (depth 1)
            hub_url = hub_doc.url_final or hub_cand.url
            try:
                if html_fetch_fn is not None:
                    hf = html_fetch_fn(hub_url)                     # test injection
                else:
                    # a legal-hub page is almost always STATIC HTML — a cheap static-first
                    # fetch keeps the hub-follow fast (no second slow browser render).
                    from scraper_v2 import companions as _c  # noqa: PLC0415
                    hf = _c.fetch_html(hub_url, cfg=cfg, prefer_dynamic=False,
                                       scroll_footer=False)
                hub_html = hf.html if getattr(hf, "ok", False) else ""
            except Exception as e:
                trail_log.append(f"discovery_hub_fetch {hub_url}: raised {type(e).__name__}")
                continue
            sub = discovery.discover_primary_candidates(hub_html, hub_url, site=site, cfg=budget)
            # only follow STRONG privacy candidates from the hub (anchor/href matched), not
            # the blind path probes again (those were already tried from the home origin).
            sub_fetch = [c for c in discovery.selected(sub)
                         if c.source != schema.CAND_SRC_PATH_PROBE
                         and discovery.norm_url(c.url) not in visited]
            trail_log.append(f"discovery_hub_follow {hub_url}: {len(sub_fetch)} privacy links to try")
            for sc in sub_fetch[:4]:
                visited.add(discovery.norm_url(sc.url))
                cands.append(sc)
                cand_by_key[discovery.norm_url(sc.url)] = sc
                try:
                    sdoc, scleaned, sraw = _fetch_with_text(sc.url, "policy")
                except Exception as e:
                    sc.rejection_reason = f"fetch_raised:{type(e).__name__}"
                    continue
                _consider_fetch(sc, sdoc, source_label="hub",
                                cleaned_text=scleaned, raw_html=sraw)
                if winner_doc is not None:
                    break
            hub_followed += 1
            if winner_doc is not None:
                break
        trail_log.append(f"discovery_hub_follow: followed {hub_followed} hub(s); "
                         f"winner={'found' if winner_doc else 'none'}")

    # EXACTLY-ONE-WINNER (P1-8 trail integrity): the discovered policy stage has at most
    # ONE winner. discover_primary_candidates pre-marks the best-of-N selected for FETCHING,
    # but only the candidate whose FETCH validated as the privacy policy is the true winner.
    # Deselect EVERY other candidate (whether fetched or not, incl. a duplicate of the winner
    # URL that is a DIFFERENT candidate object) so the persisted trail has a single winner.
    for c in cands:
        if c is winner_cand:
            c.selected = True
            c.rejection_reason = None
        elif c.selected:
            c.selected = False
            if c.rejection_reason is None:
                c.rejection_reason = ("fetched_but_not_winning_policy"
                                      if c.doc_verdict is not None
                                      else "not_winning_policy_candidate")

    if winner_doc is not None:
        # discovery found + VALIDATED the primary policy (direct discovery provenance).
        winner_doc.role = "policy"
        winner_doc.how_obtained = schema.derive_how_obtained(
            role="policy", source_type=winner_doc.source_type, from_override=False)
        # The winner_doc was produced by fetch_document, which (via _chain_to_document)
        # stamped its OWN selected=True candidate for the policy URL — the FETCH mechanism's
        # candidate, NOT the discovery candidate. When process_site merges this doc's
        # candidates_tried with disc_cands, that chain-candidate would be a SECOND winner.
        # Demote it: the single discovery winner (winner_cand) is the authoritative one, so
        # the merged trail has exactly one winner (P1-8 integrity).
        for cc in winner_doc.provenance.candidates_tried:
            if cc.selected:
                cc.selected = False
                cc.rejection_reason = cc.rejection_reason or "fetch_mechanism_candidate(superseded_by_discovery_winner)"
        trail_log.append(
            f"discovery_WINNER: {winner_cand.url} doc_class=privacy_policy conf={winner_conf} "
            f"source={winner_cand.source}")
    else:
        trail_log.append("discovery_NOT_FOUND: no candidate validated as a privacy policy "
                         "(honest not-found; docvalidate guarded against a forced wrong doc)")

    return winner_doc, cands, trail_log


# --------------------------------------------------------------------------- #
# The per-site state machine
# --------------------------------------------------------------------------- #

def process_site(
    site_spec: dict,
    *,
    run_id: str,
    quarantine: Dict[str, str],
    cfg: engines.EngineConfig = engines.DEFAULT_CONFIG,
    vantage: str = "eu-datacenter",
    shard: Optional[int] = None,
    node: Optional[str] = None,
    slurm_job: Optional[str] = None,
    engine_runner: Optional[Callable] = None,
    resolver_fn: Optional[Callable[[List[str]], Dict[str, List[str]]]] = None,
    consent_capture: bool = True,
    capture_fn: Optional[Callable] = None,
    capture_settle_s: float = 8.0,
    capture_noclick_control: bool = False,
    capture_interior_k: int = 0,
    capture_device=None,
    validate_docs: bool = True,
    pdf_binary_fetch_fn: Optional[Callable] = None,
    companion_discovery: bool = False,
    companion_disc_cfg: Optional["companions.DiscoveryConfig"] = None,
    companion_html_fetch_fn: Optional[Callable] = None,
    discover_policy: bool = False,
    discovery_budget: "Optional[discovery.DiscoveryBudget]" = None,
    discovery_html_fetch_fn: Optional[Callable] = None,
    discovery_fetch_document_fn: Optional[Callable] = None,
    discovery_static_probe_fn: Optional[Callable] = None,
    discovery_prefilter_probes: bool = True,
    discovery_escalate_stubs: bool = True,
    discovery_render_fn: Optional[Callable] = None,
    discovery_max_escalations: int = 2,
    map_third_parties: bool = False,
    tp_fetch_document_fn: Optional[Callable] = None,
    vendor_seed: Optional[dict] = None,
    archive_cfg: "Optional[io.ArchiveConfig]" = None,
    temporal_threshold_days: int = docdates.ALIGN_DEFAULT_THRESHOLD_DAYS,
    archive_scope: str = docdates.DEFAULT_ARCHIVE_SCOPE,
    escalate_vendor_stubs: bool = True,
    vendor_render_fn: Optional[Callable] = None,
    language_filter_cfg: LanguageFilterConfig = DEFAULT_LANGUAGE_FILTER,
    extract_cache: "Optional[extractcache.ExtractionCache]" = None,
) -> schema.SiteRecord:
    """Run one site through load -> quarantine -> resolve -> fetch -> capture -> record.

    ``engine_runner`` and ``resolver_fn`` are injectable so the whole state
    machine runs in pytest with no browser and no network (the resume + chain
    tests do exactly this).

    P0-2: ``consent_capture`` (DEFAULT True) runs the two-phase browser consent
    capture and attaches a ``schema.ConsentCapture``. ``capture_fn`` is injectable
    (defaults to ``capture.capture_site``) so the pipeline is unit-testable with a
    stub capture and no browser. Set ``consent_capture=False`` for the plain-fetch
    path (the FND-2 chain is then completely unchanged — regression criterion 5).
    ``capture_noclick_control=True`` ALSO runs a separate no-click load and stores
    it in ``.noclick_control`` (the methodology control, criterion 4).
    """
    site = (site_spec.get("site") or "").strip().lower()
    stratum = site_spec.get("stratum") or _tags_str(site_spec.get("tags"))
    category = site_spec.get("category") or site_spec.get("v1_category")

    rec = schema.SiteRecord(
        schema_version=schema.SCHEMA_VERSION,
        site=site,
        run_id=run_id,
        crawl_vantage=vantage,
        stratum=stratum,
        category=category,
        shard=shard,
        node=node,
        slurm_job=slurm_job,
        started_ts=schema.utc_now_iso(),
    )

    # ---- STATE: quarantine_check (short-circuit, NO fetch) ----------------- #
    if site in quarantine:
        rec.status = schema.STATUS_QUARANTINED
        rec.quarantined = True
        rec.quarantine_reason = quarantine[site]
        rec.failure_class = "quarantined"
        rec.jurisdiction = jurisdiction_hint(site)
        rec.finished_ts = schema.utc_now_iso()
        return _finalize(rec)

    # ---- STATE: preflight_resolve (resolve ONCE) --------------------------- #
    home = _home_url(site)
    host = _host_of(home)
    resolve_many = resolver_fn or resolver.resolve_many
    ip_map = resolve_many([host])
    ips = ip_map.get(host, [])
    rec.resolved_ips = ips
    rec.resolved = bool(ips)

    if not ips:
        rec.status = schema.STATUS_DNS_FAIL
        rec.failure_class = schema.FAILURE_DNS
        rec.jurisdiction = jurisdiction_hint(site)
        rec.documents.append(schema.DocumentRecord(
            role="home", url_requested=home, status=schema.STATUS_FAILED,
            doc_type="error", failure_class=schema.FAILURE_DNS,
            error="preflight: no A records (NXDOMAIN / no IPs)",
            # v12/P1-4: a no-text failure carries language=unknown + word_count=0 (honest),
            # so EVERY document — including a failed fetch — has first-class word_count.
            language="unknown", word_count=0,
            provenance=schema.Provenance(
                stage_log=["preflight_resolve: 0 IPs -> skip browser engines"],
                candidates_tried=[schema.Candidate(url=home, role="home",
                                                   source=schema.CAND_SRC_PATH_PROBE,
                                                   rejection_reason="dns_no_ips")],
            ),
        ))
        rec.finished_ts = schema.utc_now_iso()
        return _finalize(rec)

    # ---- STATE: fetch_home (run the engine chain) -------------------------- #
    # FIRST-PARTY PDF FAST-PATH (P0-6): if the site spec names a PDF policy URL (or
    # the home URL itself is a .pdf), capture it via the binary-safe curl_cffi
    # fast-path and pdfextract instead of the (lossy-for-binary) text chain. The
    # magic-wins detector inside build_pdf_document still re-routes a mislabeled
    # .pdf-serving-HTML to the normal classification, so this is safe to attempt.
    pdf_url = (site_spec.get("pdf_url") or "").strip()
    home_is_pdf = looks_like_pdf_url(home)
    if pdf_url or home_is_pdf:
        target = pdf_url or home
        pdoc = build_pdf_document(
            target, role=site_spec.get("pdf_role", "policy"), cfg=cfg,
            binary_fetch_fn=pdf_binary_fetch_fn, validate_docs=validate_docs,
            archive_cfg=archive_cfg, language_filter_cfg=language_filter_cfg)
        rec.documents.append(pdoc)
        # if the "pdf" turned out to be HTML (mislabeled), fall through to the normal
        # chain so the site still gets an HTML home document (both-paths honesty).
        if pdoc.doc_type == "pdf":
            rec.jurisdiction = jurisdiction_hint(
                site, _host_of(pdoc.url_final) if pdoc.url_final else None)
            rec.status = (schema.STATUS_OK if pdoc.status == schema.STATUS_OK
                          else schema.STATUS_FAILED)
            rec.failure_class = pdoc.failure_class
            # still run consent capture on the SITE home (not the PDF) when enabled.
            if consent_capture and not pdf_url:
                pass  # a bare .pdf home: no HTML page to consent-capture
            rec.finished_ts = schema.utc_now_iso()
            return _finalize(rec)

    # ---- THIRD-PARTY PDF fast-path (P0-6 iter2) -------------------------------- #
    # site_spec["third_party_pdf_urls"] is a list of vendor/TP PDF URLs that must
    # be fetched via the SHARED fetch_document unit (role=third_party_policy).  Each
    # produces a DocumentRecord with role=third_party_policy, doc_type=pdf,
    # raw_sha256 over bytes, and doc_verdict on extracted text — all appended to
    # rec.documents alongside the first-party document(s).  This wiring is
    # exercisable NOW so the acceptance gate for "both paths route through the shared
    # unit" is met; the future P0-1/P1-9 vendor-fetch stage calls the same
    # fetch_document entry without any additional wiring.
    tp_pdf_urls = site_spec.get("third_party_pdf_urls") or []
    for tp_url in tp_pdf_urls:
        tp_url = (tp_url or "").strip()
        if not tp_url:
            continue
        tp_doc = fetch_document(
            tp_url, role="third_party_policy", cfg=cfg,
            binary_fetch_fn=pdf_binary_fetch_fn, validate_docs=validate_docs)
        rec.documents.append(tp_doc)

    chain = engines.run_chain(home, cfg=cfg, role="home",
                              resolved_ips=ips, engine_runner=engine_runner)
    doc = _chain_to_document(chain, home, role="home", validate_docs=validate_docs,
                             archive_cfg=archive_cfg,
                             language_filter_cfg=language_filter_cfg,
                             extract_cache=extract_cache)
    rec.documents.append(doc)
    final = chain.final

    # ---- STATE: fetch_policy (P0-5) — the first-party privacy policy --------- #
    # When the site spec names a policy_url (the discovered/known privacy policy),
    # fetch it through the engine chain as a `policy` document. Companion discovery
    # then mines BOTH the policy-page DOM and the home footer. If no policy_url is
    # given, companion discovery falls back to the home footer alone.
    policy_doc = None
    policy_url = (site_spec.get("policy_url") or "").strip()
    if policy_url and policy_url != home:
        pchain = engines.run_chain(policy_url, cfg=cfg, role="home",
                                   resolved_ips=ips, engine_runner=engine_runner)
        policy_doc = _chain_to_document(pchain, policy_url, role="policy",
                                        validate_docs=validate_docs,
                                        archive_cfg=archive_cfg,
                                        language_filter_cfg=language_filter_cfg,
                                        extract_cache=extract_cache)
        # v17/P1-6 (F37): the policy_url is an OPERATOR-SUPPLIED override (site_spec.policy_url),
        # not a URL the pipeline discovered itself. Re-stamp how_obtained to "override" UNLESS
        # the fetch resolved to a web-archive snapshot (archive provenance stays load-bearing).
        if policy_doc.source_type != schema.SOURCE_WEB_ARCHIVE:
            policy_doc.how_obtained = schema.derive_how_obtained(
                role="policy", source_type=policy_doc.source_type, from_override=True)
        rec.documents.append(policy_doc)

    # ---- STATE: discover_policy (P2-1, F43/F44/F45/F68/F69) ----------------- #
    # When NO operator policy_url override is supplied AND discovery is enabled, BUILD
    # the first-party primary policy that P0-5 assumed-given: mine the JS-awaited home
    # DOM's footer SHAPES + multilingual/non-Latin paths, fetch best-of-N, and let
    # docvalidate pick the real policy. OFF by default (regression-safe). The discovered
    # policy_doc then feeds companion discovery + the rest of the pipeline UNCHANGED.
    # Never fails the site; an honest not-found leaves policy_doc=None.
    if discover_policy and not policy_doc and doc.status == schema.STATUS_OK:
        try:
            disc_doc, disc_cands, disc_log = discover_primary_policy(
                doc, site=site, cfg=cfg, budget=discovery_budget,
                validate_docs=validate_docs,
                html_fetch_fn=discovery_html_fetch_fn,
                fetch_document_fn=discovery_fetch_document_fn,
                static_probe_fn=discovery_static_probe_fn,
                prefilter_probes=discovery_prefilter_probes,
                escalate_stubs=discovery_escalate_stubs,
                render_fn=discovery_render_fn,
                max_escalations=discovery_max_escalations,
                engine_runner=engine_runner, resolved_ips=ips)
            # record the FULL discovery trail (P1-8 criterion 4) on the discovered policy
            # doc when found, else on the home doc (honest not-found is still trailed).
            trail_host = disc_doc or doc
            full_trail = list(trail_host.provenance.candidates_tried) + list(disc_cands)
            kept, overflow = schema.cap_candidate_trail(full_trail)
            trail_host.provenance.candidates_tried = kept
            trail_host.provenance.candidates_overflow = (
                trail_host.provenance.candidates_overflow + overflow)
            trail_host.provenance.stage_log = list(trail_host.provenance.stage_log) + [
                f"discovery: {t}" for t in disc_log]
            if disc_doc is not None:
                policy_doc = disc_doc
                rec.documents.append(policy_doc)
                rec.policy_discovered = True
            else:
                rec.policy_discovered = False
        except Exception as e:  # never let discovery kill the site
            doc.provenance.stage_log = list(doc.provenance.stage_log) + [
                f"discover_policy raised: {type(e).__name__}: {e}"]

    # ---- STATE: companion_discovery (P0-5, closes F11/F42) ----------------- #
    # Discover + fetch ALL companion documents (cookie / CCPA / children / regional /
    # AUP / secondary). OFF by default so the plain-fetch + regression paths are
    # unchanged; the P0-5 eval + production runs turn it ON. Never fails the site.
    if companion_discovery:
        try:
            discover_and_fetch_companions(
                rec, policy_doc=policy_doc, home_doc=doc, cfg=cfg,
                disc_cfg=companion_disc_cfg, validate_docs=validate_docs,
                html_fetch_fn=companion_html_fetch_fn,
                binary_fetch_fn=pdf_binary_fetch_fn,
                engine_runner=engine_runner, resolved_ips=ips)
        except Exception as e:  # never let discovery kill the site
            (policy_doc or doc).provenance.stage_log = list(
                (policy_doc or doc).provenance.stage_log) + [
                f"companion_discovery raised: {type(e).__name__}: {e}"]

    # ---- STATE: map_third_parties (P0-1, closes THE #1 research defect) ----- #
    # For each observed third-party domain, run the evidence-based vendor mapper and
    # (when a policy is admissibly mapped) fetch it through the SHARED fetch_document
    # unit. Attaches a schema.ThirdPartyRecord per vendor with its VendorMapping; both
    # flagged parent_corporate AND rejected mappings are persisted. OFF by default so the
    # plain-fetch + regression paths are unchanged. Never fails the site.
    if map_third_parties:
        try:
            map_and_fetch_third_parties(
                rec, site_spec, cfg=cfg, fetch_document_fn=tp_fetch_document_fn,
                binary_fetch_fn=pdf_binary_fetch_fn, validate_docs=validate_docs,
                vendor_seed=vendor_seed, temporal_threshold_days=temporal_threshold_days,
                escalate_stubs=escalate_vendor_stubs, render_fn=vendor_render_fn,
                archive_scope=archive_scope)
        except Exception as e:  # never let TP mapping kill the site
            doc.provenance.stage_log = list(doc.provenance.stage_log) + [
                f"map_third_parties raised: {type(e).__name__}: {e}"]

    # ---- STATE: consent_capture (P0-2, DEFAULT ON) ------------------------- #
    # One real browser session: two-phase third-party capture around a CMP click.
    # Skipped for the plain-fetch path and when the host failed to resolve.
    # P1-2: interior-page crawl (K from config), recipient_class tagging (observed TP
    # categories), and the STATIC HTML fallback (F16/F17) when the browser session is
    # unavailable — the static observation is built from the home doc's RAW bytes and
    # labeled static_html, never browser_network (the v1 mislabel is impossible).
    if consent_capture:
        tp_cats = _tp_categories_from_spec(site_spec)
        rec.consent_capture = _run_consent_capture(
            site=site, home=home, final=final,
            capture_fn=capture_fn, settle_s=capture_settle_s,
            noclick_control=capture_noclick_control,
            interior_k=capture_interior_k,
            tp_categories_by_host=tp_cats,
            device=capture_device,
        )

    # ---- STATE: record ----------------------------------------------------- #
    rec.jurisdiction = jurisdiction_hint(
        site, _host_of(final.final_url) if final and final.final_url else None)
    if final and final.ok:
        rec.status = schema.STATUS_OK
    else:
        rec.status = schema.STATUS_FAILED
        rec.failure_class = final.failure_class if final else schema.FAILURE_ERROR
    rec.finished_ts = schema.utc_now_iso()
    return _finalize(rec)


def _tp_categories_from_spec(site_spec: dict) -> dict:
    """Build {eTLD+1 -> [categories]} from the site_spec's observed-TP metadata (F48).

    The site_spec TP list (same shape map_third_parties reads) carries observed tracker
    categories per host; we index them by eTLD+1 so recipient_class tagging can use the
    real categories. Absent => the infra/CMP/cookie signals still drive the class.
    """
    out: dict = {}
    for tp in (site_spec.get("third_parties") or []):
        host = (tp.get("tp_domain") or tp.get("third_party_etld1") or "").strip().lower()
        if not host:
            continue
        cats = list(tp.get("categories") or [])
        if cats:
            out[host] = cats
    return out


def _attach_static_fallback(cap: schema.ConsentCapture, *, final, target: str,
                            site: str) -> None:
    """Attach a static_html TPObservation from the home doc's RAW bytes (F16/F17).

    Fired when the browser capture is UNAVAILABLE (errored / not captured) OR as a
    corroborating observation when the home was won by a NON-browser engine (curl) —
    the v1 dead-code path, now live. The observation is labeled static_html and carries
    the references-not-fired sensitivity note. The capture's SOURCE is set to static_html
    when no browser observation exists (so the record's source is HONEST about the
    mechanism). Never raises.
    """
    # Static extraction needs RAW MARKUP (served HTML with <script>/<img> tags), NOT the
    # engine's EXTRACTED text (raw_body is the cleaner-input text — no markup — so it would
    # yield nothing and falsely claim a static observation). engines.raw_html holds the
    # markup when the engine exposed it; we fire ONLY when real markup is present, else
    # source stays none (honest: no static mechanism could run).
    html = getattr(final, "raw_html", None) if final else None
    if not html:
        cap.stage_log = list(cap.stage_log) + [
            "static_fallback: no raw HTML bytes available -> source=none "
            "(extracted text is not markup; no static observation claimed)"]
        if not cap.captured:
            cap.source = schema.TP_SOURCE_NONE
        return
    try:
        from scraper_v2 import staticextract as _se  # noqa: PLC0415
    except ImportError:  # pragma: no cover
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
        from scraper_v2 import staticextract as _se  # type: ignore
    base = (getattr(final, "final_url", None) if final else None) or target
    obs = _se.build_static_observation(html, base_url=base, page_role="home")
    # P1-3 (F67): the static observation inherits the capture's device so the viewport/UA
    # is recorded on EVERY observation, including the static fallback (the device is the one
    # the session was launched with — desktop or mobile).
    obs.device = cap.device
    cap.static = obs
    # union + recipient tags include the static hosts; recompute here for the
    # static-only path (the browser path already unioned in capture.py).
    union = set(cap.union_tp_hosts) | set(obs.tp_request_hosts)
    cap.union_tp_hosts = sorted(union)
    # The site-level source becomes static_html when there is NO genuine browser
    # observation (source != browser_network: either no session ran, or the session
    # nav-errored and observed nothing). When the browser DID observe (browser_network),
    # the static observation is attached as CORROBORATION and the source stays browser.
    if cap.source != schema.TP_SOURCE_STATIC and cap.source != schema.TP_SOURCE_BROWSER:
        cap.source = schema.TP_SOURCE_STATIC
        try:
            from scraper_v2 import recipient as _recipient  # noqa: PLC0415
            cap.recipient_tags = _recipient.tag_all(
                cap.union_tp_hosts, request_hosts=cap.union_tp_hosts)
            cap.data_recipient_host_count = _recipient.count_data_recipients(cap.recipient_tags)
        except Exception:
            pass
    elif cap.source == schema.TP_SOURCE_BROWSER:
        # re-tag the (possibly enlarged) union so static-only hosts also get a class.
        try:
            from scraper_v2 import recipient as _recipient  # noqa: PLC0415
            existing = {t.tp_host for t in cap.recipient_tags}
            new_hosts = [h for h in cap.union_tp_hosts if h not in existing]
            if new_hosts:
                cap.recipient_tags = list(cap.recipient_tags) + _recipient.tag_all(new_hosts)
                cap.data_recipient_host_count = _recipient.count_data_recipients(cap.recipient_tags)
        except Exception:
            pass
    # DEFECT B FIX (F60): the multi_load_union was built in capture_site from the BROWSER
    # loads only (the static observation did not exist yet). Now that cap.static is attached,
    # rebuild the within-session union so the STATIC load becomes a first-class LoadObservation
    # (load_id "<device>/static") and a static-contributed TP host is attributed to it in
    # per_load + host_provenance. The union HOST SET is unchanged; only the static attribution
    # is added. No-op when the union was never built. Never raises.
    try:
        from scraper_v2 import capture as _capmod  # noqa: PLC0415
        _capmod.rebuild_multi_load_union(cap)
        if cap.multi_load_union is not None:
            cap.stage_log = list(cap.stage_log) + [
                f"multi_load_union rebuilt w/ static load: n_loads={cap.multi_load_union.n_loads} "
                f"union={cap.multi_load_union.union_count}"]
    except Exception as e:
        cap.stage_log = list(cap.stage_log) + [
            f"multi_load_union static-rebuild raised: {type(e).__name__}: {e}"]
    cap.stage_log = list(cap.stage_log) + [
        f"static_fallback: source={cap.source} static_tp_hosts={obs.tp_request_host_count} "
        f"(references-not-fired; sensitivity gap recorded)"]


def _run_consent_capture(
    *, site: str, home: str, final, capture_fn: Optional[Callable],
    settle_s: float, noclick_control: bool,
    interior_k: int = 0,
    tp_categories_by_host: Optional[dict] = None,
    device=None,
) -> schema.ConsentCapture:
    """Drive the P0-2 two-phase consent capture; never let it kill the site.

    Uses the FINAL (possibly redirected) URL when available so we capture the page
    the user actually lands on. The capture function is injectable for tests.

    P1-2: ``interior_k`` enables the interior-page crawl; ``tp_categories_by_host`` feeds
    recipient_class tagging. When the browser capture is UNAVAILABLE (raises / not
    captured), the STATIC HTML fallback (F16/F17) builds a static_html observation from
    the home doc's RAW bytes — labeled static_html, never browser_network. When the home
    was won by a NON-browser engine, a static observation is ALSO attached as
    corroboration (the v1 dead-code path, now live).

    P1-3: ``device`` selects the device profile to emulate (desktop|mobile|DeviceProfile|
    None->desktop). It is threaded to ``capture_fn`` AND stamped on every error/stub-
    fallback cap so a mobile capture that FAILS still carries device.name="mobile" (the
    honest residual — never a desktop fetch mislabeled mobile).
    """
    if capture_fn is None:
        try:
            from scraper_v2 import capture as _capture  # noqa: PLC0415
        except ImportError:  # pragma: no cover
            sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
            from scraper_v2 import capture as _capture  # type: ignore
        capture_fn = _capture.capture_site

    # Resolve the device profile HERE so even an error / stub-fallback cap carries the
    # device that was REQUESTED (honest-residual mandate). Import locally to avoid a cycle.
    try:
        from scraper_v2 import capture as _capmod  # noqa: PLC0415
        _profile = _capmod.get_device_profile(device)
    except Exception:
        _profile = None
    _pname = _profile.name if _profile is not None else None

    def _stamp(cap):
        # ensure the device is on the cap (a failed/stub cap is honestly labeled).
        if cap is not None and getattr(cap, "device", None) is None and _profile is not None:
            cap.device = _profile
            cap.device_profile_name = _pname
        return cap

    target = (final.final_url if (final and final.final_url) else home)
    cap = None
    try:
        cap = capture_fn(target, site=site, settle_window_s=settle_s, do_click=True,
                         interior_k=interior_k,
                         tp_categories_by_host=tp_categories_by_host,
                         device=device)
    except TypeError:
        # a test stub with the OLD signature (no interior_k / tp_categories / device kwargs):
        # fall back to the minimal call so injected capture stubs keep working.
        try:
            cap = capture_fn(target, site=site, settle_window_s=settle_s, do_click=True)
        except Exception as e:
            cap = schema.ConsentCapture(
                captured=False, site_etld1=None, error=f"{type(e).__name__}: {e}",
                verdict_class="error", source=schema.TP_SOURCE_NONE,
                device=_profile, device_profile_name=_pname,
                stage_log=[f"consent_capture raised: {type(e).__name__}: {e}"])
    except Exception as e:  # never fail the site over the capture stage
        cap = schema.ConsentCapture(
            captured=False, site_etld1=None, error=f"{type(e).__name__}: {e}",
            verdict_class="error", source=schema.TP_SOURCE_NONE,
            device=_profile, device_profile_name=_pname,
            stage_log=[f"consent_capture raised: {type(e).__name__}: {e}"])
    cap = _stamp(cap)

    # STATIC HTML FALLBACK (F16/F17): when the browser observation is unavailable, build a
    # static_html observation from the home doc's raw bytes; also corroborate when the home
    # was won by a non-browser engine. The mislabel is impossible — the producer sets source.
    won_engine = (getattr(final, "engine", None) if final else None)
    browser_engines = {schema.ENGINE_DYNAMIC, schema.ENGINE_STEALTHY,
                       "patchright-chromium-doh"}
    non_browser_home = bool(won_engine and won_engine not in browser_engines)
    # fire when: no browser observation (not captured), OR the browser observation was a
    # nav-error (source != browser_network), OR the home was won by a non-browser engine
    # (corroboration). In all three the home doc's raw bytes are the static evidence.
    no_browser_obs = (cap is not None and cap.source != schema.TP_SOURCE_BROWSER)
    if cap is not None and (not cap.captured or no_browser_obs or non_browser_home):
        try:
            _attach_static_fallback(cap, final=final, target=target, site=site)
        except Exception as e:
            cap.stage_log = list(cap.stage_log) + [
                f"static_fallback raised: {type(e).__name__}: {e}"]

    # optional no-click control (criterion 4): SAME load, click skipped.
    if noclick_control and cap is not None and cap.captured and not cap.error:
        try:
            ctrl = capture_fn(target, site=site, settle_window_s=settle_s, do_click=False)
            if ctrl is not None:
                cap.noclick_control = ctrl.post  # the control phase observation
                cap.stage_log = list(cap.stage_log) + [
                    f"noclick_control: tp_hosts={ctrl.post.tp_request_host_count if ctrl.post else None} "
                    f"tp_cookies={ctrl.post.tp_cookie_count if ctrl.post else None}"]
        except Exception as e:
            cap.stage_log = list(cap.stage_log) + [f"noclick_control raised: {type(e).__name__}: {e}"]
    return cap


# --------------------------------------------------------------------------- #
# Companion-document discovery + fetch (P0-5, closes F11/F42)
# --------------------------------------------------------------------------- #
#
# ROLE ACCEPTANCE MAPPING (criterion 2: "attach only when the verdict matches the
# expected companion class"). docvalidate.classify returns a doc_class; we accept a
# fetched companion ONLY when its verdict is admissible for the role it was a
# candidate for. The mapping is deliberately role-specific and documents the known
# docvalidate quirks (carry-forwards) rather than silently working around them:
#
#   companion_cookie   -> accept {cookie_policy, privacy_policy}. A standalone cookie
#                         policy classifies as cookie_policy; a COMBINED privacy+cookie
#                         doc classifies as privacy_policy (it has full structure) and
#                         is still a valid cookie companion. Reject marketing/nav/stub/
#                         homepage/aup/tos/other.
#   companion_ccpa     -> accept {privacy_policy} OR {other, navigation_hub} WHEN the
#                         text carries CCPA/rights signals. RATIONALE + QUIRK: "Do Not
#                         Sell" / "Your Privacy Choices" pages are frequently SHORT
#                         opt-out forms that lack the 3+ privacy sections docvalidate
#                         needs for privacy_policy, so they land doc_class=other (the
#                         documented "undercount" failure mode). The design guidance is
#                         explicit: a CCPA candidate is judged a "privacy-policy-OR-
#                         rights-page judged by sections". So we accept other/nav iff
#                         the CCPA/rights signal fires, and ALWAYS record the verdict.
#   companion_children -> accept {privacy_policy} OR {other, navigation_hub} WHEN the
#                         text carries children's-privacy signals (a children's notice
#                         is a structured privacy doc, but a short kids landing/redirect
#                         can undercount).
#   companion_regional -> accept {privacy_policy, cookie_policy}. A regional/state
#                         addendum is a privacy doc (or a regional cookie notice).
#   companion_aup      -> accept {aup}. Only an Acceptable-Use verdict is admissible.
#   policy_secondary   -> accept {privacy_policy} ONLY. A second FULL privacy policy.
#
# Rejected candidates are NEVER attached, but ALWAYS stay in candidates_tried with
# their verdict-derived rejection_reason (criterion 2/5: measure, do not drop).

# CCPA / rights signal: a "Do Not Sell" / "Your Privacy Choices" page carries these
# even when too short to clear the full privacy-policy structure gate.
# D1 review of the ANALOGOUS CCPA signal: a bare "opt-out" or "your privacy choices"
# can appear on a marketing/learning page (the verizon.com/learning borderline). We
# require a CCPA/CPRA-SPECIFIC cue (do-not-sell/share, named statute, a concrete
# consumer right, or sale-of-personal-info language) — not a bare "opt out" alone —
# so a generic "privacy choices" learning blurb does NOT clear the gate.
_CCPA_TEXT_SIGNAL = __import__("re").compile(
    r"do not sell( or share)?|do not share( or sell)?|sell (your |my )?personal|"
    r"ccpa|cpra|california (consumer privacy|privacy rights|residents?)|"
    r"right to (opt[- ]?out of (the )?sale|delete|know|correct|limit)|"
    r"sale of (your |my )?(personal )?(information|data)|"
    r"limit the use of (my |your )?sensitive|notice (at|of) collection|"
    r"opt[- ]?out of (the )?(sale|sharing)",
    __import__("re").I)
# D1 FIX (children text signal): require child-PRIVACY semantics, not a bare "kids"
# mention. A retail "Kids Clothing" / "kids calendar review" page must NOT clear the
# gate; a COPPA / parental-consent / under-13 / "children + personal-data" notice must.
_CHILDREN_TEXT_SIGNAL = __import__("re").compile(
    r"coppa"
    r"|parental consent|verifiable parental"
    r"|under (the age of |)1[0-9]"
    r"|child(ren)?('s)? online privacy"
    # a kid token CO-OCCURRING with privacy/data-collection semantics (either order)
    r"|(child(ren)?|kids?|minors?)[^.]{0,80}"
    r"(personal (information|data)|privacy|we collect|consent|protect|knowingly)"
    r"|(personal (information|data)|privacy|we (do not |)collect|consent|knowingly)"
    r"[^.]{0,80}(child(ren)?|kids?|minors?)"
    r"|datenschutz für kinder|confidentialité des enfants|privacidad (de los )?niños",
    __import__("re").I)


def _verdict_admissible_for_role(role: str, verdict, text: str) -> tuple[bool, str]:
    """The ROLE ACCEPTANCE MAPPING (see block comment above).

    Returns (accept, reason). ``reason`` is the human-readable verdict-derived
    rejection (or acceptance) note that lands in candidates_tried / stage_log.
    """
    dc = verdict.doc_class if verdict else None
    if verdict is None:
        return False, "no_verdict"
    if role == companions.ROLE_COOKIE:
        if dc in (docvalidate.DC_COOKIE, docvalidate.DC_PRIVACY):
            return True, f"accept_cookie(verdict={dc})"
        return False, f"reject_cookie(verdict={dc}!=cookie/privacy)"
    if role == companions.ROLE_CCPA:
        if dc == docvalidate.DC_PRIVACY:
            return True, "accept_ccpa(verdict=privacy_policy)"
        if dc in (docvalidate.DC_OTHER, docvalidate.DC_NAV) and _CCPA_TEXT_SIGNAL.search(text or ""):
            return True, f"accept_ccpa(verdict={dc}+ccpa_rights_signal; short-form opt-out page)"
        if dc == docvalidate.DC_COOKIE and _CCPA_TEXT_SIGNAL.search(text or ""):
            # some "privacy choices" pages are cookie-preference centers with CCPA copy
            return True, "accept_ccpa(verdict=cookie+ccpa_rights_signal)"
        return False, f"reject_ccpa(verdict={dc}, no_ccpa_rights_signal)"
    if role == companions.ROLE_CHILDREN:
        if dc == docvalidate.DC_PRIVACY:
            return True, "accept_children(verdict=privacy_policy)"
        # A children's notice frequently classifies as cookie_policy (cookie-heavy)
        # or other/nav (short kids landing). QUIRK: docvalidate's privacy-section
        # cues skew adult-GDPR; a COPPA notice about parental consent + kids' data
        # undercounts. We accept those classes ONLY when the children signal fires
        # (the candidate already matched the children link pattern to get this role).
        if dc in (docvalidate.DC_COOKIE, docvalidate.DC_OTHER, docvalidate.DC_NAV, docvalidate.DC_TOS) \
                and _CHILDREN_TEXT_SIGNAL.search(text or ""):
            return True, f"accept_children(verdict={dc}+children_signal)"
        return False, f"reject_children(verdict={dc}, no_children_signal)"
    if role == companions.ROLE_REGIONAL:
        if dc in (docvalidate.DC_PRIVACY, docvalidate.DC_COOKIE):
            return True, f"accept_regional(verdict={dc})"
        return False, f"reject_regional(verdict={dc})"
    if role == companions.ROLE_AUP:
        if dc == docvalidate.DC_AUP:
            return True, "accept_aup(verdict=aup)"
        return False, f"reject_aup(verdict={dc})"
    if role == companions.ROLE_SECONDARY:
        if dc == docvalidate.DC_PRIVACY:
            return True, "accept_secondary(verdict=privacy_policy)"
        return False, f"reject_secondary(verdict={dc}!=privacy_policy)"
    return False, f"unknown_role({role})"


def _fetch_companion_with_text(
    url: str, *, role: str, cfg: engines.EngineConfig,
    binary_fetch_fn: Optional[Callable], validate_docs: bool,
    engine_runner: Optional[Callable] = None,
    resolved_ips: Optional[List[str]] = None,
    return_raw_html: bool = False,
) -> tuple:
    """fetch_document, but ALSO return the cleaned text (for the role-signal test).

    PDF path: text = pdfextract output. HTML path: text = textclean output. We
    re-derive the cleaned text here (the DocumentRecord stores only the sha/len) so
    the CCPA/children acceptance signal can be tested against the real document text,
    not a proxy.  Returns (DocumentRecord, cleaned_text) — or, when ``return_raw_html``
    is set (the P1-9 vendor path), (DocumentRecord, cleaned_text, raw_html) so the
    stub-suspect trigger can read collapsed-DOM markers off the served markup.
    """
    # PERF: only run the PDF probe (an extra curl round-trip) when the URL LOOKS like
    # a PDF. The vast majority of companion links are HTML (cookie/CCPA/children
    # pages); probing every one for a PDF magic byte doubles the fetch count for no
    # gain. A .pdf URL still gets the magic-wins PDF path; a mislabeled .pdf-serving-
    # HTML falls through to the chain exactly as fetch_document does.
    if looks_like_pdf_url(url):
        pdoc = build_pdf_document(url, role=role, cfg=cfg, binary_fetch_fn=binary_fetch_fn,
                                  validate_docs=validate_docs)
        if pdoc.doc_type == "pdf":
            sig = (" ".join(pdoc.doc_verdict.signals) if pdoc.doc_verdict else "")
            sig += " " + (pdoc.url_final or pdoc.url_requested or "")
            return (pdoc, sig, None) if return_raw_html else (pdoc, sig)
        # mislabeled .pdf -> fall through to the HTML chain below.
    # HTML path: run the chain and capture cleaned text directly.
    chain = engines.run_chain(url, cfg=cfg, role="home", resolved_ips=resolved_ips,
                              engine_runner=engine_runner)
    final = chain.final
    raw_text = final.body_text if final else ""
    raw_html = final.raw_html if final else None
    cleaned_text = ""
    if raw_text:
        try:
            cleaned_text = textclean.clean_auto(
                raw_text, final.final_url if final else url).cleaned_text
        except Exception:
            cleaned_text = raw_text
    doc = _chain_to_document(chain, url, role=role, validate_docs=validate_docs)
    doc.provenance.stage_log = ["fetch_document: pdf-probe not a PDF -> HTML path"] + \
        list(doc.provenance.stage_log)
    return (doc, cleaned_text, raw_html) if return_raw_html else (doc, cleaned_text)


def _fetch_third_party_with_text(
    url: str, *, cfg: engines.EngineConfig,
    binary_fetch_fn: Optional[Callable], validate_docs: bool,
    fetch_doc: Optional[Callable] = None,
    escalate_stubs: bool = True,
    render_fn: Optional[Callable] = None,
) -> tuple:
    """Fetch a third-party vendor policy and return (DocumentRecord, cleaned_text).

    P0-1 ITER-2 (FIX A): the vendor service-vs-parent decision must run on the REAL
    fetched policy prose (corporate boilerplate and all), not a proxy. The shared
    fetch route stores only the cleaned-text sha/len on the DocumentRecord, so we
    re-derive the cleaned text here exactly as ``_fetch_companion_with_text`` does for
    companions, keeping the SAME shared fetch_document processing.

    P1-9 (F21): the ORIGINAL fetch is the curl-only / engine-chain text. If that result
    is STUB-SUSPECT (short text vs a real-policy floor, a stub_error/low-confidence verdict,
    or collapsed/accordion DOM markers in the served markup), we ESCALATE to a full JS render
    + consent click + GENERIC expansion (escalate.escalate_document) and ADOPT the rendered
    text when it strictly improves. The escalation provenance (trigger, before/after lengths,
    expansion actions, honest outcome) is recorded on ``doc.escalation``. ``escalate_stubs``
    toggles this (off for the no-browser pytest path that drives its own render stub via
    ``render_fn``). A no-change render is reported honestly — NO fabricated length.

    When an INJECTED ``fetch_doc`` is supplied (offline pytest stub), we call it and
    accept either a ``(DocumentRecord, text)`` tuple or a bare ``DocumentRecord`` — so
    existing stubs keep working and a richer stub can feed real text.
    """
    raw_html = None
    if fetch_doc is not None and fetch_doc is not fetch_document:
        out = fetch_doc(url, role="third_party_policy", cfg=cfg,
                        binary_fetch_fn=binary_fetch_fn, validate_docs=validate_docs)
        if isinstance(out, tuple) and len(out) == 2:
            doc, text = out[0], (out[1] or "")
        else:
            # bare DocumentRecord: best-effort text from verdict signals (no raw text held).
            text = ""
            if getattr(out, "doc_verdict", None) and out.doc_verdict.signals:
                text = " ".join(out.doc_verdict.signals)
            doc = out
    else:
        # production path: reuse the companion text-capturing fetch (same shared processing),
        # but ALSO capture the served raw HTML so the stub-suspect trigger can read collapsed-
        # DOM markers off the markup (generic shapes, no site keys).
        doc, text, raw_html = _fetch_companion_with_text(
            url, role="third_party_policy", cfg=cfg, binary_fetch_fn=binary_fetch_fn,
            validate_docs=validate_docs, return_raw_html=True)

    # ---- P1-9 ESCALATION: stub-suspect vendor fetch -> JS render + expansion ---- #
    # Only HTML docs are escalable (a PDF policy is already its full text). A render_fn is
    # injectable so the no-browser pytest path drives a deterministic render stub. When an
    # OFFLINE stub fetch_doc is injected WITHOUT a render_fn, we do NOT escalate (no browser
    # available in the no-network pytest path) — production (fetch_doc is the real
    # fetch_document) always escalates via the lazy browser render.
    offline_stub = (fetch_doc is not None and fetch_doc is not fetch_document)
    can_render = (render_fn is not None) or (not offline_stub)
    if escalate_stubs and can_render and doc is not None and doc.doc_type != "pdf":
        try:
            doc, text = escalate.escalate_document(
                doc, cleaned_text=text, raw_html=raw_html,
                role="third_party_policy", render_fn=render_fn)
            # v12/P1-4: when escalation ADOPTED the rendered text, the doc's language +
            # word_count were detected on the BEFORE text in _chain_to_document and are now
            # stale. Re-detect on the ADOPTED text so the vendor doc's language/word_count/
            # filter mark reflect what downstream actually consumes (F19 parity).
            if doc is not None and getattr(doc, "escalation", None) and doc.escalation.adopted:
                detect_and_count(doc, text or "")
        except Exception as e:
            # escalation is best-effort: a failure NEVER kills the vendor fetch. Record it.
            doc.escalation = schema.EscalationProvenance(
                triggered=False, outcome=schema.ESC_RENDER_FAILED,
                error=f"escalate orchestration raised: {type(e).__name__}: {e}",
                before_text_len=len(text or ""), after_text_len=len(text or ""))
    return doc, text


def discover_and_fetch_companions(
    rec: schema.SiteRecord,
    *,
    policy_doc: Optional[schema.DocumentRecord],
    home_doc: Optional[schema.DocumentRecord],
    cfg: engines.EngineConfig = engines.DEFAULT_CONFIG,
    disc_cfg: "companions.DiscoveryConfig" = None,
    validate_docs: bool = True,
    html_fetch_fn: Optional[Callable] = None,
    binary_fetch_fn: Optional[Callable] = None,
    engine_runner: Optional[Callable] = None,
    resolved_ips: Optional[List[str]] = None,
) -> None:
    """Discover + fetch companion documents, attaching admissible ones to ``rec``.

    Steps (criterion 2/3):
      1. fetch RAW HTML of the home + policy pages (companions.fetch_html) so the
         DOM has anchors (the engine chain only kept extracted text);
      2. discover_companions -> ranked candidates;
      3. HUB-FOLLOWING (criterion 3): if the policy page itself classifies as a
         navigation_hub/other (docvalidate quirk: hubs land nav/other), follow ONE
         level — fetch the hub's privacy-ish links' DOMs and re-run discovery with
         those hub DOMs as an extra source. visited-set + depth cap 1, no loops;
      4. fetch each SELECTED candidate via the SHARED fetch_document unit (HTML+PDF
         both route through it), classify with docvalidate;
      5. ROLE ACCEPTANCE MAPPING: attach ONLY when the verdict is admissible for the
         candidate's role; otherwise record the rejection in candidates_tried;
      6. enforce the per-doc budget (engine config timeouts) and the companion cap.

    ALL candidates (selected + rejected + verdict-rejected) are recorded on the
    policy document's provenance.candidates_tried (F59). Attached companions become
    additional DocumentRecords on ``rec.documents`` with explicit companion roles.
    ``html_fetch_fn(url) -> companions.HtmlFetch`` and ``binary_fetch_fn`` are
    injectable for pytest (no network).
    """
    disc_cfg = disc_cfg or companions.DEFAULT_DISCOVERY_CONFIG
    html_fetch = html_fetch_fn or (lambda u: companions.fetch_html(u, cfg=cfg))
    site = rec.site
    trail: List[str] = []

    # ---- 1. raw HTML of home + policy ------------------------------------- #
    dom: Dict[str, str] = {}
    home_url = (home_doc.url_final or home_doc.url_requested) if home_doc else (f"https://{site}/")
    if home_doc:
        try:
            hf = html_fetch(home_url)
            if hf.ok and hf.html:
                dom["home"] = hf.html
            trail.append(f"home_html: ok={hf.ok} engine={hf.engine} len={len(hf.html)} err={hf.error}")
        except Exception as e:
            trail.append(f"home_html raised: {type(e).__name__}: {e}")
    policy_url = None
    if policy_doc and (policy_doc.url_final or policy_doc.url_requested):
        policy_url = policy_doc.url_final or policy_doc.url_requested
        # only fetch policy HTML if the policy is an HTML doc (a PDF policy has no DOM)
        if policy_doc.doc_type != "pdf":
            try:
                pf = html_fetch(policy_url)
                if pf.ok and pf.html:
                    dom["policy"] = pf.html
                trail.append(f"policy_html: ok={pf.ok} engine={pf.engine} len={len(pf.html)} err={pf.error}")
            except Exception as e:
                trail.append(f"policy_html raised: {type(e).__name__}: {e}")
        else:
            trail.append("policy is PDF -> no policy-page DOM to mine")

    # ---- 2. discover -------------------------------------------------------- #
    cands = companions.discover_companions(policy_doc, home_doc, dom, site=site, cfg=disc_cfg)

    # ---- 3. HUB-FOLLOWING (depth cap 1, visited set, no loops) ------------- #
    # Trigger: the policy page (or home) classifies as a navigation_hub/other AND a
    # privacy-center hub link is among the candidates. We follow privacy-ish links
    # ONE hop, fetch their DOMs, and re-run discovery with them as a "hub" source.
    hub_followed: List[str] = []
    if disc_cfg.hub_follow and disc_cfg.hub_depth_cap >= 1:
        policy_verdict = policy_doc.doc_verdict if policy_doc else None
        policy_is_hub = bool(policy_verdict and policy_verdict.doc_class in (
            docvalidate.DC_NAV, docvalidate.DC_HOMEPAGE, docvalidate.DC_OTHER))
        # hub link candidates = secondary/regional privacy links that look like a full
        # policy/center (we follow at most a few, highest score first).
        visited = set()
        if policy_url:
            visited.add(companions._norm_url(policy_url))
        if home_url:
            visited.add(companions._norm_url(home_url))
        hub_link_cands = [c for c in cands
                          if c.role in (companions.ROLE_SECONDARY, companions.ROLE_REGIONAL)
                          and (c.score or 0) >= disc_cfg.min_score]
        hub_link_cands.sort(key=lambda c: -(c.score or 0))
        hub_doms: Dict[str, str] = {}
        # follow when the policy/home is hub-like OR when the policy page yielded NO
        # companions at all but exposed a privacy-center link (the snapchat pattern).
        n_selected_now = len(companions.selected(cands))
        should_follow = policy_is_hub or (n_selected_now == 0 and len(hub_link_cands) > 0)
        if should_follow:
            for c in hub_link_cands[:3]:  # at most 3 hub hops (depth 1, breadth-limited)
                key = companions._norm_url(c.url)
                if key in visited:
                    continue
                visited.add(key)
                try:
                    hf = html_fetch(c.url)
                    if hf.ok and hf.html:
                        hub_doms[c.url] = hf.html
                        hub_followed.append(c.url)
                        trail.append(f"hub_follow[d1]: {c.url} ok len={len(hf.html)}")
                    else:
                        trail.append(f"hub_follow[d1] empty: {c.url} err={hf.error}")
                except Exception as e:
                    trail.append(f"hub_follow[d1] raised {c.url}: {type(e).__name__}: {e}")
            if hub_doms:
                # re-run discovery WITH the hub DOMs (depth-1 expansion). The visited
                # set + the depth cap guarantee no second-level follow / no loops.
                cands = companions.discover_companions(
                    policy_doc, home_doc, dom, site=site, cfg=disc_cfg, hub_doms=hub_doms)
                trail.append(f"hub_follow: re-discovered with {len(hub_doms)} hub DOM(s); "
                             f"{len(companions.selected(cands))} now selected")

    # ---- 4/5. fetch candidates, classify, apply acceptance mapping --------- #
    # We attach up to companion_cap docs total + per_role_cap per role, judged by the
    # role-acceptance mapping on the FETCHED verdict. Iterate ALL above-threshold
    # candidates by score (not just the pre-selected ones) so that when a selected
    # candidate FAILS the verdict (e.g. a CCPA link that resolves to a OneTrust
    # marketing page — the F5 trap), the next-best same-role candidate can BACKFILL.
    # A per-role FETCH cap bounds wasted fetches on under-target sites.
    attached = 0
    per_role_attached: Dict[str, int] = {r: 0 for r in companions.COMPANION_ROLES}
    per_role_fetched: Dict[str, int] = {r: 0 for r in companions.COMPANION_ROLES}
    fetch_cap_per_role = disc_cfg.per_role_cap + 2  # allow a couple of backfill tries

    # ---- D3 dedup state: a document attached once must NOT attach again via a
    # different URL that redirects to the SAME final URL, or that serves identical
    # content (sha256). FINAL-URL keys are seeded from EVERY pre-existing doc (home +
    # policy) so a companion that merely re-points at the home/policy URL is dropped.
    # CONTENT-SHA keys are seeded only from the POLICY doc + companions attached
    # below — NOT from the home page: a companion is a distinct document, and home
    # pages often share boilerplate text, so seeding the home sha could wrongly drop a
    # legitimate companion that happens to share copy. (Companions still dedup against
    # EACH OTHER and against the canonical policy by content.)
    attached_final_urls: set = set()
    attached_content_shas: set = set()
    for _d in rec.documents:
        for _u in (_d.url_final, _d.url_requested):
            if _u:
                attached_final_urls.add(companions._norm_url(_u))
        if _d.role == "policy":
            for _s in (_d.raw_sha256, _d.cleaned_sha256):
                if _s:
                    attached_content_shas.add(_s)
    # candidates worth fetching: above min_score and NOT rejected for a structural
    # reason (duplicate / same_as_existing). A pre-fetch BUDGET rejection (below cap /
    # below min_score) is still fetchable — the verdict, not the pre-fetch budget
    # guess, is the real gate. Sort by score desc so the strongest links go first.
    _budget_rejections = {
        None, "", f"below_min_score({disc_cfg.min_score})",
        f"companion_cap({disc_cfg.companion_cap})_reached",
        f"per_role_cap({disc_cfg.per_role_cap})_reached"}
    fetchable = [c for c in cands
                 if (c.score or 0) >= disc_cfg.min_score
                 and c.rejection_reason in _budget_rejections]
    fetchable.sort(key=lambda c: -(c.score or 0))

    for c in fetchable:
        # reset any pre-fetch budget rejection; the verdict decides now.
        if c.rejection_reason and c.rejection_reason.startswith(("below_min_score",
                                                                 "companion_cap",
                                                                 "per_role_cap")):
            c.rejection_reason = None
        if attached >= disc_cfg.companion_cap:
            c.selected = False
            c.rejection_reason = f"companion_cap({disc_cfg.companion_cap})_reached_at_fetch"
            continue
        if per_role_attached[c.role] >= disc_cfg.per_role_cap:
            c.selected = False
            c.rejection_reason = f"per_role_attach_cap({disc_cfg.per_role_cap})_reached"
            continue
        if per_role_fetched[c.role] >= fetch_cap_per_role:
            c.selected = False
            c.rejection_reason = f"per_role_fetch_cap({fetch_cap_per_role})_reached"
            continue

        # ---- DISCOVERY HYGIENE (v13 / P1-10 criterion 2): an archive-POINTING candidate
        # (a footer/hub link to a web.archive.org / archive.today snapshot) is FLAGGED
        # archive_candidate and NEVER attached as a CURRENT companion. The v1 defect was
        # exactly this: an archived snapshot link mined from a page got attached as if it
        # were the current policy. We record the candidate with the archive flag + reason;
        # the document is not silently dropped (the candidate stays in candidates_tried),
        # but it is barred from the current-companion attach path. (A self-hosted /archive/
        # path on the SITE's OWN host stays direct -> not flagged here.)
        _cand_arch = archivesource.classify_url(c.url)
        if _cand_arch.is_archive:
            c.selected = False
            c.rejection_reason = "archive_candidate"
            c.note = (c.note or "") + (
                f" | ARCHIVE_CANDIDATE service={_cand_arch.archive_service} "
                f"snapshot_date={_cand_arch.snapshot_date} "
                f"original={_cand_arch.original_url} -> NOT attached as current companion")
            trail.append(f"companion ARCHIVE_CANDIDATE role={c.role} "
                         f"service={_cand_arch.archive_service} "
                         f"snapshot_date={_cand_arch.snapshot_date} {c.url}")
            continue

        per_role_fetched[c.role] += 1
        try:
            cdoc, ctext = _fetch_companion_with_text(
                c.url, role=c.role, cfg=cfg, binary_fetch_fn=binary_fetch_fn,
                validate_docs=validate_docs, engine_runner=engine_runner,
                resolved_ips=resolved_ips)
        except Exception as e:
            c.selected = False
            c.rejection_reason = f"fetch_raised: {type(e).__name__}: {e}"
            continue

        # v16/P1-8: stamp the fetch's http_status + doc_verdict onto the candidate so the
        # persisted trail carries the criterion-1 {http_status, doc_verdict} for EVERY
        # fetched candidate — winner AND verdict-rejected losers. (A pre-fetch reject above
        # never reaches here, so its doc_verdict stays None — honest: "rejected pre-fetch".)
        c.http_status = cdoc.http_status
        c.doc_verdict = cdoc.doc_verdict

        # ---- DISCOVERY HYGIENE (P1-10 criterion 2, redirect-into-archive): a candidate
        # whose DISCOVERY url looked direct but REDIRECTED into an archive snapshot at
        # fetch time has cdoc.source_type=web_archive (set in _chain_to_document). Flag it
        # archive_candidate and bar it from the current-companion attach path; keep the
        # archive document in records (appended below) so nothing is silently dropped.
        if cdoc.source_type == archivesource.SOURCE_WEB_ARCHIVE:
            cdoc.archive_candidate = True
            rec.documents.append(cdoc)  # retained in records as an archive doc
            c.selected = False
            c.rejection_reason = "archive_candidate(redirect_into_archive)"
            c.note = (c.note or "") + (
                f" | ARCHIVE_CANDIDATE redirect_into_archive service={cdoc.archive_service} "
                f"snapshot_date={cdoc.snapshot_date} -> NOT attached as current companion")
            trail.append(f"companion ARCHIVE_CANDIDATE(redirect) role={c.role} "
                         f"service={cdoc.archive_service} {c.url} -> {cdoc.url_final}")
            continue

        verdict = cdoc.doc_verdict
        # Role-signal test text: prefer the actual cleaned text; fall back to the
        # verdict signals + URL (the CCPA/children cues the validator surfaced + the
        # decisive URL path) when text is unavailable.
        signal_text = ctext or (
            (" ".join(verdict.signals) if verdict else "")
            + " " + (cdoc.url_final or cdoc.url_requested or ""))
        admissible, why = _verdict_admissible_for_role(c.role, verdict, signal_text)

        # fetch failed (status failed / no text) -> never attach.
        if cdoc.status != schema.STATUS_OK:
            c.selected = False
            c.rejection_reason = f"fetch_failed({cdoc.failure_class or cdoc.status})"
            cdoc_summary = f"{c.role} fetch_failed {cdoc.failure_class}"
            trail.append(f"companion {c.url}: {cdoc_summary}")
            continue

        # ---- D2 ATTACH-TIME mega-vendor guard: a candidate whose DISCOVERY url
        # looked first-party can still REDIRECT into a mega-vendor host (the named
        # paypal.com defect: a footer "Privacy Policy" -> www.google.com -> redirects
        # to policies.google.com). Re-check the FINAL (post-redirect) url, AND the
        # cross-eTLD+1 invariant for policy_secondary, so a redirect can never sneak a
        # mega-vendor / foreign policy in as ANOTHER site's companion.
        final_url = cdoc.url_final or cdoc.url_requested or c.url
        site_e1 = companions.etld1(site)
        final_e1 = companions.etld1(companions._host(final_url))
        mv_final = companions.is_mega_vendor_host(final_url)
        # only a CROSS-eTLD+1 mega-vendor is foreign; a site crawling its OWN domain
        # (hypothetically google.com) keeps its own policy.
        if mv_final and final_e1 != site_e1:
            c.selected = False
            c.rejection_reason = f"redirect_into_mega_vendor({mv_final})"
            c.note = (c.note or "") + f" | NOT_ATTACHED redirect_into_mega_vendor({mv_final})"
            trail.append(f"companion REJECTED role={c.role} redirect_into_mega_vendor "
                         f"{c.url} -> {final_url}")
            continue
        if c.role == companions.ROLE_SECONDARY:
            disc_e1 = companions.etld1(companions._host(c.url))
            # a policy_secondary is allowed cross-eTLD+1 ONLY when the DISCOVERY url was
            # already that same cross-domain canonical (pytorch.org->lfprojects.org):
            # the discovery-time D2 gate vetted that anchor. A first-party-looking
            # discovery url that REDIRECTS to a different eTLD+1 is rejected.
            if final_e1 and final_e1 != site_e1 and final_e1 != disc_e1:
                c.selected = False
                c.rejection_reason = f"redirect_cross_etld_secondary({final_e1})"
                c.note = (c.note or "") + f" | NOT_ATTACHED redirect_cross_etld({final_e1})"
                trail.append(f"companion REJECTED role={c.role} redirect_cross_etld "
                             f"{c.url} -> {final_url} ({final_e1}!={site_e1})")
                continue

        # ---- D3 dedup: reject a document we already have via a different URL that
        # redirects to the SAME final URL, or that serves byte/content-identical
        # text. This is checked on the POST-fetch (redirect-resolved) url + the
        # content sha, so utm-variant and redirect duplicates collapse to one attach.
        final_key = companions._norm_url(cdoc.url_final or cdoc.url_requested or c.url)
        content_sha = cdoc.cleaned_sha256 or cdoc.raw_sha256
        if (final_key in attached_final_urls
                or (content_sha and content_sha in attached_content_shas)):
            c.selected = False
            dup_kind = ("redirect_final_url" if final_key in attached_final_urls
                        else "content_sha256")
            c.rejection_reason = f"duplicate_after_fetch({dup_kind})"
            c.note = (c.note or "") + f" | DEDUP {dup_kind}={final_key if dup_kind=='redirect_final_url' else content_sha}"
            trail.append(f"companion DEDUP role={c.role} {dup_kind} {c.url} -> {final_key}")
            continue

        if admissible:
            # ATTACH the companion as an additional DocumentRecord.
            rec.documents.append(cdoc)
            attached_final_urls.add(final_key)
            if content_sha:
                attached_content_shas.add(content_sha)
            c.selected = True
            c.rejection_reason = None
            c.note = (c.note or "") + f" | ATTACHED {why} conf={verdict.confidence if verdict else None}"
            attached += 1
            per_role_attached[c.role] += 1
            trail.append(f"companion ATTACHED role={c.role} class="
                         f"{verdict.doc_class if verdict else None} conf="
                         f"{verdict.confidence if verdict else None} {c.url}")
        else:
            # docvalidate-rejected: NOT attached, recorded with the verdict reason.
            c.selected = False
            c.rejection_reason = why
            c.note = (c.note or "") + f" | NOT_ATTACHED {why}"
            trail.append(f"companion REJECTED role={c.role} -> {why} "
                         f"(class={verdict.doc_class if verdict else None}) {c.url}")

    # ---- 6. record the FULL candidate trail on the policy doc (F59) -------- #
    # The trail is the COMPLETE attempt history (winner + every loser). A pathological
    # page can mine thousands of anchors, so we apply the explicit candidate cap and
    # record the OVERFLOW COUNT — winners are never dropped (criterion 4: cap + count,
    # never a silent truncation).
    target_doc = policy_doc or home_doc
    if target_doc is not None:
        full_trail = list(target_doc.provenance.candidates_tried) + list(cands)
        kept, overflow = schema.cap_candidate_trail(full_trail)
        target_doc.provenance.candidates_tried = kept
        target_doc.provenance.candidates_overflow = (
            target_doc.provenance.candidates_overflow + overflow)
        target_doc.provenance.stage_log = list(target_doc.provenance.stage_log) + [
            f"companion_discovery: sources={list(dom.keys())} "
            f"hubs_followed={len(hub_followed)} candidates={len(cands)} "
            f"selected={len(companions.selected(cands))} attached={attached} "
            f"trail_kept={len(kept)} trail_overflow={overflow}"
        ] + [f"companion: {t}" for t in trail]


# --------------------------------------------------------------------------- #
# Region-VARIANT fetching (P0-7 criterion 3) — MECHANISM-BASED, no per-site tables.
# --------------------------------------------------------------------------- #

def fetch_region_variants(
    url: str,
    *,
    role: str = "policy_variant",
    cfg: engines.EngineConfig = engines.DEFAULT_CONFIG,
    fetch_document_fn: Optional[Callable] = None,
    binary_fetch_fn: Optional[Callable] = None,
    validate_docs: bool = True,
    hreflang_links: Optional[List[str]] = None,
    max_variants: int = 3,
) -> List[schema.DocumentRecord]:
    """Fetch >=2 region variants of ``url`` WHERE the URL exposes a variant mechanism.

    Mechanism-based (criterion 3): jurisdiction.derive_variant_urls parses gl=/hl= params,
    /en-us/ vs /en-gb/ locale paths, country subdomains, and hreflang links generically —
    there is NO per-site variant table. Each derived variant is fetched through the SHARED
    fetch_document unit (HTML+PDF) and tagged with its crawl_context.variant_mechanism /
    variant_label / variant_of (the canonical url) + its own jurisdiction_scope.

    A URL exposing NO mechanism returns [] and the caller records variant_mechanism="none"
    on the canonical doc (HONEST absence — criterion 3). Returns the variant DocumentRecords
    (the caller appends them alongside the canonical doc).
    """
    fetch_doc = fetch_document_fn or fetch_document
    variants = jurisdiction.derive_variant_urls(url, hreflang_links)
    out: List[schema.DocumentRecord] = []
    seen = {jurisdiction._host(url) + (urlparse_path(url))}
    for v in variants[:max_variants]:
        vurl = v["url"]
        if not vurl or vurl == url:
            continue
        key = jurisdiction._host(vurl) + urlparse_path(vurl) + str(v.get("region_params_used"))
        if key in seen:
            continue
        seen.add(key)
        try:
            vdoc = fetch_doc(vurl, role=role, cfg=cfg,
                             binary_fetch_fn=binary_fetch_fn, validate_docs=validate_docs)
            if isinstance(vdoc, tuple):
                vdoc = vdoc[0]
        except Exception as e:
            vdoc = schema.DocumentRecord(
                role=role, url_requested=vurl, status=schema.STATUS_FAILED,
                doc_type="error", failure_class=schema.FAILURE_ERROR,
                error=f"variant fetch raised: {type(e).__name__}: {e}")
        # stamp the variant provenance on the crawl_context (criterion 3).
        vdoc.crawl_context = default_crawl_context(
            url=vdoc.url_final or vurl,
            variant_mechanism=v["variant_mechanism"], variant_of=url,
            variant_label=v["variant_label"],
            region_params_used=v.get("region_params_used"))
        out.append(vdoc)
    return out


def urlparse_path(u: str) -> str:
    from urllib.parse import urlparse  # noqa: PLC0415
    return (urlparse(u).path or "")


# --------------------------------------------------------------------------- #
# Third-party vendor-policy mapping + fetch (P0-1, THE #1 research defect)
# --------------------------------------------------------------------------- #

def set_site_first_party_entity(rec: schema.SiteRecord, site_spec: dict) -> None:
    """Carry the site's first-party entity onto the record (F29 boundary passthrough).

    THE F29 FIX: v1 computed ``site_first_party_entity`` upstream (the tracker-radar owner of
    the site's OWN domain) but the manifest builder never emitted it — it was DROPPED at the
    boundary, so the first party could not be matched against itself. v2 reads the observed
    first-party label from the site_spec (any of the accepted keys, in priority order) and
    sets it on the record INTACT, then records its ``entitynorm`` canonical form (F30) so the
    SAME first party spelled different ways aggregates as one entity.

    The RAW label is preserved verbatim (criterion 1: arrives identical downstream); the
    canonical is an ADDITIONAL field (never overwrites the raw). Idempotent: a pre-set value
    on the record is not clobbered by a missing site_spec key.
    """
    raw = None
    for k in ("site_first_party_entity", "first_party_entity", "site_entity",
              "owner_entity", "entity"):
        v = site_spec.get(k)
        if v is not None and str(v).strip():
            raw = str(v).strip()
            break
    if raw is None:
        # nothing observed; leave any pre-existing value intact (do not clobber).
        if rec.site_first_party_entity and not rec.site_first_party_entity_canonical:
            rec.site_first_party_entity_canonical = entitynorm.normalize(
                rec.site_first_party_entity).display or None
        return
    rec.site_first_party_entity = raw                       # INTACT — arrives identical
    canon = entitynorm.normalize(raw)
    rec.site_first_party_entity_canonical = canon.display or None


def _build_vendor_lookup_trail(
    tp_domain: str,
    mapping: "vendormap.VendorMapping",
    fetched_docs: Dict[str, schema.DocumentRecord],
    *,
    default_source: str = "observed",
) -> schema.VendorLookupTrail:
    """Fold a VendorMapping's per-candidate ranked trail into a schema VendorLookupTrail.

    This makes the vendor-mapping discovery path's COMPLETE attempt history reach the
    record (v16 / P1-8 F59): the winner AND every loser, each with its url / source /
    http_status / doc_class / is_privacy_policy / aligned / selected / rejection_reason —
    REPLAYABLE with no re-fetch. ``http_status`` is recovered from the fetched
    DocumentRecord (map_vendor itself never fetched, so it could not know the status).

    The trail ``outcome`` mirrors the mapping disposition (mapped / hard-rejected /
    infra / no-candidates) so the census class is replayable too. NO fabrication: a
    candidate that was never fetched carries http_status=None and that absence is honest.
    """
    schema_cands: List[schema.VendorLookupCandidate] = []
    n_fetched = 0
    for rc in mapping.ranked_candidates:
        d = fetched_docs.get(rc.url)
        http_status = getattr(d, "http_status", None) if d is not None else None
        final_url = getattr(d, "url_final", None) if d is not None else None
        fetched = d is not None
        if fetched:
            n_fetched += 1
        schema_cands.append(schema.VendorLookupCandidate(
            url=rc.url,
            source=rc.source or default_source,
            fetched=fetched,
            http_status=http_status,
            final_url=final_url,
            doc_class=rc.doc_class,
            is_privacy_policy=rc.is_privacy_policy,
            aligned=rc.aligned,
            selected=rc.selected,
            rejection_reason=rc.rejection_reason,
            note=(rc.align_reason or None),
        ))
    # outcome census: mirror the mapping's disposition (replayable class).
    if mapping.policy_url:
        outcome = "mapped_validated"
    elif mapping.rejection_reason and "hard_reject" in mapping.rejection_reason:
        outcome = "validation_failed"
    elif mapping.is_infrastructure:
        outcome = "infrastructure_non_recipient"
    elif mapping.rejection_reason == "no_candidates":
        outcome = "no_policy_found"
    else:
        outcome = "no_policy_found"
    return schema.VendorLookupTrail(
        outcome=outcome,
        policy_url=mapping.policy_url,
        governs_service=mapping.governs_service,
        service_specific=mapping.service_specific,
        confidence=mapping.confidence,
        n_fetches=n_fetched,
        candidates=schema_cands,
        mapping_signals=list(mapping.signals),
        note=mapping.rejection_reason,
    )


def map_and_fetch_third_parties(
    rec: schema.SiteRecord,
    site_spec: dict,
    *,
    cfg: engines.EngineConfig = engines.DEFAULT_CONFIG,
    fetch_document_fn: Optional[Callable] = None,
    binary_fetch_fn: Optional[Callable] = None,
    validate_docs: bool = True,
    vendor_seed: Optional[dict] = None,
    temporal_threshold_days: int = docdates.ALIGN_DEFAULT_THRESHOLD_DAYS,
    escalate_stubs: bool = True,
    render_fn: Optional[Callable] = None,
    archive_scope: str = docdates.DEFAULT_ARCHIVE_SCOPE,
) -> None:
    """Map each observed third-party domain to the policy that GOVERNS its service.

    ``site_spec["third_parties"]`` is the observed TP list, each entry:
      {"tp_domain": str, "entity": str (observed owner), "categories": [...],
       "prevalence": float, "candidate_policy_urls": [str, ...]}.
    ``candidate_policy_urls`` is what the upstream stage discovered (footer link,
    tracker-radar policy_url, the vendor's own /privacy). map_vendor RANKS them; it never
    invents a URL.

    For each TP (criterion 1/5):
      1. fetch each candidate policy via the SHARED fetch_document unit (HTML+PDF route
         through it; PDF inherited) so we have its doc_verdict + cleaned text;
      2. build CandidatePolicy structs from the fetched docs (controller mined from the
         cleaned text when present);
      3. vendormap.map_vendor -> VendorMapping (governs_service / service_specific /
         rejection_reason / signals);
      4. attach a schema.ThirdPartyRecord; when the mapping CHOSE a policy_url, attach
         the matching fetched DocumentRecord as policy_document. A rejected / unknown
         mapping carries no policy_document but IS persisted with its signals.

    OFFLINE-testable: ``fetch_document_fn(url, role, cfg, binary_fetch_fn, validate_docs)
    -> DocumentRecord`` is injectable (defaults to fetch_document).
    """
    # ---- F29 BOUNDARY PASSTHROUGH (P1-7 criterion 1): carry the site's first-party entity
    # THROUGH onto the record so pair-construction can match a first-party self-reference to
    # the first party. v1 computed this upstream but DROPPED it at the manifest boundary; v2
    # makes it first-class on the record (and stores its canonical form, F30). We set it
    # BEFORE the empty-TP early return so a site with zero observed TPs still carries it.
    set_site_first_party_entity(rec, site_spec)

    tps = site_spec.get("third_parties") or []
    if not tps:
        return
    fetch_doc = fetch_document_fn or fetch_document
    seed = vendor_seed if vendor_seed is not None else vendormap.DEFAULT_SEED

    # ---- SITE jurisdiction scopes (for the mismatch flag, criterion 4) ------ #
    # Prefer the first-party POLICY doc's scopes; fall back to the home doc. This is the
    # SITE side of every site-doc/vendor-doc scope pair.
    site_scopes: List[str] = []
    site_doc = None
    for d in rec.documents:
        if d.role == "policy" and d.jurisdiction_scope:
            site_doc = d
            break
    if site_doc is None:
        for d in rec.documents:
            if d.role == "home" and d.jurisdiction_scope:
                site_doc = d
                break
    if site_doc and site_doc.jurisdiction_scope:
        site_scopes = list(site_doc.jurisdiction_scope.scopes)
    # SITE effective date (v8 / P0-9 criterion 4): the site doc's extracted effective date,
    # one side of every temporal-alignment comparison.
    site_eff_date = None
    if site_doc and site_doc.fetch_evidence:
        site_eff_date = site_doc.fetch_evidence.effective_date

    for tp in tps:
        tp_domain = (tp.get("tp_domain") or tp.get("third_party_etld1") or "").strip().lower()
        if not tp_domain:
            continue
        cand_urls = tp.get("candidate_policy_urls")
        if cand_urls is None:
            # fall back to v1's single policy_url if that's all we have
            one = (tp.get("policy_url") or "").strip()
            cand_urls = [one] if one else []
        ctx = {"categories": tp.get("categories") or [],
               "prevalence": tp.get("prevalence"),
               "entity": tp.get("entity") or tp.get("observed_entity") or "",
               "site": rec.site}

        # ---- 1/2. fetch each candidate + build CandidatePolicy structs --------
        fetched_docs: Dict[str, schema.DocumentRecord] = {}
        candidates: List[vendormap.CandidatePolicy] = []
        for url in cand_urls:
            url = (url or "").strip()
            if not url:
                continue
            cleaned_text = ""
            try:
                # P0-1 ITER-2 (FIX A): fetch via the SHARED unit and capture the REAL
                # cleaned policy TEXT so the service-vs-parent decision and controller
                # mining run on the document's actual prose — not a proxy. The shared
                # _fetch_*_with_text path returns (DocumentRecord, cleaned_text); an
                # injected stub may return a bare DocumentRecord, which we accept too.
                res = _fetch_third_party_with_text(
                    url, cfg=cfg, binary_fetch_fn=binary_fetch_fn,
                    validate_docs=validate_docs, fetch_doc=fetch_doc,
                    escalate_stubs=escalate_stubs, render_fn=render_fn)
                d, cleaned_text = res
            except Exception as e:
                d = schema.DocumentRecord(
                    role="third_party_policy", url_requested=url,
                    status=schema.STATUS_FAILED, doc_type="error",
                    failure_class=schema.FAILURE_ERROR,
                    error=f"tp policy fetch raised: {type(e).__name__}: {e}")
            fetched_docs[url] = d
            # FIX A: prefer the REAL cleaned policy text (boilerplate-robust scoping +
            # controller mining run on it). Fall back to the verdict signals only when no
            # cleaned text is available (a failed/empty fetch).
            excerpt = cleaned_text or None
            if not excerpt and d.doc_verdict and d.doc_verdict.signals:
                excerpt = " ".join(d.doc_verdict.signals)
            candidates.append(vendormap.build_candidate_from_doc(
                d, source=tp.get("policy_source") or "observed",
                text_excerpt=excerpt))

        # ---- 3. map (evidence-based) ----------------------------------------
        mapping = vendormap.map_vendor(tp_domain, ctx, candidates, seed=seed)

        # ---- 3b. PERSIST THE COMPLETE PER-CANDIDATE TRAIL (v16 / P1-8 F59) ----
        # map_vendor RANKED every candidate policy URL (winner + losers). Before P1-8
        # only the winning policy_url survived on the record; every loser (its score,
        # why it lost, its http_status, its verdict) vanished — the completeness hole.
        # We fold mapping.ranked_candidates into a VendorLookupTrail (the EXISTING
        # ThirdPartyRecord.lookup slot) so the whole attempt history reaches the record,
        # REPLAYABLE with no re-fetch. http_status is filled from the fetched doc (the
        # only place that knows it — map_vendor never fetched). ``policy_source`` from the
        # site_spec stamps where each candidate URL came from (footer/tracker_radar/...).
        lookup_trail = _build_vendor_lookup_trail(
            tp_domain, mapping, fetched_docs,
            default_source=tp.get("policy_source") or "observed")

        # ---- 4. attach the ThirdPartyRecord ---------------------------------
        policy_doc = None
        if mapping.policy_url and mapping.policy_url in fetched_docs:
            policy_doc = fetched_docs[mapping.policy_url]

        # ---- 4b. jurisdiction_mismatch (criterion 4): the CONSERVATIVE flag for the
        # site-doc/vendor-doc scope pair. Fires ONLY on DISJOINT scopes (eu-only site vs
        # us-only vendor = the F25 case). Computed only when BOTH sides carry scopes.
        vendor_scopes: List[str] = []
        if policy_doc and policy_doc.jurisdiction_scope:
            vendor_scopes = list(policy_doc.jurisdiction_scope.scopes)
        is_mismatch = False
        mismatch_reason = None
        if site_scopes and vendor_scopes:
            is_mismatch, mismatch_reason = jurisdiction.jurisdiction_mismatch(
                site_scopes, vendor_scopes)
        elif not vendor_scopes:
            mismatch_reason = "no vendor policy scopes (rejected/unknown mapping) -> not evaluated"
        elif not site_scopes:
            mismatch_reason = "no site policy scopes -> not evaluated"

        # ---- 4c. temporal_mismatch (v8 / P0-9 criterion 4): the CONSERVATIVE temporal-
        # alignment flag for the site-doc/vendor-doc pair. Fires ONLY when BOTH docs carry
        # effective-date evidence and they diverge beyond the config threshold. A side with
        # no date never fires (no fabrication) — exactly the F32/F33 discipline v1 lacked.
        vendor_eff_date = None
        if policy_doc and policy_doc.fetch_evidence:
            vendor_eff_date = policy_doc.fetch_evidence.effective_date
        # P1-10 (criterion 3): feed the source class + snapshot date so an archive doc is
        # either EXCLUDED from the current pair (default) or ALIGNED by its snapshot date.
        site_src = site_doc.source_type if site_doc else "direct"
        site_snap = site_doc.snapshot_date if site_doc else None
        vendor_src = policy_doc.source_type if policy_doc else "direct"
        vendor_snap = policy_doc.snapshot_date if policy_doc else None
        align = docdates.temporal_alignment(
            site_eff_date, vendor_eff_date, threshold_days=temporal_threshold_days,
            site_source_type=site_src, vendor_source_type=vendor_src,
            site_snapshot_date=site_snap, vendor_snapshot_date=vendor_snap,
            archive_scope=archive_scope)

        rec.third_parties.append(schema.ThirdPartyRecord(
            tp_domain=tp_domain,
            observed_entity=tp.get("entity") or tp.get("observed_entity"),
            categories=list(tp.get("categories") or []),
            prevalence=tp.get("prevalence"),
            mapping=mapping,
            policy_document=policy_doc,
            jurisdiction_mismatch=is_mismatch,
            mismatch_reason=mismatch_reason,
            site_scopes=site_scopes,
            vendor_scopes=vendor_scopes,
            temporal_mismatch=align["mismatch"],
            temporal_mismatch_reason=align["reason"],
            site_effective_date=site_eff_date,
            vendor_effective_date=vendor_eff_date,
            lookup=lookup_trail,        # v16/P1-8: the COMPLETE per-candidate trail (F59)
        ))


# --------------------------------------------------------------------------- #
# Folding chain output -> schema structs (provenance assembly)
# --------------------------------------------------------------------------- #

def _doc_title_hint(text: str) -> str:
    """Weak title hint for the validator: first markdown heading / first line."""
    for line in (text or "").splitlines():
        s = line.strip().lstrip("#").strip()
        if s:
            return s[:200]
    return ""


class _ExtractionPayload(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """The EXTRACTION-DERIVED subset of a DocumentRecord (P2-7 transparent cache).

    These fields depend ONLY on (raw content bytes/text + the doc URL + content_type +
    http_status + validate_docs + the language-filter config) — never on the per-fetch
    envelope (fetch_ts / engine / resolved_ips / redirect chain / attempts). They are
    exactly what the cleaning + segmentation + doc-validation + jurisdiction + effective-
    date + language passes COMPUTE. The cache stores this payload keyed by (normalized-URL
    + content-hash) and reapplies it byte-for-byte, so a cache HIT yields the same derived
    extraction a cold run would — TRANSPARENTLY (the live fetch envelope stays current).
    """
    cleaned_text: str = ""
    cleaned_sha256: Optional[str] = None
    cleaned_text_len: Optional[int] = None
    cleaning_applied: bool = False
    segment_info: Optional[segment.SegmentInfo] = None
    doc_verdict: Optional[docvalidate.DocVerdict] = None
    jurisdiction_scope: Optional[jurisdiction.JurisdictionScope] = None
    effective_date: Optional[str] = None
    date_kind: Optional[str] = None
    date_confidence: Optional[float] = None
    date_ambiguous: bool = False
    date_evidence: Optional[str] = None
    language: str = "unknown"
    language_confidence: float = 0.0
    language_method: Optional[str] = None
    word_count: Optional[int] = None
    language_filtered: bool = False
    language_filter_reason: Optional[str] = None
    # extra stage-log lines the extraction passes emitted (segment notes), so a cache
    # hit reproduces the SAME stage_log the cold run wrote (transparency).
    extra_stage_log: List[str] = msgspec.field(default_factory=list)


_EXTRACTION_PAYLOAD_ENCODER = msgspec.json.Encoder()
_EXTRACTION_PAYLOAD_DECODER = msgspec.json.Decoder(_ExtractionPayload)


def _compute_extraction(
    raw_text: str, doc_url: str, content_type: Optional[str],
    http_status: Optional[int], validate_docs: bool, has_final: bool,
    language_filter_cfg: LanguageFilterConfig,
) -> _ExtractionPayload:
    """Run the deterministic extraction passes and return the cacheable payload.

    PURE w.r.t. its inputs (no I/O, no wall-clock, no randomness): cleaning ->
    segmentation -> doc-validation -> jurisdiction -> effective-date -> language +
    word_count + single-point filter. This is the EXACT computation a cold run does;
    factoring it lets the cache reapply the result transparently.
    """
    extra_log: List[str] = []
    cleaned_text = ""
    cleaned_sha = None
    cleaned_len = None
    cleaning_applied = False
    if raw_text:
        cres = textclean.clean_auto(raw_text, doc_url)
        cleaned_text = cres.cleaned_text
        cleaned_sha = io.sha256_text(cleaned_text) if cleaned_text else None
        cleaned_len = len(cleaned_text) if cleaned_text else 0
        cleaning_applied = cres.cleaning_applied

    seg_info = None
    if cleaned_text.strip():
        seg_info = segment.segment_privacy(
            cleaned_text, title=_doc_title_hint(cleaned_text))
        if seg_info.segmented:
            cleaned_text = seg_info.segment_text
            cleaned_sha = io.sha256_text(cleaned_text) if cleaned_text else None
            cleaned_len = len(cleaned_text) if cleaned_text else 0
            extra_log.append(
                f"segment: hub -> privacy portion [{seg_info.char_start},{seg_info.char_end}) "
                f"{seg_info.original_words}->{seg_info.segment_words} words "
                f"(reduction {1.0 - seg_info.segment_words / max(seg_info.original_words,1):.1%}); "
                f"raw preserved (raw_sha256/archive)")
        elif seg_info.oversize:
            extra_log.append(
                f"segment: oversize {seg_info.original_words} words "
                f"({'kept whole, flagged oversize_unsegmented' if seg_info.oversize_unsegmented else 'privacy-dominant, passes whole'}); "
                f"NOT truncated")

    doc_verdict = None
    if validate_docs and has_final:
        verdict_text = cleaned_text or raw_text
        doc_verdict = docvalidate.classify(
            url=doc_url,
            title=_doc_title_hint(verdict_text),
            text=verdict_text,
            http_status=http_status,
            content_type=content_type,
            language_hint=None,
        )

    lang_hint = (doc_verdict.language_hint if doc_verdict else None)
    jscope = jurisdiction.detect_jurisdiction(
        cleaned_text or raw_text or "", url=doc_url, language_hint=lang_hint)
    de = docdates.extract_effective_date(
        cleaned_text or raw_text or "", language_hint=lang_hint)

    payload = _ExtractionPayload(
        cleaned_text=cleaned_text,
        cleaned_sha256=cleaned_sha,
        cleaned_text_len=cleaned_len,
        cleaning_applied=cleaning_applied,
        segment_info=seg_info,
        doc_verdict=doc_verdict,
        jurisdiction_scope=jscope,
        effective_date=de["effective_date"],
        date_kind=de["date_kind"],
        date_confidence=de["confidence"],
        date_ambiguous=de["ambiguous"],
        date_evidence=de["evidence_snippet"],
        extra_stage_log=extra_log,
    )
    # LANGUAGE + word_count + single-point filter, on the SAME cleaned text. Stamp onto
    # a throwaway doc so the one shared helper decides language/filter identically.
    _probe = schema.DocumentRecord(role="probe", url_requested=doc_url)
    detect_and_count(_probe, cleaned_text or raw_text or "", language_filter_cfg)
    payload.language = _probe.language
    payload.language_confidence = _probe.language_confidence
    payload.language_method = _probe.language_method
    payload.word_count = _probe.word_count
    payload.language_filtered = _probe.language_filtered
    payload.language_filter_reason = _probe.language_filter_reason
    return payload


def _chain_to_document(chain: engines.ChainResult, home: str, role: str,
                       validate_docs: bool = True,
                       archive_cfg: "Optional[io.ArchiveConfig]" = None,
                       language_filter_cfg: LanguageFilterConfig = DEFAULT_LANGUAGE_FILTER,
                       extract_cache: "Optional[extractcache.ExtractionCache]" = None,
                       ) -> schema.DocumentRecord:
    final = chain.final
    attempts = [_attempt_struct(a) for a in chain.attempts]
    transitions = [schema.FallbackTransition(**t) for t in chain.transitions]
    candidates = [schema.Candidate(
        url=home, role=role, selected=bool(final and final.ok),
        http_status=final.status if final else None,
        rejection_reason=None if (final and final.ok)
        else (final.failure_class if final else "no_attempt"),
        # v16/P1-8: the home/policy URL is a direct path-probe candidate. The fetch's
        # doc_verdict is attached below (after classification) so the seed candidate's
        # trail carries WHY this direct URL was (or was not) accepted.
        source=schema.CAND_SRC_PATH_PROBE,
    )]
    stage_log = [
        f"{a.engine}: ok={a.ok} status={a.status} "
        f"wall_detected={a.wall_detected} wall_blocking={a.wall_blocking} "
        f"fc={a.failure_class} elapsed={a.elapsed_s}s"
        for a in chain.attempts
    ]

    raw_text = final.body_text if final else ""
    # P0-9: content_type now comes from the engine's captured header (was always None).
    content_type = (final.content_type if final else None)
    # P0-9 archive: the RAW bytes the engine handed back (browser-rendered HTML or curl
    # body). raw_sha256 is over these bytes when present, else over the rendered text (so
    # a record that predates byte-capture still has a stable hash). This is the integrity
    # anchor the archive_ref points at.
    raw_body = (final.raw_body if final else None)
    if raw_body:
        raw_sha = io.sha256_bytes(raw_body)
    else:
        raw_sha = io.sha256_text(raw_text) if raw_text else None

    doc_url = (final.final_url if final else None) or home

    # ---- EXTRACTION CACHE (P2-7 / F73): the deterministic extraction passes (cleaning,
    # privacy-segmentation, doc-validation, jurisdiction, effective-date, language +
    # word_count) are PURE w.r.t. (raw content + doc_url + content_type + http_status).
    # The cache is keyed by (normalized-URL + content-hash) — a COMPACT, stable digest, NOT
    # the raw text — so an UNCHANGED document on a re-run is NOT re-extracted (the FINAL-1
    # re-run win), byte-trivial differences of the same content STILL hit (v1's raw-text key
    # missed them), and a MATERIAL change invalidates. The cache is TRANSPARENT: it stores +
    # reapplies the EXACT extraction a cold run produced, so the OUTPUT is byte-identical for
    # a given input; the live fetch envelope (fetch_ts/engine/redirect chain) stays current.
    extract_payload: Optional[_ExtractionPayload] = None
    extract_cache_status = "disabled"
    cache_key = None
    cache_content_for = (raw_body if raw_body else (raw_text or None))
    if extract_cache is not None and final is not None and final.ok and cache_content_for:
        if raw_body:
            cache_key = extract_cache.derive_key(
                doc_url, raw_bytes=raw_body, content_type=content_type)
        else:
            cache_key = extract_cache.derive_key(doc_url, text=raw_text)
        look = extract_cache.lookup(doc_url, key=cache_key)
        if look.hit:
            try:
                extract_payload = _EXTRACTION_PAYLOAD_DECODER.decode(look.entry.payload)
                extract_cache_status = "hit"
            except (msgspec.DecodeError, msgspec.ValidationError):
                extract_payload = None
                extract_cache_status = "miss_decode"
        else:
            extract_cache_status = look.reason

    if extract_payload is None:
        # COLD: compute the extraction (the same pure passes a cache hit reproduces).
        extract_payload = _compute_extraction(
            raw_text, doc_url, content_type,
            final.status if final else None, validate_docs, final is not None,
            language_filter_cfg)
        if extract_cache is not None and final is not None and final.ok and cache_content_for and cache_key is not None:
            extract_cache.store(
                doc_url,
                _EXTRACTION_PAYLOAD_ENCODER.encode(extract_payload),
                key=cache_key, created_ts=schema.utc_now_iso(),
                normalized_content_len=extract_payload.cleaned_text_len,
                raw_len=(len(raw_body) if raw_body else len(raw_text or "")))
            if extract_cache_status not in ("hit",):
                extract_cache_status = "stored"

    cleaned_text = extract_payload.cleaned_text
    cleaned_sha = extract_payload.cleaned_sha256
    cleaned_len = extract_payload.cleaned_text_len
    cleaning_applied = extract_payload.cleaning_applied
    seg_info = extract_payload.segment_info
    doc_verdict = extract_payload.doc_verdict
    jscope = extract_payload.jurisdiction_scope
    de = {
        "effective_date": extract_payload.effective_date,
        "date_kind": extract_payload.date_kind,
        "confidence": extract_payload.date_confidence,
        "ambiguous": extract_payload.date_ambiguous,
        "evidence_snippet": extract_payload.date_evidence,
    }
    # reproduce the SAME stage_log lines the extraction passes wrote (transparency).
    if extract_payload.extra_stage_log:
        stage_log = stage_log + list(extract_payload.extra_stage_log)
    # NOTE: the cache HIT/MISS status is deliberately NOT written into the record's
    # stage_log — it is cache metadata, not extraction output. Writing it would make a
    # cache-hit record differ (one stage-log line) from a cold-run record and break the
    # TRANSPARENCY guarantee (hit == cold-run byte-for-byte). The status is exposed via the
    # ExtractionCache.stats counters + the LookupResult.reason for auditing instead.

    # v16/P1-8: stamp the verdict onto the seed (direct path-probe) candidate so its trail
    # carries WHY this direct URL was accepted — the same {http_status, doc_verdict} the
    # companion/vendor candidates carry. Completes the trail on the home/policy doc too.
    if candidates and doc_verdict is not None:
        candidates[0].doc_verdict = doc_verdict

    crawl_ctx = default_crawl_context(url=doc_url)

    # ---- ARCHIVE the RAW bytes (v8 / P0-9 criterion 1): content-addressed, atomic,
    # hash-deduplicated. archive_ref is the sha256 (== raw_sha256). Only when bytes exist
    # and an archive is configured; otherwise archive_stored stays False (honest).
    arch_ref = arch_enc = None
    arch_stored = False
    if archive_cfg is not None and raw_body:
        ares = io.archive_bytes(raw_body, archive_cfg, content_type=content_type)
        arch_ref = ares.archive_ref
        arch_enc = ares.encoding if ares.stored_path else None
        arch_stored = bool(ares.stored_path) or ares.deduped

    # ---- WEB-ARCHIVE SOURCE CLASS (v13 / P1-10 criterion 1): classify the doc's source
    # from its requested url, final url, and redirect chain. A document whose URL/chain
    # touched a canonical web-archive SERVICE in a snapshot shape is source_type=web_archive
    # with the snapshot_date parsed from the archive URL — NEVER direct (F22 impossible by
    # construction). A self-hosted /archive/ path on a non-archive host stays direct.
    arch_cls = archivesource.classify_url(
        home, final_url=(final.final_url if final else None),
        redirect_chain=(final.redirect_hosts if final else []))
    if arch_cls.is_archive:
        stage_log = stage_log + [
            f"archive_source: source_type={arch_cls.source_type} "
            f"service={arch_cls.archive_service} snapshot_date={arch_cls.snapshot_date} "
            f"matched_on={arch_cls.matched_on}"]

    # ---- DETERMINISTIC DECODE PROVENANCE (v19 / P2-3 F14/F71) ----------------- #
    # Record HOW the raw bytes were decoded to text: the FIXED charset order (declared->bom->
    # meta->heuristic->utf-8->fallback), which step won, and the candidates tried. Computed
    # from the engine's RAW bytes + the server Content-Type charset. Pure + deterministic so
    # two runs of the same bytes decode identically + auditably. Absent only when no bytes were
    # captured (a failed fetch) — honest.
    decode_prov = _decode_provenance_for(raw_body, content_type)
    # ---- SCHEME-DOWNGRADE FLAG (v19 / P2-3 F14) ------------------------------- #
    # Flag an https->http DOWNGRADE in the request->final URL chain (a "secure" fetch that
    # silently finished over plaintext). FLAGGED, never silently followed; every scheme-change
    # hop is recorded for audit.
    sch = _scheme_analysis_for(home, final.final_url if final else None,
                               final.redirect_hosts if final else [])
    if sch.scheme_downgraded:
        stage_log = stage_log + [
            f"scheme_downgrade: {sch.initial_scheme}->{sch.final_scheme} "
            f"hops={[(t['from_scheme'],t['to_scheme']) for t in sch.downgrade_hops]} (FLAGGED, not silently followed)"]

    doc = schema.DocumentRecord(
        role=role,
        url_requested=home,
        url_final=final.final_url if final else None,
        status=schema.STATUS_OK if (final and final.ok) else schema.STATUS_FAILED,
        http_status=final.status if final else None,
        doc_type=_classify_doc_type(content_type, final.status if final else None,
                                    bool(final and final.ok), role),
        content_type=content_type,
        raw_bytes=final.body_bytes if final else None,
        raw_text_len=final.text_len if final else None,
        raw_sha256=raw_sha,
        cleaned_text_len=cleaned_len,    # P0-3: chars in the cleaned text
        cleaned_sha256=cleaned_sha,      # P0-3: sha256 of the cleaned text
        cleaning_applied=cleaning_applied,  # P0-3: did cleaning change the text?
        wall_detected=bool(final and final.wall_detected),
        wall_vendor=final.wall_vendor if final else None,
        wall_blocking=bool(final and final.wall_blocking),
        fetch_evidence=schema.FetchEvidence(
            fetch_ts=schema.utc_now_iso(),
            http_last_modified=(final.http_last_modified if final else None),  # F32/F33
            http_etag=(final.http_etag if final else None),                    # F32/F33
            effective_date=de["effective_date"],   # v8/P0-9: extracted ISO date (or null)
            date_kind=de["date_kind"],
            date_confidence=de["confidence"],
            date_ambiguous=de["ambiguous"],
            date_evidence=de["evidence_snippet"],
            content_type=content_type,
        ),
        provenance=schema.Provenance(
            engine_used=final.engine if (final and final.ok) else None,
            dns_path=final.dns_path if final else None,
            resolved_ips=chain.resolved_ips,
            redirect_chain=(final.redirect_hosts if final else []),
            fallback_transitions=transitions,
            candidates_tried=candidates,
            attempts=attempts,
            stage_log=stage_log,
        ),
        failure_class=final.failure_class if final else schema.FAILURE_ERROR,
        error=final.error if final else "no attempts",
        doc_verdict=doc_verdict,   # v4: recorded, never used to discard (criterion 4)
        jurisdiction_scope=jscope,  # v7: content+structure jurisdiction scopes
        crawl_context=crawl_ctx,    # v7: per-fetch vantage + variant provenance
        archive_ref=arch_ref,       # v8/P0-9: content-addressed archive pointer
        archive_encoding=arch_enc,
        archive_stored=arch_stored,
        source_type=arch_cls.source_type,            # v13/P1-10: direct | web_archive
        snapshot_date=arch_cls.snapshot_date,        # v13/P1-10: parsed snapshot date
        archive_service=arch_cls.archive_service,    # v13/P1-10: wayback | archive_today | ...
        archive_original_url=arch_cls.original_url,  # v13/P1-10: the URL the snapshot is OF
        # v17/P1-6 (F37): normalized provenance — a DETERMINISTIC projection of role +
        # source_type, set BY the producing code (unfalsifiable). The home/policy override
        # case is re-stamped at the policy_url call site (build_site_record).
        how_obtained=schema.derive_how_obtained(
            role=role, source_type=arch_cls.source_type, from_override=False),
        # v19/P2-3 (F14/F71): deterministic decode + scheme-downgrade provenance.
        decode_provenance=decode_prov,
        scheme_downgraded=sch.scheme_downgraded,
        scheme_transitions=_scheme_transition_structs(sch),
        initial_scheme=sch.initial_scheme or None,
        final_scheme=sch.final_scheme or None,
        # v20/P2-4 (F57): privacy-portion segmentation of giant legal hubs. The cleaned_*
        # fields + doc_verdict above reflect the SEGMENT; the full raw is preserved.
        segment_info=seg_info,
    )
    # ---- LANGUAGE DETECTION + word_count + single-point FILTER (v12 / P1-4) ---- #
    # The language/word_count/filter were computed inside the extraction passes (so a cache
    # HIT reproduces them byte-for-byte). Apply the cached payload's values directly — this
    # is IDENTICAL to running detect_and_count on the same cleaned text (the helper is pure),
    # but skips the recompute on a hit (transparency: same output, no re-extraction).
    doc.language = extract_payload.language
    doc.language_confidence = extract_payload.language_confidence
    doc.language_method = extract_payload.language_method
    doc.word_count = extract_payload.word_count
    doc.language_filtered = extract_payload.language_filtered
    doc.language_filter_reason = extract_payload.language_filter_reason
    return doc


def _decode_provenance_for(raw_body, content_type) -> "Optional[schema.DecodeProvenance]":
    """Build the schema.DecodeProvenance for a document's raw bytes (v19 / P2-3 F14/F71).

    Delegates the FIXED-ORDER charset resolution to the PURE ``decode`` module and projects
    the recorded result onto the schema struct. Returns None when no bytes were captured (a
    failed fetch) — honest absence, never a fabricated decode. The TEXT itself is already the
    engine's extracted text; this records HOW those bytes resolve to a charset deterministically
    so two runs of the same bytes produce the same (recorded) decode.
    """
    if not raw_body:
        return None
    try:
        from scraper_v2 import decode as _decode  # noqa: PLC0415
        res = _decode.decode_bytes(raw_body, content_type=content_type)
    except Exception:
        return None
    return schema.DecodeProvenance(
        charset=res.charset,
        charset_source=res.charset_source,
        declared_charset=res.declared_charset,
        candidates=[list(c) for c in res.candidates],
        resolution_order=list(_decode.CHARSET_RESOLUTION_ORDER),
        had_replacement=res.had_replacement,
        n_bytes=res.n_bytes,
    )


def _scheme_analysis_for(requested_url, final_url, redirect_hosts):
    """Run the deterministic scheme-transition analysis over a fetch's URL chain (F14).

    The engine records redirect HOSTNAMES (not full URLs), so the authoritative scheme
    endpoints are the REQUESTED url and the FINAL url. We build the chain from those (plus any
    redirect hosts re-projected with the requested scheme as context) and let the pure
    ``decode.analyze_scheme_transitions`` flag any https->http downgrade. Pure + deterministic.
    """
    from scraper_v2 import decode as _decode  # noqa: PLC0415
    chain = [u for u in [requested_url, final_url] if u]
    return _decode.analyze_scheme_transitions(chain)


def _scheme_transition_structs(sch) -> "List[schema.SchemeTransition]":
    """Project a decode.SchemeAnalysis's transitions onto schema.SchemeTransition rows."""
    out = []
    for t in (sch.transitions or []):
        out.append(schema.SchemeTransition(
            from_scheme=t["from_scheme"], to_scheme=t["to_scheme"],
            from_url=t.get("from_url"), to_url=t.get("to_url"),
            downgrade=bool(t.get("downgrade"))))
    return out


def _attempt_struct(a: engines.EngineResult) -> schema.EngineAttempt:
    return schema.EngineAttempt(
        engine=a.engine,
        url=a.url,
        final_url=a.final_url,
        status=a.status,
        ok=a.ok,
        dns_path=a.dns_path,
        body_bytes=a.body_bytes,
        text_len=a.text_len,
        elapsed_s=a.elapsed_s,
        redirect_hosts=a.redirect_hosts,
        wall_detected=a.wall_detected,
        wall_vendor=a.wall_vendor,
        wall_blocking=a.wall_blocking,
        failure_class=a.failure_class,
        error=a.error,
    )


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #

def _host_of(url: Optional[str]) -> Optional[str]:
    if not url:
        return None
    from urllib.parse import urlparse
    return (urlparse(url).hostname or "").lower() or None


def _tags_str(tags) -> Optional[str]:
    if not tags:
        return None
    if isinstance(tags, str):
        return tags
    try:
        return ",".join(str(t) for t in tags)
    except Exception:
        return str(tags)


def _stamp_how_obtained(doc: "Optional[schema.DocumentRecord]") -> None:
    """v17/P1-6 (F37): ensure EVERY document carries a how_obtained provenance label.

    A DETERMINISTIC PROJECTION of the doc's already-recorded role + source_type. Set
    here ONLY when not already stamped by the producing code (the override re-stamp at the
    policy_url call site, and the per-doc stamp in _chain_to_document, are preserved). This
    is the F37 COMPLETENESS guarantee: a single code path stamps the PDF-path stubs, the
    home-failure stub, and any future DocumentRecord construction that did not stamp itself,
    so an audit reads how_obtained on ALL roles with zero gaps. No site keys, no new data.
    """
    if doc is None or doc.how_obtained is not None:
        return
    doc.how_obtained = schema.derive_how_obtained(
        role=doc.role, source_type=doc.source_type, from_override=False)


def _finalize(rec: schema.SiteRecord) -> schema.SiteRecord:
    """Compute elapsed + stamp provenance completeness + run the schema gate."""
    if rec.started_ts and rec.finished_ts:
        try:
            import datetime as _dt
            a = _dt.datetime.fromisoformat(rec.started_ts)
            b = _dt.datetime.fromisoformat(rec.finished_ts)
            rec.elapsed_s = round((b - a).total_seconds(), 3)
        except Exception:
            pass
    # v17/P1-6 (F37): provenance COMPLETENESS — every first-party/companion document AND
    # every nested vendor policy_document gets a how_obtained label (idempotent: a doc the
    # producing code already stamped — e.g. an override or archive — is left untouched).
    for d in rec.documents:
        _stamp_how_obtained(d)
    for tp in rec.third_parties:
        _stamp_how_obtained(tp.policy_document)
    schema.validate_record(rec)  # schema gate: raises if the record drifted
    return rec


# --------------------------------------------------------------------------- #
# Manifest loading + sharding (used by the harness)
# --------------------------------------------------------------------------- #

def load_site_manifest(path: Path) -> List[dict]:
    """Load a demo/run manifest -> list of site specs. Accepts {sites:[...]} or [...]."""
    data = json.loads(Path(path).read_text())
    if isinstance(data, dict):
        return list(data.get("sites", []))
    return list(data)


def shard_of(site: str, n_shards: int) -> int:
    """Deterministic site -> shard assignment (stable across resubmissions)."""
    h = io.sha256_text(site.strip().lower())
    return int(h[:8], 16) % max(1, n_shards)


def sites_for_shard(specs: List[dict], shard: int, n_shards: int) -> List[dict]:
    return [s for s in specs if shard_of((s.get("site") or ""), n_shards) == shard]
