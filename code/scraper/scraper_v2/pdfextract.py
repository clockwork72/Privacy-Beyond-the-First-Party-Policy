"""
scraper_v2.pdfextract — PDF detection + text extraction (P0-6).

WHY this exists (the v1 defect this closes — F12 / F-PDF)
--------------------------------------------------------
v1 had NO PDF handling ANYWHERE. Its fetcher rejected any non-HTML response, so
0/4535 captured policies were PDFs — systematically excluding banks, insurers,
universities, government and EU SMEs that publish their privacy policy as a PDF,
and biasing the dataset away from regulated sectors. This module makes the v2
pipeline ABLE to capture+extract a PDF policy when it encounters one, on BOTH the
first-party and third-party fetch paths (the routing lives in pipeline.py; this
module owns detection + extraction).

WHAT this module does (and does NOT do)
---------------------------------------
  * detect_pdf(response) / detect_pdf_bytes(body, content_type) — is this a PDF?
    Magic bytes (``%PDF-``) WIN over a mislabeled content-type, both directions:
      - a URL/header that says HTML but whose body starts ``%PDF-`` -> PDF (extract);
      - a ``.pdf`` URL whose body is actually HTML (no ``%PDF-`` magic) -> NOT a PDF
        (route to the normal HTML path). content_type is only a HINT; the bytes rule.
  * extract(pdf_bytes, url) -> PdfExtractResult — pull text out with the chosen
    library (pdfminer.six — see the bake-off in evidence/P0-6/libbake), route it
    through the P0-3 cleaning conventions (bullet glyphs -> "•", readable lines),
    and report structure (headings_found, bullets_found, table_like_lines) plus the
    honesty flags the gate names: needs_ocr (scanned / image-only), is_encrypted,
    warnings, failure_class.
  * It NEVER returns garbage-as-text: a scanned/image-only PDF yields empty-or-tiny
    text with needs_ocr=True, NOT mojibake. An encrypted or corrupt PDF fails
    GRACEFULLY (a PdfExtractResult with failure_class set and empty text), never an
    unhandled crash.

OCR is OUT OF SCOPE (criterion 2): we FLAG needs_ocr, we do not run OCR. No OCR
engine dependency. No system packages.

LIBRARY CHOICE: pdfminer.six (layout-aware) over pypdf (lighter). The bake-off
(scripts/p06_libbake.py, evidence/P0-6/libbake) compares both on 3 real policy
PDFs; pdfminer.six is selected for better layout/heading/table fidelity. pypdf is
used ONLY as an extractor-of-last-resort fallback when pdfminer.six raises (so a
PDF pdfminer chokes on but pypdf can read still yields text). Both are PINNED
(pdfminer.six==20250506, pypdf==5.4.0); see io.dependency_versions / the run
manifest for the recorded pins.

CLEANING: extracted text is run through ``textclean.clean_dirty_text`` (the
already-extracted-text entry point — we have no DOM for a PDF). That gives the same
bullet-glyph normalization (●/▪/- -> "•") and readable structure the HTML path
produces, so doc_verdict (P0-4) and downstream consumers see ONE consistent text
convention regardless of source format.

needs_ocr HEURISTIC (documented floor — criterion 1)
----------------------------------------------------
A born-digital text PDF yields hundreds-to-thousands of alphanumeric chars per
page. A scanned/image-only PDF yields ~0 (the page is one big image; the text
layer is empty). So: ``needs_ocr = (n_pages > 0) AND (alnum_chars / n_pages <
OCR_CHARS_PER_PAGE_FLOOR)``. The floor is OCR_CHARS_PER_PAGE_FLOOR = 12: a genuine
policy page has >> 12 alnum chars; an image-only page has 0 (or a stray page-number
/ header). This is deliberately conservative — a near-empty cover page in an
otherwise-rich PDF does not trip it because the metric is averaged over ALL pages.
Whenever needs_ocr fires we KEEP whatever sparse text we got (it may be a partial
text layer) but we never present an empty/garbage extraction as a real policy.

Dependencies: pdfminer.six (PINNED) + pypdf (PINNED fallback) in the venv; stdlib
otherwise; textclean (P0-3, no new dep). No OCR engine.
"""
from __future__ import annotations

import io
import re
from typing import List, Optional

import msgspec

try:
    from scraper_v2 import textclean
except ImportError:  # pragma: no cover - in-tree fallback
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from scraper_v2 import textclean  # type: ignore


# --------------------------------------------------------------------------- #
# Tunables — named so the verifier reads them, not magic numbers in the body.
# --------------------------------------------------------------------------- #

PDF_MAGIC = b"%PDF-"                 # the PDF file signature (first 5 bytes)
OCR_CHARS_PER_PAGE_FLOOR = 12       # < this many alnum chars/page -> needs_ocr
EXTRACTOR_PDFMINER = "pdfminer.six"
EXTRACTOR_PYPDF = "pypdf"
EXTRACTOR_NONE = "none"

# failure_class taxonomy (mirrors schema.FAILURE_* semantics; PDF-specific values).
PDF_FAIL_ENCRYPTED = "pdf_encrypted"   # password-protected; cannot decrypt
PDF_FAIL_CORRUPT = "pdf_corrupt"       # not a parseable PDF (truncated / damaged)
PDF_FAIL_EMPTY = "pdf_empty"           # 0 bytes / no %PDF magic at all
PDF_FAIL_EXTRACT = "pdf_extract_error" # parsed but extraction raised in both libs


# --------------------------------------------------------------------------- #
# The result contract (criterion 1 — exact field list).
# --------------------------------------------------------------------------- #

class PdfExtractResult(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """Everything PDF extraction produced + the honesty flags the gate names.

    * ``text``              — cleaned extracted text (P0-3 conventions). EMPTY for a
                              scanned/encrypted/corrupt PDF (never garbage).
    * ``n_pages``           — page count (0 if unparseable).
    * ``extractor``         — which library produced the text (pdfminer.six | pypdf |
                              none).
    * ``needs_ocr``         — True when the PDF has pages but ~no extractable text
                              (scanned/image-only). OCR itself is out of scope.
    * ``is_encrypted``      — True when the PDF is password-protected / encrypted.
    * ``headings_found``    — count of heading-like lines in the cleaned text.
    * ``bullets_found``     — count of bullet list items in the cleaned text.
    * ``table_like_lines``  — count of multi-column (table-shaped) lines.
    * ``raw_chars``         — chars in the RAW (pre-clean) extraction (for the floor).
    * ``alnum_chars``       — alphanumeric chars in the raw extraction (OCR floor).
    * ``warnings``          — human-readable issues (per-page errors, fallbacks, …).
    * ``failure_class``     — set ONLY on graceful failure (encrypted/corrupt/empty/
                              extract_error); None on success.
    """
    text: str = ""
    n_pages: int = 0
    extractor: str = EXTRACTOR_NONE
    needs_ocr: bool = False
    is_encrypted: bool = False
    headings_found: int = 0
    bullets_found: int = 0
    table_like_lines: int = 0
    raw_chars: int = 0
    alnum_chars: int = 0
    warnings: List[str] = msgspec.field(default_factory=list)
    failure_class: Optional[str] = None


# --------------------------------------------------------------------------- #
# Detection — magic bytes WIN over content-type (both directions).
# --------------------------------------------------------------------------- #

def _looks_like_html(body: bytes) -> bool:
    """Heuristic: does the leading window look like an HTML document?

    Used only to decide a mislabeled ``.pdf``-URL-serving-HTML case (no %PDF magic).
    Conservative: we look for a doctype / <html / <head / <body marker near the
    start, case-insensitively, after skipping a possible UTF-8 BOM and leading WS.
    """
    head = body[:2048].lstrip(b"\xef\xbb\xbf").lstrip()
    low = head[:512].lower()
    return (low.startswith(b"<!doctype html") or low.startswith(b"<html")
            or b"<html" in low or b"<head" in low or b"<body" in low
            or low.startswith(b"<?xml") and b"<html" in low)


def detect_pdf_bytes(body: Optional[bytes], content_type: Optional[str] = None) -> bool:
    """Is ``body`` a PDF? MAGIC BYTES WIN over ``content_type`` (criterion 1).

    Decision table (magic always decides when present):
      * body starts ``%PDF-``                              -> True  (even if CT=html)
      * body has NO %PDF magic but CT says pdf AND body
        does NOT look like HTML AND body is non-trivial    -> True  (lenient: some
        servers emit a UTF-8 BOM / few junk bytes before %PDF; we re-scan a window)
      * otherwise                                          -> False (incl. a .pdf
        URL whose body is actually HTML)

    The ``%PDF-`` signature may legitimately appear a few bytes into the file (a BOM
    or stray whitespace), so when the first 5 bytes miss we scan the first 1KB for
    the signature before giving up. A polyglot HTML/PDF whose HTML comes first but
    which contains ``%PDF-`` within the first 1KB is treated as a PDF (the bytes are
    a valid PDF); if the %PDF is buried past 1KB it routes to HTML — documented bound.
    """
    if not body:
        return False
    if body[:5] == PDF_MAGIC:
        return True
    # %PDF a few bytes in (BOM / whitespace / short preamble)?
    window = body[:1024]
    if PDF_MAGIC in window:
        # but NOT if the window is clearly an HTML doc that merely mentions %PDF-
        if not _looks_like_html(body):
            return True
    # No magic: fall back to content-type ONLY when the body does not look like HTML
    # and is non-trivial. (A .pdf URL serving HTML has CT=html and looks_like_html ->
    # correctly False here.)
    ct = (content_type or "").lower()
    if "application/pdf" in ct and not _looks_like_html(body) and len(body) >= 64:
        return True
    return False


def _response_bytes(response) -> bytes:
    """Best-effort raw bytes out of a Scrapling/requests-like response object."""
    for attr in ("body", "content"):
        v = getattr(response, attr, None)
        if isinstance(v, (bytes, bytearray)):
            return bytes(v)
        if isinstance(v, str) and v:
            return v.encode("latin-1", "replace")
    return b""


def _response_content_type(response) -> str:
    headers = getattr(response, "headers", {}) or {}
    try:
        return headers.get("content-type", "") or headers.get("Content-Type", "") or ""
    except Exception:
        return ""


def detect_pdf(response) -> bool:
    """Is this Scrapling/requests-like response a PDF? (magic wins — criterion 1)."""
    return detect_pdf_bytes(_response_bytes(response), _response_content_type(response))


# --------------------------------------------------------------------------- #
# Structure metrics on the cleaned text (criterion 1 fields).
# --------------------------------------------------------------------------- #

_HEADING_RX = re.compile(r"^[A-Z0-9À-Þ][^\n]{0,79}$")
_TABLE_RX = re.compile(r"\S+(?:[ \t]{2,}\S+){2,}")   # 3+ columns, 2+ space gaps
_ALNUM_RX = re.compile(r"[0-9A-Za-zÀ-ÿĀ-ɏЀ-ӿ一-鿿]")


def _alnum_count(text: str) -> int:
    return len(_ALNUM_RX.findall(text or ""))


def _heading_count(text: str) -> int:
    """Count heading-like lines: short, Title/Upper-cased, not sentence-terminated."""
    n = 0
    for ln in (text or "").splitlines():
        s = ln.strip()
        if not s or len(s) > 79 or s.endswith((".", ",", ";", ":")):
            continue
        # a heading has few words and starts capitalised; skip bullet lines.
        if s.startswith(("•", "-", "*")):
            continue
        if _HEADING_RX.match(s) and len(s.split()) <= 12:
            n += 1
    return n


def _table_like_count(text: str) -> int:
    return sum(1 for ln in (text or "").splitlines() if _TABLE_RX.search(ln))


# --------------------------------------------------------------------------- #
# Extraction — pdfminer.six primary, pypdf fallback, both PINNED.
# --------------------------------------------------------------------------- #

def _is_encrypted_pdf(pdf_bytes: bytes) -> bool:
    """Detect an encrypted PDF WITHOUT depending on extraction succeeding.

    pdfminer raises ``PDFEncryptionError`` (or returns empty) for an encrypted file
    that has no/blank user password; for a truly password-locked file it raises. We
    probe with pdfminer's parser; on any encryption signal -> True. Falls back to a
    cheap byte-level check for an ``/Encrypt`` entry in the trailer.
    """
    try:
        from pdfminer.pdfparser import PDFParser  # noqa: PLC0415
        from pdfminer.pdfdocument import PDFDocument, PDFPasswordIncorrect  # noqa: PLC0415
        parser = PDFParser(io.BytesIO(pdf_bytes))
        try:
            doc = PDFDocument(parser, password="")
        except PDFPasswordIncorrect:
            return True
        return bool(getattr(doc, "encryption", None))
    except Exception:
        # byte-level last resort: an /Encrypt entry strongly implies encryption.
        return b"/Encrypt" in pdf_bytes[-4096:] or b"/Encrypt" in pdf_bytes[:4096]


def _extract_pdfminer(pdf_bytes: bytes) -> tuple[str, int]:
    """(raw_text, n_pages) via pdfminer.six. Raises on parse/encryption failure."""
    from pdfminer.high_level import extract_text  # noqa: PLC0415
    from pdfminer.pdfpage import PDFPage  # noqa: PLC0415
    text = extract_text(io.BytesIO(pdf_bytes)) or ""
    n_pages = 0
    try:
        n_pages = sum(1 for _ in PDFPage.get_pages(io.BytesIO(pdf_bytes)))
    except Exception:
        n_pages = (text.count("\f") + 1) if text.strip() else 0
    return text, n_pages


def _extract_pypdf(pdf_bytes: bytes) -> tuple[str, int]:
    """(raw_text, n_pages) via pypdf. Raises on parse/encryption failure."""
    import pypdf  # noqa: PLC0415
    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
    if getattr(reader, "is_encrypted", False):
        # try the empty password (common for "owner-locked but readable" PDFs)
        try:
            reader.decrypt("")
        except Exception:
            raise ValueError("pypdf: encrypted, empty password failed")
    parts: List[str] = []
    for pg in reader.pages:
        try:
            parts.append(pg.extract_text() or "")
        except Exception:
            parts.append("")
    return "\f".join(parts), len(reader.pages)


def extract(pdf_bytes: bytes, url: Optional[str] = None) -> PdfExtractResult:
    """Extract cleaned text + structure from PDF bytes (criterion 1).

    Pipeline:
      1. guard 0-byte / no-magic -> graceful PDF_FAIL_EMPTY (never a crash);
      2. detect encryption up front -> graceful PDF_FAIL_ENCRYPTED (empty text);
      3. extract with pdfminer.six; on failure, fall back to pypdf; if BOTH raise,
         distinguish corrupt (unparseable) from extract_error and return gracefully;
      4. compute the needs_ocr floor on the RAW extraction (alnum/page);
      5. clean the raw text through P0-3 conventions (bullet glyphs -> "•");
      6. compute structure metrics on the cleaned text.

    NEVER raises for a caller; every failure path returns a PdfExtractResult with a
    failure_class set and text="" (or sparse-but-real text when needs_ocr).
    """
    warnings: List[str] = []

    # ---- (1) empty / no-magic guard --------------------------------------- #
    if not pdf_bytes:
        return PdfExtractResult(failure_class=PDF_FAIL_EMPTY,
                                warnings=["empty input (0 bytes)"])
    if not detect_pdf_bytes(pdf_bytes, "application/pdf"):
        # caller handed us non-PDF bytes (mislabeled). Fail gracefully; the pipeline
        # should not route this here, but we never crash if it does.
        return PdfExtractResult(failure_class=PDF_FAIL_EMPTY,
                                warnings=["no %PDF magic — not a PDF"])

    # ---- (2) encryption detection (graceful) ------------------------------ #
    encrypted = _is_encrypted_pdf(pdf_bytes)

    # ---- (3) extract: pdfminer primary, pypdf fallback -------------------- #
    raw_text = ""
    n_pages = 0
    extractor = EXTRACTOR_NONE
    pdfminer_err: Optional[str] = None
    try:
        raw_text, n_pages = _extract_pdfminer(pdf_bytes)
        extractor = EXTRACTOR_PDFMINER
    except Exception as e:
        pdfminer_err = f"{type(e).__name__}: {e}"
        warnings.append(f"pdfminer failed: {pdfminer_err}; trying pypdf")
        try:
            raw_text, n_pages = _extract_pypdf(pdf_bytes)
            extractor = EXTRACTOR_PYPDF
        except Exception as e2:
            pypdf_err = f"{type(e2).__name__}: {e2}"
            warnings.append(f"pypdf failed: {pypdf_err}")
            if encrypted:
                return PdfExtractResult(
                    is_encrypted=True, n_pages=0, extractor=EXTRACTOR_NONE,
                    failure_class=PDF_FAIL_ENCRYPTED, warnings=warnings)
            # both parsers raised and it is not flagged encrypted -> corrupt.
            return PdfExtractResult(
                is_encrypted=False, n_pages=0, extractor=EXTRACTOR_NONE,
                failure_class=PDF_FAIL_CORRUPT, warnings=warnings)

    # An encrypted-but-pdfminer-returned-empty case: flag it, return graceful.
    if encrypted and not raw_text.strip():
        return PdfExtractResult(
            is_encrypted=True, n_pages=n_pages, extractor=extractor,
            failure_class=PDF_FAIL_ENCRYPTED,
            warnings=warnings + ["encrypted: no extractable text"])

    # ---- (4) needs_ocr floor on the RAW extraction ------------------------ #
    raw_chars = len(raw_text)
    alnum = _alnum_count(raw_text)
    needs_ocr = False
    if n_pages > 0 and (alnum / n_pages) < OCR_CHARS_PER_PAGE_FLOOR:
        needs_ocr = True
        warnings.append(
            f"needs_ocr: {alnum} alnum chars over {n_pages} pages "
            f"(< {OCR_CHARS_PER_PAGE_FLOOR}/page floor) — scanned/image-only PDF")
    elif n_pages == 0 and alnum < OCR_CHARS_PER_PAGE_FLOOR:
        # unknown page count AND almost no text -> treat as needing OCR, not garbage.
        needs_ocr = True
        warnings.append("needs_ocr: no pages resolved and ~no text — image-only?")

    # ---- (5) clean through P0-3 conventions (no DOM -> clean_dirty_text) --- #
    # A scanned PDF's sparse text is kept but flagged; we do NOT fabricate content.
    cleaned = ""
    if raw_text.strip():
        cres = textclean.clean_dirty_text(raw_text)
        cleaned = cres.cleaned_text

    # ---- (6) structure metrics on the cleaned text ------------------------ #
    headings = _heading_count(cleaned)
    bullets = textclean._count_bullets(cleaned) if cleaned else 0
    tables = _table_like_count(cleaned)

    return PdfExtractResult(
        text=cleaned,
        n_pages=n_pages,
        extractor=extractor,
        needs_ocr=needs_ocr,
        is_encrypted=encrypted,
        headings_found=headings,
        bullets_found=bullets,
        table_like_lines=tables,
        raw_chars=raw_chars,
        alnum_chars=alnum,
        warnings=warnings,
        failure_class=None,
    )


# --------------------------------------------------------------------------- #
# Encode/decode helpers (parity with schema.py / docvalidate.py).
# --------------------------------------------------------------------------- #
_RESULT_ENCODER = msgspec.json.Encoder()
_RESULT_DECODER = msgspec.json.Decoder(PdfExtractResult)


def encode_result(r: PdfExtractResult) -> bytes:
    return _RESULT_ENCODER.encode(r)


def decode_result(data: bytes | str) -> PdfExtractResult:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return _RESULT_DECODER.decode(data)
