"""
scraper_v2.engines — the FND-1 engine decision chain, codified.

This module owns ONLY the "which engine, when" decision and the normalisation of
each engine's response into a uniform :class:`EngineResult`. It does NOT own DNS
(that is ``resolver``) and it does NOT own per-site orchestration (that is
``pipeline``). Keeping it this thin is deliberate: later requirements (consent
click, PDF download fast-path, doc validation) call the same ``run_chain`` /
``fetch_with_engine`` with a different ``EngineConfig`` — no chain rewrite.

THE CHAIN (verbatim from FND-1 matrix §4 — codified, with trigger conditions):

  PRE-FLIGHT : resolver.resolve_many() every host ONCE. No IPs => failure_class
               = dns, SKIP all browser engines (don't burn 3x90s on NXDOMAIN).

  PRIMARY    : dynamic   (resolver.fetch_dynamic, native Chromium + DoH, 90000ms)
               fall back when ok==False AND failure_class in {wall,timeout,conn}
               OR status>=400.

  FALLBACK-1 : curl_cffi (resolver.fetch_static, 30s). Also the MANDATORY fast
               path for known non-JS fetches + PDF downloads (16x faster).
               It uniquely recovers browser-targeted defenses (pennlive datadome,
               cornell SPA-timeout).

  FALLBACK-2 : stealthy  (fetch_dynamic(fetcher=StealthyFetcher)) — NARROW. ONLY
               when wall_vendor==perimeterx AND both prior engines failed
               (patchright is fingerprinted MORE than native Chromium — FND-1).

All timeouts and trigger conditions live in :class:`EngineConfig` (a dataclass),
NOT in buried constants — FND-1 carry-forward (b): the browser tail is p90 86.8s,
max 198s, so timeouts MUST be config.
"""

from __future__ import annotations

import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

# Import the verified substrate. The package may be imported either as
# ``scraper_v2.engines`` (when $V2/repo is on sys.path) or run in-tree.
try:
    from scraper_v2 import resolver
except ImportError:  # pragma: no cover - in-tree fallback
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from scraper_v2 import resolver  # type: ignore

# Engine name constants (kept in sync with schema.ENGINE_*).
ENGINE_DYNAMIC = "dynamic"
ENGINE_CURL = "curl_cffi"
ENGINE_STEALTHY = "stealthy"


# --------------------------------------------------------------------------- #
# Wall-marker detection (cosmetic vs blocking — the F15 / matrix-§0 split)
# --------------------------------------------------------------------------- #
# vendor -> compiled body markers. Presence => wall_detected=True. Blocking is
# decided SEPARATELY (status, tiny rendered text) in classify_result.
_WALL_MARKERS: Dict[str, List[str]] = {
    "cloudflare": [
        r"cf-browser-verification", r"cf_chl_opt", r"challenge-platform",
        r"Checking if the site connection is secure", r"Attention Required! \| Cloudflare",
        r"__cf_chl", r"cdn-cgi/challenge-platform",
    ],
    "akamai": [r"_abck", r"ak_bmsc", r"akam_", r"reference&#32;&#35;", r"Reference #\d"],
    "datadome": [r"datadome", r"dd_cookie", r"geo\.captcha-delivery\.com", r"interstitial"],
    "perimeterx": [r"_px\b", r"px-captcha", r"perfdrive\.com", r"PerimeterX", r"px2?\.captcha"],
    "imperva": [r"Incapsula", r"_Incapsula_Resource", r"imperva", r"visid_incap"],
    "kasada": [r"kpsdk", r"kasada", r"/ips\.js"],
    "sucuri": [r"sucuri", r"cloudproxy"],
    "shape": [r"shape security", r"sec-shape"],
    "captcha": [r"g-recaptcha", r"hcaptcha", r"recaptcha/api"],
}
_COMPILED_MARKERS = {
    v: [re.compile(p, re.IGNORECASE) for p in pats] for v, pats in _WALL_MARKERS.items()
}


def detect_wall(body_text: str) -> Optional[str]:
    """Return the first vendor whose challenge marker fires in ``body_text``.

    This is "marker fired" ONLY (wall_detected). It does NOT mean blocked — a
    cosmetic CMP/cookie marker on a fully-delivered page also matches (matrix §0:
    69/270 bake-off rows). Blocking is decided downstream from status + text_len.
    """
    if not body_text:
        return None
    for vendor, pats in _COMPILED_MARKERS.items():
        for pat in pats:
            if pat.search(body_text):
                return vendor
    return None


# --------------------------------------------------------------------------- #
# Config — every timeout + trigger condition is here, NOT a buried constant
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class EngineConfig:
    """Tunable knobs for the engine chain. Carry-forward (b): timeouts are config.

    Defaults encode the FND-1 decision exactly. Override per-call (e.g. a PDF
    fast-path may want curl-only) without touching chain code.
    """
    # --- timeouts (FND-1 tail: p90 86.8s, max 198s) ------------------------- #
    # FINAL-1 perf tune (binding win-time directive): the discover-OFF smoke averaged
    # ~120s/site (~25h/shard > 24h walltime) and discovery is now ON (slower). The 90s
    # browser timeout was the dominant tail cost: ~16% of sites hit the full 90s retry
    # (cnn was a 349s outlier). Tightening PRIMARY+FALLBACK-2 browser timeouts 90s -> 50s
    # caps that tail well above the FND-1 p90 (86.8s is the OVERALL-chain p90, not a single
    # browser nav; a single nav past 50s is overwhelmingly a wall/hang, not a slow-but-good
    # load) so the per-site cost drops without losing real loads; resume + the P2-7 cache
    # cover any rare good-load that needed >50s on a later pass.
    dynamic_timeout_ms: int = 50_000          # PRIMARY browser timeout (FINAL-1 tune: was 90_000)
    stealthy_timeout_ms: int = 50_000         # FALLBACK-2 browser timeout (FINAL-1 tune: was 90_000)
    curl_timeout_s: int = 30                  # FALLBACK-1 / fast-path static timeout

    # --- blocking-decision thresholds (matrix §0) --------------------------- #
    blocking_text_floor: int = 500            # status-200 + marker + text < floor => BLOCKED wall
    status_block_floor: int = 400             # status >= this => fall back

    # --- which failure classes trigger PRIMARY -> FALLBACK-1 ---------------- #
    fallback1_on_classes: Tuple[str, ...] = ("wall", "timeout", "conn", "tls")

    # --- FALLBACK-2 (stealthy) is NARROW: only this vendor, only last -------- #
    stealthy_only_vendor: str = "perimeterx"

    # --- chain composition (lets a fast-path config drop the browser) -------- #
    use_dynamic_primary: bool = True
    use_curl_fallback: bool = True
    use_stealthy_fallback: bool = True

    # --- the curl fast-path: skip the browser entirely for these roles ------- #
    curl_fast_path_roles: Tuple[str, ...] = ("pdf",)


DEFAULT_CONFIG = EngineConfig()


# --------------------------------------------------------------------------- #
# Uniform result type
# --------------------------------------------------------------------------- #

@dataclass
class EngineResult:
    """Normalised outcome of ONE engine attempt against ONE url."""
    engine: str
    url: str
    final_url: Optional[str] = None
    status: Optional[int] = None
    ok: bool = False
    body_text: str = ""
    body_bytes: Optional[int] = None
    text_len: Optional[int] = None
    redirect_hosts: List[str] = field(default_factory=list)
    dns_path: Optional[str] = None
    elapsed_s: Optional[float] = None
    # the F15 split:
    wall_detected: bool = False
    wall_vendor: Optional[str] = None
    wall_blocking: bool = False
    failure_class: Optional[str] = None
    error: Optional[str] = None
    # --- P0-9 (F32/F33): HTTP temporal headers + RAW body for the ARCHIVE -------- #
    # v1 stored NO Last-Modified/ETag on the HTML path (only the PDF fast-path captured
    # them) and kept NO raw bytes, so the dataset was un-auditable and drift-blind. These
    # carry the server's temporal headers AND the raw page bytes (for the archive store)
    # for EVERY engine in the chain — dynamic/stealthy (browser) and curl (static).
    http_last_modified: Optional[str] = None    # server Last-Modified header (F32/F33)
    http_etag: Optional[str] = None             # server ETag header (F32/F33)
    content_type: Optional[str] = None          # server Content-Type header
    raw_body: Optional[bytes] = None            # cleaner-input bytes (P0-9 archive; == text)
    # --- P1-2 (F17): the RAW HTML MARKUP (with <script>/<img>/<iframe> tags) ---------- #
    # raw_body above holds the EXTRACTED TEXT (the P0-9 archive contract: cleaner input,
    # re-derivable). The static TP extractor needs the MARKUP, which the text extraction
    # strips. raw_html holds the served HTML markup (resp.html_content / .body / .content)
    # when the engine exposes it — the SAME pre-render HTML P0-9 deliberately did not
    # archive (it differs from the rendered text). Used ONLY by the static fallback;
    # never hashed/archived (keeps the P0-9 round-trip closed).
    raw_html: Optional[str] = None


@dataclass
class ChainResult:
    """Outcome of running the whole chain for ONE url."""
    final: EngineResult                       # the winning (or last) attempt
    attempts: List[EngineResult] = field(default_factory=list)
    transitions: List[dict] = field(default_factory=list)  # fallback transitions (dicts)
    resolved_ips: List[str] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Response normalisation
# --------------------------------------------------------------------------- #

def _host(url: str) -> str:
    from urllib.parse import urlparse
    return (urlparse(url).hostname or "").lower()


def _extract(resp) -> Tuple[Optional[int], Optional[str], str, int]:
    """Pull (status, final_url, text, n_bytes) out of a Scrapling response."""
    status = getattr(resp, "status", None)
    final_url = None
    for attr in ("url", "final_url"):
        v = getattr(resp, attr, None)
        if v:
            final_url = str(v)
            break
    # rendered text (scrapling Adaptor exposes get_all_text / .body / .html_content)
    text = ""
    for attr in ("get_all_text", "text", "body"):
        v = getattr(resp, attr, None)
        if callable(v):
            try:
                text = v() or ""
            except Exception:
                text = ""
        elif isinstance(v, str) and v:
            text = v
        if text:
            break
    if not text:
        html = getattr(resp, "html_content", None) or getattr(resp, "content", None)
        if isinstance(html, bytes):
            html = html.decode("utf-8", "replace")
        text = html or ""
    n_bytes = len(text.encode("utf-8", "replace")) if text else 0
    return status, final_url, text, n_bytes


def _extract_html(resp) -> Optional[str]:
    """Pull the RAW HTML MARKUP (with tags) out of a Scrapling/curl response (F17).

    The static TP extractor needs the served markup (<script src>/<img>/<iframe>), which
    the text extraction in _extract() strips. Scrapling's Adaptor exposes the markup via
    ``html_content`` (a property) or ``body``/``content`` (bytes/str); curl_cffi responses
    expose ``.text``/``.content``. We try the markup-bearing attributes IN ORDER and return
    the first that LOOKS like HTML (contains a tag). Returns None when no markup is
    available (e.g. a pre-extracted text-only response) — the caller then has no static
    evidence, which is honest.
    """
    candidates = []
    for attr in ("html_content", "content", "body", "text"):
        v = getattr(resp, attr, None)
        if callable(v):
            try:
                v = v()
            except Exception:
                v = None
        if isinstance(v, bytes):
            try:
                v = v.decode("utf-8", "replace")
            except Exception:
                v = None
        if isinstance(v, str) and v:
            candidates.append(v)
    for c in candidates:
        # a markup string contains angle-bracket tags; the extracted TEXT does not.
        if "<" in c and ">" in c and ("<script" in c.lower() or "<a " in c.lower()
                                      or "<img" in c.lower() or "<link" in c.lower()
                                      or "<div" in c.lower() or "<iframe" in c.lower()
                                      or "<meta" in c.lower() or "<html" in c.lower()):
            return c
    return None


def _net_failure_class(err: str) -> str:
    e = err.upper()
    if "TIMED_OUT" in e or "TIMEOUT" in e or "TIMEDOUT" in e:
        return "timeout"
    if any(k in e for k in ("SSL", "CURL:(35)", "CURLE_SSL", "WRONG_VERSION", "CERT")):
        return "tls"
    if any(k in e for k in ("CONNECTION", "RESET", "REFUSED", "ECONNRESET",
                            "ERR_EMPTY_RESPONSE", "ERR_SOCKET")):
        return "conn"
    if "NAME_NOT_RESOLVED" in e or "NXDOMAIN" in e or "GETADDRINFO" in e:
        return "dns"
    return "error"


def classify_result(res: EngineResult, cfg: EngineConfig) -> EngineResult:
    """Fill ok / wall_detected / wall_vendor / wall_blocking / failure_class.

    Implements the matrix-§0 rule faithfully:
      ok  = status < 500  AND  not a *blocking* wall.
      wall_detected  = a marker fired (cosmetic OR blocking).
      wall_blocking  = (status in 4xx/5xx) OR (status 200 + marker + tiny text).
    """
    if res.error and res.status is None:
        res.ok = False
        res.failure_class = res.failure_class or _net_failure_class(res.error)
        return res

    vendor = detect_wall(res.body_text)
    res.wall_detected = vendor is not None
    res.wall_vendor = vendor
    res.text_len = len(res.body_text) if res.body_text else 0

    status = res.status or 0
    tiny = res.text_len < cfg.blocking_text_floor

    if status >= cfg.status_block_floor:
        # 4xx/5xx: blocked. If a wall marker is present, it's a wall block;
        # otherwise a plain blocked_status.
        res.wall_blocking = bool(vendor)
        res.ok = False
        res.failure_class = "wall" if vendor else "blocked_status"
        return res

    if vendor and tiny:
        # status-200 challenge interstitial: marker + almost no real content.
        res.wall_blocking = True
        res.ok = False
        res.failure_class = "wall"
        return res

    # delivered: marker may be cosmetic (wall_detected True) but NOT blocking.
    res.wall_blocking = False
    res.ok = True
    res.failure_class = None
    return res


# --------------------------------------------------------------------------- #
# Single-engine fetch wrappers (each returns a classified EngineResult)
# --------------------------------------------------------------------------- #

def _run_timed(fn: Callable, url: str, engine: str, cfg: EngineConfig,
               dns_path_hint: Optional[str]) -> EngineResult:
    t0 = time.monotonic()
    res = EngineResult(engine=engine, url=url, dns_path=dns_path_hint)
    try:
        resp = fn()
        status, final_url, text, n_bytes = _extract(resp)
        res.status = status
        res.final_url = final_url or url
        res.body_text = text
        res.body_bytes = n_bytes
        if final_url:
            fh = _host(final_url)
            if fh and fh != _host(url):
                res.redirect_hosts = [fh]
        # --- P0-9: capture HTTP temporal headers + RAW bytes from EVERY engine ---- #
        # The browser engines (dynamic/stealthy) and curl all expose a response with a
        # .headers mapping; pull Last-Modified/ETag/Content-Type. For the archive we keep
        # the RAW response bytes when available, else the encoded rendered HTML/text (so a
        # browser-rendered page still has an archivable, hash-stable body).
        res.http_last_modified = _resp_header(resp, "last-modified", "Last-Modified")
        res.http_etag = _resp_header(resp, "etag", "ETag")
        res.content_type = _resp_header(resp, "content-type", "Content-Type")
        # ARCHIVE BODY (P0-9): archive the EXACT bytes that feed the text cleaner, so
        # cleaned_text is RE-DERIVABLE byte-for-byte from the archive (clean_auto on the
        # archived bytes reproduces the record's cleaned_sha256). For the dynamic/stealthy
        # browser engines ``text`` is the rendered page text the pipeline processes; for
        # curl it is the response text. Using this (not the pre-render .body HTML) keeps
        # raw_sha256 == archive_ref == hash of the cleaner's input — a closed round-trip.
        # The pre-render raw HTML differs from the rendered text the cleaner consumes, so
        # archiving it would make re-derivation non-reproducible.
        res.raw_body = text.encode("utf-8", "replace") if text else None
        # P1-2 (F17): ALSO keep the raw HTML markup for the static TP extractor (separate
        # from the P0-9 archive body, which stays the cleaner-input text).
        try:
            res.raw_html = _extract_html(resp)
        except Exception:
            res.raw_html = None
    except Exception as e:  # noqa: BLE001
        res.error = f"{type(e).__name__}: {e}"
        res.failure_class = _net_failure_class(str(e))
    res.elapsed_s = round(time.monotonic() - t0, 3)
    return classify_result(res, cfg)


def fetch_dynamic_engine(url: str, cfg: EngineConfig = DEFAULT_CONFIG) -> EngineResult:
    """PRIMARY: native Chromium + secure DoH via resolver.fetch_dynamic."""
    return _run_timed(
        lambda: resolver.fetch_dynamic(url, timeout=cfg.dynamic_timeout_ms),
        url, ENGINE_DYNAMIC, cfg, dns_path_hint="doh-native",
    )


def fetch_curl_engine(url: str, cfg: EngineConfig = DEFAULT_CONFIG) -> EngineResult:
    """FALLBACK-1 / fast-path: static curl_cffi via resolver.fetch_static."""
    return _run_timed(
        lambda: resolver.fetch_static(url, timeout=cfg.curl_timeout_s),
        url, ENGINE_CURL, cfg, dns_path_hint="curl-resolve",
    )


def fetch_stealthy_engine(url: str, cfg: EngineConfig = DEFAULT_CONFIG) -> EngineResult:
    """FALLBACK-2: patchright Chromium + DoH via fetch_dynamic(StealthyFetcher)."""
    def _do():
        from scrapling.fetchers import StealthyFetcher  # noqa: PLC0415
        return resolver.fetch_dynamic(url, fetcher=StealthyFetcher,
                                      timeout=cfg.stealthy_timeout_ms)
    return _run_timed(_do, url, ENGINE_STEALTHY, cfg, dns_path_hint="doh-native")


# --------------------------------------------------------------------------- #
# PDF / binary fast-path (P0-6) — curl_cffi, BINARY-SAFE (returns raw bytes)
# --------------------------------------------------------------------------- #

@dataclass
class BinaryFetchResult:
    """A raw binary fetch (PDF download) — distinct from the text EngineResult.

    The text path (``EngineResult.body_text``) is LOSSY for binary content: it
    decodes/extracts text, which destroys PDF bytes. PDF capture needs the RAW
    bytes so the raw_sha256 is over the actual PDF file (criterion 3) and so the PDF
    parser sees the true stream. This is the mandatory curl_cffi fast-path (FND-1:
    binary-safe, 16x faster, no browser); a JS-gated PDF (rare) is recorded as a
    failure honestly rather than mis-captured.
    """
    engine: str = ENGINE_CURL
    url: str = ""
    final_url: Optional[str] = None
    status: Optional[int] = None
    ok: bool = False
    body: bytes = b""
    n_bytes: int = 0
    content_type: Optional[str] = None
    http_last_modified: Optional[str] = None
    http_etag: Optional[str] = None
    redirect_hosts: List[str] = field(default_factory=list)
    dns_path: Optional[str] = None
    elapsed_s: Optional[float] = None
    failure_class: Optional[str] = None
    error: Optional[str] = None


def _resp_raw_bytes(resp) -> bytes:
    """Pull RAW bytes out of a Scrapling/requests response (binary-safe)."""
    for attr in ("body", "content"):
        v = getattr(resp, attr, None)
        if isinstance(v, (bytes, bytearray)):
            return bytes(v)
        if isinstance(v, str) and v:
            # a string body for binary content means scrapling latin-1 decoded it;
            # re-encode latin-1 to recover the original bytes losslessly.
            return v.encode("latin-1", "replace")
    return b""


def _resp_header(resp, *names: str) -> Optional[str]:
    headers = getattr(resp, "headers", {}) or {}
    for n in names:
        try:
            v = headers.get(n) or headers.get(n.lower()) or headers.get(n.title())
        except Exception:
            v = None
        if v:
            return v
    return None


def fetch_pdf_bytes(url: str, cfg: EngineConfig = DEFAULT_CONFIG,
                    fetcher_fn: Optional[Callable] = None) -> BinaryFetchResult:
    """Fetch a URL's RAW bytes via the curl_cffi fast-path (the PDF download path).

    ``fetcher_fn(url, timeout) -> response`` is injectable so the pipeline + pytest
    drive this with a stub (no network). In production it defaults to
    ``resolver.fetch_static`` (curl_cffi, DoH-pinned, binary-safe). Returns a
    ``BinaryFetchResult`` with the raw bytes and HTTP integrity headers; ``ok`` is
    True for a 2xx/None status with non-empty bytes.
    """
    fn = fetcher_fn or (lambda u, timeout: resolver.fetch_static(u, timeout=timeout))
    res = BinaryFetchResult(engine=ENGINE_CURL, url=url, dns_path="curl-resolve")
    t0 = time.monotonic()
    try:
        resp = fn(url, cfg.curl_timeout_s)
        res.status = getattr(resp, "status", None)
        fu = None
        for attr in ("url", "final_url"):
            v = getattr(resp, attr, None)
            if v:
                fu = str(v)
                break
        res.final_url = fu or url
        if fu:
            fh = _host(fu)
            if fh and fh != _host(url):
                res.redirect_hosts = [fh]
        res.body = _resp_raw_bytes(resp)
        res.n_bytes = len(res.body)
        res.content_type = _resp_header(resp, "content-type", "Content-Type")
        res.http_last_modified = _resp_header(resp, "last-modified", "Last-Modified")
        res.http_etag = _resp_header(resp, "etag", "ETag")
        status = res.status or 0
        res.ok = (status < 400) and res.n_bytes > 0
        if not res.ok:
            res.failure_class = ("blocked_status" if status >= 400
                                 else ("conn" if res.n_bytes == 0 else "error"))
    except Exception as e:  # noqa: BLE001
        res.error = f"{type(e).__name__}: {e}"
        res.failure_class = _net_failure_class(str(e))
        res.ok = False
    res.elapsed_s = round(time.monotonic() - t0, 3)
    return res


_ENGINE_FUNCS: Dict[str, Callable[[str, EngineConfig], EngineResult]] = {
    ENGINE_DYNAMIC: fetch_dynamic_engine,
    ENGINE_CURL: fetch_curl_engine,
    ENGINE_STEALTHY: fetch_stealthy_engine,
}


def fetch_with_engine(engine: str, url: str, cfg: EngineConfig = DEFAULT_CONFIG) -> EngineResult:
    """Dispatch to one engine by name (used by tests + the fast-path)."""
    return _ENGINE_FUNCS[engine](url, cfg)


# --------------------------------------------------------------------------- #
# Trigger predicates (pure, table-driven, individually unit-testable)
# --------------------------------------------------------------------------- #

def should_fallback_to_curl(res: EngineResult, cfg: EngineConfig) -> Tuple[bool, str]:
    """PRIMARY -> FALLBACK-1 trigger. Returns (fire?, trigger_reason)."""
    if res.ok:
        return False, ""
    if res.status is not None and res.status >= cfg.status_block_floor:
        return True, f"status>={cfg.status_block_floor}"
    if res.failure_class in cfg.fallback1_on_classes:
        return True, f"ok=False:{res.failure_class}"
    # any non-ok with an unclassified failure still escalates (be permissive on
    # the way DOWN the chain; the chain costs at most curl's 30s).
    return True, f"ok=False:{res.failure_class or 'unknown'}"


def should_fallback_to_stealthy(res: EngineResult, cfg: EngineConfig) -> Tuple[bool, str]:
    """FALLBACK-1 -> FALLBACK-2 trigger. NARROW: perimeterx only, both prior failed."""
    if res.ok:
        return False, ""
    vendor = (res.wall_vendor or "").lower()
    if vendor == cfg.stealthy_only_vendor:
        return True, f"wall_vendor=={cfg.stealthy_only_vendor}"
    return False, ""


# --------------------------------------------------------------------------- #
# The chain
# --------------------------------------------------------------------------- #

def preflight_resolve(hosts: List[str]) -> Dict[str, List[str]]:
    """PRE-FLIGHT: resolve every host ONCE (matrix PRE-FLIGHT). {host: [ip,...]}."""
    return resolver.resolve_many(hosts)


def run_chain(
    url: str,
    *,
    cfg: EngineConfig = DEFAULT_CONFIG,
    role: str = "home",
    resolved_ips: Optional[List[str]] = None,
    engine_runner: Optional[Callable[[str, str, EngineConfig], EngineResult]] = None,
) -> ChainResult:
    """Run the FND-1 decision chain for one url and return full provenance.

    ``engine_runner(engine_name, url, cfg) -> EngineResult`` is injectable so the
    chain's *decision logic* is unit-testable WITHOUT a browser (the pytest suite
    feeds a stub runner). In production it defaults to :func:`fetch_with_engine`.

    The curl fast-path (PDF / known non-JS) short-circuits the browser entirely
    per ``cfg.curl_fast_path_roles`` — the 16x-faster mandatory path.
    """
    runner = engine_runner or fetch_with_engine
    attempts: List[EngineResult] = []
    transitions: List[dict] = []

    # ---- curl fast-path: skip browser for PDF / known non-JS roles --------- #
    if role in cfg.curl_fast_path_roles and cfg.use_curl_fallback:
        res = runner(ENGINE_CURL, url, cfg)
        attempts.append(res)
        return ChainResult(final=res, attempts=attempts, transitions=transitions,
                           resolved_ips=resolved_ips or [])

    prev: Optional[EngineResult] = None

    # ---- PRIMARY: dynamic -------------------------------------------------- #
    if cfg.use_dynamic_primary:
        res = runner(ENGINE_DYNAMIC, url, cfg)
        attempts.append(res)
        prev = res
        if res.ok:
            return ChainResult(final=res, attempts=attempts, transitions=transitions,
                               resolved_ips=resolved_ips or [])

    # ---- FALLBACK-1: curl_cffi -------------------------------------------- #
    if cfg.use_curl_fallback:
        fire, reason = (True, "primary-disabled") if prev is None \
            else should_fallback_to_curl(prev, cfg)
        if fire:
            transitions.append({
                "from_engine": prev.engine if prev else None,
                "to_engine": ENGINE_CURL,
                "trigger": reason,
                "failure_class": prev.failure_class if prev else None,
                "wall_vendor": prev.wall_vendor if prev else None,
            })
            res = runner(ENGINE_CURL, url, cfg)
            attempts.append(res)
            prev = res
            if res.ok:
                return ChainResult(final=res, attempts=attempts, transitions=transitions,
                                   resolved_ips=resolved_ips or [])

    # ---- FALLBACK-2: stealthy (NARROW: perimeterx only) -------------------- #
    if cfg.use_stealthy_fallback and prev is not None:
        # Decide on the worst-blocking signal seen across prior attempts, so a
        # perimeterx marker on the dynamic attempt still routes us to stealthy
        # even if curl failed with a generic conn error.
        vendor_seen = next(
            (a.wall_vendor for a in attempts
             if (a.wall_vendor or "").lower() == cfg.stealthy_only_vendor), None)
        probe = prev
        if vendor_seen and not (prev.wall_vendor or "").lower() == cfg.stealthy_only_vendor:
            probe = EngineResult(engine=prev.engine, url=url, ok=False,
                                 wall_vendor=vendor_seen, failure_class="wall")
        fire, reason = should_fallback_to_stealthy(probe, cfg)
        if fire:
            transitions.append({
                "from_engine": prev.engine,
                "to_engine": ENGINE_STEALTHY,
                "trigger": reason,
                "failure_class": prev.failure_class,
                "wall_vendor": vendor_seen or prev.wall_vendor,
            })
            res = runner(ENGINE_STEALTHY, url, cfg)
            attempts.append(res)
            prev = res

    # Final = best attempt: prefer an ok one, else the last.
    best = next((a for a in attempts if a.ok), attempts[-1] if attempts else prev)
    return ChainResult(final=best, attempts=attempts, transitions=transitions,
                       resolved_ips=resolved_ips or [])
