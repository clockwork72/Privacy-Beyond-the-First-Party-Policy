"""
scraper_v2.decode - DETERMINISTIC charset resolution + scheme-downgrade detection (P2-3 / F14/F71).

WHY THIS EXISTS
---------------
v1's text decode was inconsistent: different fetch paths decoded bytes -> str with
whatever the underlying library happened to guess, in no fixed order, and the choice
was never recorded - so two runs of the SAME bytes could land on DIFFERENT text (a
silent source of run-to-run instability), and an audit could not tell HOW a document
was decoded. v1 also followed https->http redirect DOWNGRADES silently, so a record
could claim a "secure" fetch that actually finished over plaintext http.

This module owns BOTH fixes as PURE, deterministic, recorded functions (no I/O, no
network, no browser), so they are unit-testable with no venv-only deps and so an
adversarial verifier can recompute the decode/downgrade decision from the raw bytes.

THE CHARSET-RESOLUTION ORDER (criterion 3 - declared -> BOM -> meta -> heuristic, RECORDED)
------------------------------------------------------------------------------------------
``decode_bytes(raw, declared_charset=...)`` resolves the text encoding by trying, IN A
FIXED ORDER, the candidate charsets each source proposes, and returns the FIRST candidate
that decodes the bytes WITHOUT replacement/loss. The order is:

  1. ``declared``  - the HTTP ``Content-Type: ...; charset=<x>`` the server SENT.
  2. ``bom``       - a leading byte-order-mark (UTF-8/UTF-16-LE/BE/UTF-32) - authoritative
                     when present; the BOM bytes are stripped from the decoded text.
  3. ``meta``      - a ``<meta charset=...>`` / ``<meta http-equiv=Content-Type ...>`` /
                     XML ``encoding=`` declaration found in the HEAD bytes.
  4. ``heuristic`` - a statistical detector (charset_normalizer when available) over the
                     bytes; its single best guess.
  5. ``utf-8``     - the modern-web default, tried before the last-resort fallback.
  6. ``fallback``  - windows-1252 / latin-1 with replacement; ALWAYS decodes (never raises),
                     so a record is produced even for genuinely-broken bytes, and the chosen
                     source is recorded as ``fallback`` (honest: "we could not decode cleanly").

The RESULT records ``charset`` (the encoding actually used), ``charset_source`` (which of the
six steps won), ``candidates`` (every (source, charset) considered, in order), and
``had_replacement`` (whether the winning decode needed replacement chars). Because the order
is fixed and the inputs are bytes + a declared label, the decode is DETERMINISTIC: the same
(bytes, declared) always yields the same text + the same recorded provenance.

SCHEME-DOWNGRADE DETECTION (criterion 3 - flag https->http, never silently follow)
----------------------------------------------------------------------------------
``analyze_scheme_transitions(url_chain)`` walks an ORDERED url chain (request URL ->
redirect targets -> final URL) and reports, deterministically:

  * ``scheme_downgraded`` - True iff any hop goes from ``https`` to ``http`` (the F14 defect).
  * ``transitions``       - every scheme transition hop ([from_scheme, to_scheme, from_url,
                            to_url, downgrade]) so the chain is fully auditable.
  * ``initial_scheme`` / ``final_scheme`` - the endpoints.
  * ``downgrade_hops``    - the subset of transitions that are downgrades.

The flag is EVIDENCE, not enforcement: this module records the downgrade; the caller decides
policy. A downgrade is never silently dropped from the record.
"""

from __future__ import annotations

import codecs
import re
from typing import List, Optional, Tuple
from urllib.parse import urlparse

# --------------------------------------------------------------------------- #
# Charset-resolution sources (the FIXED order; recorded on every decode).
# --------------------------------------------------------------------------- #

SRC_DECLARED = "declared"     # HTTP Content-Type charset the server sent
SRC_BOM = "bom"               # a leading byte-order-mark
SRC_META = "meta"             # <meta charset> / xml encoding= in the head bytes
SRC_HEURISTIC = "heuristic"   # statistical detector (charset_normalizer)
SRC_UTF8 = "utf-8-default"    # the modern-web default, before the last-resort fallback
SRC_FALLBACK = "fallback"     # windows-1252 with replacement (always decodes)
# The canonical resolution ORDER - declared -> BOM -> meta -> heuristic -> utf-8 -> fallback.
# This tuple IS the recorded order; tests assert against it so the order can never drift.
CHARSET_RESOLUTION_ORDER = (
    SRC_DECLARED, SRC_BOM, SRC_META, SRC_HEURISTIC, SRC_UTF8, SRC_FALLBACK,
)

# How many leading bytes to scan for a <meta>/xml charset declaration. The HTML spec
# requires the declaration within the first 1024 bytes; we scan a generous head.
_META_SCAN_BYTES = 4096

# BOMs, longest-first (UTF-32 BOMs are a superset prefix of the UTF-16 ones, so the
# longer signatures MUST be tried first or a UTF-32 BOM mis-detects as UTF-16).
_BOMS: List[Tuple[bytes, str]] = [
    (codecs.BOM_UTF32_LE, "utf-32-le"),
    (codecs.BOM_UTF32_BE, "utf-32-be"),
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
]

# <meta> / xml charset declaration patterns, scanned over the head bytes (ascii-decoded
# leniently). Covers HTML5 <meta charset=>, the legacy http-equiv Content-Type form, and
# the XML <?xml encoding=?> prolog.
_META_CHARSET_PATTERNS = [
    re.compile(rb"""<meta[^>]+charset\s*=\s*["']?\s*([a-zA-Z0-9_\-:.]+)""", re.IGNORECASE),
    re.compile(rb"""<meta[^>]+content\s*=\s*["'][^"']*charset\s*=\s*([a-zA-Z0-9_\-:.]+)""",
               re.IGNORECASE),
    re.compile(rb"""<\?xml[^>]+encoding\s*=\s*["']\s*([a-zA-Z0-9_\-:.]+)""", re.IGNORECASE),
]

# Charset-label aliases the python codec registry does not itself normalize, plus the
# common mojibake/legacy labels seen in the wild. Lowercased keys.
_CHARSET_ALIASES = {
    "latin1": "latin-1",
    "iso8859-1": "iso-8859-1",
    "iso88591": "iso-8859-1",
    "win-1252": "windows-1252",
    "cp1252": "windows-1252",
    "utf8": "utf-8",
    "utf-8sig": "utf-8-sig",
    "shiftjis": "shift_jis",
    "sjis": "shift_jis",
    "ms932": "cp932",
    "gb2312": "gbk",          # gb2312 is a subset of gbk; gbk decodes the superset
    "euc_kr": "euc-kr",
    "ascii": "us-ascii",
}


class DecodeResult:
    """The deterministic outcome of decoding bytes to text (P2-3 criterion 3).

    Plain object (NOT a msgspec struct) so this module has ZERO dependency on schema.py
    and can be unit-tested with only the stdlib. The caller copies the recorded fields
    onto the schema struct (DecodeProvenance). Attributes:

      * ``text``            - the decoded text (BOM stripped when a BOM won).
      * ``charset``         - the encoding actually used (normalized label).
      * ``charset_source``  - which resolution step won (one of CHARSET_RESOLUTION_ORDER).
      * ``declared_charset`` - the declared label the caller passed (echoed for audit; may be None).
      * ``candidates``      - [(source, charset)] every candidate considered, in order.
      * ``had_replacement`` - did the WINNING decode require replacement characters?
      * ``n_bytes``         - length of the raw input.
    """

    __slots__ = ("text", "charset", "charset_source", "declared_charset",
                 "candidates", "had_replacement", "n_bytes")

    def __init__(self, *, text: str, charset: str, charset_source: str,
                 declared_charset: Optional[str], candidates: List[Tuple[str, str]],
                 had_replacement: bool, n_bytes: int):
        self.text = text
        self.charset = charset
        self.charset_source = charset_source
        self.declared_charset = declared_charset
        self.candidates = candidates
        self.had_replacement = had_replacement
        self.n_bytes = n_bytes

    def as_dict(self) -> dict:
        return {
            "charset": self.charset,
            "charset_source": self.charset_source,
            "declared_charset": self.declared_charset,
            "candidates": [list(c) for c in self.candidates],
            "had_replacement": self.had_replacement,
            "n_bytes": self.n_bytes,
            "resolution_order": list(CHARSET_RESOLUTION_ORDER),
        }


def normalize_charset(label: Optional[str]) -> Optional[str]:
    """Normalize a charset label to a python-codec-resolvable name (or None).

    Strips quotes/whitespace, lowercases, applies the alias table, and verifies the
    codec exists. Returns None for an empty/unknown label (so the caller falls through
    to the next resolution source rather than crashing on a junk declared charset).
    """
    if not label:
        return None
    s = label.strip().strip("\"'").strip().lower()
    if not s:
        return None
    s = _CHARSET_ALIASES.get(s, s)
    try:
        codecs.lookup(s)
        return s
    except (LookupError, ValueError, TypeError):
        return None


def parse_content_type_charset(content_type: Optional[str]) -> Optional[str]:
    """Pull the ``charset=`` parameter out of an HTTP Content-Type header value."""
    if not content_type:
        return None
    m = re.search(r"charset\s*=\s*([^\s;]+)", content_type, re.IGNORECASE)
    return normalize_charset(m.group(1)) if m else None


def detect_bom(raw: bytes) -> Optional[Tuple[str, int]]:
    """Return (codec, bom_len) for a leading BOM, or None. Longest signature wins."""
    for sig, codec in _BOMS:
        if raw.startswith(sig):
            return codec, len(sig)
    return None


def detect_meta_charset(raw: bytes) -> Optional[str]:
    """Scan the head bytes for a <meta>/xml charset declaration (normalized label)."""
    head = raw[:_META_SCAN_BYTES]
    for pat in _META_CHARSET_PATTERNS:
        m = pat.search(head)
        if m:
            try:
                label = m.group(1).decode("ascii", "ignore")
            except Exception:
                continue
            norm = normalize_charset(label)
            if norm:
                return norm
    return None


def detect_heuristic_charset(raw: bytes) -> Optional[str]:
    """Single best-guess charset from a statistical detector (charset_normalizer).

    charset_normalizer is a transitive dependency of the fetch stack (requests/curl_cffi)
    so it is present in the venv; if it is somehow absent, return None (the resolution
    falls through to utf-8/fallback) rather than crashing - deterministic either way.
    """
    if not raw:
        return None
    try:
        from charset_normalizer import from_bytes  # noqa: PLC0415
    except Exception:
        return None
    try:
        best = from_bytes(raw).best()
    except Exception:
        return None
    if best is None:
        return None
    return normalize_charset(getattr(best, "encoding", None))


def _try_decode(raw: bytes, charset: str) -> Optional[Tuple[str, bool]]:
    """Strict-then-replace decode of ``raw`` as ``charset``.

    Returns (text, had_replacement). A STRICT decode that succeeds returns
    (text, False). A strict decode that RAISES means this charset cannot read the
    bytes at all -> return None so the resolver moves to the next candidate. The
    final fallback uses replace explicitly (see _fallback_decode), so a non-fallback
    candidate that needs replacement is REJECTED here (we want a clean winner).
    """
    try:
        return raw.decode(charset, "strict"), False
    except (UnicodeDecodeError, LookupError, ValueError):
        return None


def _fallback_decode(raw: bytes) -> Tuple[str, str, bool]:
    """Last-resort decode that ALWAYS succeeds. Returns (text, charset, had_replacement)."""
    # windows-1252 is a superset of latin-1 over the 0x80-0x9F range (smart quotes etc.)
    # and maps every byte except five undefined slots; replace covers those.
    text = raw.decode("windows-1252", "replace")
    had_repl = "�" in text
    return text, "windows-1252", had_repl


def decode_bytes(raw: bytes, *, declared_charset: Optional[str] = None,
                 content_type: Optional[str] = None) -> DecodeResult:
    """Deterministically decode ``raw`` to text via the FIXED charset-resolution order.

    Order: declared -> BOM -> meta -> heuristic -> utf-8 -> fallback (windows-1252/replace).
    The FIRST candidate that decodes the bytes cleanly (strict, no replacement) wins; if
    none do, the fallback always produces text and is recorded as the source. Every
    candidate considered is recorded in ``candidates`` (source, charset), in order, so the
    decision is fully auditable + reproducible.

    ``declared_charset`` is a charset label (already extracted), OR pass ``content_type``
    (the raw HTTP header) and this function extracts the charset from it. ``declared_charset``
    takes precedence when both are given.
    """
    if raw is None:
        raw = b""
    n = len(raw)
    declared = normalize_charset(declared_charset)
    if declared is None and content_type:
        declared = parse_content_type_charset(content_type)

    candidates: List[Tuple[str, str]] = []

    # 1) DECLARED (server Content-Type charset)
    if declared:
        candidates.append((SRC_DECLARED, declared))
        got = _try_decode(raw, declared)
        if got is not None:
            return DecodeResult(text=got[0], charset=declared, charset_source=SRC_DECLARED,
                                declared_charset=declared, candidates=candidates,
                                had_replacement=got[1], n_bytes=n)

    # 2) BOM (authoritative when present; strip the BOM from the decoded text)
    bom = detect_bom(raw)
    if bom is not None:
        bom_codec, bom_len = bom
        candidates.append((SRC_BOM, bom_codec))
        # utf-8-sig / utf-16 / utf-32 codecs strip their own BOM; for the explicit
        # utf-16-le/be & utf-32-le/be we slice the BOM bytes off first.
        body = raw if bom_codec in ("utf-8-sig",) else raw[bom_len:]
        got = _try_decode(body, bom_codec)
        if got is not None:
            return DecodeResult(text=got[0], charset=bom_codec, charset_source=SRC_BOM,
                                declared_charset=declared, candidates=candidates,
                                had_replacement=got[1], n_bytes=n)

    # 3) META (<meta charset> / xml encoding= in the head bytes)
    meta = detect_meta_charset(raw)
    if meta:
        candidates.append((SRC_META, meta))
        got = _try_decode(raw, meta)
        if got is not None:
            return DecodeResult(text=got[0], charset=meta, charset_source=SRC_META,
                                declared_charset=declared, candidates=candidates,
                                had_replacement=got[1], n_bytes=n)

    # 4) HEURISTIC (statistical detector)
    heur = detect_heuristic_charset(raw)
    if heur:
        candidates.append((SRC_HEURISTIC, heur))
        got = _try_decode(raw, heur)
        if got is not None:
            return DecodeResult(text=got[0], charset=heur, charset_source=SRC_HEURISTIC,
                                declared_charset=declared, candidates=candidates,
                                had_replacement=got[1], n_bytes=n)

    # 5) UTF-8 default (modern-web default, tried before the lossy fallback)
    candidates.append((SRC_UTF8, "utf-8"))
    got = _try_decode(raw, "utf-8")
    if got is not None:
        return DecodeResult(text=got[0], charset="utf-8", charset_source=SRC_UTF8,
                            declared_charset=declared, candidates=candidates,
                            had_replacement=got[1], n_bytes=n)

    # 6) FALLBACK (windows-1252 / replace - ALWAYS decodes; honest "could not decode cleanly")
    text, fb_charset, had_repl = _fallback_decode(raw)
    candidates.append((SRC_FALLBACK, fb_charset))
    return DecodeResult(text=text, charset=fb_charset, charset_source=SRC_FALLBACK,
                        declared_charset=declared, candidates=candidates,
                        had_replacement=had_repl, n_bytes=n)


# --------------------------------------------------------------------------- #
# Scheme-downgrade detection (criterion 3 - flag https->http, never silent)
# --------------------------------------------------------------------------- #

def _scheme_of(url: str) -> str:
    try:
        return (urlparse(url).scheme or "").lower()
    except Exception:
        return ""


class SchemeAnalysis:
    """The deterministic scheme-transition analysis of an ordered url chain (P2-3 crit 3).

    Plain object (no schema dependency). Attributes:
      * ``scheme_downgraded`` - any https->http hop occurred (the F14 flag).
      * ``initial_scheme`` / ``final_scheme`` - chain endpoints.
      * ``transitions``       - [{from_scheme,to_scheme,from_url,to_url,downgrade}] per hop
                                where the scheme CHANGED (a same-scheme hop is not a transition).
      * ``downgrade_hops``    - the subset of transitions that are https->http downgrades.
      * ``chain``             - the ordered url chain analyzed (echoed for audit).
    """

    __slots__ = ("scheme_downgraded", "initial_scheme", "final_scheme",
                 "transitions", "downgrade_hops", "chain")

    def __init__(self, *, scheme_downgraded, initial_scheme, final_scheme,
                 transitions, downgrade_hops, chain):
        self.scheme_downgraded = scheme_downgraded
        self.initial_scheme = initial_scheme
        self.final_scheme = final_scheme
        self.transitions = transitions
        self.downgrade_hops = downgrade_hops
        self.chain = chain

    def as_dict(self) -> dict:
        return {
            "scheme_downgraded": self.scheme_downgraded,
            "initial_scheme": self.initial_scheme,
            "final_scheme": self.final_scheme,
            "transitions": self.transitions,
            "downgrade_hops": self.downgrade_hops,
            "chain": self.chain,
        }


def analyze_scheme_transitions(url_chain: List[Optional[str]]) -> SchemeAnalysis:
    """Walk an ORDERED url chain and report scheme transitions + any https->http downgrade.

    ``url_chain`` is [request_url, redirect_1, ..., final_url] (Nones/empties skipped). A
    DOWNGRADE is any hop whose scheme goes from https to http - the F14 defect (a "secure"
    fetch that silently finished over plaintext). The result records every scheme-CHANGE hop
    so the chain is auditable, and ``scheme_downgraded`` is True iff any hop is a downgrade.
    Pure + deterministic: the same chain always yields the same analysis.
    """
    chain = [u for u in (url_chain or []) if u]
    schemes = [_scheme_of(u) for u in chain]
    transitions: List[dict] = []
    downgrade_hops: List[dict] = []
    for i in range(1, len(chain)):
        a, b = schemes[i - 1], schemes[i]
        if a and b and a != b:
            is_down = (a == "https" and b == "http")
            hop = {
                "from_scheme": a, "to_scheme": b,
                "from_url": chain[i - 1], "to_url": chain[i],
                "downgrade": is_down,
            }
            transitions.append(hop)
            if is_down:
                downgrade_hops.append(hop)
    return SchemeAnalysis(
        scheme_downgraded=bool(downgrade_hops),
        initial_scheme=(schemes[0] if schemes else ""),
        final_scheme=(schemes[-1] if schemes else ""),
        transitions=transitions,
        downgrade_hops=downgrade_hops,
        chain=chain,
    )


def is_scheme_downgrade(from_url: Optional[str], to_url: Optional[str]) -> bool:
    """True iff the single hop from_url -> to_url is an https -> http downgrade."""
    return _scheme_of(from_url or "") == "https" and _scheme_of(to_url or "") == "http"
