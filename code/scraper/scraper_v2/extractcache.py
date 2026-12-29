"""
scraper_v2.extractcache - the extraction cache keyed by (normalized-URL + content-hash).

WHY (the F73 defect this fixes)
-------------------------------
v1 keyed its extraction cache by the RAW EXTRACTED TEXT STRING. That key was:

  * HUGE and FRAGILE - the whole policy text (tens to hundreds of KB) was the key;
  * BYTE-BRITTLE - a single trailing newline, a BOM, a CRLF<->LF flip, an encoding
    round-trip, or a collapsed run of spaces produced a DIFFERENT key for the SAME
    logical content, MISSING the cache and wastefully re-extracting (the win the
    re-run path needs most: FINAL-1 re-runs the whole 7,488 population, and an
    unchanged document must not be re-extracted);
  * URL-BLIND - no URL provenance travelled with the key, so identical text fetched
    under two different URLs collided into ONE cache slot (cross-URL ambiguity).

v2 keys the cache by a COMPACT, STABLE digest derived from:

    cache_key = sha256( normalize_url(url) + "\\x00" + content_digest(raw_bytes) )

where ``content_digest`` REUSES the P0-9 content-addressing discipline (sha256 over
the document content) but over a NORMALIZED form of the content, so byte-trivial
differences of the SAME logical content collide on the same key while a genuine
content change invalidates it. The four correctness properties (criterion 2):

  * HIT            - same URL + byte-identical content -> same key -> hit.
  * STABLE HIT     - same URL + content differing ONLY in normalization-equivalent
                     bytes (BOM / CRLF / trailing whitespace / NBSP / zero-width /
                     encoding round-trip) -> SAME content_digest -> SAME key -> hit
                     (v1's raw-text key MISSED these).
  * INVALIDATION   - same URL + a MATERIAL content change (a word added/removed/
                     altered) -> DIFFERENT content_digest -> DIFFERENT key -> miss.
  * NO CROSS-URL COLLISION - identical content under two DIFFERENT normalized URLs
                     -> the normalized URL is part of the key -> DISTINCT keys
                     (provenance preserved; v1 collided them).

INTEGRITY / NO FALSE HIT (criterion 4)
--------------------------------------
The stored entry RECORDS its full provenance: the normalized URL, the raw_sha256
(P0-9 content-addressing of the EXACT bytes), the content_digest, the key, and the
schema version of the cached payload. On lookup the entry's recorded
(normalized_url, content_digest, key) are RE-VERIFIED against the freshly computed
ones; ANY mismatch is treated as a MISS (a defensive guard against a corrupted /
mis-filed entry or a sha256 collision returning another document). A cache HIT can
therefore never serve a wrong extraction: the digest is sha256-class (collision-
resistant) AND the entry self-attests its key.

TRANSPARENCY (criterion 5)
--------------------------
The cache stores the EXACT extraction payload a cold run produced and returns it
byte-for-byte; the pipeline applies it verbatim. A cache hit yields a record
byte-identical (modulo the enumerated volatile fields) to a cold-run extraction.
The cache changes NOTHING about extraction OUTPUT for a given input - it only skips
the recomputation.

GENERALIZATION (binding mandate)
--------------------------------
The key derivation is GENERIC. ``normalize_url`` and ``content_digest`` apply the
SAME rules to every URL/document; there is NO URL-keyed or site-keyed branch (a
verifier greps this module for manifest domains and finds none). The win is the
CLASS fix (a compact content-addressed key), not any specific site.

This module is stdlib + msgspec only and imports ``decode`` (pure, stdlib) for the
deterministic byte->text resolution; it does NOT import schema.py (no cycle).
"""
from __future__ import annotations

import hashlib
import os
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import msgspec

# --------------------------------------------------------------------------- #
# Cache provenance version. Bumped INDEPENDENTLY of the record schema: it tags the
# (key-derivation + payload) contract so an entry written under an older derivation
# is treated as a MISS rather than silently reused (the cold-run extraction wins).
# --------------------------------------------------------------------------- #
EXTRACT_CACHE_VERSION = 1

_NUL = "\x00"


# --------------------------------------------------------------------------- #
# sha256 helpers (the same sha256-class content-addressing as io.sha256_*).
# --------------------------------------------------------------------------- #

def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.encode("utf-8", "replace"))


# --------------------------------------------------------------------------- #
# URL NORMALIZATION - generic canonical form (no site special-casing).
#
# Two URLs that address the SAME resource normalize to the SAME string; two URLs
# that address DIFFERENT resources normalize to DIFFERENT strings (so cross-URL
# provenance is preserved). The rules are RFC-3986 syntax normalization plus a
# conservative, GENERIC tracking-parameter strip:
#
#   * scheme + host lowercased; host IDNA-encoded (punycode) so unicode/ascii
#     spellings of the same host collide; a trailing dot on the host is dropped;
#   * default ports stripped (http:80, https:443);
#   * the fragment (#...) is dropped - it never reaches the server, so it cannot
#     change the fetched content;
#   * GENERIC tracking/analytics query params are dropped (utm_*, gclid, fbclid,
#     msclkid, mc_*, _ga, ref/ref_src, igshid, ... - a fixed, site-agnostic set);
#     the REMAINING query params are sorted (order is not semantic for the cache);
#   * an empty path becomes "/"; a NON-root path keeps its bytes EXACTLY (we do NOT
#     fold a trailing slash on a non-root path, because "/a" and "/a/" can be
#     distinct resources - conservative: never MERGE two distinct resources).
# --------------------------------------------------------------------------- #

# A site-AGNOSTIC set of pure tracking/analytics query keys. Dropping these makes
# the same resource reached via different ad/campaign links share a cache key. This
# is a GENERIC marketing-parameter list, not a per-site allowlist.
_TRACKING_PARAM_PREFIXES = ("utm_", "mc_", "mkt_", "pk_", "matomo_", "hsa_", "_hs")
_TRACKING_PARAM_EXACT = frozenset({
    "gclid", "dclid", "gclsrc", "gbraid", "wbraid", "fbclid", "msclkid", "yclid",
    "twclid", "igshid", "ttclid", "_ga", "_gl", "ref", "ref_src", "ref_url",
    "referrer", "source", "spm", "scm", "mc_cid", "mc_eid", "vero_id", "vero_conv",
    "oly_anon_id", "oly_enc_id", "_openstat", "wickedid", "soft", "cmpid",
})


def _is_tracking_param(key: str) -> bool:
    k = key.lower()
    if k in _TRACKING_PARAM_EXACT:
        return True
    return any(k.startswith(p) for p in _TRACKING_PARAM_PREFIXES)


def _norm_host(host: str) -> str:
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return ""
    try:
        # IDNA so unicode + punycode spellings of the same host collide. ``encode``
        # may fail on already-encoded / odd hosts; fall back to the lowercased form.
        return h.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return h


def normalize_url(url: Optional[str]) -> str:
    """Return a canonical, comparison-stable form of ``url`` (generic, no site keys).

    A pure deterministic function (no I/O, no randomness). Empty/None -> "". A
    schemeless input is treated as https (the pipeline's default home scheme). The
    result is the URL the cache key is built from; two URLs addressing the same
    resource produce the same string, two addressing different resources do not.
    """
    if not url:
        return ""
    u = url.strip()
    if not u:
        return ""
    # treat a schemeless input as https (matches pipeline _home_url default)
    if "://" not in u:
        u = "https://" + u
    try:
        parts = urlsplit(u)
    except ValueError:
        return u.lower()

    scheme = (parts.scheme or "https").lower()
    host = _norm_host(parts.hostname or "")
    port = parts.port

    # strip default ports for the scheme
    netloc = host
    if port is not None and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        netloc = f"{host}:{port}"
    # carry userinfo through verbatim if present (rare; preserve to not merge resources)
    if parts.username is not None:
        userinfo = parts.username
        if parts.password is not None:
            userinfo += ":" + parts.password
        netloc = f"{userinfo}@{netloc}"

    # path: empty -> "/"; otherwise keep EXACTLY (no trailing-slash folding on non-root)
    path = parts.path or "/"

    # query: drop tracking params, sort the rest (order is not semantic for caching)
    kept = [(k, v) for (k, v) in parse_qsl(parts.query, keep_blank_values=True)
            if not _is_tracking_param(k)]
    kept.sort()
    query = urlencode(kept, doseq=True)

    # fragment dropped (never sent to the server)
    return urlunsplit((scheme, netloc, path, query, ""))


# --------------------------------------------------------------------------- #
# CONTENT NORMALIZATION + DIGEST - the byte-trivial-difference collapser.
#
# The content_digest is sha256 over a NORMALIZED text form of the document content,
# so two byte sequences that decode to the SAME logical text (differing only in
# encoding / BOM / line-endings / insignificant whitespace / unicode composition)
# produce the SAME digest, while any MATERIAL change (a word changed/added/removed)
# produces a DIFFERENT digest. The normalization is INTENTIONALLY conservative - it
# touches only differences a human reader would call "the same text":
#
#   1. decode bytes -> text deterministically (reuse decode.decode_bytes: the FIXED
#      declared->bom->meta->heuristic->utf-8->fallback order). A pre-decoded ``text``
#      may be passed directly (the v1 policy.txt case).
#   2. strip a leading BOM (U+FEFF) anywhere it leads / appears as a zero-width.
#   3. NFC unicode normalization (canonical composition) so "é" (U+00E9) and "e"+
#      combining-acute (U+0065 U+0301) collide.
#   4. map every Unicode whitespace + non-breaking/zero-width space variant to a
#      plain space / newline, normalize CRLF/CR -> LF.
#   5. collapse runs of intra-line spaces to one; strip trailing spaces per line;
#      collapse 3+ blank lines to one; strip leading/trailing blank lines.
#
# This is the GENERALIZATION: the SAME normalization is applied to every document.
# It is deliberately LESS aggressive than the P0-3 textclean pass (which restructures
# content) - it only erases byte-trivial noise, so a real content change is never
# masked into a false STABLE-HIT.
# --------------------------------------------------------------------------- #

_BOM = "﻿"

# Unicode space variants that are "the same as a space" for content-identity. NBSP,
# the narrow/figure/thin spaces, the ideographic space, zero-width spaces/joiners.
_SPACE_LIKE = {
    " ", " ", " ", " ", " ", " ", " ",
    " ", " ", " ", " ", " ", " ", " ",
    " ", "　", "\t", "\v", "\f",
}
# Zero-width / format characters that carry NO visible content -> dropped entirely.
_ZERO_WIDTH = {"​", "‌", "‍", "⁠", "﻿", "­"}


def normalize_content(text: str) -> str:
    """Collapse byte-trivial noise to a canonical text form (generic, deterministic).

    Erases ONLY differences a human reader calls "the same text": BOM, encoding/
    composition variants, line-ending style, NBSP/zero-width spaces, insignificant
    whitespace. A material change to the words is preserved (so INVALIDATION holds).
    """
    if not text:
        return ""
    # 1) drop zero-width / format chars outright (incl. BOM anywhere)
    if any(z in text for z in _ZERO_WIDTH):
        text = "".join(ch for ch in text if ch not in _ZERO_WIDTH)
    # 2) NFC canonical composition
    text = unicodedata.normalize("NFC", text)
    # 3) normalize line endings. CRLF -> LF first; then DROP any remaining lone CR
    #    (rather than mapping it to a newline). A lone CR as a line separator is
    #    effectively extinct (classic-Mac), and mapping it to LF would let an injected
    #    horizontal-whitespace run between a CR and the following LF (a CRLF split by a
    #    trailing-space transform: "...\r   \n...") synthesize a spurious blank line,
    #    making a byte-trivial trailing-whitespace difference look like a content change.
    #    Dropping the stray CR keeps such cases normalization-equivalent (per-line trailing
    #    whitespace is stripped in step 5, so the leftover "   " collapses to nothing).
    text = text.replace("\r\n", "\n").replace("\r", "")
    # 4) map space-like chars to a plain space
    if any(s in text for s in _SPACE_LIKE):
        text = "".join(" " if ch in _SPACE_LIKE else ch for ch in text)
    # 5) per-line: collapse intra-line space runs + strip trailing spaces
    lines = []
    for line in text.split("\n"):
        # collapse runs of spaces to one, strip leading/trailing line spaces
        collapsed = " ".join(line.split(" "))
        # ``split(" ")`` keeps empty tokens from double spaces -> filter them
        collapsed = " ".join(tok for tok in collapsed.split(" ") if tok != "")
        lines.append(collapsed.strip())
    # 6) collapse 3+ blank lines to a single blank line; trim leading/trailing blanks
    out: List[str] = []
    blank_run = 0
    for ln in lines:
        if ln == "":
            blank_run += 1
            if blank_run <= 1:
                out.append("")
        else:
            blank_run = 0
            out.append(ln)
    # strip leading/trailing blank lines
    while out and out[0] == "":
        out.pop(0)
    while out and out[-1] == "":
        out.pop()
    return "\n".join(out)


@dataclass(frozen=True)
class ContentDigest:
    """The content-identity digest + the raw provenance it derives from."""
    digest: str                    # sha256 over the NORMALIZED text (the cache identity)
    raw_sha256: str                # sha256 over the EXACT input bytes (P0-9 content-addr)
    normalized_len: int            # chars in the normalized text (audit)
    raw_len: int                   # bytes (or chars, when text supplied) in the input


def content_digest(
    *,
    raw_bytes: Optional[bytes] = None,
    text: Optional[str] = None,
    content_type: Optional[str] = None,
) -> ContentDigest:
    """Compute the content-identity digest for a document (criterion 1 + 4).

    Provide EITHER ``raw_bytes`` (decoded via the deterministic decode order) OR a
    pre-decoded ``text`` (the v1 policy.txt case). ``raw_sha256`` is the P0-9
    content-addressing of the EXACT input (bytes if given, else the utf-8 of text) -
    the integrity anchor. ``digest`` is sha256 over the NORMALIZED text - the cache
    identity that makes byte-trivial differences collide.
    """
    if raw_bytes is not None:
        raw_sha = _sha256_bytes(raw_bytes)
        raw_len = len(raw_bytes)
        # deterministic byte->text resolution (reuse the P2-3 fixed-order decoder)
        try:
            from scraper_v2 import decode as _decode  # noqa: PLC0415
            decoded = _decode.decode_bytes(raw_bytes, content_type=content_type).text
        except Exception:
            decoded = raw_bytes.decode("utf-8", "replace")
    elif text is not None:
        enc = text.encode("utf-8", "replace")
        raw_sha = _sha256_bytes(enc)
        raw_len = len(text)
        decoded = text
    else:
        raw_sha = _sha256_bytes(b"")
        raw_len = 0
        decoded = ""
    norm = normalize_content(decoded)
    return ContentDigest(
        digest=_sha256_text(norm),
        raw_sha256=raw_sha,
        normalized_len=len(norm),
        raw_len=raw_len,
    )


# --------------------------------------------------------------------------- #
# THE CACHE KEY - compact, stable, collision-resistant, URL-provenanced.
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class CacheKey:
    """The derived cache key + the components that produced it (full provenance)."""
    key: str                       # sha256(normalized_url \x00 content_digest) - the slot id
    normalized_url: str
    content_hash: str              # the content_digest (normalized-content sha256)
    raw_sha256: str                # P0-9 content-addressing of the exact bytes (provenance)
    cache_version: int = EXTRACT_CACHE_VERSION


def derive_key(
    url: Optional[str],
    *,
    raw_bytes: Optional[bytes] = None,
    text: Optional[str] = None,
    content_type: Optional[str] = None,
) -> CacheKey:
    """Derive the (normalized-URL + content-hash) cache key for a document.

    The key is ``sha256( normalize_url(url) + "\\x00" + content_digest )`` - a compact
    64-hex-char digest (NOT the raw text), collision-resistant (sha256-class), and
    URL-provenanced (the normalized URL is mixed in, so identical content under two
    URLs keys distinctly). The cache_version is folded in so a derivation bump
    invalidates old slots automatically.
    """
    nurl = normalize_url(url)
    cd = content_digest(raw_bytes=raw_bytes, text=text, content_type=content_type)
    material = f"v{EXTRACT_CACHE_VERSION}{_NUL}{nurl}{_NUL}{cd.digest}"
    key = _sha256_text(material)
    return CacheKey(
        key=key, normalized_url=nurl, content_hash=cd.digest,
        raw_sha256=cd.raw_sha256, cache_version=EXTRACT_CACHE_VERSION,
    )


# --------------------------------------------------------------------------- #
# THE STORED ENTRY - payload + self-attesting provenance.
# --------------------------------------------------------------------------- #

class CacheEntry(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """One cached extraction, content-addressed by the derived key.

    The entry SELF-ATTESTS its key components (normalized_url + content_hash +
    raw_sha256 + key), so a lookup can RE-VERIFY them against the freshly computed
    ones and treat any mismatch as a MISS - the no-false-hit guard (criterion 4).
    ``payload`` is the EXACT extraction output a cold run produced (the bytes of the
    encoded DocumentRecord, or any caller-chosen extraction artifact); the cache is
    TRANSPARENT - it returns these verbatim.
    """
    key: str
    normalized_url: str
    content_hash: str
    raw_sha256: str
    cache_version: int = EXTRACT_CACHE_VERSION
    payload_kind: str = "document_record_json"   # what ``payload`` encodes
    payload: bytes = b""                          # the EXACT cold-run extraction bytes
    # audit provenance (never load-bearing for identity; recorded for the auditor)
    source_url: Optional[str] = None              # the ORIGINAL (un-normalized) url
    created_ts: Optional[str] = None
    normalized_content_len: Optional[int] = None
    raw_len: Optional[int] = None


_ENTRY_ENCODER = msgspec.json.Encoder()
_ENTRY_DECODER = msgspec.json.Decoder(CacheEntry)


def encode_entry(e: CacheEntry) -> bytes:
    return _ENTRY_ENCODER.encode(e)


def decode_entry(data: bytes) -> CacheEntry:
    return _ENTRY_DECODER.decode(data)


# --------------------------------------------------------------------------- #
# THE CACHE STORE - content-addressed on disk (mirrors the io.py archive layout).
# --------------------------------------------------------------------------- #

@dataclass
class CacheStats:
    hits: int = 0
    misses: int = 0
    stores: int = 0
    integrity_rejections: int = 0   # entries that failed the self-attest re-verify


@dataclass
class LookupResult:
    """Outcome of a cache lookup."""
    hit: bool
    entry: Optional[CacheEntry] = None
    key: Optional[CacheKey] = None
    reason: str = ""                # "hit" | "miss_absent" | "miss_integrity" | "miss_version"


class ExtractionCache:
    """Content-addressed extraction cache keyed by (normalized-URL + content-hash).

    On-disk layout (lustre-friendly two-level prefix, same shape as the P0-9 archive):

        <root>/<aa>/<bb>/<key>.json      aa,bb = first 2 + next 2 hex of the key

    Atomic writes (tmp + fsync + os.replace). A lookup that finds an entry whose
    self-attested (normalized_url, content_hash, key) do NOT match the freshly
    derived ones is rejected as a MISS (the no-false-hit integrity guard). Disable
    with ``enabled=False`` (every lookup misses, store is a no-op) for an A/B run.
    """

    def __init__(self, root, *, enabled: bool = True):
        self.root = Path(root)
        self.enabled = enabled
        self.stats = CacheStats()

    # -- key derivation (exposed so callers can derive once and reuse) -------- #
    @staticmethod
    def derive_key(url, *, raw_bytes=None, text=None, content_type=None) -> CacheKey:
        return derive_key(url, raw_bytes=raw_bytes, text=text, content_type=content_type)

    def _entry_path(self, key: str) -> Path:
        return self.root / key[:2] / key[2:4] / f"{key}.json"

    # -- lookup -------------------------------------------------------------- #
    def lookup(
        self, url, *, raw_bytes=None, text=None, content_type=None,
        key: Optional[CacheKey] = None,
    ) -> LookupResult:
        """Look up the cached extraction for (url, content).

        Derives the key (or uses a pre-derived ``key``), reads the entry, and
        RE-VERIFIES the entry's self-attested provenance against the freshly derived
        components. A match is a HIT; an absent file, a version mismatch, or a
        provenance mismatch is a MISS (never a false hit).
        """
        if key is None:
            key = derive_key(url, raw_bytes=raw_bytes, text=text,
                             content_type=content_type)
        if not self.enabled:
            self.stats.misses += 1
            return LookupResult(hit=False, key=key, reason="miss_disabled")

        path = self._entry_path(key.key)
        if not path.exists():
            self.stats.misses += 1
            return LookupResult(hit=False, key=key, reason="miss_absent")

        try:
            entry = decode_entry(path.read_bytes())
        except (msgspec.DecodeError, msgspec.ValidationError, OSError):
            self.stats.misses += 1
            self.stats.integrity_rejections += 1
            return LookupResult(hit=False, key=key, reason="miss_integrity")

        # --- the no-false-hit re-verification (criterion 4) ----------------- #
        # The stored entry must self-attest the SAME key components we derived. A
        # sha256 collision returning another doc, a corrupted/mis-filed entry, or a
        # stale-derivation entry all fail HERE and are served as a MISS.
        if entry.cache_version != EXTRACT_CACHE_VERSION:
            self.stats.misses += 1
            return LookupResult(hit=False, key=key, reason="miss_version")
        if (entry.key != key.key
                or entry.normalized_url != key.normalized_url
                or entry.content_hash != key.content_hash):
            self.stats.misses += 1
            self.stats.integrity_rejections += 1
            return LookupResult(hit=False, key=key, reason="miss_integrity")

        self.stats.hits += 1
        return LookupResult(hit=True, entry=entry, key=key, reason="hit")

    # -- store --------------------------------------------------------------- #
    def store(
        self, url, payload: bytes, *, raw_bytes=None, text=None, content_type=None,
        key: Optional[CacheKey] = None, payload_kind: str = "document_record_json",
        created_ts: Optional[str] = None, normalized_content_len: Optional[int] = None,
        raw_len: Optional[int] = None,
    ) -> Optional[CacheEntry]:
        """Store the EXACT cold-run extraction ``payload`` under the derived key.

        Idempotent (content-addressed): re-storing the same (url, content) overwrites
        the same slot with identical bytes. Returns the written CacheEntry, or None
        when the cache is disabled.
        """
        if not self.enabled:
            return None
        if key is None:
            key = derive_key(url, raw_bytes=raw_bytes, text=text,
                             content_type=content_type)
        entry = CacheEntry(
            key=key.key,
            normalized_url=key.normalized_url,
            content_hash=key.content_hash,
            raw_sha256=key.raw_sha256,
            cache_version=EXTRACT_CACHE_VERSION,
            payload_kind=payload_kind,
            payload=payload,
            source_url=url,
            created_ts=created_ts,
            normalized_content_len=normalized_content_len,
            raw_len=raw_len,
        )
        path = self._entry_path(key.key)
        _atomic_write_bytes(path, encode_entry(entry))
        self.stats.stores += 1
        return entry


# --------------------------------------------------------------------------- #
# atomic write (same primitive as io._atomic_write_bytes; duplicated to keep this
# module import-light and free of any io.py -> schema.py chain).
# --------------------------------------------------------------------------- #

def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
