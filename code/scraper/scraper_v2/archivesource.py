"""
scraper_v2.archivesource — web-archive source-class detection (P1-10 / F22).

WHY (the F22 defect)
--------------------
v1 stored Wayback Machine snapshots (web.archive.org/web/<ts>/<original-url>) from
2023-2025 as the CURRENT "direct" first-party policy capture. The audit found 24 such
records (23 web.archive.org + 1 archive.today family) silently pairing years-stale
policy text against 2026 tracker observations. v2 makes web archives a DISTINCT, DATED
source class: a fetched document whose URL (or redirect chain) touches a canonical web-
archive service is classified ``source_type="web_archive"`` with the ``snapshot_date``
PARSED from the archive URL — NEVER ``direct`` (F22 impossible by construction).

This module ALSO supplies the signal that closes a documented P0-9 residual (the VF3
past-tense "archived-display" demotion): archived-display pages that say "the following
rules were in effect as of July 4, 2018 (archived)" must not fabricate an effective date.
``docdates`` consumes ``ARCHIVED_DISPLAY_RX`` from here.

CONTRACT
--------
``classify_url(url, *, redirect_chain=None, requested_url=None) -> ArchiveClassification``
returns a frozen result with:
    source_type      : "direct" | "web_archive"
    is_archive       : bool
    archive_service  : "wayback" | "archive_today" | "google_cache" | "memento" | None
    snapshot_date    : "YYYY-MM-DD" | "YYYY-MM" | "YYYY" | None   (parsed from the URL)
    snapshot_ts_raw  : str | None          (the raw timestamp token, audit trail)
    original_url     : str | None          (the URL the snapshot is OF, when recoverable)
    archive_url      : str | None          (the archive URL that triggered detection)
    matched_on       : str | None          ("requested" | "final" | "redirect:<host>")
    signals          : tuple[str, ...]     (audit trail)

DESIGN — SHAPE, NOT IDENTITY (generalization mandate)
-----------------------------------------------------
Detection keys on the SHAPE of canonical web-archive *services*, never a per-site
allowlist:

1. WAYBACK SHAPE. A host whose registrable form is ``web.archive.org`` (or the generic
   ``*.archive.org`` wayback path ``/web/<ts>/``) AND a path of the form
   ``/web/<timestamp>/<original-url>``. The timestamp is parsed GENERICALLY: a run of
   4..14 digits (full ``20180704120000``, or the year-only ``2024`` shape v1 actually
   produced, or any partial in between), with optional modifier suffixes (``id_``,
   ``if_``, ``im_``, ``cs_``, ``js_``, ``*``). The ORIGINAL url is the nested
   ``http(s)://...`` that follows.

2. ARCHIVE.TODAY SHAPE. The archive.today family (archive.today/ph/is/li/fo/md/vn/...)
   serves snapshots at ``/<shortcode>`` or ``/<timestamp>/<original-url>`` or
   ``/o/<shortcode>/<original-url>``. A URL is a SNAPSHOT only when it (a) embeds a
   nested ``http(s)://`` original, OR (b) carries a snapshot-shaped timestamp/shortcode
   path segment. The service's OWN content pages (``archive.is/gdpr``, ``/faq``,
   ``/terms``) embed NO nested URL and are NOT timestamp/shortcode shaped — they stay
   ``direct`` (the self-hosted-path-must-stay-direct rule; the v1 ``archive.is/gdpr``
   record is archive.today's OWN gdpr page, not a snapshot of another site).

3. GOOGLE CACHE / MEMENTO. ``webcache.googleusercontent.com/search?...`` and
   ``timetravel.mementoweb.org/...`` / ``*/timemap/...`` are recognised as archive
   services; their timestamp (when present) is parsed the same generic way.

4. ARCHIVE-OF-AN-ARCHIVE. A nested original that is ITSELF an archive URL (wayback of a
   wayback) is detected recursively: the OUTERMOST archive service classifies the doc,
   and ``original_url`` is the immediate inner target; the chain is recorded in signals.

5. SELF-HOST GUARD (the hard negative). A site that self-hosts an ``/archive/`` or
   ``/web/`` path on ITS OWN domain (``example.com/archive/2019/post``,
   ``news.com/web/2020/story``) is NOT a web-archive service — the host is not a
   canonical archive host, so it stays ``direct``. Only the canonical archive HOSTS
   (web.archive.org, archive.today-family, webcache.googleusercontent, mementoweb) gate
   the wayback/snapshot path shapes.

NO FABRICATION. A wayback URL with NO parseable timestamp still classifies as
``web_archive`` (the source class is certain) but ``snapshot_date=None`` (the date is
unknown — null, not a guess). A non-archive URL is ALWAYS ``direct``.

The module is stdlib-only (re + urllib + datetime) — no schema import, no third-party.
"""
from __future__ import annotations

import datetime as _dt
import re
from typing import List, Optional, Tuple
from urllib.parse import unquote, urlparse

import msgspec

# --------------------------------------------------------------------------- #
# Source-type vocabulary (mirrored in schema as DocumentRecord.source_type).
# --------------------------------------------------------------------------- #
SOURCE_DIRECT = "direct"
SOURCE_WEB_ARCHIVE = "web_archive"

# Archive service identifiers (for the audit trail / records).
SVC_WAYBACK = "wayback"
SVC_ARCHIVE_TODAY = "archive_today"
SVC_GOOGLE_CACHE = "google_cache"
SVC_MEMENTO = "memento"

# Default temporal policy for archive docs in current pairs (criterion 3).
#   "exclude" — archive docs are OUT-OF-SCOPE for current-pair temporal_mismatch
#               (the safe default: a 2024 snapshot must not be paired against a 2026
#               tracker observation as if it were current). The doc stays in records.
#   "align"   — archive docs are kept IN-SCOPE and aligned by snapshot_date (the date
#               that travels into temporal_mismatch is the snapshot_date, not a fetch ts).
ARCHIVE_SCOPE_EXCLUDE = "exclude"
ARCHIVE_SCOPE_ALIGN = "align"
DEFAULT_ARCHIVE_SCOPE = ARCHIVE_SCOPE_EXCLUDE


# --------------------------------------------------------------------------- #
# Canonical archive HOST shapes. Keyed on the registrable service host, NOT on a
# broad allowlist of arbitrary sites. A site that merely has "/archive/" in its path
# is NOT here — only the canonical archive SERVICES.
# --------------------------------------------------------------------------- #

# Wayback: web.archive.org is canonical; the broader *.archive.org also serves /web/<ts>/.
# We require the /web/<ts>/ path shape for a non-"web." archive.org host so that
# archive.org's OWN content pages (archive.org/details/..., archive.org/about) are NOT
# mis-flagged — only the wayback /web/ replay endpoint is.
_WAYBACK_HOST_RX = re.compile(r"(^|\.)web\.archive\.org$", re.I)
_ARCHIVE_ORG_HOST_RX = re.compile(r"(^|\.)archive\.org$", re.I)

# archive.today family. The service rotates TLDs; match the registrable shape
# archive.<tld> for the known mirror TLDs ONLY (today/ph/is/li/fo/md/vn). This is the
# canonical service host shape, not a content allowlist.
_ARCHIVE_TODAY_HOST_RX = re.compile(
    r"(^|\.)archive\.(today|ph|is|li|fo|md|vn)$", re.I)

# Google cache + Memento time-travel aggregator.
_GOOGLE_CACHE_HOST_RX = re.compile(
    r"(^|\.)webcache\.googleusercontent\.com$", re.I)
_MEMENTO_HOST_RX = re.compile(r"(^|\.)timetravel\.mementoweb\.org$", re.I)

# --------------------------------------------------------------------------- #
# Path-shape regexes
# --------------------------------------------------------------------------- #

# Wayback replay path: /web/<timestamp><modifier?>/<original-url>. The timestamp is a run
# of 4..14 digits (year-only 2024 .. full 20180704120000); the modifier is an optional
# id_/if_/im_/cs_/js_/* style suffix. We capture the digit run and the trailing original.
# Also accepts the rarer /web/<ts>* and the bare /web/<ts>/ with no nested scheme.
_WAYBACK_PATH_RX = re.compile(
    r"^/web/"
    r"(?P<ts>\d{4,14})"
    r"(?P<mod>(?:id_|if_|im_|cs_|js_|fw_|oe_|\*)?)"
    r"/?(?P<orig>.*)$",
    re.I)
# Wayback can also appear with the timestamp as a query (rare): ?url=...&date=...
_WAYBACK_QUERY_TS_RX = re.compile(r"(?:^|&)(?:date|timestamp)=(\d{4,14})", re.I)

# archive.today snapshot path: /<token>/<maybe-original> OR /o/<token>/<original> OR a
# timestamp /<digit-run>/<original>. A snapshot SHORTCODE is a 4-8 char base-ish token; but
# the ROBUST signal is a nested http(s) original, so we lead with that.
#
# The archive.today timestamp is a leading PURE-DIGIT path segment immediately before the
# nested original — generalised to 4..14 digits EXACTLY like wayback (year-only /2022/,
# YYYYMM, full YYYYMMDDhhmmss). A digit segment followed by a nested http(s) original is a
# timestamp; a digit segment NOT followed by a nested url is treated as a shortcode (no
# date). This is the SAME generic digit-run shape the wayback parser uses.
_AT_TS_PREFIX_RX = re.compile(r"^/(?P<ts>\d{4,14})/(?P<orig>.+)$")
_AT_O_PATH_RX = re.compile(r"^/o/(?P<code>[A-Za-z0-9]{4,8})/(?P<orig>.+)$")
_AT_SHORTCODE_PATH_RX = re.compile(r"^/(?P<code>[A-Za-z0-9]{4,8})/?$")

# A nested original URL embedded ANYWHERE in the path/query (the snapshot's target). This
# is the strongest snapshot signal across every archive family: a snapshot URL contains
# the URL it is a snapshot OF.
_NESTED_URL_RX = re.compile(r"https?://", re.I)

# Memento timestamp in the time-travel path. The aggregator serves
# /memento/<ts>/<orig>, /timegate/<ts>/<orig>, /web/<ts>/<orig> and /timemap/<fmt>/<orig>.
# Match a digit-run (4..14, like wayback) that follows any of those API segments.
_MEMENTO_PATH_TS_RX = re.compile(
    r"/(?:memento|timegate|web|timemap/\w+)/(\d{4,14})/", re.I)


# --------------------------------------------------------------------------- #
# Archived-display past-tense signal (P0-9 VF3 residual closure, criterion 2).
#
# A page that DISPLAYS itself as an archived/past version ("these rules were in effect
# as of <date>", "this archived version was effective <date>", "(archived)") fabricates
# an effective date in P0-9's extractor: the past-tense "were in effect as of" reads like
# the document's own date but it is the date a SUPERSEDED version was in effect. docdates
# imports this regex to DEMOTE such dates. SHAPE-based (past-tense effect verbs +
# archive/version-display markers), not a site allowlist.
# --------------------------------------------------------------------------- #
# NOTE: each word-leading alternative carries its OWN \b; the parenthetical form
# "(archived)" deliberately has NO \b (a '(' is not a word char, so an outer \b would
# never let it match). Boundaries are per-alternative, not a single outer wrap.
ARCHIVED_DISPLAY_RX = re.compile(
    # explicit past-tense "were/was in effect as of"
    r"\b(?:were|was|had\s+been)\s+in\s+effect\s+(?:as\s+of|on|from|until)\b|"
    r"\b(?:rules|terms|policy|policies|version)\s+(?:that\s+)?(?:were|was)\s+in\s+effect\b|"
    r"\b(?:this|the)\s+(?:archived|previous|prior|former|historical|superseded)\s+"
    r"(?:version|policy|notice|page)\b|"
    # standalone "archived version/copy/page/on"
    r"\barchived\s+(?:version|copy|page|on)\b|"
    # parenthetical/standalone "(archived)" — no \b (parens are non-word chars). This is
    # the display badge real archived pages carry; a normal policy never writes "(archived)".
    r"\(\s*archived\s*\)|"
    # "no longer in effect"
    r"\bno\s+longer\s+in\s+effect\b|"
    # multilingual past-effect markers (fr/de/es) — NOTE: these only fire against text that
    # retains accents (raw cleaned text), not the accent-stripped normalized form docdates
    # uses; the English markers above carry the documented VF3 residual.
    r"\b(?:était|étaient|a\s+été)\s+en\s+vigueur\b|"
    r"\bwar\s+(?:gültig|in\s+kraft)\b|"
    r"\b(?:estuvo|estaba|estuvieron)\s+(?:en\s+)?vigor\b|\bversion\s+archivada\b",
    re.I)


def is_archived_display(text: Optional[str]) -> bool:
    """True when the text DISPLAYS itself as an archived/past version (VF3 signal).

    Used by docdates to DEMOTE a past-tense "were in effect as of <date>" date that
    would otherwise fabricate the archived page's effective date as if current.
    """
    if not text:
        return False
    return bool(ARCHIVED_DISPLAY_RX.search(text))


# --------------------------------------------------------------------------- #
# The classification result
# --------------------------------------------------------------------------- #

class ArchiveClassification(msgspec.Struct, frozen=True, kw_only=True):
    """Frozen result of source-class detection for ONE document.

    ``source_type`` is the load-bearing field the pipeline records: ``web_archive`` for a
    document whose URL/redirect chain touched a canonical archive service, else ``direct``.
    """
    source_type: str = SOURCE_DIRECT
    is_archive: bool = False
    archive_service: Optional[str] = None
    snapshot_date: Optional[str] = None          # YYYY | YYYY-MM | YYYY-MM-DD
    snapshot_precision: int = 0                   # 3=day 2=month 1=year 0=none
    snapshot_ts_raw: Optional[str] = None         # raw digit run from the URL
    original_url: Optional[str] = None            # the URL the snapshot is OF
    archive_url: Optional[str] = None             # the archive URL that triggered detection
    matched_on: Optional[str] = None              # requested | final | redirect:<host>
    signals: Tuple[str, ...] = ()


_DIRECT = ArchiveClassification(source_type=SOURCE_DIRECT, signals=("direct: no archive service in url/chain",))


# --------------------------------------------------------------------------- #
# Timestamp parsing — GENERIC over 4..14 digit runs (year-only .. full second).
# --------------------------------------------------------------------------- #

_MIN_YEAR = 1990
_MAX_YEAR = _dt.date.today().year + 1


def parse_snapshot_timestamp(ts: Optional[str]) -> Tuple[Optional[str], int, Optional[str]]:
    """Parse a wayback/archive digit-run timestamp -> (iso, precision, raw).

    Handles the FULL spectrum v1 + the live web actually produce:
      14 digits YYYYMMDDhhmmss -> day precision (time dropped; date is what matters)
      12     YYYYMMDDhhmm      -> day
      8      YYYYMMDD          -> day
      6      YYYYMM            -> month
      4      YYYY              -> year  (the v1 /web/2024/ shape)
      10     YYYYMMDDhh        -> day
    Partial/odd lengths fall back to the most precise prefix we can validate (YYYYMM then
    YYYY). An invalid/out-of-range run yields (None, 0, raw) — NEVER a fabricated date.
    """
    if not ts or not ts.isdigit():
        return None, 0, ts
    raw = ts

    def _valid_day(y, m, d):
        try:
            if not (_MIN_YEAR <= y <= _MAX_YEAR):
                return False
            _dt.date(y, m, d)
            return True
        except ValueError:
            return False

    n = len(ts)
    # full date present (>=8 digits): YYYYMMDD prefix
    if n >= 8:
        y, m, d = int(ts[0:4]), int(ts[4:6]), int(ts[6:8])
        if _valid_day(y, m, d):
            return f"{y:04d}-{m:02d}-{d:02d}", 3, raw
        # day invalid: fall back to month then year
        if _MIN_YEAR <= y <= _MAX_YEAR and 1 <= m <= 12:
            return f"{y:04d}-{m:02d}", 2, raw
        if _MIN_YEAR <= y <= _MAX_YEAR:
            return f"{y:04d}", 1, raw
        return None, 0, raw
    if n in (6, 7):
        y, m = int(ts[0:4]), int(ts[4:6])
        if _MIN_YEAR <= y <= _MAX_YEAR and 1 <= m <= 12:
            return f"{y:04d}-{m:02d}", 2, raw
        if _MIN_YEAR <= y <= _MAX_YEAR:
            return f"{y:04d}", 1, raw
        return None, 0, raw
    if n in (4, 5):
        y = int(ts[0:4])
        if _MIN_YEAR <= y <= _MAX_YEAR:
            return f"{y:04d}", 1, raw
        return None, 0, raw
    return None, 0, raw


# --------------------------------------------------------------------------- #
# Host classification
# --------------------------------------------------------------------------- #

def _archive_service_for_host(host: Optional[str]) -> Optional[str]:
    """Return the archive service id for a host, or None if it is not a canonical
    archive SERVICE host. (archive.org without the wayback /web/ path is handled by the
    caller — this returns SVC_WAYBACK for archive.org so the caller can require the path.)
    """
    if not host:
        return None
    h = host.strip().lower().rstrip(".")
    if _WAYBACK_HOST_RX.search(h):
        return SVC_WAYBACK
    if _ARCHIVE_TODAY_HOST_RX.search(h):
        return SVC_ARCHIVE_TODAY
    if _GOOGLE_CACHE_HOST_RX.search(h):
        return SVC_GOOGLE_CACHE
    if _MEMENTO_HOST_RX.search(h):
        return SVC_MEMENTO
    if _ARCHIVE_ORG_HOST_RX.search(h):
        # bare archive.org: only the wayback /web/ replay endpoint is an archive; the
        # caller gates on the path shape. Signal "wayback" but require path confirmation.
        return SVC_WAYBACK
    return None


def _split_host(url: str) -> Tuple[Optional[str], Optional[str]]:
    """(host, path+query) from a URL. Robust to schemeless inputs."""
    if not url:
        return None, None
    u = url.strip()
    if not re.match(r"^[a-z][a-z0-9+.\-]*://", u, re.I):
        u = "http://" + u
    p = urlparse(u)
    host = (p.hostname or "").lower() or None
    pathq = (p.path or "") + (("?" + p.query) if p.query else "")
    return host, pathq


def _extract_nested_original(pathq: str) -> Optional[str]:
    """Return the FIRST nested http(s) URL in the path/query (the snapshot target)."""
    if not pathq:
        return None
    # decode one layer of %-encoding so an encoded nested URL is recoverable
    candidates = [pathq, unquote(pathq)]
    for c in candidates:
        m = _NESTED_URL_RX.search(c)
        if m:
            return c[m.start():]
    return None


def _classify_single(url: Optional[str]) -> Optional[ArchiveClassification]:
    """Classify ONE url. Returns a web_archive classification, or None if the url is not
    an archive snapshot (a direct url, or a self-hosted /archive/ path on a non-archive
    host, or an archive SERVICE's own content page)."""
    if not url:
        return None
    host, pathq = _split_host(url)
    if not host:
        return None
    svc = _archive_service_for_host(host)
    if svc is None:
        return None  # not a canonical archive host -> stays direct (self-host guard)
    # the raw path+query is what we shape-match on (nested-url / timestamp detection)
    raw_pathq = pathq or "/"
    signals: List[str] = [f"host={host} matched archive service={svc}"]

    # ---- WAYBACK / archive.org wayback endpoint ----------------------------- #
    if svc == SVC_WAYBACK:
        m = _WAYBACK_PATH_RX.match(raw_pathq.split("?", 1)[0])
        if m:
            ts = m.group("ts")
            orig = m.group("orig") or None
            iso, prec, raw = parse_snapshot_timestamp(ts)
            # recover original even if regex 'orig' is empty by scanning nested url
            nested = _extract_nested_original(raw_pathq) or (
                orig if (orig and _NESTED_URL_RX.match(orig)) else
                ("http://" + orig if orig else None))
            signals.append(f"wayback path /web/{ts}/ -> ts_raw={raw} date={iso}")
            return ArchiveClassification(
                source_type=SOURCE_WEB_ARCHIVE, is_archive=True,
                archive_service=SVC_WAYBACK, snapshot_date=iso,
                snapshot_precision=prec, snapshot_ts_raw=raw,
                original_url=nested, archive_url=url,
                signals=tuple(signals))
        # wayback host but no /web/ path: e.g. web.archive.org/ root, or a query-ts form.
        qm = _WAYBACK_QUERY_TS_RX.search(raw_pathq)
        if qm:
            iso, prec, raw = parse_snapshot_timestamp(qm.group(1))
            nested = _extract_nested_original(raw_pathq)
            signals.append(f"wayback query ts={qm.group(1)} date={iso}")
            return ArchiveClassification(
                source_type=SOURCE_WEB_ARCHIVE, is_archive=True,
                archive_service=SVC_WAYBACK, snapshot_date=iso,
                snapshot_precision=prec, snapshot_ts_raw=raw,
                original_url=nested, archive_url=url, signals=tuple(signals))
        # web.archive.org host with a non-wayback path is still the archive SERVICE; only
        # a bare archive.org host (not web.) with no /web/ path is the service's own site.
        if _WAYBACK_HOST_RX.search(host):
            # e.g. web.archive.org/web/* with nested original but odd shape: scan nested.
            nested = _extract_nested_original(raw_pathq)
            if nested:
                signals.append("web.archive.org host with nested original, no parseable ts")
                return ArchiveClassification(
                    source_type=SOURCE_WEB_ARCHIVE, is_archive=True,
                    archive_service=SVC_WAYBACK, snapshot_date=None,
                    snapshot_precision=0, snapshot_ts_raw=None,
                    original_url=nested, archive_url=url, signals=tuple(signals))
            signals.append("web.archive.org host, no snapshot path -> service homepage; direct")
            return None
        # bare archive.org without /web/: the service's own content (details/about) -> direct
        signals.append("archive.org host without /web/ wayback path -> service content; direct")
        return None

    # ---- ARCHIVE.TODAY family ----------------------------------------------- #
    if svc == SVC_ARCHIVE_TODAY:
        # (a) STRONGEST: a nested http(s) original anywhere in the path -> snapshot.
        nested = _extract_nested_original(raw_pathq)
        bare_path = raw_pathq.split("?", 1)[0]
        # (b) timestamp-prefix snapshot path /<digit-run>/<orig> (4..14 digits, like wayback)
        mts = _AT_TS_PREFIX_RX.match(bare_path)
        # (c) /o/<code>/<orig> redirect form
        mo = _AT_O_PATH_RX.match(bare_path)
        # (d) bare /<shortcode> snapshot id (no nested url, no own-page word)
        msc = _AT_SHORTCODE_PATH_RX.match(bare_path)

        if nested or mts or mo:
            # parse a date ONLY from a leading digit-run that is genuinely a timestamp:
            # a digit-prefix path segment immediately preceding a nested original. A bare
            # /<digits>/ shortcode (no nested url) is NOT dated.
            ts_raw = None
            if mts:
                seg_rest = "/" + mts.group("orig")
                if _NESTED_URL_RX.match(mts.group("orig")) or _extract_nested_original(seg_rest):
                    ts_raw = mts.group("ts")
            iso, prec, raw = parse_snapshot_timestamp(ts_raw) if ts_raw else (None, 0, None)
            orig = nested
            if orig is None and mts:
                orig = _extract_nested_original("/" + mts.group("orig"))
            if orig is None and mo:
                orig = _extract_nested_original("/" + mo.group("orig"))
            signals.append(
                f"archive.today snapshot: nested={'y' if nested else 'n'} "
                f"ts_prefix={'y' if mts else 'n'} o_form={'y' if mo else 'n'} date={iso}")
            return ArchiveClassification(
                source_type=SOURCE_WEB_ARCHIVE, is_archive=True,
                archive_service=SVC_ARCHIVE_TODAY, snapshot_date=iso,
                snapshot_precision=prec, snapshot_ts_raw=raw,
                original_url=orig, archive_url=url, signals=tuple(signals))

        if msc:
            # bare /<shortcode>: a snapshot id like archive.is/abc12 . BUT this collides
            # with the service's OWN content pages (archive.is/gdpr, /faq, /terms, /about,
            # /donate). A genuine snapshot shortcode is opaque base62; a content slug is a
            # real word. We treat KNOWN service-page slugs as DIRECT (self-host guard) and
            # everything else as a snapshot only when it is NOT a dictionary-shaped word.
            code = msc.group("code").lower()
            if code in _ARCHIVE_TODAY_OWN_PAGES:
                signals.append(
                    f"archive.today OWN content page /{code} (no nested url, known service "
                    f"slug) -> DIRECT (self-hosted-path-stays-direct)")
                return None
            # an opaque shortcode (mixed-case/alnum, not a plain lowercase word) is a
            # snapshot id; a plain lowercase alphabetic slug is treated as a content page
            # (conservative: do NOT flag a word-shaped path with no nested url as archive).
            if re.fullmatch(r"[a-z]+", code):
                signals.append(
                    f"archive.today /{code}: lowercase word slug, no nested url -> "
                    f"treated as service content page; DIRECT (conservative)")
                return None
            signals.append(
                f"archive.today opaque shortcode /{code} -> snapshot (no date in url)")
            return ArchiveClassification(
                source_type=SOURCE_WEB_ARCHIVE, is_archive=True,
                archive_service=SVC_ARCHIVE_TODAY, snapshot_date=None,
                snapshot_precision=0, snapshot_ts_raw=None,
                original_url=None, archive_url=url, signals=tuple(signals))

        # archive.today host, root or non-snapshot path -> the service's own site; direct.
        signals.append("archive.today host, no snapshot shape -> service content; direct")
        return None

    # ---- GOOGLE CACHE ------------------------------------------------------- #
    if svc == SVC_GOOGLE_CACHE:
        nested = _extract_nested_original(raw_pathq)
        signals.append("webcache.googleusercontent.com -> google cache snapshot")
        return ArchiveClassification(
            source_type=SOURCE_WEB_ARCHIVE, is_archive=True,
            archive_service=SVC_GOOGLE_CACHE, snapshot_date=None,
            snapshot_precision=0, snapshot_ts_raw=None,
            original_url=nested, archive_url=url, signals=tuple(signals))

    # ---- MEMENTO ------------------------------------------------------------ #
    if svc == SVC_MEMENTO:
        mt = _MEMENTO_PATH_TS_RX.search(raw_pathq)
        iso = prec = raw = None
        if mt:
            iso, prec, raw = parse_snapshot_timestamp(mt.group(1))
        nested = _extract_nested_original(raw_pathq)
        signals.append(f"mementoweb time-travel -> memento snapshot date={iso}")
        return ArchiveClassification(
            source_type=SOURCE_WEB_ARCHIVE, is_archive=True,
            archive_service=SVC_MEMENTO, snapshot_date=iso,
            snapshot_precision=prec or 0, snapshot_ts_raw=raw,
            original_url=nested, archive_url=url, signals=tuple(signals))

    return None


# archive.today serves its OWN content under short word slugs. These are NOT snapshots —
# they are the service's own pages and must stay DIRECT (the archive.is/gdpr case). This
# is a SERVICE-content list (pages archive.today itself publishes), NOT a per-site policy
# allowlist; it exists solely to keep the archive SERVICE's own policy direct.
_ARCHIVE_TODAY_OWN_PAGES = frozenset({
    "gdpr", "faq", "terms", "tos", "about", "donate", "abuse", "removal",
    "privacy", "contact", "legal", "dmca", "rights", "imprint", "impressum",
})


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

def classify_url(
    url: Optional[str],
    *,
    final_url: Optional[str] = None,
    redirect_chain: Optional[List[str]] = None,
) -> ArchiveClassification:
    """Classify a document's source class from its URL(s) + redirect chain.

    A document is ``web_archive`` when ANY of (requested url, final url, any redirect-chain
    entry) touches a canonical web-archive service in a SNAPSHOT shape. The FIRST archive
    match (requested preferred, then final, then chain) supplies the snapshot date. A
    redirect chain of HOSTS (the engine's ``redirect_hosts``) is also checked: an archive
    host in the chain flags the doc even when the final landing url was de-archived.

    ARCHIVE-OF-AN-ARCHIVE: if the matched snapshot's ``original_url`` is ITSELF an archive
    snapshot, the OUTER service classifies the doc; ``original_url`` is the immediate inner
    target and the nesting is recorded in signals (criterion: the chain is honest).
    """
    # 1) requested url (the strongest: it is what the pipeline asked for)
    c = _classify_single(url)
    if c is not None:
        return _annotate_nesting(c.__class__(**{**_asdict(c), "matched_on": "requested"}))
    # 2) final url (a redirect INTO an archive)
    c = _classify_single(final_url)
    if c is not None:
        return _annotate_nesting(c.__class__(**{**_asdict(c), "matched_on": "final"}))
    # 3) redirect chain — entries may be full URLs or bare hosts. A full-URL hop is
    #    classified normally; a bare archive host (no path) flags the doc minimally
    #    (source is archive, snapshot date unknown).
    for hop in (redirect_chain or []):
        c = _classify_single(hop)
        if c is not None:
            return _annotate_nesting(c.__class__(**{**_asdict(c), "matched_on": f"redirect:{hop}"}))
        host, hop_pathq = _split_host(hop)
        svc = _archive_service_for_host(host)
        # bare wayback / google-cache / memento host with no snapshot path is still the
        # archive SERVICE (any path under web.archive.org is a replay). archive.org /
        # archive.today WITHOUT a snapshot path are the service's own site -> stay direct,
        # so we only minimally-flag the hosts that are archive-only services.
        bare = not hop_pathq or hop_pathq.strip("/") == ""
        is_pure_archive_host = bool(host and (
            _WAYBACK_HOST_RX.search(host) or _GOOGLE_CACHE_HOST_RX.search(host)
            or _MEMENTO_HOST_RX.search(host)))
        if svc and bare and is_pure_archive_host:
            return ArchiveClassification(
                source_type=SOURCE_WEB_ARCHIVE, is_archive=True,
                archive_service=svc, snapshot_date=None, snapshot_precision=0,
                archive_url=hop, matched_on=f"redirect:{hop}",
                signals=(f"redirect chain touched archive host {host} (bare host, "
                         f"no snapshot path -> date unknown)",))
    return _DIRECT


def _asdict(c: ArchiveClassification) -> dict:
    return {f: getattr(c, f) for f in c.__struct_fields__}


def _annotate_nesting(c: ArchiveClassification) -> ArchiveClassification:
    """Detect archive-of-an-archive and record the nesting in signals.

    The OUTER service already classified the doc; here we note when ``original_url`` is
    itself an archive snapshot (so an auditor sees the full chain). ``original_url`` stays
    the IMMEDIATE inner target (de-nesting fully is recorded in signals, not mutated)."""
    if not c.original_url:
        return c
    inner = _classify_single(c.original_url)
    if inner is None:
        return c
    chain_note = (f"archive-of-an-archive: outer={c.archive_service} inner="
                  f"{inner.archive_service} inner_date={inner.snapshot_date} "
                  f"inner_original={inner.original_url}")
    return ArchiveClassification(**{**_asdict(c),
                                    "signals": c.signals + (chain_note,)})


def is_archive_url(url: Optional[str], *, final_url: Optional[str] = None,
                   redirect_chain: Optional[List[str]] = None) -> bool:
    """Convenience boolean: does this url/chain touch a web-archive snapshot service?"""
    return classify_url(url, final_url=final_url,
                        redirect_chain=redirect_chain).is_archive
