"""
scraper_v2.psl - the SINGLE, pinned, fail-loud eTLD+1 reducer (P2-2 / F65).

WHY THIS EXISTS
---------------
v1 computed eTLD+1 with a naive *last-two-labels* split whenever ``tldextract`` was
unavailable, and did so SILENTLY (utils/etld.py:27-37, no warning). That mis-groups every
multi-label public suffix: ``bbc.co.uk`` collapses to ``co.uk``, ``bigw.com.au`` to
``com.au``, ``user.github.io`` to ``github.io`` (a *shared* host treated as one org),
``bucket.s3.amazonaws.com`` to ``amazonaws.com``. eTLD+1 is the load-bearing
first/third-party boundary AND the entity/pair grouping key, so a wrong value silently
corrupts classification, entity merging, and Pi8 pairing.

v2 (this module) fixes F65 structurally:

  * a REAL Public Suffix List is COMMITTED in ``data/public_suffix_list.dat`` (the pin -
    version + commit + sha256 are recorded; see ``psl_provenance()``);
  * a correct PSL algorithm (ICANN + PRIVATE rules, wildcards ``*.`` and exceptions ``!``,
    IDNA/punycode) reduces every host to its registrable domain;
  * the PSL MUST load. If the committed list is missing/empty, ``etld1`` RAISES
    (``PSLUnavailableError``) - it NEVER degrades to a naive split. Fail-loud is honesty.

This is the MECHANISM: there are NO per-suffix special cases in the code. Every rule lives
in the committed ``.dat`` file. ALL eTLD+1 computation across the package routes through
``etld1`` / ``registrable_domain`` here (capture, vendormap, companions, jurisdiction,
discovery all delegate to this module).

ALGORITHM (https://publicsuffix.org/list/ - the canonical algorithm)
--------------------------------------------------------------------
  1. Lowercase the host; split into labels on ``.``.
  2. A *matching rule* is one whose labels are a suffix of the host's labels, where a ``*``
     in a rule matches any single label.
  3. If one or more rules match, the PREVAILING rule is the one with the most labels; an
     EXCEPTION rule (leading ``!``) always wins over a non-exception rule.
  4. If the prevailing rule is an exception, drop its leftmost label -> the public suffix.
     Otherwise the public suffix is the rule's labels.
  5. If NO rule matches, the prevailing rule is the implicit ``*`` (public suffix = the
     host's rightmost label) - per the spec's default rule.
  6. The registrable domain (eTLD+1) = the public suffix PLUS one more label to its left.
     If the host has no label beyond the public suffix, the eTLD+1 is the host itself (it
     IS a public suffix, e.g. ``co.uk``) - we return it unchanged rather than raising.

DETERMINISM
-----------
The committed ``.dat`` is the pin: the same file -> the same boundaries run-to-run. The
loader caches the parsed rules at import; ``psl_provenance()`` exposes
version/commit/sha256/rule-count for the run manifest (ties P1-6).
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Dict, FrozenSet, List, Optional, Tuple
from urllib.parse import urlparse

# --------------------------------------------------------------------------- #
# The pin: committed PSL file
# --------------------------------------------------------------------------- #
_PSL_PATH = Path(__file__).resolve().parent / "data" / "public_suffix_list.dat"


class PSLUnavailableError(RuntimeError):
    """Raised when the pinned Public Suffix List cannot be loaded.

    This is the FAIL-LOUD guarantee (P2-2 criterion 1/5): eTLD+1 NEVER silently degrades to
    a naive last-two-labels split. A missing/empty/corrupt PSL is a hard error, surfaced at
    the first eTLD+1 computation.
    """


# --------------------------------------------------------------------------- #
# Loader / parser (cached)
# --------------------------------------------------------------------------- #
# Parsed rule tables. ``_RULES`` maps a tuple of suffix labels (the rule, '*' kept literal)
# to True; ``_EXCEPTIONS`` holds exception rules (leading '!', stored without it). Both are
# populated once by _ensure_loaded(). ``_ICANN`` / ``_PRIVATE`` track section membership so
# callers can request ICANN-only boundaries if needed (default uses ALL rules).
_LOADED: bool = False
_RULES: Dict[Tuple[str, ...], str] = {}          # labels -> section ("icann"|"private")
_EXCEPTIONS: Dict[Tuple[str, ...], str] = {}      # labels (no '!') -> section
_PROVENANCE: Dict[str, object] = {}


def _read_psl_text() -> str:
    if not _PSL_PATH.exists():
        raise PSLUnavailableError(
            f"pinned Public Suffix List not found at {_PSL_PATH}; refusing to compute "
            f"eTLD+1 (v2 never degrades to a naive last-two-labels split - F65)"
        )
    try:
        text = _PSL_PATH.read_text(encoding="utf-8")
    except Exception as exc:  # pragma: no cover - unreadable file
        raise PSLUnavailableError(
            f"pinned Public Suffix List at {_PSL_PATH} is unreadable: "
            f"{type(exc).__name__}: {exc}"
        ) from exc
    if not text.strip():
        raise PSLUnavailableError(
            f"pinned Public Suffix List at {_PSL_PATH} is empty; refusing to compute eTLD+1"
        )
    return text


def _parse(text: str) -> Tuple[Dict[Tuple[str, ...], str], Dict[Tuple[str, ...], str], Dict[str, object]]:
    rules: Dict[Tuple[str, ...], str] = {}
    exceptions: Dict[Tuple[str, ...], str] = {}
    section = "icann"  # the file opens with ICANN domains
    version: Optional[str] = None
    commit: Optional[str] = None
    n_rules = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("//"):
            # provenance + section markers live in comments
            m = re.search(r"VERSION:\s*(\S+)", line)
            if m:
                version = m.group(1)
            m = re.search(r"COMMIT:\s*(\S+)", line)
            if m:
                commit = m.group(1)
            if "BEGIN PRIVATE DOMAINS" in line:
                section = "private"
            elif "BEGIN ICANN DOMAINS" in line:
                section = "icann"
            continue
        # a rule line: may begin with '!' (exception) and contain '*' wildcards.
        # IDNA-encode unicode rule labels so matching works on punycode hosts too.
        rule = line.split()[0]  # rules have no inline comments after the token
        if rule.startswith("!"):
            labels = _idna_labels(rule[1:])
            exceptions[labels] = section
        else:
            labels = _idna_labels(rule)
            rules[labels] = section
        n_rules += 1
    canon = "\n".join(  # stable hash of the on-disk bytes (the pin)
        sorted([".".join(k) for k in rules] + ["!" + ".".join(k) for k in exceptions])
    ).encode("utf-8")
    provenance: Dict[str, object] = {
        "kind": "committed_psl_dat",
        "path": str(_PSL_PATH),
        "version": version,
        "commit": commit,
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "rules_sha256": hashlib.sha256(canon).hexdigest(),
        "n_rules": len(rules),
        "n_exceptions": len(exceptions),
        "n_total": len(rules) + len(exceptions),
        "source": "https://publicsuffix.org/list/public_suffix_list.dat",
    }
    return rules, exceptions, provenance


def _idna_labels(name: str) -> Tuple[str, ...]:
    """Split a (possibly unicode) suffix/host into lowercase ASCII (punycode) labels."""
    out: List[str] = []
    for lab in name.strip().strip(".").split("."):
        if lab == "*" or lab == "":
            out.append(lab)
            continue
        low = lab.lower()
        try:
            out.append(low.encode("idna").decode("ascii"))
        except Exception:
            # already-ascii / un-encodable label: keep the lowercased original
            out.append(low)
    return tuple(out)


def _ensure_loaded() -> None:
    global _LOADED, _RULES, _EXCEPTIONS, _PROVENANCE
    if _LOADED:
        return
    text = _read_psl_text()
    rules, exceptions, prov = _parse(text)
    if not rules:
        raise PSLUnavailableError(
            f"pinned Public Suffix List at {_PSL_PATH} parsed to ZERO rules; "
            f"refusing to compute eTLD+1"
        )
    _RULES, _EXCEPTIONS, _PROVENANCE = rules, exceptions, prov
    _LOADED = True


def reload_psl() -> None:
    """Force a re-parse (used by tests that swap the file to verify fail-loud)."""
    global _LOADED
    _LOADED = False
    _ensure_loaded()


def psl_provenance() -> Dict[str, object]:
    """Version / commit / sha256 / rule-count of the pinned PSL (for the run manifest)."""
    _ensure_loaded()
    return dict(_PROVENANCE)


def is_loaded() -> bool:
    return _LOADED


# --------------------------------------------------------------------------- #
# Host normalization
# --------------------------------------------------------------------------- #
def host_of(url_or_host: str) -> str:
    """Extract a bare hostname from a URL or a bare host string (lowercased, no port)."""
    s = (url_or_host or "").strip().lower()
    if not s:
        return ""
    if "//" in s or s.startswith("http:") or s.startswith("https:"):
        try:
            h = urlparse(s).hostname or ""
            return h.lower()
        except Exception:
            return ""
    # bare host possibly with a path/port glued on
    s = s.split("/")[0]
    if s.startswith("[") and "]" in s:  # IPv6 literal
        return s
    if ":" in s and not s.replace(":", "").isdigit():
        # host:port (but not an all-numeric IPv6-ish token)
        s = s.split(":")[0]
    return s.strip(".")


_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _norm_host(host: str) -> str:
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return ""
    if "//" in host or host.startswith("http"):
        host = host_of(host)
    else:
        host = host.split("/")[0]
        if ":" in host and not host.replace(":", "").isdigit() and not host.startswith("["):
            host = host.split(":")[0]
    return host.strip(".")


def _to_labels(host: str) -> Tuple[str, ...]:
    out: List[str] = []
    for lab in host.split("."):
        if not lab:
            continue
        try:
            out.append(lab.encode("idna").decode("ascii"))
        except Exception:
            out.append(lab)
    return tuple(out)


# --------------------------------------------------------------------------- #
# Core PSL algorithm
# --------------------------------------------------------------------------- #
def public_suffix(host: str) -> str:
    """Return the public suffix (eTLD) of ``host`` per the pinned PSL.

    FAIL-LOUD: raises ``PSLUnavailableError`` if the PSL cannot load.
    """
    _ensure_loaded()
    host = _norm_host(host)
    if not host or _IPV4_RE.match(host) or ":" in host:
        return ""  # IPs have no public suffix
    labels = _to_labels(host)
    if not labels:
        return ""

    n = len(labels)
    best: Optional[Tuple[str, ...]] = None       # prevailing NON-exception rule labels
    best_len = -1
    exc: Optional[Tuple[str, ...]] = None         # prevailing exception rule labels (no '!')

    # try every suffix of the host's labels against the rule tables
    for i in range(n):
        cand = labels[i:]                          # exact-suffix candidate
        if cand in _EXCEPTIONS:
            if exc is None or len(cand) > len(exc):
                exc = cand
        if cand in _RULES:
            if len(cand) > best_len:
                best, best_len = cand, len(cand)
        # wildcard: a rule '*.<rest>' matches when '<rest>' equals cand[1:]
        if len(cand) >= 1:
            wild = ("*",) + cand[1:]
            if wild in _RULES and len(wild) > best_len:
                best, best_len = cand, len(wild)   # public suffix length == matched labels

    if exc is not None:
        # exception always wins: public suffix = exception rule MINUS its leftmost label
        ps_labels = exc[1:]
        return ".".join(ps_labels)
    if best is not None:
        return ".".join(best)
    # default rule '*': the public suffix is the rightmost label
    return labels[-1]


def registrable_domain(host: str) -> str:
    """Return the registrable domain (eTLD+1) of ``host`` per the pinned PSL.

    The eTLD+1 is the public suffix plus the one label immediately to its left. If the host
    IS a public suffix (no label to the left), the host is returned unchanged. IPs / empty
    hosts return the normalized host (no suffix to reduce).

    FAIL-LOUD: raises ``PSLUnavailableError`` if the PSL cannot load.
    """
    _ensure_loaded()
    host = _norm_host(host)
    if not host:
        return ""
    if _IPV4_RE.match(host) or (":" in host and not host.replace(":", "").isdigit()):
        return host  # an IP literal has no eTLD+1; return as-is
    labels = _to_labels(host)
    if not labels:
        return host
    ps = public_suffix(host)
    if not ps:
        return host
    ps_labels = tuple(ps.split("."))
    ps_n = len(ps_labels)
    if len(labels) <= ps_n:
        # host IS exactly (or shorter than) the public suffix -> it is its own registrable
        return ".".join(labels)
    reg = labels[-(ps_n + 1):]
    return ".".join(reg)


def etld1(host: str) -> str:
    """Canonical eTLD+1 reducer - THE single function every call site routes through.

    Delegates to ``registrable_domain``. FAIL-LOUD on a missing PSL.
    """
    return registrable_domain(host)


__all__ = [
    "PSLUnavailableError",
    "etld1",
    "registrable_domain",
    "public_suffix",
    "host_of",
    "psl_provenance",
    "reload_psl",
    "is_loaded",
]
