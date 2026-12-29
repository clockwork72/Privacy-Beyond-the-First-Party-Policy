"""
scraper_v2.staticextract — STATIC HTML third-party extraction (P1-2 / F17).

WHY THIS EXISTS
---------------
v1 had an HTML static-fallback third-party path that NEVER FIRED in production
(dead code): when the browser engine failed and a plain HTTP fetch retrieved the
page, v1 still labeled the (empty) TP list ``browser_network`` instead of parsing
the HTML it DID have. This module is the live replacement: given the raw HTML of a
page whose browser network capture is UNAVAILABLE, it extracts third-party host
references from the static markup, dedupes to eTLD+1, and returns a
``schema.TPObservation`` labeled ``static_html`` (F16) — NEVER browser_network.

WHAT IT PARSES (criterion 2 / F17)
----------------------------------
Third-party host references in static HTML markup:
  * ``<script src=...>``      — external scripts (analytics/ad/tag-manager loaders)
  * ``<img src=...>`` / srcset — tracking pixels and remote images
  * ``<iframe src=...>``       — embedded third-party frames (ads, social, video)
  * ``<link href=...>``        — stylesheets / preconnect / dns-prefetch / prefetch
  * ``<form action=...>``      — cross-origin form posts (data-exfil surface)
  * ``<source src=...>`` / ``<video>`` / ``<audio>`` / ``<embed>`` / ``<object>``
  * ``<a href=...>``           — OPTIONAL (off by default): outbound links are weak
                                 TP evidence (navigation targets, not loaded resources).

Every absolute URL's host is reduced to eTLD+1 (shared convention with capture.py /
companions.py) and kept only when it differs from the site's own eTLD+1. Relative
URLs and same-site hosts are dropped. The result is the set of DISTINCT third-party
eTLD+1 hosts the page REFERENCES.

THE HONEST RESIDUAL (the mandate's sensitivity-gap requirement)
---------------------------------------------------------------
Static extraction sees host REFERENCES IN MARKUP, not FIRED network requests. This is
a real sensitivity gap, stated on every static observation:

  * a ``<script src>`` that is present but whose host is never contacted at runtime
    (e.g. the tag fires only after consent, or is removed by JS) is COUNTED here even
    though no request fired — a possible FALSE POSITIVE vs the browser ground truth;
  * a request fired ONLY by JavaScript at runtime (a beacon assembled in code, an
    XHR/fetch to a host that appears nowhere in the served markup) is INVISIBLE to
    static parsing — a FALSE NEGATIVE vs the browser ground truth.

So static_html is a LOWER-FIDELITY signal than browser_network. It is the honest best
effort when no browser observed the page; it is NEVER presented as equivalent to a
real network capture, and the source label makes the distinction machine-checkable.

NO site keys, NO grep: the extractor keys on HTML element/attribute SHAPE and the
generic eTLD+1 first/third-party boundary — there is no domain list anywhere.
"""
from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

try:
    from scraper_v2 import schema
    from scraper_v2.capture import etld1, host_of
except ImportError:  # pragma: no cover
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from scraper_v2 import schema  # type: ignore
    from scraper_v2.capture import etld1, host_of  # type: ignore


SENSITIVITY_NOTE = (
    "static_html sees host REFERENCES in served markup, not FIRED network requests: "
    "a referenced host that is never contacted at runtime is a possible false positive, "
    "and a request fired only by JavaScript at runtime (not present in markup) is "
    "invisible (false negative). Lower fidelity than browser_network; never equivalent."
)

# URL-bearing attributes per element, by resource type. Each entry is
# (tag, attribute, resource_type). resource_type mirrors the browser's
# resource_type taxonomy so the static observation's per-type counts line up with a
# browser observation (image -> image_requests_seen).
_URL_ATTRS: Tuple[Tuple[str, str, str], ...] = (
    ("script", "src", "script"),
    ("img", "src", "image"),
    ("img", "data-src", "image"),       # common lazy-load attribute
    ("iframe", "src", "sub_frame"),
    ("link", "href", "stylesheet"),     # stylesheet | preconnect | dns-prefetch | prefetch
    ("form", "action", "form"),
    ("source", "src", "media"),
    ("source", "srcset", "image"),
    ("video", "src", "media"),
    ("audio", "src", "media"),
    ("embed", "src", "media"),
    ("object", "data", "media"),
    ("track", "src", "media"),
)
# the OPTIONAL outbound-link attribute (off by default): weak TP evidence.
_LINK_ATTRS: Tuple[Tuple[str, str, str], ...] = (
    ("a", "href", "link"),
    ("area", "href", "link"),
)

# preconnect / dns-prefetch <link rel> values: these are EXPLICIT third-party host
# declarations the page makes — strong static evidence (the browser was TOLD to warm a
# connection to that host). We always include them regardless of the link's resource role.
_PRECONNECT_RELS = frozenset({"preconnect", "dns-prefetch", "prefetch", "preload",
                              "modulepreload"})

# protocol-relative + absolute URL detection. A reference is third-party-evaluable only
# when it carries a host (absolute http(s) or //host/...). Relative paths, data:, blob:,
# javascript:, mailto:, tel:, about: are first-party or non-network and dropped.
_NON_NETWORK_SCHEMES = ("data:", "blob:", "javascript:", "mailto:", "tel:", "about:",
                        "#", "void(", "{{")


class _RefParser(HTMLParser):
    """Collect (resource_type, raw_url, rel) from URL-bearing attributes."""

    def __init__(self, include_links: bool) -> None:
        super().__init__(convert_charrefs=True)
        self.refs: List[Tuple[str, str, Optional[str]]] = []  # (rtype, url, rel)
        attrs = list(_URL_ATTRS) + (list(_LINK_ATTRS) if include_links else [])
        # index by tag -> list of (attr, rtype) for O(1) handling
        self._by_tag: dict = {}
        for tag, attr, rtype in attrs:
            self._by_tag.setdefault(tag, []).append((attr, rtype))

    def handle_starttag(self, tag: str, attrs) -> None:
        specs = self._by_tag.get(tag)
        if not specs:
            return
        ad = {k.lower(): (v or "") for k, v in attrs}
        rel = (ad.get("rel") or "").lower().strip() or None
        for attr, rtype in specs:
            val = ad.get(attr)
            if not val:
                continue
            # srcset carries a comma-separated candidate list ("url 1x, url2 2x").
            if attr == "srcset":
                for cand in val.split(","):
                    u = cand.strip().split(" ")[0].strip()
                    if u:
                        self.refs.append((rtype, u, rel))
            else:
                self.refs.append((rtype, val.strip(), rel))


def _evaluable(url: str) -> bool:
    u = (url or "").strip()
    if not u:
        return False
    low = u.lower()
    if any(low.startswith(s) for s in _NON_NETWORK_SCHEMES):
        return False
    # protocol-relative //host/... OR absolute http(s):// OR a bare host carried by
    # urljoin later. A leading "/" path is same-origin (first party) -> not evaluable.
    return True


def extract_static_tp_hosts(
    html: str,
    *,
    base_url: str,
    site_etld1: Optional[str] = None,
    include_links: bool = False,
) -> Tuple[List[str], dict]:
    """Parse static HTML -> distinct THIRD-PARTY eTLD+1 hosts referenced in markup.

    Returns (tp_hosts, detail) where ``tp_hosts`` is the sorted distinct eTLD+1 set
    (eTLD+1 != the site's eTLD+1) and ``detail`` carries per-resource-type counts +
    the image-reference count (parity with a browser observation's image_requests_seen).

    ``base_url`` resolves relative + protocol-relative references; ``site_etld1`` is the
    first/third-party boundary (derived from base_url when not given).
    """
    site_e1 = (site_etld1 or etld1(host_of(base_url) or base_url) or "").lower()
    parser = _RefParser(include_links=include_links)
    try:
        parser.feed(html or "")
    except Exception:
        # tolerate malformed markup: parse what we can, never raise.
        pass
    tp_hosts: Set[str] = set()
    rtype_counts: dict = {}
    image_refs = 0
    total_refs = 0
    preconnect_hosts: Set[str] = set()
    for rtype, raw, rel in parser.refs:
        if not _evaluable(raw):
            continue
        # resolve protocol-relative + relative against the base.
        try:
            resolved = urljoin(base_url, raw)
            host = (urlparse(resolved).hostname or "").lower()
        except Exception:
            continue
        if not host:
            continue
        e1 = etld1(host)
        if not e1 or e1 == site_e1:
            continue  # same-site or unresolvable -> first party, drop
        total_refs += 1
        rtype_counts[rtype] = rtype_counts.get(rtype, 0) + 1
        if rtype == "image":
            image_refs += 1
        tp_hosts.add(e1)
        if rel and rel in _PRECONNECT_RELS:
            preconnect_hosts.add(e1)
    detail = {
        "rtype_counts": rtype_counts,
        "image_refs": image_refs,
        "total_tp_refs": total_refs,
        "preconnect_hosts": sorted(preconnect_hosts),
        "distinct_tp_hosts": len(tp_hosts),
        "include_links": include_links,
    }
    return sorted(tp_hosts), detail


def build_static_observation(
    html: str,
    *,
    base_url: str,
    site_etld1: Optional[str] = None,
    page_role: str = "home",
    include_links: bool = False,
) -> schema.TPObservation:
    """Build a ``schema.TPObservation`` (source=static_html) from page HTML (F17).

    The observation is labeled ``static_html`` and carries the honest sensitivity note.
    It has NO cookie counts (static markup cannot observe Set-Cookie semantics) — cookie
    fields are 0, which is honest (the static path makes no cookie claim). ``page_url`` /
    ``page_role`` carry provenance so an interior static observation is distinguishable.
    """
    hosts, detail = extract_static_tp_hosts(
        html, base_url=base_url, site_etld1=site_etld1, include_links=include_links)
    return schema.TPObservation(
        phase="static",
        tp_request_hosts=hosts,
        tp_request_host_count=len(hosts),
        tp_cookie_count=0,                # static cannot observe cookies (honest 0)
        first_party_cookie_count=0,
        tp_cookie_hosts=[],
        image_requests_seen=detail["image_refs"],
        request_count=detail["total_tp_refs"],
        window_s=0.0,
        source=schema.TP_SOURCE_STATIC,
        page_url=base_url,
        page_role=page_role,
        static_sensitivity_note=SENSITIVITY_NOTE,
    )
