"""
scraper_v2.recipient — recipient_class tagging for observed TP hosts (P1-2 / F48).

WHY THIS EXISTS
---------------
v1 counted CDN / CMP / pure-infrastructure hosts as data recipients (~12% of
observations), inflating the "data recipients" of nearly every site. A page that
loads ``cdn.jsdelivr.net`` for a JS library, ``static.cloudflareinsights.com`` for
asset delivery, or ``cdn.cookielaw.org`` for a OneTrust consent banner is NOT
sharing user data with a recipient the way ``doubleclick.net`` or
``google-analytics.com`` is. v1's "data recipient" denominator was wrong.

WHAT THIS DOES (criterion 4)
----------------------------
Every observed TP host (the union across all phases + interior pages + static) gets
exactly ONE ``recipient_class`` from GENERIC signals — METADATA only, nothing is
dropped from the observation:

  * ``infrastructure`` — a pure CDN / static-asset / object-store host with NO
    tracking category (reuses vendormap.looks_infrastructure — the SAME P0-1 generic
    infra-host-shape + category detector, not a duplicated list).
  * ``cmp``            — a consent-management-platform host (the P0-2 CMP markers,
    detected by a GENERIC host-shape regex over the known CMP product families'
    SERVICE host words, never a domain allowlist).
  * ``data_recipient`` — a host with a tracking category (advertising / analytics /
    social / tag-manager / audience-measurement / session-replay / data-broker) OR a
    host that SET A THIRD-PARTY COOKIE (cookie-setting is itself a recipient act).
  * ``dual``           — both infrastructure-shape AND a recipient signal fire (an ad
    CDN like 2mdn: CDN-shaped but advertising-categorised; a CMP that also profiles).
  * ``unknown``        — no decisive generic signal either way (an opaque TP host with
    no category, no cookie, no infra/CMP shape). HONEST absence, not a guess.

THE GENERALIZATION RULE (binding)
---------------------------------
All signals are GENERIC:
  * infra = vendormap.looks_infrastructure (host SHAPE + category, reused verbatim).
  * recipient = the tracker CATEGORY taxonomy (vendormap._TRACKING_CATEGORIES) +
    request-type signals + the cookie-setting act.
  * cmp = a host-SHAPE regex over CMP SERVICE words (onetrust/cookiebot/didomi/
    usercentrics/quantcast/trustarc/cookieyes/cookielaw/...), matched as a delimited
    host LABEL — exactly the consent vendors P0-2 detects by their JS, here by their
    asset host shape. This is a structural marker set (the CMP product vocabulary), not
    a per-site allowlist; any host serving one of these CMP products is recognised.

A grep for any manifest/site domain finds ZERO site-keyed branches: the only literals
are (a) the shared public-suffix set (via vendormap.etld1) and (b) the CMP product-word
vocabulary (a structural marker class, shared with the P0-2 CMP detector's intent).
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Sequence

try:
    from scraper_v2 import schema, vendormap
except ImportError:  # pragma: no cover
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from scraper_v2 import schema, vendormap  # type: ignore


# CMP SERVICE host words: the consent-management-platform product families P0-2 detects
# by their in-page JS, recognised HERE by the host LABEL their assets/SDK are served on.
# These are CMP PRODUCT names (a structural marker class), matched as delimited host
# labels — NOT a per-site allowlist. A host whose registrable/sub label IS one of these
# CMP products is a consent-management host (it serves the banner, it is not a data
# recipient in the ad/analytics sense, though a few CMPs also profile -> dual).
_CMP_WORDS = (
    r"onetrust|cookielaw|cookiepro|"          # OneTrust family (cdn.cookielaw.org)
    r"cookiebot|cookiebot|consensu|"          # Cookiebot + IAB TCF consensu.org
    r"didomi|"                                # Didomi
    r"usercentrics|"                          # Usercentrics
    r"quantcast|quantcount|"                  # Quantcast Choice
    r"trustarc|truste|"                       # TrustArc
    r"cookieyes|"                             # CookieYes
    r"osano|"                                 # Osano
    r"axeptio|"                               # Axeptio
    r"tarteaucitron|"                         # tarteaucitron
    r"complianz|"                             # Complianz
    r"borlabs|"                               # Borlabs
    r"sourcepoint|sp-prod|"                   # Sourcepoint
    r"iubenda|"                               # iubenda
    r"termly|"                                # Termly
    r"civic[a-z]*cookie|cookiecontrol|"       # CIVIC CookieControl
    r"klaro|"                                 # Klaro
    r"cmp\.[a-z]|consentmanager|"             # consentmanager.net
    r"privacy-mgmt"                           # Sourcepoint privacy-mgmt.com
)
# match the CMP word as a delimited host LABEL (start/dot/hyphen on both sides) so it is a
# real host component, never a substring inside an unrelated brand. cdn.cookielaw.org and
# consent.cookiebot.com match; a brand merely CONTAINING the letters does not.
_CMP_HOST_RX = re.compile(
    r"(?:^|[.\-_])(?:" + _CMP_WORDS + r")(?:[.\-_]|$)", re.I)


def _is_cmp_host(tp_host: str) -> bool:
    host = vendormap._host(tp_host) or tp_host
    return bool(_CMP_HOST_RX.search(host))


def classify_recipient(
    tp_host: str,
    *,
    categories: Optional[Sequence[str]] = None,
    seen_request: bool = True,
    seen_cookie: bool = False,
    service_context: Optional[dict] = None,
) -> schema.RecipientTag:
    """Classify ONE observed TP host into a recipient_class (F48). GENERIC signals only.

    The order of resolution (each signal is generic and reused):
      1. compute the infra signal (vendormap.looks_infrastructure) and the recipient
         signal (a tracking category OR a third-party-cookie-setting act).
      2. CMP host-shape is computed independently.
      3. resolve to the controlled class:
         - infra AND recipient  -> dual   (e.g. an ad CDN, or a profiling CMP)
         - recipient only        -> data_recipient
         - cmp (and not recipient) -> cmp
         - infra only            -> infrastructure
         - none                  -> unknown (honest absence)
    """
    cats = [c for c in (categories or []) if c]
    is_infra, infra_reason = vendormap.looks_infrastructure(
        tp_host, cats, service_context)
    is_cmp = _is_cmp_host(tp_host)

    # recipient signal: a TRACKING category, OR the host set a third-party cookie
    # (a cookie-setting third party is participating in a data practice — recipient act).
    cat_lower = {c.strip().lower() for c in cats}
    tracking_cats = sorted(cat_lower & vendormap._TRACKING_CATEGORIES)
    has_tracking = bool(tracking_cats)
    recipient_signal = has_tracking or seen_cookie

    reasons: List[str] = []
    if has_tracking:
        reasons.append(f"tracking_categories({tracking_cats})")
    if seen_cookie:
        reasons.append("set_third_party_cookie")
    if is_infra:
        reasons.append(infra_reason)
    if is_cmp:
        reasons.append("cmp_host_shape")

    # ---- resolve to the controlled class ---------------------------------- #
    if is_cmp and recipient_signal:
        # a CMP host that ALSO carries a tracking category / sets a cookie is dual-nature.
        rclass = schema.RECIPIENT_DUAL
        reasons.append("dual: cmp + recipient signal")
    elif is_cmp:
        rclass = schema.RECIPIENT_CMP
    elif is_infra and recipient_signal:
        rclass = schema.RECIPIENT_DUAL
        reasons.append("dual: infrastructure shape + recipient signal")
    elif recipient_signal:
        rclass = schema.RECIPIENT_DATA
    elif is_infra:
        rclass = schema.RECIPIENT_INFRA
    else:
        rclass = schema.RECIPIENT_UNKNOWN
        reasons.append("no_decisive_signal (opaque TP host)")

    return schema.RecipientTag(
        tp_host=tp_host,
        recipient_class=rclass,
        reason="; ".join(reasons) if reasons else None,
        via_categories=tracking_cats,
        is_cmp=is_cmp,
        is_infrastructure=is_infra,
        seen_request=seen_request,
        seen_cookie=seen_cookie,
    )


def tag_all(
    union_hosts: Sequence[str],
    *,
    request_hosts: Optional[Sequence[str]] = None,
    cookie_hosts: Optional[Sequence[str]] = None,
    categories_by_host: Optional[Dict[str, Sequence[str]]] = None,
    service_context_by_host: Optional[Dict[str, dict]] = None,
) -> List[schema.RecipientTag]:
    """Tag EVERY host in ``union_hosts`` (the union across all phases/pages). METADATA.

    ``request_hosts`` / ``cookie_hosts`` mark how each host was seen (cookie-setting is a
    stronger recipient signal). ``categories_by_host`` supplies observed tracker
    categories per host (from the site_spec TP metadata, when available); absent
    categories => the infra/CMP/cookie signals still drive the class. Nothing is dropped.
    """
    req = {h for h in (request_hosts or [])}
    ck = {h for h in (cookie_hosts or [])}
    cats_by = categories_by_host or {}
    ctx_by = service_context_by_host or {}
    tags: List[schema.RecipientTag] = []
    for h in sorted(set(union_hosts)):
        tags.append(classify_recipient(
            h,
            categories=cats_by.get(h),
            seen_request=(h in req) if req else True,
            seen_cookie=(h in ck),
            service_context=ctx_by.get(h),
        ))
    return tags


def count_data_recipients(tags: Sequence[schema.RecipientTag]) -> int:
    """How many union hosts are genuine data recipients (data_recipient or dual)."""
    return sum(1 for t in tags
               if t.recipient_class in (schema.RECIPIENT_DATA, schema.RECIPIENT_DUAL))
