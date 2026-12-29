"""
scraper_v2.companions - companion-document discovery (P0-5, closes F11/F42).

WHY this exists
---------------
v1 captured EXACTLY ONE first_party_policy per site and stopped at the first
match (crawler.py:910-912); the companion documents a privacy-relevant audit needs
were NEVER fetched (F11/F42):

  * the COOKIE policy (often a separate footer link; v1 even DE-RANKED it - the
    pytorch.org policy literally links to lfprojects.org/policies/cookie-policy/
    which v1 never fetched);
  * the CCPA / "Do Not Sell My Personal Information" / "Your Privacy Choices"
    notice (a separate footer link on nearly every large US retailer/media site);
  * the CHILDREN's / COPPA privacy notice;
  * REGIONAL / state addenda (California / EU-UK / per-state supplements);
  * a privacy-relevant ACCEPTABLE-USE policy.

Because those documents were never captured, every downstream record baked in a
false "the policy is silent on X" conclusion (F11 impact, F42 impact). This module
DISCOVERS those companion links so the pipeline can fetch them through the SHARED
fetch_document unit (P0-6) and attach them as additional DocumentRecords.

WHAT this module does (and does NOT do)
---------------------------------------
``discover_companions(policy_doc, home_doc, dom)`` returns a list of RANKED
``schema.Candidate`` objects - one per anchor it found that plausibly points at a
companion document, each tagged with:

  * ``role``            - the companion class it is a candidate for (companion_cookie
                          / companion_ccpa / companion_children / companion_regional /
                          policy_secondary / companion_aup);
  * ``score``           - anchor-text match strength + href hints + DOM locality;
  * ``rejection_reason`` - None if it survives ranking; else WHY it was dropped
                          (off-class, duplicate, below threshold, bad scheme, mailto,
                          anchor-only, same as policy_doc, capped by budget).
  * ``url``             - absolutised against the page it was found on.
  * ``note``            - the matched anchor text + source (footer/policy/hub) trail.

This module is PURE: it parses HTML (lxml) and emits candidates. It NEVER fetches.
The pipeline (pipeline.discover_and_fetch_companions) does the fetching through
fetch_document, classifies with docvalidate, and ATTACHES only when the verdict
matches the expected companion class (the acceptance mapping, documented there).

Sources of links (criterion 1)
------------------------------
  1. the POLICY page's own DOM (a privacy policy commonly links its companions in
     a "see also" / footer block - this is the highest-precision source);
  2. the HOME page footer (the canonical place for legal/privacy footer links);
  3. PRIVACY-CENTER / hub pages (a navigation_hub verdict from docvalidate triggers
     ONE level of link-following; those hub DOMs are passed in via ``hub_doms``).

Multilingual link-text patterns (criterion 1): en/fr/de/es/it/pt/nl minimum, plus a
few high-frequency others (state names, country paths). Every pattern is an
anchor-text OR href regex; scoring favours anchor-text match strength, then href
path hints, then DOM locality (footer / policy-page links beat deep body links).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse, urldefrag

try:
    from scraper_v2 import schema
except ImportError:  # pragma: no cover
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from scraper_v2 import schema  # type: ignore


# --------------------------------------------------------------------------- #
# Companion roles (criterion 2 vocabulary). These are the DocumentRecord.role
# string values the pipeline attaches; schema.DocumentRecord.role is a free string
# (no schema bump needed - the slot already exists).
# --------------------------------------------------------------------------- #
ROLE_COOKIE = "companion_cookie"
ROLE_CCPA = "companion_ccpa"
ROLE_CHILDREN = "companion_children"
ROLE_REGIONAL = "companion_regional"
ROLE_AUP = "companion_aup"
ROLE_SECONDARY = "policy_secondary"     # a SECOND full privacy policy (e.g. a regional FULL policy)

COMPANION_ROLES = (
    ROLE_COOKIE, ROLE_CCPA, ROLE_CHILDREN, ROLE_REGIONAL, ROLE_AUP, ROLE_SECONDARY,
)


# --------------------------------------------------------------------------- #
# eTLD+1 (re-uses the explicit small PSL from capture.py to stay first/third-party
# aware; companion docs frequently live on a SIBLING host - privacy.example.com,
# or a corporate parent like lfprojects.org for pytorch.org - so we must NOT reject
# cross-host links blindly, but we DO score same-eTLD+1 links higher).
# --------------------------------------------------------------------------- #
from scraper_v2 import psl as _psl  # noqa: E402


def etld1(host: str) -> str:
    return _psl.etld1(host)


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


# --------------------------------------------------------------------------- #
# Link-text + href patterns per companion class. Each entry is (anchor_rx, href_rx,
# base_weight). A pattern fires on anchor text OR href; anchor-text matches score
# higher (a human-readable "Do Not Sell" link is a stronger intent signal than a
# bare /ccpa path). Languages: en/fr/de/es/it/pt/nl minimum (+ a few others).
# --------------------------------------------------------------------------- #

def _rx(*alts: str) -> re.Pattern:
    return re.compile("|".join(alts), re.I)


# ---- COOKIE policy -------------------------------------------------------- #
COOKIE_ANCHOR = _rx(
    r"\bcookie(s)?\s*(policy|notice|statement|preferences?|settings|declaration)?\b",
    r"\bmanage cookies\b", r"\bcookie choices\b",
    # fr / de / es / it / pt / nl
    r"politique (relative aux |des )?cookies", r"gestion des cookies", r"cookies?",
    r"cookie-?richtlinie", r"cookie-?einstellungen", r"cookie-?hinweis",
    r"política de cookies", r"configuración de cookies",
    r"informativa (sui )?cookie", r"gestione cookie",
    r"política de cookies", r"preferências de cookies",
    r"cookiebeleid", r"cookie-?verklaring", r"cookie-?instellingen",
)
COOKIE_HREF = _rx(
    r"/cookie[-_]?(policy|notice|statement|preferences?|settings|richtlinie|beleid)?\b",
    r"/cookies?\b", r"[?&](cookie|cookies)\b",
    r"/datenschutz/cookies", r"/politique-cookies", r"/politica-de-cookies",
)

# ---- CCPA / Do-Not-Sell / Your Privacy Choices ---------------------------- #
CCPA_ANCHOR = _rx(
    r"\bdo not sell\b", r"\bdo not sell or share\b", r"\bdo not share\b",
    r"\byour privacy choices\b", r"\bprivacy choices\b", r"\bca privacy\b",
    r"\bcalifornia privacy\b", r"\bccpa\b", r"\bcpra\b",
    r"\bprivacy rights\b", r"\byour (privacy )?rights\b",
    r"\bopt[- ]?out (of (the )?sale|preferences)\b",
    r"\bnotice (at|of) collection\b", r"\bstate privacy\b",
    r"\blimit (the )?use of (my|your) (sensitive )?(personal )?(info|information|data)\b",
    # multilingual analogues are rarer (CCPA is US-specific) but include a couple
    r"vos choix de confidentialité", r"ne pas vendre",
)
CCPA_HREF = _rx(
    r"/(do[-_]?not[-_]?sell|dont[-_]?sell|do-not-sell-or-share)\b",
    r"/(ccpa|cpra)\b", r"/(privacy[-_]?choices|your[-_]?privacy[-_]?choices)\b",
    r"/(privacy[-_]?rights|ca[-_]?privacy|california[-_]?privacy)\b",
    r"/(state[-_]?privacy|notice[-_]?at[-_]?collection)\b",
    r"[?#](california|ccpa|state-privacy|do-not-sell)",
)

# ---- CHILDREN / COPPA ----------------------------------------------------- #
# D1 FIX (children-role pollution): the privacy CONTEXT is now REQUIRED. A bare
# "Kids Clothing" retail nav anchor or a /kids retail path must NOT match - only a
# children/kids/minors token that CO-OCCURS with a privacy-doc word (privacy / policy
# / notice / protection / data / consent / coppa) qualifies. COPPA standalone is a
# child-privacy law so it qualifies alone; "parental consent" qualifies alone.
CHILDREN_ANCHOR = _rx(
    r"\bcoppa\b",
    r"\bparental consent\b",
    # kid token + REQUIRED privacy-context word within a short window (either order)
    r"\b(child(ren)?('s)?|kids?|minors?|young (people|users))\b"
    r"[^.|\n]{0,30}\b(privacy|policy|notice|protection|data|consent)\b",
    r"\b(privacy|policy|notice|protection|data|consent)\b"
    r"[^.|\n]{0,30}\b(child(ren)?('s)?|kids?|minors?)\b",
    # multilingual: the kid token is fused with the privacy/data context already
    r"confidentialité des enfants", r"datenschutz für kinder", r"kinderdatenschutz",
    r"privacidad (de los )?niños", r"privacidad (de )?menores",
    r"privacy dei minori", r"privacidade (das )?crianças", r"privacy van kinderen",
)
CHILDREN_HREF = _rx(
    r"/coppa\b",
    # kid token + privacy-doc word adjacent in the path (either order)
    r"/(child(ren)?s?|kids?|minors?|young)[-_](privacy|policy|notice|protection|coppa|data|consent)\b",
    r"/(privacy|policy|notice|protection|data|consent)[-_](child(ren)?s?|kids?|minors?|young)\b",
    r"/privacy[-_]?(children|kids|minors)\b",
    r"/(childrens?|kids?)[-_]online[-_]privacy\b",
    r"/datenschutz[-_]?kinder", r"/confidentialite[-_]?enfants",
)

# ---- REGIONAL / state / country addenda ----------------------------------- #
# Region-specific privacy supplements: EU/UK GDPR addendum, per-state US notices,
# country-path privacy pages (/de/datenschutz, /fr/confidentialite, etc.).
REGIONAL_ANCHOR = _rx(
    r"\bgdpr\b", r"\beu privacy\b", r"\beuropean (privacy|economic area)\b",
    r"\buk privacy\b", r"\bdata protection (addendum|notice|supplement)\b",
    r"\bregional privacy\b", r"\bsupplemental(?: privacy)? (notice|terms)\b",
    r"\b(virginia|colorado|connecticut|utah|texas|nevada|oregon|montana) privacy\b",
    r"\b(state|jurisdiction)[- ]specific (privacy|notice|disclosure)s?\b",
    r"\bcountry[- ]specific\b",
    # multilingual regional privacy pages
    r"datenschutz(erklärung|hinweise)?", r"datenschutz",
    r"confidentialité", r"protection des données", r"rgpd",
    r"protección de datos", r"privacidad", r"privacidade",
    r"informativa privacy", r"gegevensbescherming", r"privacybeleid",
)
REGIONAL_HREF = _rx(
    r"/gdpr\b", r"/rgpd\b", r"/dsgvo\b",
    r"/(eu|uk|eea|europe)[-_]?privacy\b", r"/privacy[-_]?(eu|uk|eea)\b",
    r"/(de|fr|es|it|pt|nl)/(datenschutz|confidentialite|privacidad|privacy|privacidade)\b",
    r"/datenschutz\b", r"/confidentialite\b", r"/privacidad\b", r"/privacidade\b",
    r"/(virginia|colorado|connecticut|state)[-_]?privacy\b",
    r"/(supplemental|regional|jurisdiction)[-_]?(privacy|notice)\b",
)

# ---- privacy-relevant ACCEPTABLE-USE policy ------------------------------- #
AUP_ANCHOR = _rx(
    r"\bacceptable use( policy)?\b", r"\baup\b", r"\buse policy\b",
    r"\bcommunity (guidelines|standards)\b",
    r"politique d'utilisation acceptable", r"nutzungsrichtlinie",
    r"política de uso aceptable", r"politica di utilizzo accettabile",
)
AUP_HREF = _rx(
    r"/(acceptable[-_]?use|aup|use[-_]?policy)\b",
    r"/community[-_]?(guidelines|standards)\b",
)

# ---- a SECOND privacy policy (regional FULL policy, or a hub's linked full doc) #
# Used mainly for hub-following: a privacy-center hub links to the full privacy
# policy / notice. Anchor text "privacy policy/notice/statement" + privacy href.
PRIVACY_ANCHOR = _rx(
    r"\bprivacy (policy|notice|statement|center|centre|hub|charter)\b",
    r"\bfull privacy (policy|notice)\b", r"\bread (the |our )?(full )?privacy\b",
    r"politique de confidentialité", r"datenschutz(erklärung|richtlinie)",
    r"política de privacidad", r"informativa (sulla )?privacy",
    r"política de privacidade", r"privacyverklaring|privacybeleid",
)
PRIVACY_HREF = _rx(
    r"/privacy[-_]?(policy|notice|statement|center|centre|hub)?\b",
    r"/privacy\b", r"/legal/privacy\b", r"/confidentialite\b", r"/datenschutz\b",
)


# Class registry: (role, anchor_rx, href_rx, base_weight). Order = priority for
# tie-breaking when an anchor could match multiple classes (CCPA/cookie/children are
# more specific than the generic regional/privacy buckets, so they come first).
_CLASS_PATTERNS: List[Tuple[str, re.Pattern, re.Pattern, float]] = [
    (ROLE_CCPA, CCPA_ANCHOR, CCPA_HREF, 3.0),
    (ROLE_COOKIE, COOKIE_ANCHOR, COOKIE_HREF, 3.0),
    (ROLE_CHILDREN, CHILDREN_ANCHOR, CHILDREN_HREF, 3.0),
    (ROLE_AUP, AUP_ANCHOR, AUP_HREF, 2.4),
    (ROLE_REGIONAL, REGIONAL_ANCHOR, REGIONAL_HREF, 2.2),
    (ROLE_SECONDARY, PRIVACY_ANCHOR, PRIVACY_HREF, 2.0),
]

# Generic "privacy-ish" anchor used ONLY to qualify a regional/secondary href when
# its own anchor text is non-descriptive (e.g. a flag/region link). Keeps the
# regional bucket from over-firing on every footer link.
_PRIVACY_HINT = _rx(r"privacy|confidential|datenschutz|privacidad|privacidade|"
                    r"privacy|gdpr|rgpd|dsgvo|données|datos|cookie")

# Links we never want as candidates (schemes / fragments / obvious non-docs).
_BAD_SCHEME = _rx(r"^(mailto:|tel:|javascript:|sms:|data:|#|whatsapp:|fax:)")
# Media / asset extensions that are never a legal document page.
_ASSET_EXT = re.compile(
    r"\.(png|jpe?g|gif|svg|webp|ico|css|js|mp4|mp3|zip|woff2?|ttf|eot)(\?|$)", re.I)


# --------------------------------------------------------------------------- #
# D2 FIX (cross-domain pollution). A privacy/cookie/children page that lives on a
# KNOWN mega-vendor / consent-platform / regulator host is THAT party's own page -
# it can never be ANOTHER site's companion. paypal.com -> policies.google.com,
# roblox.com -> support.mozilla.org / ftc.gov, nintendo.com -> bbbprograms.org are
# all this failure mode. We hard-reject any candidate whose host is on this list
# (when it is NOT the crawled site's own eTLD+1). The list is small + explicit:
# the big consumer-platform privacy hosts, the dominant consent-banner vendors,
# and the US/EU privacy regulators / complaint bodies that retail pages link to.
# --------------------------------------------------------------------------- #
_MEGA_VENDOR_HOSTS = frozenset({
    # consumer-platform privacy/policy hosts (THEIR policy, never yours). Google's
    # own privacy lives on policies.google.com AND www.google.com/intl/.../policies
    # (which 30x-redirects to policies.google.com) - both are blocked.
    "google.com", "www.google.com",
    "policies.google.com", "privacy.google.com", "myaccount.google.com",
    "privacy.microsoft.com", "account.microsoft.com",
    "privacy.apple.com",
    "facebook.com", "www.facebook.com", "m.facebook.com",
    "privacycenter.instagram.com", "help.instagram.com",
    "twitter.com", "x.com", "help.x.com",
    # consent-banner / privacy-SaaS vendors (their marketing/docs, not your policy)
    "onetrust.com", "www.onetrust.com", "cookiepedia.co.uk", "trustarc.com",
    "www.trustarc.com", "cookiebot.com", "www.cookiebot.com", "iubenda.com",
    "www.iubenda.com", "termly.io", "osano.com", "usercentrics.com",
    "didomi.io", "quantcast.com",
    # browser-vendor cookie explainers + regulators / complaint bodies
    "support.mozilla.org", "support.google.com", "support.apple.com",
    "ftc.gov", "www.ftc.gov", "ico.org.uk", "edpb.europa.eu",
    "bbb.org", "www.bbb.org", "bbbprograms.org", "www.bbbprograms.org",
    "oag.ca.gov",
})


def is_mega_vendor_host(url: str) -> Optional[str]:
    """Return the matched mega-vendor host (a string) if ``url``'s host is one we
    must never attach as a companion FOR another site; else None."""
    host = _host(url)
    if not host:
        return None
    if host in _MEGA_VENDOR_HOSTS:
        return host
    # also catch a subdomain of a bare-eTLD+1 entry (e.g. policy.facebook.com)
    for v in _MEGA_VENDOR_HOSTS:
        if "." in v and host.endswith("." + v):
            return v
    return None


# Third-party brand names: when one appears in a CROSS-DOMAIN policy_secondary
# anchor, the link is THAT brand's policy, not the crawled site's own canonical
# policy. A generic own-policy anchor ("Privacy Policy", "Privacy Notice") omits
# these - that is the pytorch.org -> lfprojects.org "Privacy Policy" footer link we
# legitimately keep. (D2 counter-case.)
_THIRD_PARTY_BRAND = _rx(
    r"\b(google|facebook|meta|microsoft|apple|amazon|instagram|youtube|twitter|"
    r"linkedin|tiktok|snapchat|onetrust|trustarc|cookiebot|stripe|paypal|visa|"
    r"mastercard|adobe|salesforce|oracle|cloudflare|akamai|mozilla|firefox|chrome|"
    r"samsung|sony|nintendo|disney|netflix|spotify|shopify|wordpress|"
    r"hubspot|mailchimp|zendesk|intercom)\b")

# Generic "own privacy/cookie policy" anchor text - descriptive of the document
# class with no third-party brand. A cross-domain policy_secondary is only kept when
# its anchor is generic like this (AND footer/policy/hub locality), per the D2 rule.
_GENERIC_POLICY_ANCHOR = _rx(
    r"\b(privacy|cookie|cookies|data protection|datenschutz|confidentialité)\b"
    r".{0,20}\b(policy|notice|statement|charter|richtlinie|politique)\b",
    r"\bprivacy\b", r"\bcookie(s)?\b", r"\bdatenschutz\b",
    r"\bpolitique de confidentialité\b", r"\bpolítica de privacidad\b")


@dataclass
class Anchor:
    """A raw anchor harvested from a page DOM."""
    text: str
    href: str
    source: str            # "policy" | "footer" | "home_body" | "hub"
    in_footer: bool = False


def _candidate_source(a: "Anchor") -> str:
    """Map an Anchor's DOM provenance to the schema.Candidate.source vocabulary (P1-8).

    Footer locality wins (the canonical legal-link place); else the page the anchor came
    from. Returns one of schema.CAND_SRC_* so the persisted trail carries a STRUCTURED
    source (footer/hub/policy_page/home_body) - not just the free-text note. Set BY the
    producing code, so the source label is unfalsifiable (the F16 discipline)."""
    if a.in_footer:
        return schema.CAND_SRC_FOOTER
    if a.source == "hub":
        return schema.CAND_SRC_HUB
    if a.source == "policy":
        return schema.CAND_SRC_POLICY_PAGE
    if a.source == "home_body":
        return schema.CAND_SRC_HOME_BODY
    return schema.CAND_SRC_FOOTER if a.in_footer else schema.CAND_SRC_HOME_BODY


# --------------------------------------------------------------------------- #
# HTML -> anchors (lxml). Footer locality is detected structurally: anchors inside
# a <footer>, or inside an element whose id/class mentions footer/legal/bottom.
# --------------------------------------------------------------------------- #

def extract_anchors(html: str, base_url: str, source: str) -> List[Anchor]:
    """Parse raw HTML -> [Anchor] with absolutised hrefs and footer locality.

    Pure + defensive: returns [] on unparsable input. The ``source`` tags where the
    DOM came from (policy page / home page / hub) so the ranker can weight locality.
    """
    if not html or "<" not in html:
        return []
    try:
        import lxml.html as LH  # noqa: PLC0415
    except Exception:  # pragma: no cover - lxml is a hard dep in the venv
        return []
    try:
        doc = LH.fromstring(html)
    except Exception:
        return []

    # Mark footer-region anchors: descendants of <footer> or footer/legal/bottom
    # containers. We pre-compute the set of footer anchor elements.
    footer_anchors = set()
    try:
        footer_nodes = doc.xpath(
            "//footer//a | "
            "//*[contains(translate(@id,'FOOTER','footer'),'footer')]//a | "
            "//*[contains(translate(@class,'FOOTER','footer'),'footer')]//a | "
            "//*[contains(translate(@class,'LEGAL','legal'),'legal')]//a | "
            "//*[contains(translate(@id,'LEGAL','legal'),'legal')]//a | "
            "//*[contains(translate(@class,'BOTTOM','bottom'),'bottom')]//a"
        )
        footer_anchors = {id(n) for n in footer_nodes}
    except Exception:
        footer_anchors = set()

    out: List[Anchor] = []
    for a in doc.xpath("//a[@href]"):
        href = (a.get("href") or "").strip()
        if not href:
            continue
        # anchor text: visible text + aria-label + title (footer links are often
        # icon+sr-only text, so include aria-label/title).
        text = (a.text_content() or "").strip()
        if not text:
            text = (a.get("aria-label") or a.get("title") or "").strip()
        in_footer = id(a) in footer_anchors
        try:
            absolute = urljoin(base_url, href)
        except Exception:
            absolute = href
        out.append(Anchor(text=text[:300], href=absolute, source=source,
                          in_footer=in_footer))
    return out


# --------------------------------------------------------------------------- #
# Scoring + classification.
# --------------------------------------------------------------------------- #

# Tracking / session query params that do not change the DOCUMENT identity. Two URLs
# that differ only in these point at the SAME document (D3: redirect/param dup). We
# strip them when building the de-dup key so utm-tagged footer variants collapse.
_TRACKING_PARAMS = frozenset({
    "utm_source", "utm_medium", "utm_campaign", "utm_content", "utm_term", "utm_id",
    "gclid", "fbclid", "msclkid", "mc_cid", "mc_eid", "igshid", "ref", "referrer",
    "__hstc", "__hssc", "__hsfp", "_hsenc", "_hsmi", "spm", "scid", "icid",
    "cmp", "cid", "ncid", "vero_id", "yclid", "wickedid", "twclid",
})


def _norm_url(url: str, *, drop_tracking: bool = True) -> str:
    """Canonical key for de-duplication: drop fragment, trailing slash, lowercase host,
    and (D3) drop pure tracking/session query params so utm-tagged variants of the
    SAME document collapse to one key."""
    try:
        u, _frag = urldefrag(url)
        p = urlparse(u)
        host = (p.hostname or "").lower()
        path = (p.path or "/").rstrip("/") or "/"
        query = p.query
        if drop_tracking and query:
            from urllib.parse import parse_qsl, urlencode  # noqa: PLC0415
            kept = [(k, v) for k, v in parse_qsl(query, keep_blank_values=True)
                    if k.lower() not in _TRACKING_PARAMS]
            query = urlencode(kept)
        q = ("?" + query) if query else ""
        return f"{p.scheme}://{host}{path}{q}"
    except Exception:
        return url


def classify_anchor(a: Anchor, site_etld1: str) -> Optional[Tuple[str, float, str, Optional[str]]]:
    """Decide which companion class an anchor is a candidate for + its score.

    Returns ``(role, score, note, reject_reason)`` for the BEST-matching class, or
    None if the anchor matches no companion class. ``reject_reason`` is None for an
    accepted candidate; a non-None value (e.g. "mega_vendor(...)" / "cross_secondary")
    means the anchor DID match a class but a D2 cross-domain rule rejects it - the
    candidate is still RECORDED (F59 trail / negative-guard integrity), never attached.
    Scoring (criterion / design guidance):
      * anchor-text match of a class pattern: strongest signal (+base_weight*1.0);
      * href path match of a class pattern: +base_weight*0.6;
      * DOM locality: footer +0.8, policy-page source +0.7, hub source +0.6;
      * same-eTLD+1 as the site: +0.4 (a cross-corp companion still allowed, lower);
      * specificity bonus: CCPA/cookie/children anchors that ALSO match the href get
        a +0.6 corroboration bonus.
    """
    text = a.text or ""
    href = a.href or ""
    path_q = ""
    try:
        pu = urlparse(href)
        path_q = (pu.path or "") + (("?" + pu.query) if pu.query else "") + \
                 (("#" + pu.fragment) if pu.fragment else "")
    except Exception:
        path_q = href

    best: Optional[Tuple[str, float, str, Optional[str]]] = None
    for role, anchor_rx, href_rx, weight in _CLASS_PATTERNS:
        anchor_hit = bool(text) and bool(anchor_rx.search(text))
        href_hit = bool(href_rx.search(path_q))
        if not anchor_hit and not href_hit:
            continue

        # For the REGIONAL / SECONDARY buckets, an href-only match on a bare
        # /privacy or /datenschutz path is too weak on its own to call a DISTINCT
        # companion (it is often the SAME policy in another language). Require a
        # privacy-ish anchor text OR an explicitly regional href to qualify, so we
        # don't flood candidates with every footer privacy link.
        if role in (ROLE_REGIONAL, ROLE_SECONDARY) and not anchor_hit:
            # accept an href-only regional match only if it carries a region/country
            # token (gdpr/rgpd/state/lang-path); a bare /privacy href-only -> skip.
            region_token = re.search(
                r"/(gdpr|rgpd|dsgvo|eu|uk|eea|de|fr|es|it|pt|nl|virginia|colorado|"
                r"connecticut|state|supplemental|regional)\b", path_q, re.I)
            if not region_token:
                continue

        score = 0.0
        bits: List[str] = []
        if anchor_hit:
            score += weight * 1.0
            bits.append(f"anchor~'{text[:40]}'")
        if href_hit:
            score += weight * 0.6
            bits.append("href")
        if anchor_hit and href_hit:
            score += 0.6
            bits.append("corroborated")

        # DOM locality.
        if a.in_footer:
            score += 0.8
            bits.append("footer")
        if a.source == "policy":
            score += 0.7
            bits.append("on_policy_page")
        elif a.source == "hub":
            score += 0.6
            bits.append("on_hub")
        elif a.source == "home_body":
            score += 0.1

        # first-party locality + D2 cross-domain rules.
        reject_reason: Optional[str] = None
        h_e1 = etld1(_host(href))
        cross_domain = bool(h_e1 and site_etld1 and h_e1 != site_etld1)
        if site_etld1 and h_e1 and h_e1 == site_etld1:
            score += 0.4
            bits.append("same_etld1")
        elif cross_domain:
            bits.append(f"cross_host({h_e1})")
            # D2.a - MEGA-VENDOR / regulator / consent-SaaS host on a DIFFERENT
            # eTLD+1: never another site's companion. Reject this match (still
            # RECORDED with the reason, so the F59 trail is complete).
            mv = is_mega_vendor_host(href)
            if mv:
                bits.append(f"mega_vendor_blocked({mv})")
                reject_reason = f"cross_domain_mega_vendor({mv})"
            else:
                # D2.b - a cross-eTLD+1 link is a WEAKER companion signal than a
                # first-party one (the privacy/cookie page of a different org).
                # Penalize so a thinly-supported cross-domain link (unrelated org
                # with a generic footer "Privacy Policy") falls below threshold,
                # while a strongly corroborated, footer-anchored, on-policy-page
                # link (pytorch.org -> lfprojects.org canonical) still clears it.
                score -= 1.5
                bits.append("cross_etld_penalty")
                # D2.c - for policy_secondary, a cross-domain link must carry a
                # GENERIC own-policy anchor with NO third-party brand name, AND sit
                # in a footer / policy-page / hub locality. An in-body cross-domain
                # "Google Privacy Policy" style link is rejected outright.
                if role == ROLE_SECONDARY:
                    brand = bool(text) and bool(_THIRD_PARTY_BRAND.search(text))
                    generic = bool(text) and bool(_GENERIC_POLICY_ANCHOR.search(text))
                    local = a.in_footer or a.source in ("policy", "hub")
                    if brand or not generic or not local:
                        bits.append("cross_secondary_rejected("
                                    f"brand={brand},generic={generic},local={local})")
                        reject_reason = ("cross_domain_secondary("
                                         f"brand={brand},generic={generic},local={local})")

        note = f"{role}: {'+'.join(bits)} src={a.source}"
        # Prefer an ACCEPTED match over a rejected one; among same disposition, take
        # the higher score. (A reject only wins if nothing accepted was found.)
        cand = (role, round(score, 3), note, reject_reason)
        if best is None:
            best = cand
        else:
            best_ok = best[3] is None
            cand_ok = reject_reason is None
            if cand_ok and not best_ok:
                best = cand
            elif cand_ok == best_ok and score > best[1]:
                best = cand

    return best


# --------------------------------------------------------------------------- #
# Public entry point.
# --------------------------------------------------------------------------- #

@dataclass
class DiscoveryConfig:
    """Budgets + thresholds for companion discovery (criterion 2: config, not consts).

    * ``min_score``        - a candidate below this is recorded with rejection_reason
                             but never selected.
    * ``per_role_cap``     - at most this many SELECTED candidates per companion role.
    * ``companion_cap``    - at most this many SELECTED candidates total per site.
    * ``max_candidates``   - hard ceiling on candidates RECORDED (provenance bloat guard).
    * ``hub_follow``       - whether hub-following is enabled.
    * ``hub_depth_cap``    - link-following depth (1 = one hop; criterion 3).
    """
    min_score: float = 3.2
    per_role_cap: int = 2
    companion_cap: int = 6
    max_candidates: int = 120
    hub_follow: bool = True
    hub_depth_cap: int = 1


DEFAULT_DISCOVERY_CONFIG = DiscoveryConfig()


def discover_companions(
    policy_doc: Optional[schema.DocumentRecord],
    home_doc: Optional[schema.DocumentRecord],
    dom: Dict[str, str],
    *,
    site: str = "",
    cfg: DiscoveryConfig = DEFAULT_DISCOVERY_CONFIG,
    hub_doms: Optional[Dict[str, str]] = None,
) -> List[schema.Candidate]:
    """Discover ranked companion-document candidate links (criterion 1).

    Arguments
    ---------
    policy_doc : the first-party privacy-policy DocumentRecord (for its url_final and
                 to avoid re-proposing it as a companion). May be None.
    home_doc   : the home-page DocumentRecord (for its url_final). May be None.
    dom        : {"policy": <raw policy HTML>, "home": <raw home HTML>} - the raw HTML
                 of the pages whose DOMs we mine. Either key may be absent/empty.
    site       : the input site (e.g. "pytorch.org"); used for eTLD+1 locality.
    hub_doms   : optional {hub_url: <raw HTML>} for hub-following (criterion 3). The
                 caller fetches hub pages (one hop) and passes their DOMs here.

    Returns a list of schema.Candidate, ALL of them (selected + rejected), each with
    role / score / selected / rejection_reason / note / url. The pipeline persists
    this entire list in provenance.candidates_tried (F59) and fetches only the
    selected ones.
    """
    hub_doms = hub_doms or {}
    site_e1 = etld1(site) if site else etld1(_host(
        (policy_doc.url_final if policy_doc else None)
        or (home_doc.url_final if home_doc else None) or ""))

    # The base URLs to absolutise relative hrefs against.
    policy_url = (policy_doc.url_final or policy_doc.url_requested) if policy_doc else ""
    home_url = (home_doc.url_final or home_doc.url_requested) if home_doc else ""

    # URLs we must never propose as a companion (the docs we already have).
    already_have = set()
    for d in (policy_doc, home_doc):
        if d and (d.url_final or d.url_requested):
            already_have.add(_norm_url(d.url_final or d.url_requested))

    # ---- 1. harvest anchors from every source ------------------------------ #
    anchors: List[Anchor] = []
    if dom.get("policy") and policy_url:
        anchors += extract_anchors(dom["policy"], policy_url, source="policy")
    if dom.get("home") and home_url:
        anchors += extract_anchors(dom["home"], home_url, source="home_body")
    for hub_url, hub_html in hub_doms.items():
        if hub_html:
            anchors += extract_anchors(hub_html, hub_url, source="hub")

    # ---- 2. classify + score each anchor, recording rejection reasons ------- #
    candidates: List[schema.Candidate] = []
    seen_keys: Dict[str, schema.Candidate] = {}  # norm_url -> best candidate so far
    seen_reject_keys: set = set()  # D2: dedup discovery-rejected URLs (no 50x spam)

    for a in anchors:
        href = a.href
        # scheme / asset / fragment guards.
        if _BAD_SCHEME.search(href):
            continue  # not even recorded - these are not document links at all
        if not href.lower().startswith(("http://", "https://")):
            continue
        if _ASSET_EXT.search(href):
            continue

        cls = classify_anchor(a, site_e1)
        if cls is None:
            continue  # matches no companion class -> not a candidate (not recorded)
        role, score, note, disc_reject = cls

        key = _norm_url(href)

        # D2 discovery-time rejection (mega-vendor / cross-domain secondary): RECORD
        # the candidate with its reason and never let it be selected. It is NOT placed
        # in seen_keys (so it can never be fetched/attached, and never blocks a
        # legitimate accepted candidate for the same URL). Dedup against a separate
        # set so a mega-vendor host repeated 50x in a footer is a SINGLE record.
        src = _candidate_source(a)
        if disc_reject is not None:
            if key not in seen_keys and key not in seen_reject_keys:
                seen_reject_keys.add(key)
                candidates.append(schema.Candidate(
                    url=href, role=role, score=score, selected=False,
                    rejection_reason=disc_reject, note=note, source=src))
            continue

        # never propose a doc we already captured.
        if key in already_have:
            candidates.append(schema.Candidate(
                url=href, role=role, score=score, selected=False,
                rejection_reason="same_as_existing_document", note=note, source=src))
            continue

        # de-dup: keep the highest-scoring candidate per normalised URL. If we see a
        # better score / different role for the same URL, update; else record the
        # weaker one as a rejected duplicate so the trail is complete.
        prior = seen_keys.get(key)
        if prior is not None:
            if score > (prior.score or 0):
                # promote: record the old one as a superseded duplicate, swap in new.
                prior.selected = False
                prior.rejection_reason = "duplicate_lower_score"
                cand = schema.Candidate(url=href, role=role, score=score,
                                        selected=False, note=note, source=src)
                candidates.append(cand)
                seen_keys[key] = cand
            else:
                candidates.append(schema.Candidate(
                    url=href, role=role, score=score, selected=False,
                    rejection_reason="duplicate_lower_score", note=note, source=src))
            continue

        cand = schema.Candidate(url=href, role=role, score=score, selected=False,
                                note=note, source=src)
        candidates.append(cand)
        seen_keys[key] = cand

        if len(candidates) >= cfg.max_candidates:
            break

    # ---- 3. rank + select within budgets ----------------------------------- #
    # Distinct (de-duped) candidates, best score first.
    distinct = list(seen_keys.values())
    distinct.sort(key=lambda c: (c.score or 0.0), reverse=True)

    per_role: Dict[str, int] = {r: 0 for r in COMPANION_ROLES}
    total_selected = 0
    for c in distinct:
        if (c.score or 0) < cfg.min_score:
            c.selected = False
            c.rejection_reason = f"below_min_score({cfg.min_score})"
            continue
        if total_selected >= cfg.companion_cap:
            c.selected = False
            c.rejection_reason = f"companion_cap({cfg.companion_cap})_reached"
            continue
        if per_role[c.role] >= cfg.per_role_cap:
            c.selected = False
            c.rejection_reason = f"per_role_cap({cfg.per_role_cap})_reached"
            continue
        c.selected = True
        c.rejection_reason = None
        per_role[c.role] += 1
        total_selected += 1

    return candidates


def selected(candidates: List[schema.Candidate]) -> List[schema.Candidate]:
    """The subset the pipeline should fetch (selected==True)."""
    return [c for c in candidates if c.selected]


# --------------------------------------------------------------------------- #
# Raw-HTML fetch for DOM mining. The engine chain returns EXTRACTED text (no
# anchors); discovery needs the raw HTML's <a href>. This helper fetches raw HTML
# WITHOUT touching the engine chain (regression-safe): it tries the dynamic
# (JS-rendering) engine first so SPA footers render, then the curl static fast-path.
# Returns ("" , error) on failure. The engine config's timeouts apply (per-doc
# budget = engine config, criterion 2). Injectable fetchers for pytest.
# --------------------------------------------------------------------------- #

@dataclass
class HtmlFetch:
    url: str
    final_url: str = ""
    html: str = ""
    status: Optional[int] = None
    engine: str = ""
    ok: bool = False
    error: Optional[str] = None
    elapsed_s: Optional[float] = None


def _response_html(resp) -> Tuple[Optional[int], str, str]:
    """Pull (status, final_url, raw_html) from a Scrapling Response."""
    status = getattr(resp, "status", None)
    final_url = ""
    for attr in ("url", "final_url"):
        v = getattr(resp, attr, None)
        if v:
            final_url = str(v)
            break
    html = ""
    for attr in ("html_content", "content", "body"):
        v = getattr(resp, attr, None)
        if isinstance(v, bytes):
            html = v.decode("utf-8", "replace")
        elif isinstance(v, str) and v:
            html = v
        if html:
            break
    if not html:
        # last resort: .html or get_all_html
        for attr in ("html", "get_all_html"):
            v = getattr(resp, attr, None)
            if callable(v):
                try:
                    html = v() or ""
                except Exception:
                    html = ""
            elif isinstance(v, str):
                html = v
            if html:
                break
    return status, final_url, html


# D5 FIX (SPA footer miss): many large retailers (target.com) render the legal /
# privacy footer ONLY after the page settles + the user scrolls to the bottom (lazy
# IntersectionObserver footers). A single navigation grab misses those companion
# links. This page_action scrolls to the bottom in steps with settle pauses and waits
# for network idle, so the lazy footer is in the DOM before we read the HTML. It runs
# in-page via Scrapling's page_action hook; defensive (never raises out).
def _footer_scroll_action(page) -> None:  # pragma: no cover - requires a live browser
    try:
        for _ in range(8):
            page.mouse.wheel(0, 2400)
            page.wait_for_timeout(350)
        page.evaluate("() => window.scrollTo(0, document.body.scrollHeight)")
        page.wait_for_timeout(800)
        try:
            page.wait_for_load_state("networkidle", timeout=4000)
        except Exception:
            pass
    except Exception:
        pass


def fetch_html(
    url: str,
    *,
    cfg=None,
    prefer_dynamic: bool = True,
    scroll_footer: bool = True,
    dynamic_fetch_fn=None,
    static_fetch_fn=None,
) -> HtmlFetch:
    """Fetch a page's RAW HTML for DOM mining (NOT through the engine chain).

    Tries the dynamic (JS-rendering) engine first so SPA/lazy footers render - the
    canonical place companion links live - then falls back to the curl static
    fast-path. When ``scroll_footer`` (default), the dynamic path scrolls to the page
    bottom with settle waits + a network-idle wait so lazy SPA footers (target.com,
    D5) materialise before we read the HTML. ``dynamic_fetch_fn(url, timeout_ms)`` /
    ``static_fetch_fn(url, timeout_s)`` are injectable for pytest (no network).
    Returns an HtmlFetch; never raises (errors are folded into ``.error``).
    """
    import time  # noqa: PLC0415
    from scraper_v2 import engines as _engines  # noqa: PLC0415

    cfg = cfg or _engines.DEFAULT_CONFIG
    out = HtmlFetch(url=url)
    t0 = time.monotonic()

    def _try(engine_name: str, fn) -> bool:
        try:
            resp = fn()
            status, final_url, html = _response_html(resp)
            if html and "<" in html:
                out.status = status
                out.final_url = final_url or url
                out.html = html
                out.engine = engine_name
                out.ok = True
                return True
            out.status = status
            out.final_url = final_url or url
            out.error = f"{engine_name}: empty/non-HTML body (status={status})"
        except Exception as e:  # noqa: BLE001
            out.error = f"{engine_name}: {type(e).__name__}: {e}"
        return False

    order: List[Tuple[str, "callable"]] = []
    if prefer_dynamic:
        def _dyn():
            if dynamic_fetch_fn:
                return dynamic_fetch_fn(url, cfg.dynamic_timeout_ms)
            from scraper_v2 import resolver as _r  # noqa: PLC0415
            # D5: scroll-to-footer + network-idle so lazy SPA footers render. These
            # kwargs pass through fetch_dynamic -> Scrapling DynamicFetcher.fetch.
            kw = {}
            if scroll_footer:
                kw = {"network_idle": True, "page_action": _footer_scroll_action}
            try:
                return _r.fetch_dynamic(url, timeout=cfg.dynamic_timeout_ms, **kw)
            except TypeError:
                # a fetcher that doesn't accept these kwargs -> plain dynamic fetch.
                return _r.fetch_dynamic(url, timeout=cfg.dynamic_timeout_ms)
        order.append(("dynamic", _dyn))

    def _stat():
        if static_fetch_fn:
            return static_fetch_fn(url, cfg.curl_timeout_s)
        from scraper_v2 import resolver as _r  # noqa: PLC0415
        return _r.fetch_static(url, timeout=cfg.curl_timeout_s)
    order.append(("curl_cffi", _stat))

    for name, fn in order:
        if _try(name, fn):
            break

    out.elapsed_s = round(time.monotonic() - t0, 3)
    return out
