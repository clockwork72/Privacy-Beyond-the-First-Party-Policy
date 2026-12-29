"""
scraper_v2.discovery - robust first-party PRIMARY-policy discovery (P2-1).

WHY THIS EXISTS (the v1 discovery-failure class: 861 sites)
-----------------------------------------------------------
v1 loaded the homepage FINE (status ok / home_ok=true) for 861 sites yet found NO
privacy policy (status=policy_not_found). The audit traced this to FIVE concrete
dead-ends, each a finding this module closes:

  * F43 - v1 only looked inside the literal ``<footer>`` element. Modern sites put
    their legal links in ``<div role="contentinfo">`` / ``<section>`` / ``<nav>`` /
    a ``class="footer"`` / ``class="legal"`` block. v1 missed every non-``<footer>``
    SHAPE, so a perfectly visible "Privacy Policy" link was invisible to it.
  * F44 - JS-rendered / lazy footers. Many sites (SPAs, IntersectionObserver lazy
    footers) only inject the footer into the DOM AFTER the page settles and the user
    scrolls to the bottom. v1's single passive grab read the pre-render DOM and saw
    no footer at all. This module AWAITS + SCROLLS the JS footer BY DEFAULT (reusing
    the verified P0-2/P0-5 scroll+settle machinery - companions.fetch_html).
  * F45 - premature caps/timeouts. v1 probed a tiny fixed path list with a short
    timeout and stopped at the first miss. The discovery BUDGET here is config,
    generous, and RECORDED in provenance; every candidate lands in the P1-8 trail.
  * F68 - the path list was too narrow (English-only: /privacy, /privacy-policy). It
    missed locale-prefixed paths (/en/privacy, /fr/confidentialite) AND non-Latin /
    non-English policy words (datenschutz, confidentialité, privacidad, политика
    конфиденциальности, 隐私, プライバシー, 개인정보처리방침, ...). The path/anchor
    list here is GENERIC + multilingual + non-Latin.
  * F69 - v1 took the FIRST path that returned 200, not the BEST. A 200 from /privacy
    can be a soft-404 or a cookie page. This module gathers candidates from BOTH the
    footer-SHAPE DOM AND the path probes, scores them (anchor-text strength + path
    hint + DOM locality + first-party + non-root), and takes the BEST-of-N - the
    pipeline then VALIDATES the winner with docvalidate (the honest not-found guard).

WHAT THIS MODULE DOES (and does NOT do)
---------------------------------------
This module is PURE: it parses HTML (lxml) and ENUMERATES URLs. It NEVER fetches and
it NEVER decides "this IS the policy" - that is docvalidate's job, called by the
pipeline on the FETCHED candidate. Discovery proposes; docvalidate disposes. This is
the binding honesty guard (GENERALIZATION MANDATE): a site with genuinely no
discoverable policy stays not-found because no candidate passes docvalidate - never a
forced wrong capture.

  * ``discover_primary_candidates(home_html, home_url, site, cfg)`` - mines the home
    DOM across all footer SHAPES + emits common-path probe candidates, returns a
    RANKED list of ``schema.Candidate`` (role="policy"), each tagged source
    (footer/header/home_body/path-probe), score, and a note. The pipeline fetches the
    selected ones (best-of-N) and validates with docvalidate.
  * ``policy_path_candidates(home_url, site, cfg)`` - the GENERIC multilingual +
    non-Latin common-policy path leaves (F68), absolutised against the home URL.

NO SITE KEYS. Every signal is a generic footer SHAPE, a generic multilingual path/
anchor token, or a generic DOM-locality/first-party heuristic. ``grep == FAIL``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse, urldefrag

try:
    from scraper_v2 import schema
except ImportError:  # pragma: no cover
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from scraper_v2 import schema  # type: ignore


# eTLD+1 (the first/third-party boundary) routes through the SINGLE pinned-PSL reducer
# (P2-2 / F65). There is NO naive fallback: a missing PSL RAISES (fail-loud) rather than
# silently degrading to a last-two-labels split.
from scraper_v2 import psl as _psl


def etld1(host: str) -> str:
    return _psl.etld1(host)


def host_of(url: str) -> str:
    return _psl.host_of(url)


# --------------------------------------------------------------------------- #
# 1. MULTILINGUAL + NON-LATIN policy ANCHOR text (F68). A link whose visible text
#    (or aria-label / title) matches one of these is a privacy-policy candidate.
#    Languages: en/fr/de/es/it/pt/nl + the non-Latin scripts the v1-failure class is
#    full of - ru (Cyrillic), zh (CJK), ja (Kana), ko (Hangul), ar, tr, pl, cs, nl,
#    sv, fi, el, th, vi. These are GENERIC privacy WORDS, not site keys.
# --------------------------------------------------------------------------- #

def _rx(*alts: str) -> re.Pattern:
    return re.compile("|".join(alts), re.I)


# A privacy-policy anchor. Kept broad on the privacy/data-protection WORD (the path
# probe + docvalidate downstream filter the false positives). Cookie-only anchors are
# scored LOWER (they are a weaker primary-policy signal) but still proposed, because a
# site whose only legal link is a cookie/privacy combined notice should not be missed.
POLICY_ANCHOR = _rx(
    # en
    r"\bprivacy\b", r"\bdata protection\b", r"\bprivacy (policy|notice|statement|centre|center|charter)\b",
    r"\byour privacy\b", r"\bprivacy & cookies\b", r"\bprivacy and cookies\b",
    # fr
    r"confidentialit[ée]", r"politique de confidentialit[ée]", r"protection des donn[ée]es",
    r"vie priv[ée]e", r"donn[ée]es personnelles",
    # de
    r"datenschutz", r"datenschutzerkl[äa]rung", r"datenschutzrichtlinie", r"datenschutzhinweis",
    # es
    r"privacidad", r"pol[ií]tica de privacidad", r"protecci[óo]n de datos", r"aviso de privacidad",
    # it
    r"privacy", r"informativa (sulla )?privacy", r"informativa sulla riservatezza",
    r"trattamento dei dati", r"riservatezza",
    # pt
    r"privacidade", r"pol[íi]tica de privacidade", r"prote[çc][ãa]o de dados",
    # nl
    r"privacy(verklaring|beleid)?", r"gegevensbescherming",
    # nordic
    r"integritetspolicy", r"personuppgifter", r"personvern", r"tietosuoja", r"yksityisyy",
    r"persondata(politik)?", r"databeskyttelse",
    # tr / pl / cs / sk / hu / ro / el
    r"gizlilik", r"ki[şs]isel verilerin korunmas[ıi]",
    r"prywatno[śs][ćc]", r"polityka prywatno[śs]ci", r"ochrona danych",
    r"ochrana (osobních|soukrom[íi])", r"z[áa]sady ochrany",
    r"adatv[ée]delem", r"adatkezel[ée]s",
    r"confiden[țt]ialitate", r"protec[țt]ia datelor",
    r"απόρρητο", r"προστασία (δεδομένων|προσωπικών)",
    # ru / uk / bg / sr (Cyrillic) - privacy / personal-data protection
    r"конфиденциальност", r"приватност", r"политика конфиденциальности",
    r"защита (персональных |личных )?данных", r"обработк[аи] (персональных )?данных",
    r"персональных данных",
    # cjk: zh 隐私/私隐/個人資料, ja プライバシー/個人情報, ko 개인정보
    r"隐私", r"私隱", r"私隐", r"個人資料", r"个人信息", r"個人情報保護",
    r"プライバシー", r"個人情報", r"개인정보(처리방침|보호)?",
    # ar / he / fa / th / vi
    r"الخصوصية", r"سياسة الخصوصية", r"حماية البيانات",
    r"פרטיות", r"מדיניות הפרטיות",
    r"حریم خصوصی",
    r"ความเป็นส่วนตัว", r"นโยบายความเป็นส่วนตัว",
    r"quyền riêng tư", r"chính sách (bảo mật|riêng tư)", r"bảo mật",
)

# Cookie-only anchor (a weaker PRIMARY signal - scored lower, still proposed).
COOKIE_ANCHOR = _rx(
    r"\bcookies?\b", r"politique (des |relative aux )?cookies", r"cookie-?richtlinie",
    r"pol[ií]tica de cookies", r"informativa (sui )?cookie", r"cookiebeleid",
    r"cookie-?verklaring", r"使用条款.{0,4}cookie", r"クッキー", r"쿠키",
)


# P2-1R - REUSE the canonical multilingual privacy lexicon (do NOT fork it). docvalidate.
# TITLE_PRIVACY is the P0-4R privacy-TITLE recognizer (politique de confidentialité,
# datenschutz*, プライバシー/個人情報保護方針, 개인정보처리방침, política de privacidad,
# informativa privacy, política de privacidade, privacybeleid, Greek απορρήτου incl. the
# INFLECTED forms, Arabic/Turkish/Nordic/Slavic/Baltic/CJK ...). An anchor's visible text
# is a short title-like string, so the SAME recognizer that validates a privacy-policy
# TITLE downstream is exactly the right recognizer to PROPOSE that link as a role=policy
# primary candidate upstream - and sharing it makes lexicon DRIFT (a word docvalidate knows
# but discovery doesn't, e.g. the Greek genitive Απορρήτου) structurally impossible. The
# import is LAZY + cached (no module-load cycle; docvalidate does not import discovery).
_TITLE_PRIVACY_CACHE: "Optional[re.Pattern]" = None


def _title_privacy() -> "Optional[re.Pattern]":
    """The shared docvalidate.TITLE_PRIVACY matcher (lazy, cached). None if unavailable
    (discovery stays usable with its own POLICY_ANCHOR alone - a fail-soft, never a crash)."""
    global _TITLE_PRIVACY_CACHE
    if _TITLE_PRIVACY_CACHE is None:
        try:
            from scraper_v2 import docvalidate as _dv  # noqa: PLC0415
            _TITLE_PRIVACY_CACHE = _dv.TITLE_PRIVACY
        except Exception:  # pragma: no cover
            _TITLE_PRIVACY_CACHE = False  # sentinel: tried, unavailable
    return _TITLE_PRIVACY_CACHE or None


def is_privacy_anchor_text(text: str) -> bool:
    """True iff ``text`` is a privacy-policy anchor - discovery's own multilingual
    POLICY_ANCHOR OR the SHARED docvalidate.TITLE_PRIVACY lexicon (P2-1R lexicon reuse).
    Either matching is sufficient, so a privacy WORD known to docvalidate is never missed
    by discovery (no English-leaning / Latin-leaning gap)."""
    if not text:
        return False
    if POLICY_ANCHOR.search(text):
        return True
    tp = _title_privacy()
    return bool(tp and tp.search(text))


# --------------------------------------------------------------------------- #
# 2. MULTILINGUAL + NON-LATIN common-policy PATH leaves (F68). Probed when the DOM
#    yields nothing (or to corroborate a DOM hit). Each is a generic privacy path
#    fragment - NOT a site key. We also probe a small set of LOCALE prefixes so a
#    locale-routed site (/en/privacy, /fr-fr/confidentialite) is reached.
# --------------------------------------------------------------------------- #

# The bare policy path leaves (no locale prefix). GENERIC + multilingual + non-Latin.
COMMON_POLICY_PATHS: Tuple[str, ...] = (
    # en
    "privacy", "privacy-policy", "privacy-notice", "privacy-statement", "privacypolicy",
    "privacy_policy", "policies/privacy", "legal/privacy", "about/privacy",
    "privacy-center", "privacy-centre", "data-protection", "data-privacy",
    "privacy-and-cookies", "privacy-cookies", "help/privacy", "info/privacy",
    # fr
    "confidentialite", "politique-de-confidentialite", "protection-des-donnees",
    "vie-privee", "donnees-personnelles", "mentions-legales/confidentialite",
    # de
    "datenschutz", "datenschutzerklaerung", "datenschutzerklarung", "datenschutzrichtlinie",
    "datenschutzhinweise",
    # es
    "privacidad", "politica-de-privacidad", "proteccion-de-datos", "aviso-de-privacidad",
    # it
    "privacy-policy-it", "informativa-privacy", "informativa-sulla-privacy", "riservatezza",
    # pt
    "privacidade", "politica-de-privacidade", "protecao-de-dados",
    # nl
    "privacybeleid", "privacyverklaring", "gegevensbescherming",
    # nordic
    "integritetspolicy", "personvern", "tietosuoja", "persondatapolitik", "databeskyttelse",
    # tr / pl / cs / ro / hu / el
    "gizlilik", "gizlilik-politikasi", "kisisel-verilerin-korunmasi",
    "polityka-prywatnosci", "prywatnosc", "ochrona-danych",
    "ochrana-osobnich-udaju", "zasady-ochrany-osobnich-udaju",
    "confidentialitate", "politica-de-confidentialitate",
    "adatvedelem", "adatkezelesi-tajekoztato",
    "aporriton", "politiki-aporritou",
    # ru / uk (latin-transliterated paths sites commonly use)
    "konfidentsialnost", "politika-konfidentsialnosti", "privacy-ru",
    # cjk-latin paths sites commonly use
    "privacy-cn", "privacy-jp", "privacy-kr", "yinsi", "yinsi-zhengce",
    # generic legal hubs that usually carry the privacy link
    "legal", "policies", "terms/privacy", "about-us/privacy", "company/privacy",
    "trust/privacy", "site/privacy", "global/privacy",
)

# LOCALE prefixes prepended to each leaf (F68 locale-routing). Small, generic set -
# the high-frequency language/locale segments seen across the global corpus.
LOCALE_PREFIXES: Tuple[str, ...] = (
    "", "en", "en-us", "en-gb", "fr", "fr-fr", "de", "de-de", "es", "es-es",
    "it", "pt", "pt-br", "nl", "ja", "ja-jp", "ko", "zh", "zh-cn", "zh-hans",
    "ru", "tr", "pl", "cs", "sv", "fi", "global", "intl", "www",
)


# --------------------------------------------------------------------------- #
# 3. Budget config (F45) - generous, recorded in provenance.
# --------------------------------------------------------------------------- #

@dataclass
class DiscoveryBudget:
    """Discovery budget (criterion 3): caps + timeouts, config + RECORDED.

    Generous enough to beat v1's premature caps. Every value lands in the provenance
    stage_log (``budget_provenance``) so the run is reproducible + auditable.

      * ``max_path_probes``     - how many common-path candidates to PROPOSE (the
                                  pipeline fetches at most ``max_fetch`` of the best).
      * ``max_fetch``           - best-of-N: how many ranked candidates the pipeline
                                  actually FETCHES + validates (F69). v1 effectively =1.
      * ``min_select_score``    - a candidate below this is recorded but never fetched.
      * ``await_scroll``        - AWAIT + scroll the JS footer by DEFAULT (F44).
      * ``scroll_settle_ms`` / ``networkidle_ms`` - the JS-footer await budget (F44),
                                  generous vs v1's short single-grab.
      * ``dynamic_timeout_ms`` / ``static_timeout_s`` - per-fetch budgets (F45).
      * ``max_candidates``      - hard ceiling on candidates RECORDED (bloat guard).
      * ``probe_locales``       - probe locale-prefixed paths (F68); off => bare leaves.
    """
    max_path_probes: int = 120
    max_fetch: int = 6
    min_select_score: float = 1.5
    await_scroll: bool = True
    scroll_settle_ms: int = 2500
    networkidle_ms: int = 10000
    dynamic_timeout_ms: int = 90_000
    static_timeout_s: int = 30
    max_candidates: int = 200
    probe_locales: bool = True

    def provenance(self) -> str:
        """One-line, recorded budget fingerprint (criterion 3: budget in provenance)."""
        return (f"discovery_budget: max_path_probes={self.max_path_probes} "
                f"max_fetch={self.max_fetch} min_select_score={self.min_select_score} "
                f"await_scroll={self.await_scroll} scroll_settle_ms={self.scroll_settle_ms} "
                f"networkidle_ms={self.networkidle_ms} dynamic_timeout_ms={self.dynamic_timeout_ms} "
                f"static_timeout_s={self.static_timeout_s} max_candidates={self.max_candidates} "
                f"probe_locales={self.probe_locales}")


DEFAULT_BUDGET = DiscoveryBudget()


# --------------------------------------------------------------------------- #
# 4. Footer-SHAPE anchor extraction (F43). The KEY generalization over companions'
#    footer-only logic: we detect the policy/legal block across EVERY footer SHAPE,
#    not just the literal <footer> element.
# --------------------------------------------------------------------------- #

# scheme/asset guards (a policy link is an http(s) document page).
_BAD_SCHEME = _rx(r"^(mailto:|tel:|javascript:|sms:|data:|whatsapp:|fax:|#)")
_ASSET_EXT = re.compile(
    r"\.(png|jpe?g|gif|svg|webp|ico|css|js|mp4|mp3|zip|gz|woff2?|ttf|eot|json|xml)(\?|#|$)",
    re.I)

# path-leaf hint that an href IS a policy page (corroborates an anchor; or qualifies a
# non-descriptive anchor). Multilingual + non-Latin-transliterated.
_POLICY_HREF = _rx(
    r"/(privacy|privacypolicy|privacy[-_]?(policy|notice|statement|center|centre))\b",
    r"/(data[-_]?protection|data[-_]?privacy|datenschutz|confidentialite|vie-privee)\b",
    r"/(privacidad|privacidade|riservatezza|informativa[-_]?privacy|privacybeleid|privacyverklaring)\b",
    r"/(integritetspolicy|personvern|tietosuoja|gizlilik|prywatnosci|prywatnosc)\b",
    r"/(ochrana[-_]?osobnich|confidentialitate|adatvedelem|aporrit|konfidentsialnost)\b",
    r"/(yinsi|privacy[-_]?(cn|jp|kr|ru))\b",
    # P2-1R: localized COMPOUND "policy-of-privacy" path segments where the privacy WORD is
    # not the first segment token - politique-de-confidentialite (fr), politica-de-privacidad
    # /privacidade (es/pt), datenschutz-erklaerung, gizlilik-politikasi (tr), polityka-
    # prywatnosci (pl). The privacy STEM is required (cookies/aviso-legal/news-politics do NOT
    # match - those stay legal-hub/none). The stem is bounded by a path/word boundary ('/' '-'
    # '_') on the LEFT so it is a real path token, never a substring of an unrelated word.
    r"[/_-](confidentialite|privacidad|privacidade|datenschutz|prywatnosci|"
    r"riservatezza|aporriton?|gizlilik|adatvedelem|integritetspolicy)\b",
    r"[?#](privacy|datenschutz|confidentialite|privacidad)\b",
)

# LEGAL-HUB hint (F43/F69 generalization): real sites often put the privacy link behind
# a generic "Legal" / "Legal Notices" / "Policies" / "Terms" footer anchor whose HREF
# carries no "privacy" token (colorado.gov -> /legal-notices, artic.edu -> a legal hub).
# A footer-shape anchor matching THIS is proposed as a candidate at a LOWER score - it is
# worth FETCHING because the legal page is the privacy policy OR links to it (the hub the
# pipeline follows). docvalidate still decides; a non-privacy legal/terms page is rejected.
# NO site keys: every token is a generic legal-document word across languages.
_LEGAL_HREF = _rx(
    r"/(legal|legal[-_]?(notice|notices|info|information)|policies|policy)\b",
    r"/(terms|tos|terms[-_]?(of[-_]?(use|service)|and[-_]?conditions)|conditions)\b",
    r"/(mentions[-_]?legales|aviso[-_]?legal|note[-_]?legali|impressum|rechtliches)\b",
    r"/(about/(legal|privacy|policies)|company/(legal|privacy)|help/(legal|privacy))\b",
    r"/(法律|条款|약관|이용약관|利用規約|プライバシー|個人情報)\b",
)
_LEGAL_ANCHOR = _rx(
    r"\blegal( notices?| information| info)?\b", r"\bpolic(y|ies)\b", r"\bnotices?\b",
    r"\bterms( (of (use|service)|& conditions|and conditions))?\b",
    r"\bconditions\b", r"\bimprint\b", r"\bdisclaimer\b",
    # multilingual legal-hub anchors
    r"mentions l[ée]gales", r"informations? l[ée]gales", r"aviso legal", r"note legali",
    r"impressum", r"rechtliche", r"juridisch", r"avvertenze legali", r"informa[çc][ãa]o legal",
    r"法律", r"条款", r"約款|利用規約", r"이용약관|약관|법적",
)


@dataclass
class DomAnchor:
    """A raw anchor harvested from the home DOM, with its footer-SHAPE provenance."""
    text: str
    href: str                      # absolutised
    shape: str                     # which footer SHAPE it sat in (footer/contentinfo/nav/...)
    in_legal_region: bool          # was it inside ANY legal/footer-shape region?


# The footer SHAPES we detect (F43): the literal <footer>, an element with
# role=contentinfo, a <nav>, AND class/id-marked footer/legal/bottom/copyright blocks.
# Detection walks each anchor's ancestry (see _ancestor_shape) - generic SHAPES, NO
# site keys. _FOOTER_SHAPES is the set scored as the legal-FOOTER locality.
_FOOTER_SHAPES = frozenset({
    "footer", "contentinfo", "section_legal", "class_footer", "class_legal",
    "class_bottom", "class_copyright",
})


def _ancestor_shape(a) -> str:
    """Determine an anchor's footer SHAPE by walking its ANCESTORS (single traversal).

    Returns the highest-priority footer SHAPE among the anchor's ancestors (footer /
    contentinfo SHAPES rank above nav above class-marked legal/footer/bottom/copyright),
    else "home_body". Walking ancestors per-anchor avoids the lxml ``id()``-collision
    trap (each ``.xpath()`` call mints NEW element wrappers, so cross-call ``id()``
    matching is unsafe) - this reads the anchor's own ancestry, which is stable.
    """
    n = a.getparent()
    hops = 0
    best = None
    best_rank = 99
    # priority: footer/contentinfo (0) > nav (1) > section/class legal-footer (2)
    while n is not None and hops < 25:
        tag = (n.tag if isinstance(n.tag, str) else "").lower()
        role = (n.get("role") or "").strip().lower()
        cid = ((n.get("class") or "") + " " + (n.get("id") or "")).lower()
        if tag == "footer" or role == "contentinfo":
            shape = "footer" if tag == "footer" else "contentinfo"
            if 0 < best_rank:
                best, best_rank = shape, 0
        elif tag == "nav":
            if 1 < best_rank:
                best, best_rank = "nav", 1
        else:
            shape = None
            if "footer" in cid:
                shape = "class_footer"
            elif "legal" in cid:
                shape = "class_legal"
            elif "copyright" in cid:
                shape = "class_copyright"
            elif "bottom" in cid:
                shape = "class_bottom"
            elif tag == "section" and "legal" in cid:
                shape = "section_legal"
            if shape and 2 < best_rank:
                best, best_rank = shape, 2
        n = n.getparent()
        hops += 1
    return best or "home_body"


def extract_footer_shape_anchors(home_html: str, base_url: str) -> List[DomAnchor]:
    """Harvest policy-link anchors across EVERY footer SHAPE (F43), not just <footer>.

    Pure + defensive (returns [] on unparsable HTML). Each anchor is tagged with the
    SHAPE it sat in (footer / contentinfo / nav / class_footer / class_legal /
    class_bottom / class_copyright) so the per-site evidence can report "found via which
    footer shape". The shape is determined by walking each anchor's ANCESTORS (a single,
    stable traversal - no fragile cross-xpath ``id()`` matching). An anchor in NO footer
    shape is still returned (in_legal_region=False, shape="home_body") so a home-body
    privacy link is not lost - it just scores lower. NO site keys: every selector is a
    generic structural SHAPE.
    """
    if not home_html or "<" not in home_html:
        return []
    try:
        import lxml.html as LH  # noqa: PLC0415
    except Exception:  # pragma: no cover
        return []
    try:
        doc = LH.fromstring(home_html)
    except Exception:
        return []

    out: List[DomAnchor] = []
    try:
        all_anchors = doc.xpath("//a[@href]")
    except Exception:
        all_anchors = []
    for a in all_anchors:
        href = (a.get("href") or "").strip()
        if not href:
            continue
        text = (a.text_content() or "").strip()
        if not text:
            text = (a.get("aria-label") or a.get("title") or "").strip()
        try:
            absolute = urljoin(base_url, href)
        except Exception:
            absolute = href
        shape = _ancestor_shape(a)
        out.append(DomAnchor(text=text[:300], href=absolute, shape=shape,
                             in_legal_region=(shape != "home_body")))
    return out


def _shape_to_source(shape: str) -> str:
    """Map a footer SHAPE to the schema.CAND_SRC_* discovery-source vocabulary (P1-8)."""
    if shape in ("nav",):
        return schema.CAND_SRC_HEADER
    if shape == "home_body":
        return schema.CAND_SRC_HOME_BODY
    # footer / contentinfo / section_legal / class_* are all the legal-FOOTER region.
    return schema.CAND_SRC_FOOTER


# --------------------------------------------------------------------------- #
# 5. URL canonicalisation + de-dup (drop fragment / trailing slash / tracking).
# --------------------------------------------------------------------------- #
_TRACKING_PARAMS = frozenset({
    "utm_source", "utm_medium", "utm_campaign", "utm_content", "utm_term", "utm_id",
    "gclid", "fbclid", "msclkid", "mc_cid", "mc_eid", "igshid", "ref", "referrer",
    "spm", "scid", "icid", "cmp", "cid", "ncid",
})


def norm_url(url: str) -> str:
    """Canonical de-dup key: drop fragment, trailing slash, lowercase host, strip
    tracking params (so utm-tagged footer variants collapse to one candidate)."""
    try:
        u, _frag = urldefrag(url)
        p = urlparse(u)
        host = (p.hostname or "").lower()
        path = (p.path or "/").rstrip("/") or "/"
        query = p.query
        if query:
            from urllib.parse import parse_qsl, urlencode  # noqa: PLC0415
            kept = [(k, v) for k, v in parse_qsl(query, keep_blank_values=True)
                    if k.lower() not in _TRACKING_PARAMS]
            query = urlencode(kept)
        q = ("?" + query) if query else ""
        scheme = (p.scheme or "https").lower()
        return f"{scheme}://{host}{path}{q}"
    except Exception:
        return url


def _is_root(url: str) -> bool:
    try:
        p = urlparse(url)
        return (p.path or "/") in ("", "/")
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# 6. PATH-probe candidate enumeration (F68). The generic multilingual + non-Latin
#    common-policy paths, absolutised against the home origin, optionally with locale
#    prefixes. Pure + testable (no fetch).
# --------------------------------------------------------------------------- #

def policy_path_candidates(home_url: str, site: str = "",
                           cfg: DiscoveryBudget = DEFAULT_BUDGET) -> List[str]:
    """Enumerate the GENERIC multilingual common-policy path URLs (F68).

    Absolutised against the home ORIGIN (scheme+host). With ``cfg.probe_locales`` the
    locale-prefixed variants (/en/privacy, /fr-fr/confidentialite) are included so a
    locale-routed site is reached. De-duped, capped at ``cfg.max_path_probes``. NO site
    keys - every leaf is a generic privacy path token.
    """
    try:
        p = urlparse(home_url if "://" in (home_url or "") else f"https://{home_url}")
        origin = f"{(p.scheme or 'https')}://{p.hostname}"
        if p.port:
            origin += f":{p.port}"
    except Exception:
        origin = f"https://{site or home_url}"

    prefixes = LOCALE_PREFIXES if cfg.probe_locales else ("",)
    seen: set = set()
    out: List[str] = []

    def _emit(pref: str, leaf: str) -> bool:
        # join origin + optional locale prefix + leaf with single slashes; return
        # False once the budget is hit so the caller stops.
        url = origin + "/" + "/".join(s for s in (pref, leaf) if s)
        key = norm_url(url)
        if key in seen:
            return True
        seen.add(key)
        out.append(url)
        return len(out) < cfg.max_path_probes

    # PASS 1: every BARE leaf first (all languages reached within budget - F68 coverage).
    for leaf in COMMON_POLICY_PATHS:
        if not _emit("", leaf):
            return out
    # PASS 2: locale-prefixed variants for the HIGH-VALUE leaves, leaf-outer/locale-inner
    # so EVERY locale gets the top privacy leaves (breadth across locales - a locale-routed
    # site like /fr/privacy or /ja-jp/privacy-policy is reached) before we spend budget on
    # rarer leaf+locale combos. Only runs after every language's bare leaf is already in.
    high_value = ("privacy", "privacy-policy", "datenschutz", "confidentialite",
                  "privacidad", "privacidade", "privacy-notice", "legal")
    for leaf in high_value:
        for pref in prefixes:
            if not pref:
                continue
            if not _emit(pref, leaf):
                return out
    # PASS 3: remaining leaf+locale combos to fill any leftover budget.
    for pref in prefixes:
        if not pref:
            continue
        for leaf in COMMON_POLICY_PATHS:
            if not _emit(pref, leaf):
                return out
    return out


# --------------------------------------------------------------------------- #
# 7. Candidate SCORING (F69 best-of-N). A primary-policy candidate's score combines
#    anchor-text match strength, href path hint, DOM locality (footer SHAPE), first-
#    party locality, and a non-root bonus. The pipeline fetches the best-of-N and lets
#    docvalidate pick the real policy (honest not-found if none validate).
# --------------------------------------------------------------------------- #

def score_dom_anchor(a: DomAnchor, site_e1: str) -> Optional[Tuple[float, str]]:
    """Score a footer-SHAPE anchor as a PRIMARY-policy candidate (F69).

    Returns ``(score, note)`` or None if the anchor matches no policy/cookie signal.
    Scoring (all generic, NO site keys):
      * privacy anchor text          +3.0   (the strongest intent signal)
      * cookie-only anchor text      +1.2   (weaker primary signal; still proposed)
      * privacy href path hint       +2.0
      * anchor + href corroborated   +0.8
      * DOM locality: footer SHAPE   +1.2 ; nav/header +0.7 ; home_body +0.0
      * same-eTLD+1 as the site      +0.8 ; cross-host -1.0 (a different org's policy)
      * non-root path (a real page)  +0.4
    """
    text = a.text or ""
    href = a.href or ""
    try:
        pu = urlparse(href)
        path_q = (pu.path or "") + (("?" + pu.query) if pu.query else "")
    except Exception:
        path_q = href

    # P2-1R: privacy-anchor recognition REUSES the shared docvalidate.TITLE_PRIVACY lexicon
    # (via is_privacy_anchor_text) so a localized/non-Latin privacy WORD docvalidate knows
    # but discovery's own POLICY_ANCHOR doesn't (e.g. the Greek genitive Απορρήτου) is still
    # proposed as a role=policy primary candidate - no English/Latin-leaning gap, no fork.
    priv_anchor = is_privacy_anchor_text(text)
    cookie_anchor = bool(text) and bool(COOKIE_ANCHOR.search(text))
    href_hit = bool(_POLICY_HREF.search(path_q))
    in_footer = a.shape in _FOOTER_SHAPES
    # LEGAL-HUB signal (F43/F69): a footer-shape "Legal"/"Legal Notices"/"Policies"/
    # "Terms"/"Imprint" anchor whose href carries no privacy token is STILL worth
    # fetching - the legal page is the privacy policy OR links to it. Only counts inside a
    # footer SHAPE (a body "terms" link is noise). docvalidate rejects a non-privacy page.
    legal_anchor = (in_footer or a.shape == "nav") and bool(text) and bool(_LEGAL_ANCHOR.search(text))
    legal_href = (in_footer or a.shape == "nav") and bool(_LEGAL_HREF.search(path_q))
    if not (priv_anchor or cookie_anchor or href_hit or legal_anchor or legal_href):
        return None

    score = 0.0
    bits: List[str] = []
    if priv_anchor:
        score += 3.0
        bits.append(f"privacy_anchor~'{text[:30]}'")
    elif cookie_anchor:
        score += 1.2
        bits.append(f"cookie_anchor~'{text[:30]}'")
    elif legal_anchor or legal_href:
        # a generic legal-hub link in the footer - propose at a MODERATE score (below a
        # direct privacy link, above a blind path probe) so it is fetched best-of-N and
        # validated/hub-followed. The non-Latin/multilingual legal words count too.
        score += 1.6
        bits.append(f"legal_hub({'anchor' if legal_anchor else 'href'})~'{text[:25]}'")
    if href_hit:
        score += 2.0
        bits.append("policy_href")
    if (priv_anchor or cookie_anchor) and href_hit:
        score += 0.8
        bits.append("corroborated")

    # DOM locality (the footer SHAPE that found it).
    if a.shape in _FOOTER_SHAPES:
        score += 1.2
        bits.append(f"footer_shape={a.shape}")
    elif a.shape == "nav":
        score += 0.7
        bits.append("nav_shape")
    else:
        bits.append("home_body")

    # first-party locality.
    h_e1 = etld1(host_of(href))
    if site_e1 and h_e1 and h_e1 == site_e1:
        score += 0.8
        bits.append("same_etld1")
    elif h_e1 and site_e1 and h_e1 != site_e1:
        score -= 1.0
        bits.append(f"cross_host({h_e1})")

    if not _is_root(href):
        score += 0.4
        bits.append("non_root")

    return round(score, 3), "+".join(bits)


def _path_probe_score(url: str, site_e1: str) -> Tuple[float, str]:
    """Score a path-probe candidate (F68/F69). A bare common-path probe is a real but
    UNCORROBORATED candidate: the href hint fires, no anchor text, first-party by
    construction. Scored so a strong DOM (anchor + footer) candidate outranks a blind
    probe - yet a probe still clears ``min_select_score`` so a footer-less site
    (the SPA / JS-only case where the DOM mine yields nothing) is still reached."""
    bits = ["path_probe"]
    score = 0.0
    try:
        path_q = urlparse(url).path or ""
    except Exception:
        path_q = url
    if _POLICY_HREF.search(path_q):
        score += 2.0
        bits.append("policy_href")
    h_e1 = etld1(host_of(url))
    if site_e1 and h_e1 == site_e1:
        score += 0.8
        bits.append("same_etld1")
    if not _is_root(url):
        score += 0.4
        bits.append("non_root")
    return round(score, 3), "+".join(bits)


# --------------------------------------------------------------------------- #
# 8. PUBLIC entry point - discover ranked PRIMARY-policy candidates (F43+F68+F69).
# --------------------------------------------------------------------------- #

def discover_primary_candidates(
    home_html: str,
    home_url: str,
    *,
    site: str = "",
    cfg: DiscoveryBudget = DEFAULT_BUDGET,
) -> List[schema.Candidate]:
    """Discover RANKED primary privacy-policy candidates (role="policy").

    Combines TWO generic sources (NO site keys):
      1. footer-SHAPE DOM mining (F43): policy/cookie anchors across footer /
         contentinfo / nav / section[legal] / class-footer/legal/bottom/copyright
         SHAPES of the (JS-awaited) home DOM;
      2. common-path probing (F68): the generic multilingual + non-Latin common-policy
         path leaves (+ locale prefixes), as fetch candidates for footer-less sites.

    Returns a list of ``schema.Candidate`` (role="policy"), de-duped, SCORED (F69),
    ranked best-first, the top ``cfg.max_fetch`` above ``cfg.min_select_score`` marked
    ``selected=True`` (the best-of-N the pipeline fetches + validates with docvalidate).
    EVERY candidate (selected + below-threshold + duplicate) is returned so the P1-8
    trail (criterion 4) is complete. Discovery proposes; docvalidate disposes - a site
    with no validatable candidate stays not-found (the honest guard).
    """
    site_e1 = etld1(site) if site else etld1(host_of(home_url))
    home_key = norm_url(home_url) if home_url else ""

    seen: Dict[str, schema.Candidate] = {}     # norm_url -> best candidate
    candidates: List[schema.Candidate] = []

    def _consider(url: str, score: float, note: str, source: str) -> None:
        if _BAD_SCHEME.search(url) or not url.lower().startswith(("http://", "https://")):
            return
        if _ASSET_EXT.search(url):
            return
        key = norm_url(url)
        if home_key and key == home_key:
            # the home URL itself is never the policy candidate (it's the home).
            if key not in seen:
                c = schema.Candidate(url=url, role="policy", score=score, selected=False,
                                     rejection_reason="same_as_home", note=note, source=source)
                candidates.append(c)
                seen[key] = c
            return
        prior = seen.get(key)
        if prior is not None:
            if score > (prior.score or -1e9):
                prior.score = score
                prior.note = (prior.note or "") + f" | superseded_by({source}:{note})"
                prior.source = source
            else:
                candidates.append(schema.Candidate(
                    url=url, role="policy", score=score, selected=False,
                    rejection_reason="duplicate_lower_score", note=note, source=source))
            return
        c = schema.Candidate(url=url, role="policy", score=score, selected=False,
                             note=note, source=source)
        candidates.append(c)
        seen[key] = c

    # ---- source 1: footer-SHAPE DOM anchors (F43) ------------------------- #
    if home_html:
        anchors = extract_footer_shape_anchors(home_html, home_url)
        for a in anchors:
            scored = score_dom_anchor(a, site_e1)
            if scored is None:
                continue
            score, note = scored
            _consider(a.href, score, note, _shape_to_source(a.shape))
            if len(candidates) >= cfg.max_candidates:
                break

    # ---- source 2: common-path probes (F68) ------------------------------- #
    if len(candidates) < cfg.max_candidates:
        for url in policy_path_candidates(home_url, site=site, cfg=cfg):
            score, note = _path_probe_score(url, site_e1)
            _consider(url, score, note, schema.CAND_SRC_PATH_PROBE)
            if len(candidates) >= cfg.max_candidates:
                break

    # ---- rank + select best-of-N (F69) ------------------------------------ #
    distinct = [c for c in seen.values() if c.rejection_reason is None]
    distinct.sort(key=lambda c: (c.score or 0.0), reverse=True)
    selected = 0
    for c in distinct:
        if (c.score or 0.0) < cfg.min_select_score:
            c.selected = False
            c.rejection_reason = f"below_min_select_score({cfg.min_select_score})"
            continue
        if selected >= cfg.max_fetch:
            c.selected = False
            c.rejection_reason = f"max_fetch({cfg.max_fetch})_reached"
            continue
        c.selected = True
        c.rejection_reason = None
        selected += 1

    return candidates


def selected(candidates: List[schema.Candidate]) -> List[schema.Candidate]:
    """The best-of-N subset the pipeline should FETCH (selected==True), best score first."""
    sel = [c for c in candidates if c.selected]
    sel.sort(key=lambda c: (c.score or 0.0), reverse=True)
    return sel


# --------------------------------------------------------------------------- #
# 9. JS-footer-aware raw-HTML fetch (F44). Reuses the VERIFIED companions.fetch_html
#    machinery (prefer_dynamic + scroll_footer): the dynamic engine renders the SPA,
#    scrolls to the bottom with settle waits + a network-idle wait so the lazy JS
#    footer materialises BEFORE we read the HTML. We do NOT fork the browser session;
#    we call the same verified helper. Injectable for pytest (no network).
# --------------------------------------------------------------------------- #

def html_has_policy_links(html: str, base_url: str, site: str = "") -> bool:
    """Does this HTML already expose a discoverable PRIMARY-policy link? (escalation gate)

    True iff mining the footer SHAPES yields at least one scored primary-policy candidate.
    Used to decide whether the cheap STATIC home HTML is enough (most sites serve their
    footer statically) or whether we must escalate to the slow JS render (F44 - a genuine
    SPA/lazy footer). Pure (no fetch)."""
    if not html:
        return False
    site_e1 = etld1(site) if site else etld1(host_of(base_url))
    for a in extract_footer_shape_anchors(html, base_url):
        if score_dom_anchor(a, site_e1) is not None:
            return True
    return False


def fetch_home_html_js_aware(home_url: str, *, cfg=None,
                             budget: DiscoveryBudget = DEFAULT_BUDGET,
                             html_fetch_fn=None, site: str = ""):
    """Fetch the home RAW HTML - STATIC-first, escalating to the JS footer render (F44).

    Strategy (F44 + F45 budget): the MAJORITY of sites serve their legal footer in the
    STATIC HTML, so we try the cheap static curl FIRST. If that HTML already exposes a
    primary-policy link (``html_has_policy_links``), we use it - fast + reliable. ONLY when
    the static HTML has NO discoverable policy link (a genuine JS-only / lazy SPA footer)
    do we ESCALATE to the verified ``companions.fetch_html(prefer_dynamic, scroll_footer)``
    render that awaits + scrolls the lazy footer. This keeps discovery fast on the common
    case WITHOUT losing the JS-footer sites (the escalation still awaits+scrolls by default).
    ``html_fetch_fn`` is injectable for pytest. Returns a ``companions.HtmlFetch``.
    """
    if html_fetch_fn is not None:
        return html_fetch_fn(home_url)
    from scraper_v2 import companions, engines  # noqa: PLC0415
    import dataclasses  # noqa: PLC0415
    ecfg = cfg or engines.DEFAULT_CONFIG
    # honour the discovery budget's per-fetch timeouts (F45) so a slow render can't blow it.
    try:
        ecfg = dataclasses.replace(
            ecfg, dynamic_timeout_ms=budget.dynamic_timeout_ms,
            curl_timeout_s=budget.static_timeout_s)
    except Exception:
        pass

    # 1) cheap STATIC first.
    static_hf = None
    try:
        static_hf = companions.fetch_html(home_url, cfg=ecfg, prefer_dynamic=False,
                                          scroll_footer=False)
    except Exception:
        static_hf = None
    if (static_hf is not None and getattr(static_hf, "ok", False)
            and html_has_policy_links(static_hf.html, home_url, site)):
        static_hf.engine = (static_hf.engine or "curl_cffi")
        return static_hf

    # 2) ESCALATE to the JS render (await+scroll the lazy footer - F44).
    try:
        dyn_hf = companions.fetch_html(home_url, cfg=ecfg, prefer_dynamic=True,
                                       scroll_footer=budget.await_scroll)
    except Exception:
        dyn_hf = None
    # prefer the dynamic HTML if it now exposes policy links; else fall back to whatever
    # static gave us (honest: a render failure keeps the static body, never fabricates).
    if (dyn_hf is not None and getattr(dyn_hf, "ok", False)
            and (html_has_policy_links(dyn_hf.html, home_url, site)
                 or static_hf is None or not getattr(static_hf, "ok", False))):
        return dyn_hf
    return static_hf if static_hf is not None else (dyn_hf or companions.HtmlFetch(url=home_url))


# --------------------------------------------------------------------------- #
# 10. CHEAP static path-probe pre-filter (F45 budget efficiency). A common-path probe
#     (/privacy, /datenschutz, /en/privacy ...) is MOSTLY a 404 - running each through
#     the full browser engine chain is wasteful + slow. A single cheap curl GET tells
#     us in one round-trip whether the path EXISTS (2xx, HTML) before we spend the
#     expensive validating fetch. DOM-mined footer candidates (already proven present in
#     the rendered page) skip this - they go straight to the validating fetch. This is a
#     BUDGET optimisation only: it never changes WHICH doc validates (docvalidate still
#     decides), it just avoids browser fetches on dead probe paths. Injectable for pytest.
# --------------------------------------------------------------------------- #

def static_path_exists(url: str, *, cfg=None, static_fetch_fn=None
                       ) -> "tuple[bool, Optional[int], str]":
    """Cheap existence check for a path-probe URL via a single static curl GET.

    Returns ``(exists, status, final_url)`` where ``exists`` is True iff the response is
    a 2xx HTML page that did NOT redirect to the site root (a soft-404 that 30x-bounces
    to "/" is treated as NOT existing). Never raises (errors -> (False, None, url)).
    ``static_fetch_fn(url, timeout_s)`` is injectable for pytest (no network).
    """
    timeout_s = (cfg.static_timeout_s if cfg else 12)
    try:
        if static_fetch_fn is not None:
            resp = static_fetch_fn(url, timeout_s)
        else:
            from scraper_v2 import resolver as _r  # noqa: PLC0415
            # FAST existence check: the budget's static timeout + NO retries, so a dead
            # probe path fails in ONE round-trip (a genuinely-no-policy site has many dead
            # probes - retries would make the honest not-found pathologically slow).
            resp = _r.fetch_static(url, timeout=timeout_s, retries=0)
        from scraper_v2 import companions  # noqa: PLC0415
        status, final_url, html = companions._response_html(resp)
        final_url = final_url or url
        # a probe that 30x-redirects to the bare site root is a soft-404 (not the policy).
        redirected_to_root = _is_root(final_url) and not _is_root(url)
        exists = bool(status and 200 <= status < 300 and html and "<" in html
                      and not redirected_to_root)
        return exists, status, final_url
    except Exception:
        return False, None, url
