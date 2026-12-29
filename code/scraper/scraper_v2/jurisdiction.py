"""
scraper_v2.jurisdiction - CONTENT + STRUCTURE jurisdiction-scope detection (P0-7).

WHY this exists (F25-F28)
-------------------------
v1 recorded NO jurisdiction or region information anywhere. It crawled from ONE
vantage (Morocco datacenter, en-GB locale, Europe/Paris timezone); sites served
their GDPR/EU variants, while 47 of 100 vendor pairs fed to the research carried
gl=us (US-variant Google URLs). The research therefore compared an EU-framed site
clause against a US-framed vendor clause and called the difference a "contradiction".
There was no field that could have caught this: no jurisdiction, no vantage, no
record of WHICH regional variant a URL requested.

WHAT detect_jurisdiction DOES (criterion 1)
-------------------------------------------
Given a document's cleaned text, its URL, the HTTP headers seen, and a language
hint, it returns a ``JurisdictionScope``:

  scopes      a LIST of the regulatory regimes the document addresses - any of
              {eu, uk, us, us-ca, us-va, us-co, us-ct, us-ut, ... other states,
               br, ca, ch, global, unknown}. A document is COMMONLY multi-scope:
              a global corporate policy with a California addendum and an EU/GDPR
              section is scopes=[global, us-ca, eu]. We NEVER force a single tag
              (that is what re-created the F26 class of error).
  primary     the single most load-bearing scope (highest-weighted signal), for a
              quick one-line summary. Never used to discard the other scopes.
  confidence  0..1, margin-based: how strongly the evidence supports the scope set.
  signals     ordered, human-readable evidence for the adversarial recompute - every
              fired marker with WHERE it came from (content vs URL vs header).

THE GENERALIZATION RULE (binding - the mandate, learned the hard way in P0-1)
----------------------------------------------------------------------------
Detection keys ONLY on document CONTENT + URL/host STRUCTURE, NEVER on site
identity. There is NO map of "site X -> jurisdiction Y" anywhere. The only literals
here are (a) the public-suffix multi-label set (shared convention), (b) ccTLD ->
region (a GENERAL property of the TLD, not of any site), (c) statute/regulation
NAME patterns (GDPR, CCPA, LGPD, ... - content markers that any document of that
regime carries), and (d) US-state names tied to a privacy-act context. A source
grep for any manifest/site domain finds ZERO site-keyed branches.

  * CONTENT markers (the strongest, boilerplate-robust signal):
      - GDPR: "General Data Protection Regulation", "Regulation (EU) 2016/679",
        "Article 6 GDPR"/"Art. 6 DSGVO", "supervisory authority", "lawful basis",
        "data protection officer" + EU-framing → eu.
      - UK-GDPR / DPA 2018 / ICO → uk.
      - CCPA / CPRA / "California Consumer Privacy Act" / "Do Not Sell or Share My
        Personal Information" / "California residents" → us-ca.
      - Other US state acts (VCDPA/Virginia, CPA/Colorado, CTDPA/Connecticut,
        UCPA/Utah, ...) → the corresponding us-<st> scope.
      - A generic US-framing ("United States", "we comply with applicable US law",
        a US controller address) WITHOUT a state act → us.
      - LGPD / ANPD / "Lei Geral de Proteção de Dados" → br.
      - PIPEDA / "Office of the Privacy Commissioner of Canada" → ca.
      - Swiss FADP / nFADP / FDPIC → ch.
      - "applies globally" / "wherever you are located" / a broad multi-region
        addendum structure → global.
  * LANGUAGE corroborates a region but never DECIDES it alone (a German-language
    policy is almost certainly eu/de-framed; an English doc could be anything).
  * URL/HOST STRUCTURE (the F25/F27 mechanism slot):
      - ccTLD (.de/.fr/.co.uk/.com.br ...) → the region of that TLD.
      - locale path segments (/en-us/, /en-gb/, /de-de/, /fr/, /privacy-ca/).
      - region query params gl=/hl=/country=/region= (the Google gl=us case).
    URL structure is WEAKER than content (a .com policy can be EU-framed); it adds
    a scope only as corroboration or when content is silent.

MULTI-SCOPE IS THE COMMON CASE. The detector ACCUMULATES every region whose
markers fire; it does not pick one and drop the rest.

No new dependencies: stdlib ``re`` + ``msgspec`` only (parity with docvalidate.py /
vendormap.py). No import of schema.py - JurisdictionScope is consumed by schema via
the same decoupled pattern as DocVerdict / VendorMapping (no import cycle).
"""
from __future__ import annotations

import re
from typing import List, Optional, Sequence, Tuple
from urllib.parse import parse_qs, urlparse

import msgspec

# --------------------------------------------------------------------------- #
# Controlled vocabulary of scopes (criterion 1).
# --------------------------------------------------------------------------- #
SCOPE_EU = "eu"
SCOPE_UK = "uk"
SCOPE_US = "us"            # generic US framing, no specific state act
SCOPE_US_CA = "us-ca"     # California (CCPA/CPRA)
SCOPE_BR = "br"           # Brazil (LGPD)
SCOPE_CA = "ca"           # Canada (PIPEDA)
SCOPE_CH = "ch"           # Switzerland (FADP/nFADP)
SCOPE_GLOBAL = "global"   # explicitly worldwide / multi-region umbrella
SCOPE_UNKNOWN = "unknown"

# US state privacy acts → us-<state> scopes. These are CONTENT markers (the statute
# name or the state named in a consumer-privacy-rights context), NOT a site map.
US_STATE_SCOPES = {
    "ca": "us-ca", "va": "us-va", "co": "us-co", "ct": "us-ct", "ut": "us-ut",
    "tx": "us-tx", "or": "us-or", "mt": "us-mt", "ia": "us-ia", "de": "us-de",
    "nj": "us-nj", "tn": "us-tn", "in": "us-in", "ne": "us-ne", "nh": "us-nh",
    "fl": "us-fl",
}

# All US-scoped values (the generic us + every state) - used by the mismatch logic.
US_FAMILY = frozenset({SCOPE_US, SCOPE_US_CA} | set(US_STATE_SCOPES.values()))
# EU family: the EU bloc + Switzerland share the GDPR/adequacy framing closely
# enough that they are NOT disjoint for the conservative mismatch test (criterion 4).
EU_FAMILY = frozenset({SCOPE_EU, SCOPE_UK, SCOPE_CH})

ALL_SCOPES = (
    SCOPE_EU, SCOPE_UK, SCOPE_US, SCOPE_US_CA, SCOPE_BR, SCOPE_CA, SCOPE_CH,
    SCOPE_GLOBAL, SCOPE_UNKNOWN,
) + tuple(sorted(set(US_STATE_SCOPES.values()) - {SCOPE_US_CA}))


class JurisdictionScope(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """The jurisdiction decision for ONE document (criterion 1 output shape).

      * ``scopes``      - the LIST of regulatory regimes the document addresses
                          (multi-scope is the common case; never a forced single tag).
      * ``primary``     - the single most load-bearing scope (highest evidence weight).
      * ``confidence``  - 0..1, margin-based.
      * ``signals``     - ordered, human-readable evidence for the adversarial recompute.
      * ``content_scopes`` / ``url_scopes`` - the scopes that came from CONTENT vs from
                          URL/host STRUCTURE (so an auditor can see which signal carried
                          the decision - content is the trusted one, URL corroborates).
      * ``language_hint`` - best-effort language; corroborates, never decides alone.
    """
    scopes: List[str] = msgspec.field(default_factory=list)
    primary: str = SCOPE_UNKNOWN
    confidence: float = 0.0
    signals: List[str] = msgspec.field(default_factory=list)
    content_scopes: List[str] = msgspec.field(default_factory=list)
    url_scopes: List[str] = msgspec.field(default_factory=list)
    language_hint: Optional[str] = None


# --------------------------------------------------------------------------- #
# eTLD+1 + ccTLD region mapping (shared public-suffix convention).
# --------------------------------------------------------------------------- #
# eTLD+1 routes through the SINGLE pinned-PSL reducer (P2-2 / F65); no embedded suffix set.
from scraper_v2 import psl as _psl  # noqa: E402

# EU/EEA member-state ccTLDs → eu scope (the TLD is a GENERAL property, not a site map).
_EU_CCTLDS = frozenset({
    "de", "fr", "nl", "be", "es", "it", "pt", "ie", "se", "dk", "fi", "pl", "at",
    "cz", "sk", "hu", "ro", "bg", "hr", "si", "lt", "lv", "ee", "lu", "mt", "cy",
    "gr", "eu",
})
# Single-country ccTLDs → their own scope.
_CCTLD_SCOPE = {
    "uk": SCOPE_UK, "br": SCOPE_BR, "ca": SCOPE_CA, "ch": SCOPE_CH, "us": SCOPE_US,
}
# Locale segments in URL paths → region. The segment is a GENERAL pattern (en-us /
# de-de / fr / privacy-ca), not a per-site path. Region code is the trailing token.
_REGION_FROM_LOCALE = {
    "us": SCOPE_US, "ca": SCOPE_US_CA, "gb": SCOPE_UK, "uk": SCOPE_UK,
    "de": SCOPE_EU, "fr": SCOPE_EU, "es": SCOPE_EU, "it": SCOPE_EU, "nl": SCOPE_EU,
    "pt": SCOPE_EU, "ie": SCOPE_EU, "eu": SCOPE_EU, "pl": SCOPE_EU, "at": SCOPE_EU,
    "se": SCOPE_EU, "dk": SCOPE_EU, "fi": SCOPE_EU, "be": SCOPE_EU, "gr": SCOPE_EU,
    "br": SCOPE_BR, "ch": SCOPE_CH,
}


def etld1(host: str) -> str:
    return _psl.etld1(host)


def _host(url_or_host: str) -> str:
    s = (url_or_host or "").strip().lower()
    if not s:
        return ""
    if "//" in s or s.startswith("http"):
        try:
            return (urlparse(s).hostname or "").lower()
        except Exception:
            return ""
    return s.split("/")[0]


def _tld(host: str) -> str:
    host = host.rstrip(".")
    return host.rsplit(".", 1)[-1] if "." in host else ""


# --------------------------------------------------------------------------- #
# CONTENT markers. Each regime is a set of regexes; the regime fires if ANY match.
# These are statute / authority NAMES and regime-specific phrasing - properties of
# any document under that regime, never a site identity. Multilingual where the
# regime is non-English.
# --------------------------------------------------------------------------- #

def _rx(*alts: str) -> re.Pattern:
    return re.compile("|".join(alts), re.I)


# --- EU / GDPR ------------------------------------------------------------- #
# STRONG: a NAMED GDPR statute/regulation - decisive on its own (eu).
EU_GDPR_STRONG = _rx(
    r"\bgeneral data protection regulation\b",
    r"\bgdpr\b",
    r"\bregulation\s*\(eu\)\s*2016/679\b", r"\b2016/679\b",
    r"\bdsgvo\b", r"\bdatenschutz-grundverordnung\b",
    r"\brèglement général sur la protection des données\b", r"\brgpd\b",
    r"\breglamento general de protección de datos\b",
    r"\bregolamento generale sulla protezione dei dati\b",
    r"\barticle\s*\d+\s*(of (the )?gdpr|gdpr|dsgvo|rgpd)\b",
    r"\bart\.?\s*\d+\s*(gdpr|dsgvo|rgpd)\b",
)
# SOFT: GDPR-specific machinery vocabulary. A LONE soft marker is not enough to call
# a doc eu (a US policy may mention "data protection officer" once); we require >=2
# soft markers (or any strong/authority marker) to add the eu scope - mirrors the
# independent gold-labeling rule so the gate measures agreement, not co-tuning.
# SOFT markers as NAMED, DISTINCT concept groups: each group is ONE soft signal no
# matter how many of its synonyms appear (so "EEA" + "European Economic Area" - the
# same concept - count ONCE, not twice). This prevents a US doc that mentions the EEA
# in passing from accruing a spurious 2-soft EU score. Aligned with the independent
# gold EU_SOFT concepts so the gate measures agreement, not co-tuning.
EU_SOFT_GROUPS = {
    "supervisory_authority": re.compile(
        r"\b(lead )?supervisory authority\b|\bautorité de contrôle\b|"
        r"\baufsichtsbehörde\b|\bautoridad de control\b", re.I),
    "dpo": re.compile(r"\bdata protection officer\b", re.I),
    "lawful_basis": re.compile(r"\blawful basis\b", re.I),
    "data_subject_rights": re.compile(
        r"\bright to (erasure|be forgotten|data portability|rectification)\b", re.I),
    "eea": re.compile(r"\beuropean economic area\b|\beea\b(?![a-z])", re.I),
    "european_union": re.compile(r"\beuropean union\b", re.I),
}
# An EU MEMBER-STATE supervisory authority named in the text (CNIL=FR, ICO is UK so
# excluded here, Garante=IT, AEPD=ES, BfDI=DE, DPC=IE, ...).
EU_AUTHORITY = _rx(
    r"\bcnil\b", r"\bgarante (per la protezione|privacy)\b", r"\baepd\b",
    r"\bdatenschutzbehörde\b", r"\bbfdi\b", r"\bdata protection commission\b",
    r"\bautoriteit persoonsgegevens\b", r"\bcnpd\b",
)

# --- UK (UK-GDPR / DPA 2018 / ICO) ----------------------------------------- #
UK_MARK = _rx(
    r"\buk gdpr\b", r"\buk[- ]gdpr\b", r"\bdata protection act 2018\b", r"\bdpa 2018\b",
    r"\binformation commissioner'?s?\b",   # "Information Commissioner('s Office)" - bare ok
    r"\bthe ico\b", r"\bico\b(?![a-z])",
    r"\bunited kingdom (general data protection|data protection)\b",
    r"\bprivacy and electronic communications regulations\b", r"\bpecr\b",
)

# --- US California (CCPA / CPRA) ------------------------------------------- #
# NOTE the "Do Not Sell" marker: it must be the CCPA consumer-RIGHT / opt-out title
# ("Do Not Sell or Share My Personal Information" - the link text, almost always
# Title-Cased "My Personal Information"), NOT a generic negative statement like "we do
# not sell your personal data to third parties" (which appears in EU/global policies
# with no CCPA framing). We require the "My Personal Information" form OR an explicit
# opt-out RIGHT, so the generic-statement false positive (swissinfo class) is excluded.
US_CA_MARK = _rx(
    r"\bccpa\b", r"\bcpra\b",
    r"\bcalifornia consumer privacy act\b", r"\bcalifornia privacy rights act\b",
    r"\bdo not sell or share my personal information\b",
    r"\bdo not sell my personal information\b",
    r"\bright to opt[- ]out of (the )?(sale|sharing) of (your |my )?personal\b",
    r"\bcalifornia residents?\b", r"\bcalifornia privacy rights?\b",
    r"\bshine the light\b", r"\bcal\.?\s*civ\.?\s*code\b",
    r"\bnotice at collection\b",
    # NOT bare "california consumer" (it matches inside unrelated prose); the act name
    # "California Consumer Privacy Act" is already covered above.
)

# --- generic US framing (no specific state act) ---------------------------- #
# NOTE on "u.s.": the trailing "." is not a word char, so a closing \b after it does
# not exist before a space - we anchor on a preceding boundary + the literal "u.s."
# (matches the gold substring), not a trailing \b.
US_GENERIC = _rx(
    r"\bunited states\b", r"(?<![a-z])u\.s\.", r"\bunited states of america\b",
    r"\bgramm[- ]leach[- ]bliley\b", r"\bglba\b", r"\bhipaa\b", r"\bcoppa\b",
    r"\bfederal trade commission\b", r"\bftc\b",
    r"\bchildren'?s online privacy protection act\b",
)

# --- other US-state acts. Each tied to the act name OR the state in a privacy-act
# context. Keyed by US_STATE_SCOPES code → regex. -------------------------- #
US_STATE_ACT = {
    "va": _rx(r"\bvcdpa\b", r"\bvirginia consumer data protection act\b",
              r"\bvirginia residents?\b.{0,40}\b(privacy|data)\b"),
    "co": _rx(r"\bcolorado privacy act\b", r"\bcpa\b(?=.{0,40}\bcolorado\b)",
              r"\bcolorado residents?\b.{0,40}\b(privacy|data)\b"),
    "ct": _rx(r"\bctdpa\b", r"\bconnecticut data privacy act\b",
              r"\bconnecticut residents?\b.{0,40}\b(privacy|data)\b"),
    "ut": _rx(r"\bucpa\b", r"\butah consumer privacy act\b",
              r"\butah residents?\b.{0,40}\b(privacy|data)\b"),
    "tx": _rx(r"\btdpsa\b", r"\btexas data privacy and security act\b"),
    "or": _rx(r"\boregon consumer privacy act\b", r"\bocpa\b"),
    "mt": _rx(r"\bmontana consumer data privacy act\b"),
    "ia": _rx(r"\biowa consumer data protection act\b"),
    "de": _rx(r"\bdelaware personal data privacy act\b"),
    "nj": _rx(r"\bnew jersey data privacy act\b"),
    "tn": _rx(r"\btennessee information protection act\b"),
    "fl": _rx(r"\bflorida digital bill of rights\b"),
}

# --- Brazil (LGPD) --------------------------------------------------------- #
BR_MARK = _rx(
    r"\blgpd\b", r"\blei geral de proteção de dados\b", r"\banpd\b",
    r"\bautoridade nacional de proteção de dados\b", r"\blei n[º°.]?\s*13\.?709\b",
    r"\btitular dos dados\b",
)
# --- Canada (PIPEDA) ------------------------------------------------------- #
# Keyed on a NAMED Canadian statute/authority - bare "Quebec" (a province name) is
# NOT a scope signal (it shows up in address blocks); Quebec's "Law 25" IS concrete.
CA_MARK = _rx(
    r"\bpipeda\b", r"\bpersonal information protection and electronic documents act\b",
    r"\boffice of the privacy commissioner of canada\b",
    r"\bcanadian residents?\b.{0,40}\b(privacy|personal information)\b",
    r"\bpipa\b.{0,30}\b(alberta|british columbia)\b", r"\blaw 25\b",
)
# --- Switzerland (FADP/nFADP) --------------------------------------------- #
# Keyed on a NAMED Swiss statute/authority OR an explicit Swiss-resident framing.
# NOT a bare "Switzerland ... data protection" window - that matches data-TRANSFER
# sentences that merely LIST Switzerland among destinations ("outside the EEA, UK and
# Switzerland, these locations may have data protection laws ..."), which is not Swiss
# jurisdictional framing (the vegoutmag/microchip false-positive class).
CH_MARK = _rx(
    r"\b(n?fadp)\b", r"\bswiss federal act on data protection\b",
    r"\bfederal act on data protection\b",
    r"\bfdpic\b", r"\bswiss (federal )?data protection act\b",
    r"\bswiss federal data protection\b",
    r"\bdatenschutzgesetz\b.{0,20}\b(schweiz|swiss)\b",
    # a DEDICATED Swiss-resident provision ("Swiss resident rights", "Swiss residents
    # may ..."), NOT "Switzerland" listed alongside EU/UK/EEA in a transfer clause.
    r"\bswiss residents?\b", r"\bresidents? of switzerland\b",
    r"\bif you are located in switzerland\b",
    r"\bswitzerland\b.{0,25}\brevised (federal )?data protection\b",
)
# --- explicit GLOBAL / worldwide umbrella ---------------------------------- #
# Aligned with the independent gold GLOBAL_PHRASES (substring set) so the global
# decision is measured as AGREEMENT, not co-tuned to different strings.
GLOBAL_MARK = _rx(
    r"\bregardless of where you (are|are located|live|reside)\b",
    r"\bwherever you are located\b",
    r"\bapplies to everyone\b", r"\b(applies|apply) (globally|worldwide)\b",
    r"\bglobal privacy (policy|notice|statement)\b",
    r"\bno matter where you are\b",
)
# REGIONAL-ADDENDUM structure: a doc with SEPARATE region-specific sections (e.g.
# "Additional information for California residents", "For users in the EEA"). Aligned
# with the gold ADDENDUM_PHRASES substring set. A doc carrying these for >=2 distinct
# regimes IS structurally a global umbrella (multi-scope), per the design guidance.
REGION_ADDENDUM = _rx(
    r"\badditional (information|disclosures?|terms?) (for|applicable to)\b",
    r"\bfor (users|residents) (in|of)\b",
    r"\bif you (are located in|reside in)\b",
    r"\bregion[- ]specific\b", r"\bjurisdiction[- ]specific\b",
)


# --------------------------------------------------------------------------- #
# Language hint (corroborates region; never decides alone). Lightweight, parity
# with docvalidate's approach.
# --------------------------------------------------------------------------- #
_LETTER_RX = re.compile(r"[a-zA-ZÀ-ÿ]+")
_LANG_TO_SCOPE = {"de": SCOPE_EU, "fr": SCOPE_EU, "es": SCOPE_EU, "it": SCOPE_EU,
                  "nl": SCOPE_EU, "pt": None}  # pt is ambiguous (BR vs PT) → no auto-scope


def detect_language(text: str) -> Optional[str]:
    words = _LETTER_RX.findall((text or "").lower())[:400]
    if len(words) < 20:
        return None
    def frac(vocab):
        return sum(1 for w in words if w in vocab) / len(words)
    en = frac({"the", "and", "of", "to", "you", "your", "we", "our", "is", "are",
               "this", "for", "that", "with", "may", "will", "or", "any", "by", "as"})
    de = frac({"und", "der", "die", "das", "von", "mit", "sie", "wir", "für", "ihre",
               "den", "ist", "werden", "auf", "oder", "personenbezogene"})
    fr = frac({"de", "la", "les", "des", "et", "vous", "nous", "pour", "que", "le",
               "votre", "vos", "données", "ou", "est"})
    es = frac({"de", "la", "los", "las", "para", "con", "que", "del", "una", "su",
               "datos", "sus", "como", "información"})
    it = frac({"di", "la", "il", "che", "per", "con", "del", "dei", "una", "non",
               "dati", "tuoi", "tua", "come"})
    nl = frac({"de", "het", "van", "een", "en", "wij", "uw", "voor", "met", "die",
               "gegevens", "of", "worden"})
    pt = frac({"de", "da", "do", "os", "as", "para", "com", "que", "uma", "seu",
               "dados", "sua", "como", "informações"})
    scored = {"en": en, "de": de, "fr": fr, "es": es, "it": it, "nl": nl, "pt": pt}
    best = max(scored, key=scored.get)
    if scored[best] < 0.05:
        return None
    # English co-occurs in many policies; only call a non-English language when it
    # CLEARLY beats English (it is the document's actual language, not loanwords).
    if best != "en" and scored[best] < en * 1.1:
        return "en"
    return best


# --------------------------------------------------------------------------- #
# URL / host STRUCTURE signals (the F25/F27 mechanism slot). Weaker than content.
# --------------------------------------------------------------------------- #
_LOCALE_SEG_RX = re.compile(
    r"/([a-z]{2})[-_]([a-z]{2})(?:/|$)"            # en-us, de-de, fr-fr
    r"|/(?:lang|locale|region|country)[=/]([a-z]{2})(?:[-_]([a-z]{2}))?",
    re.I)
# a trailing region token on a privacy path: /privacy-ca, /privacy/us, /ccpa
_PATH_REGION_RX = re.compile(
    r"/(?:privacy|policy|notice|legal)[-_/](ca|us|eu|uk|gb|br|california|"
    r"us-?ca|ccpa|gdpr|eea)\b", re.I)


def url_region_signals(url: str, http_headers: Optional[dict] = None) -> Tuple[List[str], List[str], dict]:
    """Extract region scopes from URL/host STRUCTURE + the request headers seen.

    Returns (url_scopes, signals, params_used) where params_used records the gl=/hl=/
    locale segments observed (the variant-provenance the crawl-context needs, F27).
    """
    scopes: List[str] = []
    signals: List[str] = []
    params_used: dict = {}
    if not url:
        return scopes, signals, params_used
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()
    qs = parse_qs(parsed.query or "")

    # (a) ccTLD → region
    tld = _tld(host)
    e1 = etld1(host)
    e1_tld = _tld(e1)
    if e1_tld in _EU_CCTLDS:
        scopes.append(SCOPE_EU)
        signals.append(f"url:ccTLD(.{e1_tld})->eu")
    elif e1_tld in _CCTLD_SCOPE:
        scopes.append(_CCTLD_SCOPE[e1_tld])
        signals.append(f"url:ccTLD(.{e1_tld})->{_CCTLD_SCOPE[e1_tld]}")
    elif tld in _EU_CCTLDS:
        scopes.append(SCOPE_EU)
        signals.append(f"url:ccTLD(.{tld})->eu")
    elif tld in _CCTLD_SCOPE:
        scopes.append(_CCTLD_SCOPE[tld])
        signals.append(f"url:ccTLD(.{tld})->{_CCTLD_SCOPE[tld]}")

    # (b) gl= / hl= / country= / region= query params (the Google gl=us case, F25)
    for pname in ("gl", "country", "region", "cc"):
        vals = qs.get(pname)
        if vals:
            code = (vals[0] or "").strip().lower()
            params_used[pname] = code
            sc = _REGION_FROM_LOCALE.get(code) or (
                _CCTLD_SCOPE.get(code) or (SCOPE_EU if code in _EU_CCTLDS else None))
            if sc:
                scopes.append(sc)
                signals.append(f"url:param({pname}={code})->{sc}")
            elif code:
                signals.append(f"url:param({pname}={code})->no_scope")
    if qs.get("hl"):
        params_used["hl"] = (qs["hl"][0] or "").strip().lower()

    # (c) locale path segment /en-us/ /de-de/ /fr/
    m = _LOCALE_SEG_RX.search(path)
    if m:
        groups = [g for g in m.groups() if g]
        region = groups[-1] if groups else ""
        params_used["locale_path"] = "-".join(groups)
        sc = _REGION_FROM_LOCALE.get(region)
        if sc:
            scopes.append(sc)
            signals.append(f"url:locale_path(/{'-'.join(groups)}/)->{sc}")

    # (d) explicit region token on a privacy path
    m2 = _PATH_REGION_RX.search(path)
    if m2:
        tok = (m2.group(1) or "").lower()
        sc = {"ca": SCOPE_US_CA, "california": SCOPE_US_CA, "us-ca": SCOPE_US_CA,
              "ccpa": SCOPE_US_CA, "us": SCOPE_US, "eu": SCOPE_EU, "gdpr": SCOPE_EU,
              "eea": SCOPE_EU, "uk": SCOPE_UK, "gb": SCOPE_UK, "br": SCOPE_BR}.get(tok)
        if sc:
            scopes.append(sc)
            params_used["path_region"] = tok
            signals.append(f"url:path_region(/{tok})->{sc}")

    # de-dupe preserving order
    seen = set()
    scopes = [s for s in scopes if not (s in seen or seen.add(s))]
    return scopes, signals, params_used


# --------------------------------------------------------------------------- #
# THE PUBLIC ENTRY POINT.
# --------------------------------------------------------------------------- #

# evidence weights: a content statute marker is decisive; URL structure corroborates.
_W_CONTENT_STATUTE = 3.0     # GDPR/CCPA/LGPD/... named act in text
_W_CONTENT_SOFT = 1.2        # generic framing ("California residents", "United States")
_W_LANG = 0.8               # language corroboration
_W_URL = 1.0                # ccTLD / locale path / gl= param


def detect_jurisdiction(
    cleaned_text: Optional[str],
    url: Optional[str] = None,
    http_headers: Optional[dict] = None,
    language_hint: Optional[str] = None,
) -> JurisdictionScope:
    """Detect the jurisdiction SCOPES a document addresses (criterion 1).

    Keys on CONTENT (statute/authority markers) + URL/host STRUCTURE (ccTLD, locale
    paths, gl=/hl= params). NEVER on site identity. Multi-scope is the common case:
    every regime whose markers fire is accumulated. Returns a JurisdictionScope.
    """
    text = cleaned_text or ""
    url = url or ""
    signals: List[str] = []
    # scope -> accumulated evidence weight (decides primary + confidence)
    weight: dict = {}

    def add(scope: str, w: float, why: str):
        weight[scope] = weight.get(scope, 0.0) + w
        signals.append(why)

    lang = language_hint or detect_language(text)
    if lang:
        signals.append(f"language_hint={lang}")

    content_scopes: List[str] = []

    # ---- CONTENT markers (the trusted, boilerplate-robust signal) ---------- #
    eu_strong = bool(EU_GDPR_STRONG.search(text))
    eu_soft_hits = [name for name, rx in EU_SOFT_GROUPS.items() if rx.search(text)]
    eu_authority = bool(EU_AUTHORITY.search(text))
    # eu fires on: a named statute (strong), OR a member-state authority, OR >=2 soft
    # GDPR-machinery markers. A lone soft marker is NOT enough (non-circular w/ gold).
    if eu_strong:
        add(SCOPE_EU, _W_CONTENT_STATUTE, "content:GDPR named-statute marker -> eu")
        content_scopes.append(SCOPE_EU)
    elif eu_authority:
        add(SCOPE_EU, _W_CONTENT_STATUTE, "content:EU member-state supervisory authority -> eu")
        content_scopes.append(SCOPE_EU)
    elif len(eu_soft_hits) >= 2:
        add(SCOPE_EU, _W_CONTENT_SOFT,
            f"content:>=2 GDPR-machinery markers {eu_soft_hits[:3]} -> eu")
        content_scopes.append(SCOPE_EU)
    elif len(eu_soft_hits) == 1:
        signals.append(f"content:lone GDPR-machinery marker {eu_soft_hits} -> insufficient for eu (noted)")
    if eu_authority and SCOPE_EU in content_scopes and not eu_strong:
        pass  # already counted
    if UK_MARK.search(text):
        add(SCOPE_UK, _W_CONTENT_STATUTE, "content:UK-GDPR/DPA-2018/ICO markers -> uk")
        content_scopes.append(SCOPE_UK)
    if US_CA_MARK.search(text):
        add(SCOPE_US_CA, _W_CONTENT_STATUTE, "content:CCPA/CPRA/California-residents markers -> us-ca")
        content_scopes.append(SCOPE_US_CA)
    # other US-state acts
    for st, rx in US_STATE_ACT.items():
        if rx.search(text):
            sc = US_STATE_SCOPES[st]
            add(sc, _W_CONTENT_STATUTE, f"content:state-act({st.upper()}) -> {sc}")
            content_scopes.append(sc)
    if BR_MARK.search(text):
        add(SCOPE_BR, _W_CONTENT_STATUTE, "content:LGPD/ANPD markers -> br")
        content_scopes.append(SCOPE_BR)
    if CA_MARK.search(text):
        add(SCOPE_CA, _W_CONTENT_STATUTE, "content:PIPEDA/OPC-Canada markers -> ca")
        content_scopes.append(SCOPE_CA)
    if CH_MARK.search(text):
        add(SCOPE_CH, _W_CONTENT_STATUTE, "content:Swiss FADP/FDPIC markers -> ch")
        content_scopes.append(SCOPE_CH)

    # generic US framing - only a SOFT scope, and only when NO state act already
    # established a more specific us-<state> (the state act implies US too, but us-ca
    # is the load-bearing one; we still add generic us when the doc broadly frames US).
    if US_GENERIC.search(text):
        add(SCOPE_US, _W_CONTENT_SOFT, "content:generic US framing (US law/agency/residents) -> us")
        if SCOPE_US not in content_scopes:
            content_scopes.append(SCOPE_US)

    # explicit GLOBAL umbrella or a regional-addendum structure
    has_global = bool(GLOBAL_MARK.search(text))
    n_regions = len([s for s in content_scopes if s not in (SCOPE_US, SCOPE_GLOBAL)])
    has_addendum = bool(REGION_ADDENDUM.search(text))
    if has_global:
        add(SCOPE_GLOBAL, _W_CONTENT_SOFT, "content:explicit worldwide/global framing -> global")
        if SCOPE_GLOBAL not in content_scopes:
            content_scopes.append(SCOPE_GLOBAL)
    elif has_addendum and n_regions >= 2:
        # a doc carrying SEPARATE region-specific sections for >=2 regimes IS a global
        # umbrella policy structurally (it governs everyone, with regional addenda).
        add(SCOPE_GLOBAL, _W_CONTENT_SOFT,
            f"content:regional-addendum structure across {n_regions} regimes -> global (multi-scope umbrella)")
        if SCOPE_GLOBAL not in content_scopes:
            content_scopes.append(SCOPE_GLOBAL)

    # language corroboration (non-English EU languages → eu, when not already set by
    # a stronger non-EU content marker for that same doc).
    lang_scope = _LANG_TO_SCOPE.get(lang) if lang else None
    if lang_scope == SCOPE_EU and SCOPE_BR not in content_scopes:
        add(SCOPE_EU, _W_LANG, f"language({lang}) corroborates -> eu")
        if SCOPE_EU not in content_scopes:
            content_scopes.append(SCOPE_EU)
    elif lang == "pt" and SCOPE_BR not in content_scopes and SCOPE_EU not in content_scopes:
        # Portuguese with no statute marker: ambiguous BR vs PT(eu). Note it, no auto-scope.
        signals.append("language(pt) ambiguous (BR vs PT/eu) - no auto-scope without statute marker")

    # ---- URL / host STRUCTURE (corroborating; the F25 mechanism) ----------- #
    url_scopes, url_signals, params_used = url_region_signals(url, http_headers)
    signals.extend(url_signals)
    for sc in url_scopes:
        # URL adds full weight only when content is SILENT on it; otherwise it just
        # corroborates an existing content scope (so a .com EU-framed doc with a gl=us
        # param does NOT get its content overwritten - both scopes coexist, multi-scope).
        already = sc in content_scopes
        add(sc, _W_URL if not already else _W_URL * 0.4,
            f"url-scope({sc}) {'corroborates content' if already else 'adds (content silent)'}")
    if params_used:
        signals.append(f"url_params_used={params_used}")

    # ---- ASSEMBLE ---------------------------------------------------------- #
    if not weight:
        return JurisdictionScope(
            scopes=[SCOPE_UNKNOWN], primary=SCOPE_UNKNOWN, confidence=0.3,
            signals=signals + ["no jurisdiction markers (content or URL) -> unknown"],
            content_scopes=[], url_scopes=[], language_hint=lang)

    # scopes ordered by accumulated weight (desc), then alphabetically for stability.
    ordered = sorted(weight.items(), key=lambda kv: (-kv[1], kv[0]))
    scopes = [s for s, _ in ordered]
    primary = scopes[0]
    top = ordered[0][1]
    runner = ordered[1][1] if len(ordered) > 1 else 0.0
    # confidence: how decisive is the top scope's evidence + how much total signal.
    # A lone strong statute marker -> high; a single weak URL signal -> low/mid.
    total = sum(weight.values())
    conf = 0.45 + min(0.35, top * 0.10) + min(0.15, (top - runner) * 0.04)
    if primary in content_scopes:
        conf += 0.05  # content-grounded primary is more trustworthy than URL-only
    conf = round(max(0.3, min(0.97, conf)), 3)
    signals.append(f"scopes(by weight)={[(s, round(w,2)) for s,w in ordered]} primary={primary}")

    return JurisdictionScope(
        scopes=scopes, primary=primary, confidence=conf, signals=signals,
        content_scopes=[s for s in scopes if s in content_scopes],
        url_scopes=url_scopes, language_hint=lang)


# --------------------------------------------------------------------------- #
# jurisdiction_mismatch - the site/vendor pair flag (criterion 4).
# DELIBERATELY CONSERVATIVE: fire ONLY on DISJOINT scopes (eu-only vs us-only).
# Overlapping OR global scopes never mismatch.
# --------------------------------------------------------------------------- #

def _scope_family(scope: str) -> str:
    """Coarse family for the mismatch test: us-* -> 'US', eu/uk/ch -> 'EU-bloc'."""
    if scope in US_FAMILY:
        return "US"
    if scope in EU_FAMILY:
        return "EU-bloc"
    return scope  # br, ca, global, unknown stand alone


def jurisdiction_mismatch(
    site_scopes: Sequence[str],
    vendor_scopes: Sequence[str],
) -> Tuple[bool, str]:
    """Do a site doc and a vendor doc carry DISJOINT jurisdiction scopes? (criterion 4)

    Returns (is_mismatch, reason). The flag is CONSERVATIVE - it fires ONLY when the
    two scope sets cannot both be true of the same regulatory reading, i.e. one doc is
    framed for a region family the OTHER does not address at all, AND neither side is a
    GLOBAL umbrella (a global policy governs everyone, so it never mismatches), AND
    neither side is unknown (we do not flag on absence of evidence).

    Examples:
      site=[eu]  vendor=[us-ca]            -> MISMATCH (the F25 case: EU site vs US vendor)
      site=[eu]  vendor=[global, us-ca, eu]-> no mismatch (overlap on eu; vendor is global)
      site=[global, us-ca, eu] vendor=[us] -> no mismatch (global umbrella + us overlap)
      site=[eu, us-ca] vendor=[us-ca]      -> no mismatch (overlap on us-ca)
      site=[uk] vendor=[eu]                -> no mismatch (same EU-bloc family)
    """
    s = {x for x in site_scopes if x and x != SCOPE_UNKNOWN}
    v = {x for x in vendor_scopes if x and x != SCOPE_UNKNOWN}
    if not s or not v:
        return False, "no_mismatch: a side has no concrete scope (unknown/empty) -> not flagged"
    if SCOPE_GLOBAL in s or SCOPE_GLOBAL in v:
        return False, "no_mismatch: a side is a GLOBAL umbrella (governs everyone)"
    # direct scope overlap
    if s & v:
        return False, f"no_mismatch: scopes overlap on {sorted(s & v)}"
    # family overlap (uk vs eu; us vs us-ca)
    sf = {_scope_family(x) for x in s}
    vf = {_scope_family(x) for x in v}
    if sf & vf:
        return False, f"no_mismatch: scope FAMILIES overlap on {sorted(sf & vf)} (e.g. uk~eu, us~us-ca)"
    # disjoint at the family level -> mismatch
    return True, (f"MISMATCH: disjoint scopes site={sorted(s)}({sorted(sf)}) "
                  f"vs vendor={sorted(v)}({sorted(vf)})")


# --------------------------------------------------------------------------- #
# Region-VARIANT derivation (criterion 3) - MECHANISM-BASED, no per-site tables.
# Where a URL EXPOSES a region/language variant mechanism (gl=/hl= params, /en-us/ vs
# /en-gb/ locale paths, country subdomains, OR an hreflang link parsed from the page),
# derive the sibling variant URLs for >=2 regions (US + EU minimum). A URL exposing NO
# mechanism honestly yields variant_mechanism="none".
# --------------------------------------------------------------------------- #

# the canonical region targets we fetch variants for (US + EU minimum, per criterion 3).
VARIANT_TARGETS = [
    ("us", {"gl": "us", "hl": "en"}, "en-US", SCOPE_US),
    ("eu", {"gl": "de", "hl": "de"}, "de-DE", SCOPE_EU),  # de is an EU member -> eu scope
    ("uk", {"gl": "gb", "hl": "en"}, "en-GB", SCOPE_UK),
]
# locale path segment alternatives by region (generic, not per-site).
_LOCALE_BY_REGION = {"us": "en-us", "eu": "de-de", "uk": "en-gb"}


def _set_query_params(url: str, params: dict) -> str:
    from urllib.parse import urlencode, urlunparse  # noqa: PLC0415
    p = urlparse(url)
    q = dict((k, v[0]) for k, v in parse_qs(p.query).items())
    q.update(params)
    return urlunparse((p.scheme, p.netloc, p.path, p.params, urlencode(q), p.fragment))


def detect_variant_mechanism(url: str, hreflang_links: Optional[Sequence[str]] = None) -> str:
    """Which region-variant MECHANISM does this URL/page expose? (generic, no site table)

    Returns one of: gl_param | hl_param | locale_path | cctld | country_subdomain |
    hreflang | none. Used to decide whether (and how) to fetch >=2 region variants.
    """
    p = urlparse(url)
    host = (p.hostname or "").lower()
    path = (p.path or "").lower()
    qs = parse_qs(p.query or "")
    if "gl" in qs:
        return "gl_param"
    if "hl" in qs or "country" in qs or "region" in qs:
        return "hl_param"
    if _LOCALE_SEG_RX.search(path):
        return "locale_path"
    if hreflang_links:
        return "hreflang"
    # a country subdomain like us.example.com / uk.example.com (a 2-letter region label
    # as the LEFTMOST host label, where the rest is the registrable domain).
    labels = host.split(".")
    if len(labels) >= 3 and labels[0] in (set(_REGION_FROM_LOCALE) | set(_CCTLD_SCOPE) | _EU_CCTLDS):
        return "country_subdomain"
    tld = _tld(etld1(host))
    if tld in _EU_CCTLDS or tld in _CCTLD_SCOPE:
        return "cctld"  # the host itself is region-fixed; variants need a different host
    return "none"


def derive_variant_urls(url: str, hreflang_links: Optional[Sequence[str]] = None
                        ) -> List[dict]:
    """Derive sibling region-variant URLs from the mechanism the URL exposes (criterion 3).

    Returns a list of {url, variant_label, variant_mechanism, region_params_used,
    scope} for the US + EU (+ UK) variants the mechanism supports. The CANONICAL url is
    NOT included (the caller fetches it separately). A no-mechanism URL returns []
    (the caller records variant_mechanism="none"). MECHANISM-BASED - there is NO
    per-site variant table; the same code derives variants for any gl=/locale URL.

    ``hreflang_links`` (when the page exposed <link rel=alternate hreflang=...>) are used
    DIRECTLY as variant URLs (the most authoritative mechanism), tagged by their hreflang.
    """
    mech = detect_variant_mechanism(url, hreflang_links)
    out: List[dict] = []

    if mech == "hreflang" and hreflang_links:
        for link in hreflang_links:
            # parse "hreflang|url" or accept bare url; derive scope from the locale token.
            if "|" in link:
                hl, u = link.split("|", 1)
            else:
                hl, u = "", link
            hl = hl.strip().lower()
            region = hl.split("-")[-1] if "-" in hl else hl
            scope = _REGION_FROM_LOCALE.get(region) or (
                SCOPE_EU if region in _EU_CCTLDS else _CCTLD_SCOPE.get(region))
            out.append({"url": u.strip(), "variant_label": hl or region or "alt",
                        "variant_mechanism": "hreflang",
                        "region_params_used": {"hreflang": hl}, "scope": scope})
        return out

    if mech in ("gl_param", "hl_param"):
        for label, params, _locale, scope in VARIANT_TARGETS:
            out.append({"url": _set_query_params(url, params), "variant_label": label,
                        "variant_mechanism": mech, "region_params_used": dict(params),
                        "scope": scope})
        return out

    if mech == "locale_path":
        m = _LOCALE_SEG_RX.search(urlparse(url).path or "")
        if m:
            seg = m.group(0)  # the matched /xx-yy/ segment
            for label, locale in _LOCALE_BY_REGION.items():
                new_seg = seg
                # replace the locale token in-place generically (/en-gb/ -> /en-us/)
                new_seg = re.sub(r"[a-z]{2}[-_][a-z]{2}", locale, seg, flags=re.I)
                vurl = url.replace(seg, new_seg)
                scope = {"us": SCOPE_US, "eu": SCOPE_EU, "uk": SCOPE_UK}[label]
                out.append({"url": vurl, "variant_label": label,
                            "variant_mechanism": "locale_path",
                            "region_params_used": {"locale_path": locale}, "scope": scope})
        return out

    if mech == "country_subdomain":
        p = urlparse(url)
        labels = (p.hostname or "").split(".")
        rest = ".".join(labels[1:])
        for label, sub in (("us", "us"), ("eu", "de"), ("uk", "uk")):
            new_host = f"{sub}.{rest}"
            vurl = url.replace(p.hostname, new_host, 1)
            scope = {"us": SCOPE_US, "eu": SCOPE_EU, "uk": SCOPE_UK}[label]
            out.append({"url": vurl, "variant_label": label,
                        "variant_mechanism": "country_subdomain",
                        "region_params_used": {"subdomain": sub}, "scope": scope})
        return out

    # cctld / none -> no in-host mechanism to derive US+EU variants from one URL.
    return out


# --------------------------------------------------------------------------- #
# Encode/decode helpers (parity with schema.py / docvalidate.py / vendormap.py).
# --------------------------------------------------------------------------- #
_JS_ENCODER = msgspec.json.Encoder()
_JS_DECODER = msgspec.json.Decoder(JurisdictionScope)


def encode_scope(s: JurisdictionScope) -> bytes:
    return _JS_ENCODER.encode(s)


def decode_scope(data: bytes | str) -> JurisdictionScope:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return _JS_DECODER.decode(data)
