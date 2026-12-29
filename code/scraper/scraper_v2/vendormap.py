"""
scraper_v2.vendormap — EVIDENCE-BASED vendor service-policy mapping (P0-1).

WHY this exists (THE #1 research defect)
----------------------------------------
v1 mapped every third-party (vendor) domain to its parent company's GENERIC corporate
privacy policy instead of the policy that GOVERNS the observed service. The v1 census
(evidence/P0-1/v1_collapse.json) proves the collapse empirically:

  * ONE Microsoft doc stood in for 25 Microsoft domains;
  * ONE Google doc for 23 (googletagmanager / gstatic / googleapis / youtube /
    doubleclick ...);
  * ONE Adobe marketing-cloud doc for 18; ONE Amazon help page for 15.

And some mappings were flatly WRONG — the policy named a DIFFERENT, unrelated company:

  * cloudfront.net (Amazon) -> sentry.io/privacy
  * unpkg.com -> cloudflare.com/privacypolicy
  * bootstrapcdn.com -> stackpath.com  ;  amazonaws.com(Logicad) -> so-netmedia.jp

The downstream research compares a SITE's policy against the VENDOR's policy and assumes
the vendor policy governs the vendor service. v1 breaks that for the majority of pairs.

WHAT map_vendor DOES (criterion 1)
----------------------------------
Given a tp_domain, the observed service context, and a list of CANDIDATE policy
documents (each a fetched DocumentRecord-like object with url + stated-controller
evidence + a docvalidate verdict), it returns a VendorMapping:

  policy_url        the chosen candidate's URL (or None when none is admissible)
  governs_service   full | parent_corporate | unknown
  service_specific  bool — does the chosen policy scope to the specific service?
  confidence        0..1, margin-based
  rejection_reason  set when every candidate is hard-rejected (or none given)
  signals           ordered, human-readable evidence for the adversarial recompute

POLICY (criterion 1):
  * PREFER a SERVICE-specific policy when one exists among the candidates.
  * When only the parent CORPORATE doc exists, attach it but FLAG
    governs_service=parent_corporate — do NOT invent a service policy.
  * HARD-REJECT a candidate whose controlling entity cannot plausibly govern
    tp_domain (the cloudfront->sentry / unpkg->cloudflare class).

THE GENERALIZATION RULE (binding — criterion 2 + the mandate)
-------------------------------------------------------------
Logic keys on EVIDENCE, NEVER on a hardcoded vendor->policy table as the mechanism:

  1. ENTITY ALIGNMENT is computed from (a) the tp_domain's eTLD+1 brand identity and
     (b) the controlling entity the CANDIDATE POLICY itself names — extracted from the
     policy's host eTLD+1 AND the controller named in its text/footer. Alignment is a
     token/containment relation between those two, plus an acronym/initialism check.
     This is a GENERAL rule over any domain, with NO lookup of tp_domain -> a fixed URL.
  2. A small dated/sourced SEED of well-known service policies is allowed as ONE ranked
     SIGNAL only (it can BOOST a candidate's service-specificity score) — it is never
     the sole path and never a domain-keyed executable branch that selects a URL. With
     the seed empty, the mapper still works from pure evidence (the seed defaults OFF).
  3. INFRA / pure-infrastructure domains (CDNs: cloudfront, gstatic, jsdelivr, fonts)
     are often NOT data-practice recipients: governs_service=unknown is the honest
     output, NOT a forced corporate attach. Infra is detected by a GENERAL structural
     signal (cdn/static/asset host shape + an infra category hint), not a domain list.

A source grep for any manifest/tp domain finds ZERO domain-keyed executable branches:
the only domain literals here are (a) the public-suffix multi-label set (shared with
companions.py) and (b) the OPTIONAL, DEFAULT-EMPTY seed signal — neither selects a
policy URL by domain.
"""
from __future__ import annotations

import re
from typing import List, Optional, Sequence
from urllib.parse import urlparse

import msgspec

try:
    from scraper_v2 import entitynorm  # P1-7: canonical entity equivalence (no import cycle)
except ImportError:  # pragma: no cover
    import entitynorm  # type: ignore

# --------------------------------------------------------------------------- #
# Controlled vocabulary
# --------------------------------------------------------------------------- #
GOVERNS_FULL = "full"                  # the policy governs the tp service directly
GOVERNS_PARENT = "parent_corporate"    # only the parent entity-wide doc exists (honest flag)
GOVERNS_UNKNOWN = "unknown"            # infra / non-recipient / no admissible policy

GOVERNS_VALUES = (GOVERNS_FULL, GOVERNS_PARENT, GOVERNS_UNKNOWN)


class CandidatePolicy(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """One candidate vendor policy presented to map_vendor.

    Decoupled from schema.DocumentRecord so vendormap has NO import cycle and is
    unit-testable with plain structs. The pipeline adapter (build_candidate_from_doc)
    converts a fetched DocumentRecord -> CandidatePolicy.

      * ``url``                — the policy URL (final, post-redirect when known).
      * ``final_host``         — host of the FINAL url (after redirects). The redirect
                                 target host is load-bearing: a footer "Privacy Policy"
                                 that 30x-redirects into a foreign host is caught here.
      * ``stated_controller``  — the company the policy TEXT/footer names as the data
                                 controller (extracted upstream). Optional; when present
                                 it is the strongest entity-alignment evidence.
      * ``title``              — the document's own title/heading (service-scope signal).
      * ``doc_class``          — docvalidate verdict class (privacy_policy/cookie/...).
      * ``is_privacy_policy``  — docvalidate is_privacy_policy bool.
      * ``verdict_confidence`` — docvalidate confidence.
      * ``text_excerpt``       — a short excerpt of cleaned text for controller mining
                                 when stated_controller was not pre-extracted.
      * ``source``             — where the candidate came from (footer/tracker_radar/
                                 seed/observed). Provenance only; not a selection key.
    """
    url: str
    final_host: Optional[str] = None
    stated_controller: Optional[str] = None
    title: Optional[str] = None
    doc_class: Optional[str] = None
    is_privacy_policy: Optional[bool] = None
    verdict_confidence: Optional[float] = None
    text_excerpt: Optional[str] = None
    source: Optional[str] = None


class RankedCandidate(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """One ranked vendor-policy candidate in map_vendor's decision (v16 / P1-8 F59).

    map_vendor scores EVERY candidate policy URL it is given (alignment + service-
    specificity) and picks the best aligned one. v1 — and v2 before P1-8 — kept only
    the WINNER's url; every LOSER (its score, why it lost) vanished. This struct is the
    per-candidate trail so the pipeline can persist the COMPLETE attempt history (winner
    AND losers) and a verifier can replay WHY each runner-up lost with NO re-fetch:

      * ``url`` — the candidate policy URL considered.
      * ``source`` — where it came from (footer/tracker_radar/seed/observed/...).
      * ``aligned`` — did its controller align with the tp_domain? (the hard gate)
      * ``align_reason`` — the alignment adjudication (why aligned / why not).
      * ``service_specific`` / ``service_score`` — service-vs-parent evidence.
      * ``is_privacy_policy`` / ``doc_class`` / ``verdict_confidence`` — the doc verdict.
      * ``http_status`` — the candidate's fetch status (set by the pipeline adapter).
      * ``selected`` — did THIS candidate win the mapping?
      * ``rejection_reason`` — why it lost (None for the winner): not_aligned /
        lost_to_higher_rank / not_privacy_policy / ...
    """
    url: str
    source: Optional[str] = None
    aligned: bool = False
    align_reason: Optional[str] = None
    service_specific: bool = False
    service_score: float = 0.0
    is_privacy_policy: Optional[bool] = None
    doc_class: Optional[str] = None
    verdict_confidence: Optional[float] = None
    http_status: Optional[int] = None
    selected: bool = False
    rejection_reason: Optional[str] = None


class VendorMapping(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """The mapping decision for ONE tp_domain (criterion 1 output shape)."""
    tp_domain: str
    policy_url: Optional[str] = None
    governs_service: str = GOVERNS_UNKNOWN
    service_specific: bool = False
    confidence: float = 0.0
    rejection_reason: Optional[str] = None
    signals: List[str] = msgspec.field(default_factory=list)
    # the controlling entity we inferred for tp_domain + for the chosen policy (audit).
    tp_entity_token: Optional[str] = None
    policy_entity_token: Optional[str] = None
    is_infrastructure: bool = False
    # v16 / P1-8: the COMPLETE per-candidate ranked trail (winner + every loser). The
    # pipeline persists this on ThirdPartyRecord.lookup so the F59 trail is end-to-end
    # for the vendor-mapping path, replayable with no re-fetch. Default [] keeps every
    # prior record decodable (back-compat).
    ranked_candidates: List[RankedCandidate] = msgspec.field(default_factory=list)


# --------------------------------------------------------------------------- #
# eTLD+1 — delegates to the SINGLE pinned-PSL reducer (P2-2 / F65). No embedded
# suffix set here; scraper_v2.psl is the one mechanism, the committed PSL is the pin.
# --------------------------------------------------------------------------- #
from scraper_v2 import psl as _psl  # noqa: E402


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


# --------------------------------------------------------------------------- #
# Brand-token extraction + alignment (the entity-alignment EVIDENCE engine).
# A brand token is the eTLD+1's second-level label with generic corp/CDN noise
# stripped; for a STATED controller string it is the salient company word.
# --------------------------------------------------------------------------- #
_CORP_NOISE = frozenset({
    "inc", "incorporated", "llc", "ltd", "limited", "corp", "corporation", "co",
    "company", "gmbh", "sa", "sas", "srl", "bv", "plc", "lp", "llp", "group",
    "holdings", "technologies", "technology", "tech", "labs", "lab", "software",
    "solutions", "systems", "services", "media", "digital", "global", "international",
    "the", "and", "of", "a", "an", "dba", "ag", "spa", "ab", "oy", "as", "pty",
})
# host-noise: substrings that are infrastructure decoration, not the brand.
_HOST_NOISE = frozenset({
    "cdn", "static", "assets", "asset", "img", "imgs", "images", "image", "media",
    "edge", "cloud", "api", "apis", "app", "apps", "www", "net", "co", "secure",
    "ssl", "files", "content", "cache", "use", "js", "css", "fonts", "font",
})


def brand_token(s: str, *, is_host: bool = False) -> str:
    """Extract the salient brand token from a host SLD or a controller name.

    For a host: take the eTLD+1's second-level label (per the pinned PSL — so a private
    suffix like ``cloudfront.net`` makes ``cdn.cloudfront.net`` its OWN registrable, SLD
    ``cdn``), strip leading/trailing infra decoration (``ssl-images-amazon`` -> ``amazon``
    via the trailing-token rule below). For a controller name: the first non-noise word.
    Returns "" when nothing salient remains.
    """
    if not s:
        return ""
    if is_host:
        e1 = etld1(_host(s) or s)
        sld = e1.split(".")[0] if e1 else ""
        # hyphenated SLDs (ssl-images-amazon) -> pick the LAST non-noise part, which is
        # almost always the brand (amazon), not the leading infra word (ssl/images).
        parts = [p for p in re.split(r"[-_]", sld) if p]
        parts = [p for p in parts if p not in _HOST_NOISE] or parts
        return parts[-1] if parts else sld
    # controller name: words, strip corp noise, take the first salient word.
    words = re.split(r"[\s,./_-]+", s.lower())
    words = [w for w in words if w and w not in _CORP_NOISE and not w.isdigit()
             and len(w) >= 2]
    return words[0] if words else ""


def _acronym(s: str) -> str:
    """Initialism of a multi-word controller (Real Time Bidding House -> rtbh)."""
    words = [w for w in re.split(r"[\s,./_-]+", s.lower())
             if w and w not in _CORP_NOISE and len(w) >= 2]
    return "".join(w[0] for w in words) if len(words) >= 2 else ""


def tokens_align(a: str, b: str) -> bool:
    """Do two brand tokens plausibly name the SAME company? (the alignment relation)

    True when: exact equal; OR one is a >=4-char substring of the other (subbrand /
    rebrand families: ``google`` in ``googletagmanager``); OR a short prefix overlap
    of >=5 chars for longer tokens. Deliberately conservative on SHORT tokens (a 3-char
    coincidence is not alignment).
    """
    if not a or not b:
        return False
    if a == b:
        return True
    if len(a) >= 4 and len(b) >= 4 and (a in b or b in a):
        return True
    # NOTE: no loose shared-prefix rule. "partnerlinks" vs "partnerstack" share the
    # prefix "partner" but are DIFFERENT companies; a prefix heuristic produces
    # false alignments (and would defeat the hard-reject). Alignment requires exact
    # equality or a >=4-char containment relationship (sub-brand families), nothing
    # looser.
    return False


# --------------------------------------------------------------------------- #
# Stated-controller mining from policy text (when not pre-extracted upstream).
# A privacy policy names its data controller; we mine the FIRST such mention.
# Multilingual, evidence-based — NOT a vendor table.
#
# CAPITALISATION MATTERS (P0-1 iter 2 fix): a company NAME in running prose is
# Capitalised ("Google", "Functional Software, Inc."). The trigger phrases are matched
# case-INSENSITIVELY, but the captured NAME must carry a GENUINE uppercase initial — so
# we keep the trigger groups under re.I yet apply the capture group case-SENSITIVELY
# (the ``(?-i:...)`` inline flag). Without this, re.I voided the ``[A-Z]`` constraint and
# the miner grabbed lowercase noise that trailed the trigger (e.g. "... is the data
# controller legal_basis_vocab" → "legal_basis_vocab"), corrupting entity alignment.
# --------------------------------------------------------------------------- #
# a Capitalised company-name token sequence (case-SENSITIVE: a real uppercase initial).
_NAME = r"(?-i:[A-Z][\w&.\-]*(?:\s+(?:and\s+|of\s+|the\s+)?[A-Z][\w&.\-]*){0,4})"
# TRAILING-name triggers: "<trigger> <Name>" (the name FOLLOWS the trigger phrase).
_CONTROLLER_TRAILING_RX = re.compile(
    r"(?:data controller(?: is| is the company)?:?|"
    r"controller of your (?:personal )?data is|"
    r"this (?:privacy )?(?:policy|notice|statement) (?:applies to|is provided by|describes how)|"
    r"(?:is |are )?(?:operated|provided|owned|controlled|published) by|"
    r"©\s*\d{0,4}\s*|copyright\s*\d{0,4}\s*|a service (?:of|provided by)|"
    r"responsable du traitement (?:est|:)?|verantwortliche(?:r)? stelle (?:ist|:)?|"
    r"responsable del tratamiento (?:es|:)?)\s*"
    r"[\"'“]?(" + _NAME + r")",
    re.I)
# LEADING-name pattern: "<Name> is the/our data controller" / "<Name> ... collect(s)" —
# the company NAMES ITSELF first, then states its controller role. The very common
# phrasing "Google is the data controller" / "At Automattic, we ..." puts the brand
# BEFORE the trigger. Case-sensitive name, trigger under re.I.
_CONTROLLER_LEADING_RX = re.compile(
    r"(" + _NAME + r")"
    r"(?i:[\s,]*(?:,?\s*inc\.?|,?\s*llc|,?\s*ltd\.?|,?\s*gmbh)?\s*"
    r"(?:is|are)\s+(?:the\s+)?(?:data\s+)?controller\b)")


def mine_controller(text: str) -> Optional[str]:
    """Best-effort extract the named controlling company from policy text. Optional.

    Tries the LEADING-name phrasing ("<Brand> is the data controller") first — it is the
    most reliable, least noise-prone form — then the TRAILING-name triggers. The captured
    name must carry a genuine uppercase initial (case-sensitive) and reduce to a real
    brand token; otherwise we return None (a verdict-signal proxy with no real name yields
    None, so alignment falls back to the policy HOST brand, not random noise).
    """
    if not text:
        return None
    for rx in (_CONTROLLER_LEADING_RX, _CONTROLLER_TRAILING_RX):
        m = rx.search(text)
        if m:
            cand = m.group(1).strip().strip("\"'“”.,")
            if cand and brand_token(cand):
                return cand
    return None


# --------------------------------------------------------------------------- #
# Infrastructure / non-recipient detection (GENERAL structural signal).
# A pure-infra host (CDN / static asset / object store) is often NOT a data-practice
# recipient: we honestly return governs_service=unknown rather than force a policy.
# Detected by host SHAPE (cdn/static/edge labels, object-store patterns) + the observed
# category hint (CDN / Embedded Content with no Advertising/Analytics) — NOT a list.
# --------------------------------------------------------------------------- #
# Infra host SHAPE: a host LABEL (delimited by . - _ or string boundary) that IS a
# GENERIC infrastructure word — NOT a substring inside a brand, and NOT a vendor name.
# "cdn.example.com" / "static-assets.x.com" / "x.edgecache.net" match; "aspnetcdn.com" /
# "adobecqms.net" do NOT (their SLD is a brand that merely contains the letters "cdn"/
# "cqms"). These are STRUCTURAL markers (a generic CDN/asset/object-store vocabulary),
# NOT a vendor allowlist — there are deliberately NO brand names here (gstatic/fbcdn/
# cloudfront are caught by the CATEGORY signal, not a hardcoded host token). This keeps
# the infra detector general: any new CDN with a cdn/static/edge label is recognised.
_INFRA_LABEL = (r"cdn[0-9]*|cdnjs|static|assets?|edge[a-z]*|imgs?|images?|fonts?|"
                r"cache|caching|objects?|storage|bucket|blob|media[0-9]*|"
                r"downloads?")
# BUG-B FIX (P0-1 iter 2): the infra LABEL is a structural marker ONLY when it is a
# SUBDOMAIN label or sits INSIDE the registrable name — NEVER when it is the TLD /
# public-suffix label itself. The old regex anchored on ``(?:[._-]|$)`` which let a
# gTLD/SLD trailing label trip the detector: ``mybrand.media`` / ``acme.storage`` /
# ``foo.download`` (real registrable domains on the .media/.storage/.download gTLDs)
# were mis-flagged infrastructure → a non-recipient false-positive in production. We now
# require the matched infra label to be FOLLOWED by another dot-delimited label (i.e. it
# is NOT the last label of the host) OR be glued INSIDE the registrable label by a
# hyphen/underscore (``static-assets.x.com`` keeps matching on ``static``). A bare TLD
# match (``…\.media$``) no longer fires. The eTLD+1's own SLD ``label`` (e.g. a host that
# literally IS ``cdn.com``) is also handled: the SLD is checked against the registrable
# name separately below, so a *sub*-domain ``cdn.x.com`` matches but the *registrable*
# ``cdn.com`` does not auto-trip as a non-recipient on host-shape alone.
_INFRA_HOST_RX = re.compile(
    # (a) the label is INSIDE the registrable name, glued by a hyphen/underscore, e.g.
    #     "static-assets" / "img-cache"  — match on either side of the glue;
    # (b) the label is a proper SUBDOMAIN label: preceded by start/dot/hyphen/underscore
    #     AND FOLLOWED BY A DOT (there is at least one more label after it) — so it is
    #     never the trailing TLD/SLD label.  "cdn.example.com" matches on "cdn."; a bare
    #     "example.media" does NOT (media is the final label).
    r"(?:[._-](?:" + _INFRA_LABEL + r")[._-])"      # glued inside the host (both sides)
    r"|(?:^(?:" + _INFRA_LABEL + r")[._-])"          # leading subdomain label (cdn.x.com)
    r"|(?:[._-](?:" + _INFRA_LABEL + r")-)"          # label hyphen-joined into SLD
    r"|(?:^(?:" + _INFRA_LABEL + r")-)",             # leading label hyphen-joined
    re.I)
# pure-infra category set: when the OBSERVED categories are ALL infra-ish, the host is
# very likely a non-recipient. Advertising / Analytics / Social presence flips it back.
_INFRA_CATEGORIES = frozenset({
    "cdn", "content delivery network", "embedded content", "online storage",
    "non-tracking", "fonts", "static content", "hosting",
})
_TRACKING_CATEGORIES = frozenset({
    "advertising", "analytics", "audience measurement", "ad motivated tracking",
    "third-party analytics marketing", "social - share", "social network",
    "session replay", "tag manager", "data broker", "ad fraud", "action pixels",
    "site analytics", "customer interaction",
})


def looks_infrastructure(tp_domain: str, categories: Optional[Sequence[str]] = None,
                         service_context: Optional[dict] = None) -> tuple[bool, str]:
    """Is tp_domain pure infrastructure (a likely non-recipient)? GENERAL signal.

    Returns (is_infra, reason). Two independent signals; either fires:
      * HOST-SHAPE: the host matches the infra-host regex (cdn/static/edge/object-store
        labels or a well-known infra host SHAPE token).
      * CATEGORY: the observed categories are infra-ish AND carry NO tracking category.
    A tracking category (advertising/analytics/social/tag-manager) VETOES the host-shape
    signal — an ad CDN like 2mdn IS a data-practice recipient despite the CDN shape.
    """
    host = _host(tp_domain) or tp_domain
    cats = {c.strip().lower() for c in (categories or []) if c}
    has_tracking = bool(cats & _TRACKING_CATEGORIES)
    host_infra = bool(_INFRA_HOST_RX.search(host))
    cat_infra = bool(cats) and cats.issubset(_INFRA_CATEGORIES) and not has_tracking
    if host_infra and not has_tracking:
        return True, f"infra_host_shape({host}) & no_tracking_category"
    if cat_infra:
        return True, f"infra_categories({sorted(cats)}) & no_tracking_category"
    if host_infra and has_tracking:
        return False, f"infra_host_shape but tracking_category present -> recipient"
    return False, "not_infrastructure"


# --------------------------------------------------------------------------- #
# Service-specificity decision (criterion: prefer a SERVICE policy over the parent doc).
#
# P0-1 ITER-2 REDESIGN — robust to REAL corporate-boilerplate policy text.
# -----------------------------------------------------------------------------
# The iter-1 signal was tuned to CLEAN SYNTHETIC eval text and broke on real corporate
# policies: a long-tail vendor's OWN /privacy commonly opens "Acme, Inc. and its
# affiliates collect ... across all our products and services" — generic legal
# boilerplate present in nearly every corporate privacy policy, INCLUDING the policy of a
# single-service vendor that publishes it on its own domain. The old scorer SUBTRACTED
# 1.5 for that boilerplate, which dropped an own-host policy below the threshold and
# mis-flagged 7/9 long-tail service vendors as parent_corporate.
#
# The fix makes the decision PRIMARILY STRUCTURAL/host-based, and treats policy TEXT as
# POSITIVE-only evidence (boilerplate is NON-evidence, never mis-evidence):
#
#   STRUCTURE (decisive, boilerplate-immune):
#     * a policy on the tp's OWN eTLD+1  -> SERVICE-GOVERNING regardless of any
#       "and its affiliates" boilerplate (it is THAT vendor's own service policy);
#     * a generic /privacy on a DIFFERENT (parent) host -> parent_corporate;
#     * a parent-host PRODUCT path is service-specific ONLY when the product segment
#       token matches the tp brand token (Adobe's /privacy/marketing-cloud is NOT
#       demdex.net's service policy).
#
#   TEXT (corroborating, positive-only):
#     * EXPLICIT service-scoping ("this notice covers the X service/SDK/API/product")
#       is POSITIVE evidence that can lift a NON-own-host policy toward service-specific;
#     * corporate boilerplate ("and its affiliates", "across all our products") is
#       NON-EVIDENCE: it neither flips a correct parent_corporate flag NOR fabricates a
#       service-specific claim. On its OWN it is consistent with a single-service
#       vendor's own policy, so it carries ZERO weight on an own-host policy. It only
#       weakly corroborates parent_corporate on a host that is ALREADY a generic
#       cross-host /privacy (it cannot create that classification by itself).
#
#   DEFAULT when evidence is weak -> parent_corporate (flagged), never a false
#   service_specific=true.
# --------------------------------------------------------------------------- #
# POSITIVE service-scoping: the policy NAMES/SCOPES itself to a specific product/service.
# Requires a concrete service noun tied to "this/the <service>" framing — boilerplate
# "our services" (plural, entity-wide) deliberately does NOT match.
_SERVICE_SCOPE_RX = re.compile(
    r"\bthis (?:privacy )?(?:policy|notice|statement) (?:applies to|covers|describes|is "
    r"for|governs) (?:the |our |your use of (?:the |our )?)?"
    r"(?:[\w&.\- ]{0,40}?)?(service|product|application|app|sdk|api|platform|tool|"
    r"plugin|widget|extension|integration)\b|"
    r"\bthis (service|product|application|app|sdk|api|platform|sdk|tool)\b|"
    r"\b(?:the )?(service|product|sdk|api|platform) (?:described|covered|referenced) "
    r"(?:in|by|on) this\b|"
    r"\bspecific to (?:this |our )?(service|product|sdk|api|platform)\b",
    re.I)
# corporate / entity-wide boilerplate — NON-EVIDENCE (see redesign note). Detected only
# so we can EXPLICITLY label it as boilerplate in the signals and refuse to let it create
# a service-specific OR (on an own host) a parent_corporate flag. It never SUBTRACTS from
# an own-host policy.
_CORPORATE_SCOPE_RX = re.compile(
    r"\b(and (its|our) (affiliates|subsidiaries|family of companies|group companies))\b|"
    r"\bacross (all )?(our|the company('s)?) (products|services|sites)\b|"
    r"\bthis policy applies to all\b|\bglobal privacy (statement|policy)\b|"
    r"\bcorporate privacy\b|\bcompany[- ]wide\b",
    re.I)
# a GENERIC corporate-privacy path: the privacy leaf with optional legal/locale/privacy
# wrappers and a trailing filename. These are the entity-wide doc, NOT service-scoped.
# Matches /privacy, /en-us/privacystatement, /legal/privacy/privacy-policy.html,
# /company/privacy/, /privacypolicy/ — i.e. any path whose every segment is a generic
# legal/privacy word (NO product token, which _SERVICE_PATH_RX detects separately).
_GENERIC_WRAP = r"(?:legal|company|about|policies|corporate|en|us|gb|uk|intl|[a-z]{2}(?:[-_][a-z]{2})?)"
_GENERIC_POLICY_PATH_RX = re.compile(
    r"^/(?:" + _GENERIC_WRAP + r"/)*"                        # generic wrappers/locales
    r"privacy(?:[-_]?(?:policy|notice|statement|center|centre))?"  # privacy leaf seg
    r"(?:/privacy(?:[-_]?(?:policy|notice|statement))?)?"    # optional privacy/privacy-policy
    r"(?:\.(?:html?|php|aspx?))?/?$",                        # optional filename
    re.I)
# a SERVICE/PRODUCT token in the path: a named product segment before the privacy leaf
# (/ads/privacy, /sdk-privacy, /maps/privacy, /products/<x>/privacy). This is what makes
# a policy service-scoped rather than entity-wide.
_SERVICE_PATH_RX = re.compile(
    r"/(?:ads?|adsense|sdk|api|maps|cloud|workspace|analytics|pay|wallet|"
    r"developers?|products?|platform|services?|business|enterprise|marketing|"
    r"commerce|dmp|cdp|tag[-_]?manager)[-_/]", re.I)


def _service_specificity(tp_domain: str, cand: CandidatePolicy,
                         seed_hit: bool) -> tuple[bool, float, List[str]]:
    """Decide whether ``cand`` is SERVICE-specific (vs the parent corporate doc).

    Returns (is_service_specific, score, signals). STRUCTURE is decisive and immune to
    corporate boilerplate; policy TEXT is positive-only corroboration. The honest default
    on weak evidence is parent_corporate (is_specific False).
    """
    sig: List[str] = []
    score = 0.0
    tp_e1 = etld1(_host(tp_domain) or tp_domain)
    cand_host = cand.final_host or _host(cand.url)
    cand_e1 = etld1(cand_host)
    path = (urlparse(cand.url).path or "").lower()
    tp_tok = brand_token(tp_domain, is_host=True)
    blob = (cand.text_excerpt or "")
    has_corp_boiler = bool(_CORPORATE_SCOPE_RX.search(blob))
    has_service_scope = bool(_SERVICE_SCOPE_RX.search(blob))

    # (1) STRUCTURAL: hosted on the vendor's OWN eTLD+1 — the DECISIVE, boilerplate-IMMUNE
    # service signal. A privacy policy a vendor publishes on its OWN registrable domain
    # governs THAT vendor's service, period — even when its text opens with the universal
    # "and its affiliates / across all our products and services" corporate boilerplate
    # (single-service vendors carry that boilerplate too). On the own host we therefore
    # IGNORE corporate boilerplate entirely: it is NON-evidence, not a penalty.
    own_host = bool(cand_e1 and cand_e1 == tp_e1)
    if own_host:
        score += 3.0
        sig.append(f"policy_on_own_etld1({cand_e1}) [structural: service-governing]")
        if has_corp_boiler:
            sig.append("corporate_boilerplate_present_but_IGNORED_on_own_host "
                       "(non-evidence: vendor's own service policy)")
        if has_service_scope:
            sig.append("text_scopes_to_this_service(+corroborating)")
        is_specific = True   # structural own-host evidence is sufficient and decisive
        return is_specific, score, sig

    # ---- NOT on the own host: this is a CROSS-HOST candidate. ---------------- #
    # (2) STRUCTURAL: a PARENT-host policy whose path names a product segment that MATCHES
    # the tp's OWN brand/service token (tp=youtube-nocookie.com & path=/youtube/privacy).
    # A product path naming a DIFFERENT product (Adobe's /privacy/marketing-cloud for tp
    # demdex.net) is NOT service-specific to the tp — it is the parent's doc for ANOTHER
    # service. So a parent-host product path counts ONLY when the segment aligns with tp.
    product_path_matches = False
    if _SERVICE_PATH_RX.search(path) and re.search(
            r"privacy|datenschutz|confidential", path):
        seg = _SERVICE_PATH_RX.search(path).group(0).strip("/-_")
        if tp_tok and tokens_align(tp_tok, seg):
            product_path_matches = True
            score += 2.0
            sig.append(f"parent_host_product_path_matches_tp({seg}) [structural]")
        else:
            sig.append(f"parent_host_product_path({seg}) but != tp brand "
                       f"-> NOT service-specific (different product)")

    # (3) TEXT (positive-only): EXPLICIT service-scoping on a cross-host policy is POSITIVE
    # evidence the doc is about the tp's specific service. Boilerplate is NOT credited.
    if has_service_scope:
        score += 1.0
        sig.append("text_explicitly_scopes_to_a_specific_service(+positive)")

    # (4) STRUCTURAL: a generic /privacy on a DIFFERENT (parent) host = corporate signal.
    # This is the parent-corporate shape. We do NOT subtract for boilerplate (it is
    # non-evidence); we simply note the generic cross-host shape, which on its own keeps
    # the candidate below the service-specific threshold (the honest parent default).
    if _GENERIC_POLICY_PATH_RX.match(path or "/"):
        sig.append("generic_privacy_path_on_parent_host [structural: parent_corporate]")
        if has_corp_boiler:
            sig.append("corporate_boilerplate_corroborates_parent_corporate")

    # (5) the OPTIONAL seed signal (one ranked signal, never the sole path).
    if seed_hit:
        score += 2.0
        sig.append("seed_known_service_policy(+ranked_signal)")

    # service-specific on a CROSS-HOST candidate requires POSITIVE structural/text
    # evidence (a matching product path or explicit service-scoping or seed) — never
    # boilerplate, never absence-of-corporate-language. Threshold 2.0 = a matching
    # product path, OR a seed hit, OR explicit service-scoping plus any corroboration.
    is_specific = score >= 2.0
    return is_specific, score, sig


# --------------------------------------------------------------------------- #
# OPTIONAL seed of known SERVICE policies (criterion 1/2: ONE ranked signal only).
# DEFAULT EMPTY. When populated (dated/sourced), a tp eTLD+1 here BOOSTS a candidate's
# service-specificity score IF that candidate's URL matches the seeded service URL — it
# never SELECTS a URL on its own and the mapper is fully functional with it empty.
# This is NOT a vendor->policy mechanism: it cannot produce a mapping by itself.
# --------------------------------------------------------------------------- #
DEFAULT_SEED: dict = {}  # e.g. {"stripe.com": {"service_policy_substr": "/privacy", "as_of": "2026-06"}}


def _seed_hit(tp_domain: str, cand: CandidatePolicy, seed: dict) -> bool:
    if not seed:
        return False
    tp_e1 = etld1(_host(tp_domain) or tp_domain)
    entry = seed.get(tp_e1)
    if not entry:
        return False
    substr = (entry.get("service_policy_substr") or "").lower()
    return bool(substr) and substr in (cand.url or "").lower()


# --------------------------------------------------------------------------- #
# Entity alignment between tp_domain and a candidate policy's controller.
# --------------------------------------------------------------------------- #
def _policy_entity_token(cand: CandidatePolicy) -> str:
    """The controlling-entity token a candidate policy evidences.

    Priority: the STATED controller (text/footer) — the strongest evidence — else the
    policy's FINAL host eTLD+1 SLD. Mining from text_excerpt as a fallback.
    """
    controller = cand.stated_controller or (
        mine_controller(cand.text_excerpt) if cand.text_excerpt else None)
    if controller:
        tok = brand_token(controller)
        if tok:
            return tok
    host = cand.final_host or _host(cand.url)
    return brand_token(host, is_host=True)


def _alignment(tp_domain: str, cand: CandidatePolicy,
               observed_owner: Optional[str] = None) -> tuple[bool, str, str, str]:
    """Does the candidate's controller plausibly govern tp_domain? (EVIDENCE).

    Returns (aligned, tp_token, policy_token, reason). Aligned when ANY of:
      * the policy is hosted on the tp's OWN eTLD+1 (strongest);
      * the tp's brand token aligns with the policy controller token;
      * the OBSERVED OWNER of the tp (from the crawl's tracker attribution, passed in
        observed_service_context["entity"]) aligns with the policy controller token.
        This is EVIDENCE, not a vendor->policy table: doubleclick.net's observed owner
        is "Google LLC", the policy controller is "Google" -> aligned. cloudfront.net's
        observed owner is "Amazon", the policy controller is "Sentry" -> NOT aligned ->
        the mismatch (and thus the hard-reject) still falls out of the GENERAL rule. The
        observed owner is the SAME evidence a human auditor uses; the mapper never maps a
        domain to a URL by table — it only checks whether the candidate's controller
        matches the domain's observed ownership.
      * an acronym/initialism match.

    The observed owner ALIGNS but is CROSS-HOST -> still aligned (it is the parent
    family); the SERVICE-vs-PARENT distinction is decided separately by scope scoring.
    """
    tp_tok = brand_token(tp_domain, is_host=True)
    pol_tok = _policy_entity_token(cand)
    owner_tok = brand_token(observed_owner) if observed_owner else ""
    tp_e1 = etld1(_host(tp_domain) or tp_domain)
    cand_e1 = etld1(cand.final_host or _host(cand.url))

    if cand_e1 and cand_e1 == tp_e1:
        return True, tp_tok, pol_tok, f"policy_on_own_etld1({cand_e1})"
    if tokens_align(tp_tok, pol_tok):
        return True, tp_tok, pol_tok, f"brand_tokens_align({tp_tok}~{pol_tok})"
    if owner_tok and tokens_align(owner_tok, pol_tok):
        return True, tp_tok, pol_tok, (
            f"observed_owner_aligns(owner={owner_tok}~policy={pol_tok})")
    # P1-7 / F30: CANONICAL-ENTITY equivalence of the observed owner and the policy's STATED
    # controller. brand_token already strips common English corp noise, but entitynorm folds
    # multilingual legal suffixes / unicode / &-and so "Criteo SA" == "Criteo S.A." and
    # "Société Générale" == "Societe Generale S.A." align where the bare token compare might
    # not. CONSERVATIVE: only the SAFE base-equality path of same_entity is used (no
    # corroborated containment here — alignment must not over-merge two distinct owners).
    ctrl_name = cand.stated_controller or ""
    if observed_owner and ctrl_name and entitynorm.same_entity(observed_owner, ctrl_name):
        return True, tp_tok, pol_tok, (
            f"canonical_entity_equiv(owner~policy_controller via entitynorm)")
    # acronym/initialism: aligns the controller's initialism to the tp token.
    ctrl = cand.stated_controller or ""
    acr = _acronym(ctrl)
    if acr and tokens_align(tp_tok, acr):
        return True, tp_tok, pol_tok, f"acronym_align({tp_tok}~{acr})"
    # observed-owner acronym (e.g. owner "Real Time Bidding" -> rtb matches tp token)
    owner_acr = _acronym(observed_owner) if observed_owner else ""
    if owner_acr and tokens_align(owner_acr, pol_tok):
        return True, tp_tok, pol_tok, f"observed_owner_acronym_aligns({owner_acr}~{pol_tok})"
    mm = f"entity_mismatch(tp={tp_tok!r}"
    if owner_tok:
        mm += f" owner={owner_tok!r}"
    mm += f" policy={pol_tok!r})"
    return False, tp_tok, pol_tok, mm


# --------------------------------------------------------------------------- #
# Per-candidate ranked-trail builders (v16 / P1-8 F59). Convert the internal
# ``scored`` rows (and the raw candidate list for the infra branch) into the
# RankedCandidate trail the pipeline persists — winner + EVERY loser, each tagged
# with why it lost. Pure: no fetch, no schema import.
# --------------------------------------------------------------------------- #

def _build_ranked_trail(scored: list, *, winner: Optional[dict]) -> List[RankedCandidate]:
    """Build the RankedCandidate trail from the scored rows (the alignment branch).

    The ``winner`` row (or None on a hard-reject) is marked selected; every other row
    is a loser with a precise rejection reason: NOT aligned, or aligned-but-lost-the-rank,
    or not-a-privacy-policy. http_status is filled later by the pipeline adapter (it
    knows the fetched DocumentRecord) — None here is honest (map_vendor never fetched).
    """
    out: List[RankedCandidate] = []
    winner_cand = winner["cand"] if winner else None
    for s in scored:
        c = s["cand"]
        is_winner = winner_cand is not None and c is winner_cand
        if is_winner:
            reason = None
        elif not s["aligned"]:
            reason = f"not_aligned: {s['align_reason']}"
        elif winner is not None:
            # aligned but did not win the rank: a stronger aligned candidate beat it.
            reason = "lost_to_higher_rank(aligned_but_not_best)"
            if not s["is_pp"]:
                reason = "aligned_but_not_privacy_policy(class=%s)" % (c.doc_class,)
        else:
            reason = f"not_aligned: {s['align_reason']}"
        out.append(RankedCandidate(
            url=c.url, source=c.source, aligned=bool(s["aligned"]),
            align_reason=s["align_reason"], service_specific=bool(s["service_specific"]),
            service_score=float(s["service_score"]), is_privacy_policy=c.is_privacy_policy,
            doc_class=c.doc_class, verdict_confidence=c.verdict_confidence,
            selected=is_winner, rejection_reason=reason))
    return out


def _build_infra_trail(cands: Sequence[CandidatePolicy], *,
                       winner: Optional[CandidatePolicy]) -> List[RankedCandidate]:
    """Build a minimal RankedCandidate trail for the infrastructure branch.

    The tp domain was classified infrastructure/non-recipient. If an own-domain policy
    was surfaced it is the winner (governs=unknown); the rest are losers tagged
    infra-dominated. Keeps the trail complete even on the early infra return.
    """
    out: List[RankedCandidate] = []
    for c in cands:
        is_winner = winner is not None and c is winner
        reason = None if is_winner else "infrastructure_non_recipient(not_surfaced)"
        out.append(RankedCandidate(
            url=c.url, source=c.source, aligned=False, align_reason=None,
            service_specific=False, service_score=0.0,
            is_privacy_policy=c.is_privacy_policy, doc_class=c.doc_class,
            verdict_confidence=c.verdict_confidence,
            selected=is_winner, rejection_reason=reason))
    return out


# --------------------------------------------------------------------------- #
# THE PUBLIC ENTRY POINT.
# --------------------------------------------------------------------------- #
def map_vendor(
    tp_domain: str,
    observed_service_context: Optional[dict] = None,
    candidate_policy_docs: Optional[Sequence[CandidatePolicy]] = None,
    *,
    seed: Optional[dict] = None,
) -> VendorMapping:
    """Map a third-party domain to the policy that GOVERNS its service (criterion 1).

    ``observed_service_context`` carries the OBSERVED evidence about the tp on the site:
    ``{"categories": [...], "prevalence": float, "site": str}``. Used only for the
    GENERAL infra/non-recipient signal — never as a selection key.

    ``candidate_policy_docs`` is the list of CandidatePolicy the upstream stage fetched +
    validated (footer links, tracker-radar policy_url, the vendor's own /privacy, etc.).
    map_vendor RANKS them by evidence and picks the best admissible one; it NEVER invents
    a URL. With NO candidates, the result is governs_service=unknown (honest absence).

    ``seed`` overrides DEFAULT_SEED (the optional one-ranked-signal seed); default OFF.
    """
    seed = DEFAULT_SEED if seed is None else seed
    ctx = observed_service_context or {}
    cands = list(candidate_policy_docs or [])
    signals: List[str] = []
    tp_tok = brand_token(tp_domain, is_host=True)

    # ---- 1. INFRA / NON-RECIPIENT (GENERAL signal) -------------------------- #
    is_infra, infra_reason = looks_infrastructure(
        tp_domain, ctx.get("categories"), ctx)
    if is_infra:
        signals.append(f"infrastructure: {infra_reason}")
        # Even infra MAY carry a real own-domain policy; if a candidate is on the tp's
        # OWN eTLD+1 AND is a privacy policy, we surface it but keep governs=unknown
        # (the non-recipient flag dominates — P1-2 owns the full taxonomy). We do NOT
        # force a parent corporate doc onto infra.
        own = _best_own_domain_privacy(tp_domain, cands)
        if own is not None:
            signals.append(f"infra_but_own_domain_policy_present({own.url}) "
                           f"-> surfaced, governs=unknown (non-recipient flag dominates)")
            # v16/P1-8: a minimal per-candidate trail — the own-domain policy is the
            # surfaced winner; the rest are losers (infra-dominated / not-own-domain).
            ranked_infra = _build_infra_trail(cands, winner=own)
            return VendorMapping(
                tp_domain=tp_domain, policy_url=own.url,
                governs_service=GOVERNS_UNKNOWN, service_specific=False,
                confidence=0.45, rejection_reason=None, signals=signals,
                tp_entity_token=tp_tok,
                policy_entity_token=_policy_entity_token(own), is_infrastructure=True,
                ranked_candidates=ranked_infra)
        return VendorMapping(
            tp_domain=tp_domain, policy_url=None, governs_service=GOVERNS_UNKNOWN,
            service_specific=False, confidence=0.6,
            rejection_reason="infrastructure_non_recipient", signals=signals,
            tp_entity_token=tp_tok, is_infrastructure=True,
            ranked_candidates=_build_infra_trail(cands, winner=None))

    # ---- 2. no candidates -> honest unknown -------------------------------- #
    if not cands:
        signals.append("no_candidate_policy_docs -> unknown (honest absence)")
        return VendorMapping(
            tp_domain=tp_domain, policy_url=None, governs_service=GOVERNS_UNKNOWN,
            service_specific=False, confidence=0.5,
            rejection_reason="no_candidates", signals=signals, tp_entity_token=tp_tok)

    # ---- 3. score every candidate: alignment + service-specificity --------- #
    # OBSERVED OWNER (criterion 2): the crawl's tracker-attribution of who owns the tp.
    # It is EVIDENCE about the tp domain's ownership (the same fact a human reads off
    # Tracker Radar), used ONLY to test whether a candidate's controller matches that
    # ownership. It is NEVER used to look up a policy URL — with no candidates it yields
    # no mapping; with a mismatched candidate it drives the hard-reject. So it is not a
    # vendor->policy table mechanism.
    observed_owner = (ctx.get("entity") or ctx.get("observed_owner") or "").strip()
    if observed_owner and observed_owner.lower() in ("(no-entity)", "none", ""):
        observed_owner = ""
    scored = []
    for c in cands:
        aligned, tptok, poltok, areason = _alignment(tp_domain, c, observed_owner)
        seed_hit = _seed_hit(tp_domain, c, seed)
        spec, sscore, ssig = _service_specificity(tp_domain, c, seed_hit)
        # a candidate that is NOT a privacy policy by docvalidate is weak evidence;
        # we still consider it but it cannot be a confident service policy.
        is_pp = bool(c.is_privacy_policy)
        scored.append({
            "cand": c, "aligned": aligned, "tp_tok": tptok, "pol_tok": poltok,
            "align_reason": areason, "service_specific": spec,
            "service_score": sscore, "service_sig": ssig, "is_pp": is_pp,
            "seed_hit": seed_hit,
        })

    aligned_cands = [s for s in scored if s["aligned"]]

    # ---- 4. HARD-REJECT: NO candidate's controller can govern tp_domain ----- #
    if not aligned_cands:
        # every candidate names a DIFFERENT, unrelated entity -> hard reject.
        worst = scored[0]
        reasons = "; ".join(sorted({s["align_reason"] for s in scored}))
        signals.append(f"HARD_REJECT: no candidate controller aligns with tp_domain "
                       f"({tp_tok!r}); candidates name: {reasons}")
        # v16/P1-8: persist the per-candidate trail — every candidate is a LOSER here,
        # each rejected because its controller does not align with the tp domain.
        ranked = _build_ranked_trail(scored, winner=None)
        return VendorMapping(
            tp_domain=tp_domain, policy_url=None, governs_service=GOVERNS_UNKNOWN,
            service_specific=False, confidence=0.75,
            rejection_reason=f"entity_mismatch_hard_reject: {reasons}",
            signals=signals, tp_entity_token=tp_tok,
            policy_entity_token=worst["pol_tok"], ranked_candidates=ranked)

    # ---- 5. pick the best ALIGNED candidate -------------------------------- #
    # rank: prefer (privacy-policy verdict) > (service_specific) > (service_score) >
    # (verdict confidence). Service-specific aligned policy beats the parent corporate.
    def rank_key(s):
        c = s["cand"]
        return (
            1 if s["is_pp"] else 0,
            1 if s["service_specific"] else 0,
            s["service_score"],
            c.verdict_confidence or 0.0,
        )
    aligned_cands.sort(key=rank_key, reverse=True)
    best = aligned_cands[0]
    c = best["cand"]
    signals.append(f"aligned: {best['align_reason']}")
    signals.extend(best["service_sig"])

    if best["service_specific"]:
        governs = GOVERNS_FULL
        confidence = 0.7 + min(0.25, best["service_score"] * 0.05)
        signals.append(f"SERVICE_SPECIFIC policy chosen (score={best['service_score']:.1f})")
    else:
        # aligned but NOT service-specific -> the parent corporate doc. HONEST FLAG.
        governs = GOVERNS_PARENT
        confidence = 0.6 + min(0.2, (c.verdict_confidence or 0.5) * 0.2)
        signals.append("only parent CORPORATE doc among aligned candidates "
                       "-> governs_service=parent_corporate (NOT inventing a service policy)")
    # a non-privacy-policy verdict caps confidence (we attached a weaker doc).
    if not best["is_pp"]:
        confidence = min(confidence, 0.55)
        signals.append(f"chosen doc not is_privacy_policy(class={c.doc_class}) -> conf capped")

    # v16/P1-8: persist the per-candidate trail — the chosen ``best`` is the winner;
    # every other candidate is a loser tagged with why it lost (not aligned / lost the
    # rank to a stronger aligned candidate). Replayable with no re-fetch.
    ranked = _build_ranked_trail(scored, winner=best)
    return VendorMapping(
        tp_domain=tp_domain, policy_url=c.url, governs_service=governs,
        service_specific=best["service_specific"],
        confidence=round(max(0.0, min(0.98, confidence)), 3),
        rejection_reason=None, signals=signals,
        tp_entity_token=tp_tok, policy_entity_token=best["pol_tok"],
        is_infrastructure=False, ranked_candidates=ranked)


def _best_own_domain_privacy(tp_domain: str,
                             cands: Sequence[CandidatePolicy]) -> Optional[CandidatePolicy]:
    """Among candidates, the best one hosted on the tp's OWN eTLD+1 that is a privacy
    policy (used by the infra branch to surface a real own-domain policy)."""
    tp_e1 = etld1(_host(tp_domain) or tp_domain)
    owns = [c for c in cands
            if etld1(c.final_host or _host(c.url)) == tp_e1 and (c.is_privacy_policy
            or (c.doc_class == "privacy_policy"))]
    if not owns:
        return None
    owns.sort(key=lambda c: c.verdict_confidence or 0.0, reverse=True)
    return owns[0]


# --------------------------------------------------------------------------- #
# Pipeline adapter: DocumentRecord -> CandidatePolicy (no schema import cycle).
# --------------------------------------------------------------------------- #
def build_candidate_from_doc(doc, *, source: Optional[str] = None,
                             stated_controller: Optional[str] = None,
                             text_excerpt: Optional[str] = None) -> CandidatePolicy:
    """Adapt a schema.DocumentRecord-like object into a CandidatePolicy.

    Reads only attributes that DocumentRecord exposes (url_final/url_requested,
    doc_verdict.{doc_class,is_privacy_policy,confidence}); duck-typed so vendormap stays
    decoupled from schema.py.

    P1-10 (F22): a vendor policy fetched FROM a web archive has ``url_final`` on the archive
    SERVICE host (web.archive.org/...), but the policy GOVERNS the de-archived ORIGINAL host
    (vendor.com), and that is the host entity-alignment must reason about. When the doc is a
    web_archive capture carrying an ``archive_original_url``, we align on the ORIGINAL host
    (the snapshot's target), NOT the archive service host — otherwise every archived vendor
    policy would mis-align to the "archive" brand and hard-reject, making archive docs
    impossible to attach (and thus impossible to temporally EXCLUDE). The archive provenance
    is preserved on the DocumentRecord itself; this only fixes which host governs alignment.
    """
    is_archive_doc = getattr(doc, "source_type", "direct") == "web_archive"
    archive_original = getattr(doc, "archive_original_url", None) if is_archive_doc else None
    url = (archive_original
           or getattr(doc, "url_final", None)
           or getattr(doc, "url_requested", None) or "")
    # host for alignment: the de-archived original host for an archive doc, else url_final.
    final_host = _host(archive_original or getattr(doc, "url_final", None) or url)
    verdict = getattr(doc, "doc_verdict", None)
    doc_class = getattr(verdict, "doc_class", None) if verdict else None
    is_pp = getattr(verdict, "is_privacy_policy", None) if verdict else None
    vconf = getattr(verdict, "confidence", None) if verdict else None
    return CandidatePolicy(
        url=url, final_host=final_host, stated_controller=stated_controller,
        title=None, doc_class=doc_class, is_privacy_policy=is_pp,
        verdict_confidence=vconf, text_excerpt=text_excerpt, source=source)


# --------------------------------------------------------------------------- #
# Encode/decode helpers (parity with schema.py / docvalidate.py).
# --------------------------------------------------------------------------- #
_MAP_ENCODER = msgspec.json.Encoder()
_MAP_DECODER = msgspec.json.Decoder(VendorMapping)


def encode_mapping(m: VendorMapping) -> bytes:
    return _MAP_ENCODER.encode(m)


def decode_mapping(data: bytes | str) -> VendorMapping:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return _MAP_DECODER.decode(data)
