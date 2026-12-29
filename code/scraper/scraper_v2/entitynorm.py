"""
scraper_v2.entitynorm - canonical entity-label normalization (P1-7 / F29 + F30).

WHY this exists (the #1 entity defect - F30)
--------------------------------------------
v1 counted entity labels LITERALLY. The v1 census proves it (evidence/P1-7/
v1_entity_population.json over the real 58,618 third-party observations):

  * ``Google LLC`` (11,748)  and  ``Google`` (1,561)  were counted as TWO entities;
  * ``Microsoft Corporation`` (2,459)  and  ``Microsoft`` (17)  - two;
  * ``Adobe Inc.`` / ``Adobe`` ; ``Cloudflare, Inc.`` / ``Cloudflare`` ; ``HubSpot, Inc.``
    / ``HubSpot`` ; ``Shopify Inc.`` / ``Shopify`` ; ``Baidu, Inc.`` / ``Baidu`` ; ...

Every entity statistic fragmented, and the P0-8 per-ENTITY vendor cap was defeated: the
sampler keys its entity cluster on the RAW string (pairsample.PairCandidate._entity_key),
so one mega-vendor spelled three ways slipped three small clusters past a single-entity
ceiling. F29 compounds it: ``site_first_party_entity`` was computed upstream but DROPPED at
the manifest boundary, so the first party could not even be matched against itself.

WHAT normalize(label) DOES (criterion 2 - GENERIC rules, NO alias table as the mechanism)
-----------------------------------------------------------------------------------------
``normalize(label) -> Canonical`` reduces a raw company label to a canonical form by a
fixed pipeline of GENERAL string rules - no per-company branch, no hand-built alias map:

  1. UNICODE  : NFKC normalization (full-width / ligature / compatibility folding), then a
                diacritic fold (Société -> societe) so accent variants unify.
  2. CASE     : casefold (Unicode-aware lower).
  3. PUNCT    : strip wrapping quotes; '&' <-> ' and ' unified; '/', '+', commas, dots,
                hyphens around tokens normalized to spaces; collapse whitespace.
  4. LEGAL    : strip trailing (and parenthetical) LEGAL-FORM suffixes across jurisdictions
                - LLC / Inc / Corp / Co / Ltd / Limited / GmbH / S.A. / S.A.S / S.r.l. /
                B.V. / N.V. / Pty / AB / Oy / A/S / AG / SARL / S.p.A / OOO / Sp. z o.o. /
                K.K. / Pte / Pvt / LLP / LP / PLC / DBA <x> / "(publ)" ... - applied
                repeatedly (a name may carry two: "GmbH & Co. KG").
  5. NOISE    : strip a trailing pure-corporate descriptor ("Technologies", "Holdings",
                "Group", "Media", "Solutions"...) ONLY when removing it leaves a non-empty
                core - and that stripped core is recorded separately, never used to MERGE
                two different cores (see the danger note).

The result carries BOTH a ``base`` (legal-suffix-stripped, the canonical display key) and a
``core`` (base with trailing generic descriptors removed) so the danger direction is under
explicit control: equality of ``base`` is the SAFE merge key; ``core`` is only ever used as
a corroborated tie, never alone.

THE DANGER DIRECTION (binding - a WRONG MERGE corrupts the vendor caps)
----------------------------------------------------------------------
Collapsing two DISTINCT entities (Mercado Libre vs Mercado Pago, Meta Platforms vs Meta
Financial, Express Scripts vs Express, Zoom Video vs Zoom Information) is near-forbidden.
So ``same_entity`` is ASYMMETRIC and CONSERVATIVE:

  * MERGE only when the canonical BASE forms are EQUAL after the generic pipeline
    (Google LLC -> "google" == Google -> "google"); OR
  * a SUFFIX-CONTAINMENT merge (one base is a token-prefix of the other, e.g. "amazon"
    vs "amazon technologies") is allowed ONLY when CORROBORATED by the ranked
    domain->entity signal mapping BOTH labels to the same canonical entity, AND the shorter
    base is not itself a STANDALONE-AMBIGUOUS brand word. A first-token match alone NEVER
    merges ("Mercado Libre" and "Mercado Pago" share token "mercado" -> DO NOT MERGE;
    "The Trade Desk" and "The Nielsen Company" share "the" -> DO NOT MERGE).
  * Anything ambiguous -> DO NOT MERGE.

THE CORROBORATING SIGNAL (criterion 2 - ranked, never the mechanism)
--------------------------------------------------------------------
``DomainEntitySignal`` wraps the tracker-radar domain->entity index (the displayName/owner
name source). It is used in exactly ONE place: to CORROBORATE a suffix-containment merge
that the pure string pipeline already found plausible. With the signal absent (default),
normalize + same_entity still work entirely from generic string rules - the signal can only
TIGHTEN (never loosen) the conservative default, and it can never by itself MERGE two
labels whose bases are unrelated. There is NO domain-keyed branch that selects a canonical
name; the signal is a corroboration lookup, exactly the evidence a human auditor reads.

A source grep for any company name finds ZERO company-keyed executable branches: the only
literals here are the generic legal-suffix vocabulary, the generic corporate-descriptor
vocabulary, and the connector words - none names a specific company.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Dict, List, Optional, Sequence

import msgspec

# --------------------------------------------------------------------------- #
# Legal-form suffixes across jurisdictions (criterion 2). GENERIC - none names a
# company. Each entry is matched as a WHOLE trailing token-group (after punct/ws
# normalization), case-insensitive, and stripping is repeated so a name may shed
# several ("GmbH & Co. KG", "S.A. de C.V."). We also strip a LEADING/parenthetical
# "(publ)" / "(pty) ltd" style annotation.
#
# The set is intentionally broad (the population spans US/EU/LATAM/Asia): adding a
# jurisdiction's legal form here is a GENERIC rule, not an alias for a company.
# --------------------------------------------------------------------------- #
# Tokens are stored WITHOUT internal punctuation (punctuation is normalized to spaces
# before matching), each as a space-joined token sequence we strip from the tail.
_LEGAL_SUFFIX_TOKENS = [
    # multi-token forms FIRST (longest match wins on the tail) ------------------
    "s a de c v", "sa de cv", "s de r l de c v", "s de rl de cv",
    "sp z o o", "sp z oo", "spolka z o o", "spol s r o", "spol s ro",
    "sp k", "s k a", "z o o", "z oo",
    "gmbh co kg", "gmbh and co kg", "ag and co kg", "co kg",
    "pty ltd", "pte ltd", "pvt ltd", "private limited", "co ltd",
    "limited liability company", "limited liability partnership",
    "public limited company", "incorporated", "corporation",
    "aktiengesellschaft", "aktiebolag", "naamloze vennootschap",
    "besloten vennootschap", "kabushiki kaisha", "kabushiki gaisha",
    "societe anonyme", "sociedad anonima", "sociedade anonima",
    "societa per azioni", "societa a responsabilita limitata",
    "open joint stock company", "joint stock company", "and company",
    # single-token / abbreviation legal forms -----------------------------------
    "llc", "l l c", "inc", "corp", "co", "company", "ltd", "limited",
    "gmbh", "ag", "kg", "kgaa", "ohg", "ug", "mbh", "se", "se and co kg",
    "sa", "sas", "sarl", "sasu", "sca", "sci", "eurl", "snc",
    "srl", "spa", "sl", "slu", "sas", "scs", "sca",
    "bv", "nv", "cv", "vof",
    "ab", "asa", "as", "oy", "oyj", "aps", "ks", "hf", "ehf",
    "plc", "llp", "lp", "lllp", "pllc", "pc", "pa",
    "pty", "pte", "pvt", "kk", "gk", "yk",
    "ooo", "oao", "zao", "pao", "ao",
    "doo", "dd", "ad", "ead", "ood", "eood",
    "sro", "as", "kft", "zrt", "nyrt", "bt",
    "sp", "spzoo", "spjawna",
    "lda", "unipessoal",
    "ltda", "eireli", "me", "epp",
    "tov", "fop", "pp",
    "fz", "fze", "fzc", "fzllc", "dmcc", "wll", "psc", "qsc",
    "sdn bhd", "bhd", "berhad", "tbk", "pt",
    "publ",
]
# normalize internal whitespace in the suffix tokens once
_LEGAL_SUFFIX_TOKENS = [re.sub(r"\s+", " ", s).strip() for s in _LEGAL_SUFFIX_TOKENS]
# sort longest-first so a multi-token form is tried before its single-token tail.
_LEGAL_SUFFIX_TOKENS.sort(key=lambda s: (-len(s.split()), -len(s)))
_LEGAL_SUFFIX_SET = set(_LEGAL_SUFFIX_TOKENS)
_MAX_SUFFIX_TOKENS = max(len(s.split()) for s in _LEGAL_SUFFIX_TOKENS)

# A leading "the" is a generic article ("The Trade Desk" / "The Nielsen Company"): we DO
# NOT strip it from the base (it would merge "The X" with a different "X"), but the brand
# core ignores it. Connector words handled in &/and unification.
_LEADING_ARTICLES = frozenset({"the"})

# Generic CORPORATE DESCRIPTORS - trailing words that describe the kind of company, not its
# brand ("Amazon Technologies", "LiveRamp Holdings", "Lotame Solutions", "Criteo Media").
# Stripping these yields the ``core`` - used ONLY as a CORROBORATED tie, never alone (the
# danger note). A descriptor is removed from the tail only while a non-empty core remains.
_CORP_DESCRIPTORS = frozenset({
    "technologies", "technology", "tech", "holdings", "holding", "group", "groupe",
    "solutions", "systems", "media", "digital", "interactive", "labs", "software",
    "networks", "network", "ventures", "partners", "international", "global",
    "worldwide", "services", "marketing", "advertising", "analytics", "communications",
    "entertainment", "studios", "ai", "io", "cloud", "data", "platform", "platforms",
})

# Connectors unified: '&' and ' and ' (and i18n 'und'/'et'/'y' are NOT folded - too risky
# across languages; only the universal ampersand<->and is unified, which is purely
# orthographic for the same English/most-Latin names).
_AMP_RX = re.compile(r"\s*&\s*")

# DBA / formerly / aka annotations - a name may carry "X DBA Y" or "X (formerly Y)". The
# canonical base is the PRIMARY (leading) name; the DBA/aka part is dropped from the base.
_DBA_RX = re.compile(
    r"\s+(?:d\.?b\.?a\.?|doing business as|t\.?a\.?|trading as|formerly(?: known as)?|"
    r"f\.?k\.?a\.?|a\.?k\.?a\.?|also known as)\b.*$",
    re.I)
# a trailing parenthetical annotation "(publ)", "(US)", "(2018)", "(Group)" - dropped from
# the base. A LEADING parenthetical is rare for a company name; we drop trailing only.
_TRAILING_PAREN_RX = re.compile(r"\s*\([^)]*\)\s*$")


def _strip_accents(s: str) -> str:
    """Diacritic fold: 'Société' -> 'Societe'. NFKD then drop combining marks."""
    nfkd = unicodedata.normalize("NFKD", s)
    return "".join(c for c in nfkd if not unicodedata.combining(c))


# A dotted single-letter abbreviation run: "S.A." / "N.V." / "S.A.S" / "a.s." / "S.p.A." -
# the dot-separated letters of a legal-form acronym. GENERIC rule (any such run, not a
# company name): collapse it to the dotless joined token so legal-suffix matching sees the
# canonical abbreviation ("s.a." -> "sa", "s.p.a." -> "spa", "n.v." -> "nv"). We require at
# least TWO dot-joined single letters so a normal initialled brand ("E.ON") still collapses
# to "eon" (harmless) but a single trailing initial in a name is not over-collapsed.
_DOTTED_ABBREV_RX = re.compile(r"(?<![a-z0-9])((?:[a-z]\.){2,}[a-z]?\.?)(?![a-z0-9])", re.I)


def _collapse_dotted_abbrev(s: str) -> str:
    """Collapse dot-separated single-letter acronym runs to a dotless token.

    'criteo s.a.' -> 'criteo sa' ; 'yandex n.v.' -> 'yandex nv' ;
    'seznam.cz, a.s.' -> 'seznam.cz, as' ; 'citynews s.p.a.' -> 'citynews spa'.
    Operates on the casefolded, accent-folded string BEFORE general punctuation is turned
    into spaces, so the abbreviation is recognised as one unit and matched against the
    generic legal-suffix vocabulary.
    """
    return _DOTTED_ABBREV_RX.sub(lambda m: m.group(1).replace(".", ""), s)


# --------------------------------------------------------------------------- #
# The canonical result.
# --------------------------------------------------------------------------- #
class Canonical(msgspec.Struct, frozen=True, kw_only=True):
    """The normalized form of one raw entity label.

      * ``raw``   - the input label verbatim (audit).
      * ``base``  - canonical key: NFKC + accent-fold + casefold + punct/ws-normalized +
                    legal-suffix-stripped + &/and-unified, leading article kept. Equality of
                    ``base`` is the SAFE merge key. Empty only for an empty/garbage input.
      * ``core``  - ``base`` with leading article + trailing generic corporate DESCRIPTORS
                    removed. Used ONLY as a corroborated tie, NEVER as a standalone merge key
                    (the danger direction). May equal ``base``.
      * ``tokens`` - the base's token list (for prefix/containment reasoning).
      * ``display`` - a human-readable canonical display (Title-ish of base) for the manifest.
    """
    raw: str
    base: str
    core: str
    tokens: tuple = ()
    display: str = ""


def _normalize_punct(s: str) -> str:
    # unify ampersand to ' and '
    s = _AMP_RX.sub(" and ", s)
    # turn separating punctuation into spaces; KEEP intra-word apostrophes out (we strip).
    s = re.sub(r"[.\,/\\+|;:_–\N{EM DASH}\-·•*\"'`’“”()\[\]{}]",
               " ", s)
    # collapse whitespace
    s = re.sub(r"\s+", " ", s).strip()
    return s


def _strip_legal_suffixes(tokens: List[str]) -> List[str]:
    """Repeatedly strip trailing legal-form token-groups. Generic; longest match first.

    NEVER strips down to empty: a name that IS only a legal form (e.g. label == "Limited")
    keeps its single token (degenerate; such labels are vanishingly rare and we do not want
    to map them to "")."""
    changed = True
    while changed and len(tokens) > 1:
        changed = False
        # try the longest multi-token suffix first
        for n in range(min(_MAX_SUFFIX_TOKENS, len(tokens) - 1), 0, -1):
            tail = " ".join(tokens[-n:])
            if tail in _LEGAL_SUFFIX_SET:
                # do not strip if it would empty the name
                if len(tokens) - n >= 1:
                    tokens = tokens[:-n]
                    changed = True
                    break
    return tokens


def normalize(label: Optional[str]) -> Canonical:
    """Reduce a raw entity label to its canonical form (criterion 2). GENERIC rules only.

    Deterministic, pure-string. Returns a ``Canonical`` whose ``base`` is the safe merge key.
    An empty / null / placeholder label yields empty base+core (it never merges with a real
    entity - the conservative default).
    """
    raw = label if label is not None else ""
    s = str(raw).strip()
    if not s or s.lower() in ("(null)", "none", "null", "(no-entity)", "n/a", "-"):
        return Canonical(raw=str(raw), base="", core="", tokens=(), display="")

    # 1. unicode NFKC + accent fold
    s = unicodedata.normalize("NFKC", s)
    s = _strip_accents(s)
    # drop a DBA/aka tail and a trailing parenthetical annotation BEFORE casefolding so the
    # regex boundaries are stable.
    s = _DBA_RX.sub("", s)
    s = _TRAILING_PAREN_RX.sub("", s)
    # 2. casefold
    s = s.casefold()
    # 2b. collapse dot-separated legal-form acronyms (S.A. -> sa, N.V. -> nv) BEFORE the
    # general punctuation pass shreds the dots into spaces.
    s = _collapse_dotted_abbrev(s)
    # 3. punctuation/whitespace + &/and
    s = _normalize_punct(s)
    if not s:
        return Canonical(raw=str(raw), base="", core="", tokens=(), display="")

    tokens = s.split()
    # 4. legal-suffix stripping (repeated, longest-first)
    tokens = _strip_legal_suffixes(tokens)
    base_tokens = tokens
    base = " ".join(base_tokens)

    # 5. core: drop a leading article + trailing generic corporate descriptors, but ONLY
    # while a non-empty core remains. Recorded for corroborated ties only.
    core_tokens = list(base_tokens)
    if len(core_tokens) > 1 and core_tokens[0] in _LEADING_ARTICLES:
        core_tokens = core_tokens[1:]
    while len(core_tokens) > 1 and core_tokens[-1] in _CORP_DESCRIPTORS:
        core_tokens = core_tokens[:-1]
    core = " ".join(core_tokens)

    display = " ".join(w.capitalize() if not w.isupper() else w for w in base_tokens)
    return Canonical(raw=str(raw), base=base, core=core,
                     tokens=tuple(base_tokens), display=display)


# --------------------------------------------------------------------------- #
# The corroborating domain->entity signal (RANKED, never the mechanism).
# --------------------------------------------------------------------------- #
class DomainEntitySignal:
    """Wraps the tracker-radar domain->entity index as a CORROBORATING signal.

    The index maps an observed domain (eTLD+1) to the tracker-radar owner/displayName. It is
    used ONLY to corroborate a suffix-containment merge the string pipeline already found
    plausible: if BOTH raw labels also appear as the canonical entity of the SAME domain
    family, that is independent evidence they are one entity. It NEVER selects a canonical
    name and NEVER merges two unrelated bases. Default-empty => no-op.

    ``canon_index`` maps normalized-base -> set of domains whose entity normalizes to that
    base (built once). ``corroborates(a, b)`` is True iff the two bases co-occur under a
    shared domain-family canonical, i.e. the index itself treats them as the same owner.
    """

    def __init__(self, domain_entity: Optional[Dict[str, str]] = None):
        self._domain_entity = dict(domain_entity or {})
        # base -> set of raw entity strings that normalize to it, as seen in the index
        self._base_to_raws: Dict[str, set] = {}
        for dom, ent in self._domain_entity.items():
            b = normalize(ent).base
            if b:
                self._base_to_raws.setdefault(b, set()).add(ent)
        # Build the set of bases the INDEX itself considers canonical (one per owner).
        self._known_bases = set(self._base_to_raws.keys())

    def known_base(self, base: str) -> bool:
        """Is this canonical base attested as a real owner in the index? (a weak prior)."""
        return base in self._known_bases

    def corroborates(self, base_a: str, base_b: str) -> bool:
        """Does the index independently treat base_a and base_b as the SAME owner?

        True when one base is the index's canonical owner-base and the OTHER appears as a raw
        index entity that normalizes into the same owner-base's token-prefix relationship -
        i.e. the index attests the longer/shorter pair as one owner. Conservative: requires
        at least the longer base to be a KNOWN owner base, and the shorter to be its
        token-prefix. This never invents an equivalence the string pipeline didn't propose.
        """
        if not base_a or not base_b or base_a == base_b:
            return base_a == base_b and bool(base_a)
        ta, tb = base_a.split(), base_b.split()
        short, long_ = (ta, tb) if len(ta) <= len(tb) else (tb, ta)
        # the longer must be an attested owner base and the shorter its leading token-prefix
        long_base = " ".join(long_)
        return (self.known_base(long_base) and long_[: len(short)] == short)


# --------------------------------------------------------------------------- #
# Standalone-ambiguous short brand words: a SINGLE generic token whose base is so common /
# generic that a containment match on it alone is unsafe ("media", "digital", "blue",
# "green", "the", "data", "global"...). These are the first-token collisions the v1 census
# exposed ([the], [blue], [la], [digital], [green] families). A suffix-containment merge is
# REFUSED when the shorter base reduces to one of these standalone words.
# --------------------------------------------------------------------------- #
_AMBIGUOUS_STANDALONE = frozenset({
    "the", "media", "digital", "blue", "green", "global", "data", "cloud", "web",
    "internet", "group", "la", "el", "io", "ai", "go", "one", "first", "next", "new",
    "open", "smart", "prime", "core", "now", "live", "pro", "max", "plus", "net",
    "online", "world", "city", "national", "general", "american", "european",
})


def same_entity(a: Optional[str], b: Optional[str], *,
                signal: Optional[DomainEntitySignal] = None) -> bool:
    """Do two raw entity labels name the SAME entity? ASYMMETRIC + CONSERVATIVE (criterion 3).

    Returns True ONLY when the merge is safe:
      1. EXACT canonical BASE equality after the generic pipeline (the safe key). This covers
         the F30 should-merge variants (Google LLC == Google, Microsoft Corporation ==
         Microsoft, Adobe Inc == Adobe, ...).
      2. SUFFIX-CONTAINMENT (one base is the token-prefix of the other) ONLY when (a) the
         shorter base is NOT a single standalone-ambiguous word, AND (b) the ranked
         domain->entity signal CORROBORATES the pair as one owner. Without corroboration a
         containment never merges (Amazon vs Amazon Technologies merges only when the index
         attests them; "Mercado" vs "Mercado Pago" never reaches here because "mercado pago"
         and "mercado libre" are SIBLINGS, not a prefix of each other after libre/pago).

    Everything else -> False (DO NOT MERGE - the conservative, cap-protecting default). An
    empty/placeholder base on either side -> False (a null entity never merges).
    """
    ca = normalize(a)
    cb = normalize(b)
    if not ca.base or not cb.base:
        return False
    # 1. exact canonical base equality - the safe merge.
    if ca.base == cb.base:
        return True
    # 2. corroborated suffix-containment (token-prefix) - TIGHTLY gated (the danger door).
    # The shorter base must be a MULTI-token name that is a leading token-prefix of the
    # longer. A SINGLE-token shorter base is NEVER merged via containment - that is exactly
    # the forbidden "Express" -> "Express Scripts Holding" / "Fox" -> "Fox News Network" /
    # "Meta" -> "Meta Financial Group" / "Amazon" -> "Amazon Music" class. A single brand
    # word is too ambiguous to absorb into a longer company even with corroboration (a
    # corroborating signal could be adversarial/coincidental). Conservative: one token short
    # -> DO NOT MERGE, always. This keeps the merge door open only for genuine multi-token
    # legal-form/descriptor extensions ("RTB House" vs "RTB House Technologies"), and only
    # WITH independent corroboration.
    ta, tb = list(ca.tokens), list(cb.tokens)
    short, long_ = (ta, tb) if len(ta) <= len(tb) else (tb, ta)
    if not short or long_[: len(short)] != short:
        return False  # not a token-prefix relationship -> never merge here
    if len(short) < 2:
        return False  # single-token shorter base -> never containment-merge (danger door)
    # the shorter must not be ALL standalone-ambiguous / article words.
    if all(t in _AMBIGUOUS_STANDALONE or t in _LEADING_ARTICLES for t in short):
        return False
    # require independent corroboration from the ranked signal.
    if signal is not None and signal.corroborates(ca.base, cb.base):
        return True
    return False


# --------------------------------------------------------------------------- #
# Canonical KEY for clustering (what pairsample / vendormap consume).
# --------------------------------------------------------------------------- #
def canonical_key(label: Optional[str], *,
                  signal: Optional[DomainEntitySignal] = None) -> str:
    """The canonical cluster KEY for an entity label (what the entity cap groups on).

    By default the key is the normalized ``base`` - equality of base IS the merge relation
    (1) above, so grouping by ``canonical_key`` collapses exactly the safe should-merge
    variants and keeps distinct entities apart. An empty base falls back to a stable
    ``(no-entity)`` sentinel so a null label is NOT pooled with real entities and is NOT
    pooled with OTHER null labels by the caller (the caller still disambiguates by domain).

    The ``signal`` parameter is accepted for API symmetry; base-equality clustering does NOT
    use it (corroborated suffix-containment is a pairwise relation resolved by ``resolve_
    clusters`` when a caller wants the transitive closure). Keeping the default key as the
    pure base guarantees the cap can never OVER-merge via the signal.
    """
    c = normalize(label)
    return c.base if c.base else "(no-entity)"


def resolve_clusters(labels: Sequence[str], *,
                     signal: Optional[DomainEntitySignal] = None) -> Dict[str, str]:
    """Map each raw label -> a canonical cluster representative, using same_entity.

    Base-equality forms the safe clusters; corroborated suffix-containment then MERGES a
    base into its attested parent (Amazon -> Amazon Technologies' cluster) ONLY when the
    signal corroborates. The representative is the chosen canonical DISPLAY of the cluster's
    members (the longest base wins as the most-specific owner name, ties broken by the
    raw-frequency-agnostic lexicographic order for determinism).

    Returns {raw_label: canonical_display}. Distinct entities map to distinct reps; a wrong
    merge requires same_entity to return True, which is gated as above.
    """
    # group by exact base first (safe clusters)
    base_of: Dict[str, str] = {}
    base_members: Dict[str, List[str]] = {}
    for lab in labels:
        c = normalize(lab)
        key = c.base if c.base else f"(no-entity):{str(lab).strip().lower()}"
        base_of[lab] = key
        base_members.setdefault(key, []).append(lab)

    # union-find over distinct bases for corroborated containment merges (signal-gated).
    bases = [b for b in base_members.keys() if not b.startswith("(no-entity)")]
    parent = {b: b for b in bases}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(x, y):
        rx, ry = find(x), find(y)
        if rx != ry:
            # keep the lexicographically smaller as parent for determinism
            lo, hi = sorted((rx, ry))
            parent[hi] = lo

    if signal is not None:
        # Only the SAFE containment relation merges here, and it is decided by the SAME
        # gate as same_entity (single-sourced, so resolve_clusters can never over-merge
        # where same_entity would not). We test on the BASE strings (already legal-form
        # stripped), so same_entity's containment branch applies its full ≥2-token +
        # ambiguity + corroboration gate.
        for i in range(len(bases)):
            for j in range(i + 1, len(bases)):
                bi, bj = bases[i], bases[j]
                if same_entity(bi, bj, signal=signal):
                    union(bi, bj)

    # pick a representative DISPLAY per cluster root: the longest base (most specific owner)
    root_members: Dict[str, List[str]] = {}
    for b in bases:
        root_members.setdefault(find(b), []).append(b)
    rep_display: Dict[str, str] = {}
    for root, members in root_members.items():
        # choose the most-specific (longest token) base as the canonical owner name
        best = max(members, key=lambda b: (len(b.split()), len(b), b))
        # display = capitalized form of the best base
        rep_display[root] = " ".join(w.capitalize() if not w.isupper() else w
                                     for w in best.split())

    out: Dict[str, str] = {}
    for lab in labels:
        key = base_of[lab]
        if key.startswith("(no-entity)"):
            out[lab] = str(lab)  # null/placeholder: keep verbatim (never pooled)
            continue
        out[lab] = rep_display[find(key)]
    return out
