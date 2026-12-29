"""
scraper_v2.pairsample - de-biased, stratified site-vendor PAIR sampling (P0-8).

WHY this exists (F2 / F31 / F51 - the pair-independence defect)
--------------------------------------------------------------
v1 fed PoliReasoner a set of (site, vendor) policy pairs and treated EVERY pair as an
independent observation. The audit (audit/scraper_defects_for_polireasoner.md) proves
the set is catastrophically concentrated:

  * F2  - the 100-pair fed sample had only **33 distinct vendor policy texts**; ONE
          Google text appeared **47 times**, a second **11 times**; Google-entity pairs
          were **58/100**. "X% of sites contradict their vendor" was really "sites vs the
          SAME Google text, repeated."
  * F31 - the full 5322-pair set is backed by only **393 distinct vendor policy URLs /
          223 distinct entities**; template/umbrella policies (Hearst/Future/Google) are
          shared across 12-28 sites yet each pair counted as a separate finding.
  * F51 - repeated-text pairs were never marked non-independent, so downstream CIs
          treated 47 identical-text Google pairs as 47 degrees of freedom.

WHAT build_pairs DOES (criterion 1)
-----------------------------------
Given a universe of candidate pairs (v2 SiteRecords adapted via ``pairs_from_site_records``
OR v1 fed-pair rows adapted via ``pairs_from_v1_rows``), build_pairs returns a
``PairSample``:

  (a) HARD CAP on any single vendor ENTITY's share of the sample (config.entity_cap,
      default 0.10).
  (b) HARD CAP on any single vendor POLICY-TEXT's share, keyed by the cleaned-text
      content hash (config.text_cap, default 0.10) - the v1 failure was one Google TEXT
      in 58/100, so the per-TEXT cap is the load-bearing one.
  (c) STRATIFICATION across the vendor-prevalence distribution (head/mid/tail by tercile)
      AND site categories; parent_corporate vendor mappings (P0-1) form their OWN stratum,
      reported not hidden.
  (d) DETERMINISTIC by seed: same universe + same config + same seed -> byte-identical
      output. The seed + config are recorded in the run manifest the caller writes.

EFFECTIVE-N REPORTING (criterion 2)
-----------------------------------
Every sample ships an ``EffectiveN``: {n_pairs, n_distinct_vendor_entities,
n_distinct_vendor_texts (content hash), n_distinct_site_texts, max_vendor_share,
concentration_index}. Each repeated-TEXT pair is marked ``non_independent=true`` with a
``cluster_id`` (the vendor cleaned_sha256) so downstream statistics can model the
dependency. Site-side text clustering is ALSO reported (site_cluster_id) for completeness.

CONCENTRATION INDEX - the documented choice: HHI (Herfindahl-Hirschman Index)
----------------------------------------------------------------------------
We report HHI over vendor-TEXT shares: ``HHI = sum_i (n_i / N)^2`` where n_i is the count
of pairs whose vendor text is hash i and N is the total pairs. HHI is bounded [1/k, 1]:
1.0 is total concentration (one text), 1/k is perfectly uniform over k texts. It is the
standard concentration measure, is interpretable as "the probability two random pairs
share a vendor text," and is exactly the quantity F2/F51 are about (text repetition). We
ALSO surface the Gini over text-share counts as a secondary descriptor, but HHI is the
named ``concentration_index``. (Both are recomputed by the adversarial verifier.)

ORDER OF OPERATIONS - caps GLOBAL first, then stratify within what remains
--------------------------------------------------------------------------
The DESIGN guidance is explicit: apply the caps within the FULL sample (global), then
stratify within what survives. The algorithm:

  1. Build clusters: text_cluster (vendor cleaned_sha256) and entity_cluster (vendor
     entity). Compute the per-cluster GLOBAL ceiling from the cap and a target size N:
       text ceiling   = floor(text_cap   * N)   (>= 1)
       entity ceiling = floor(entity_cap * N)   (>= 1)
  2. GLOBAL CAP PASS: iterate candidates in a deterministic, seed-shuffled order and ADMIT
     a candidate only while BOTH its text cluster and its entity cluster are below their
     ceilings. This yields the capped pool - no single text/entity can exceed its share by
     construction (the ceiling is the count, the share is count/N).
  3. STRATIFY: partition the capped pool into strata = prevalence-tercile (head/mid/tail)
     x site-category x governs_service(parent_corporate vs full/other). Within each
     stratum we keep all admitted pairs (the cap already bounded shares); the strata are
     REPORTED with their fills so under-filled strata are visible. If a target N smaller
     than the capped pool is requested, we draw proportionally across strata (deterministic)
     so no stratum is silently dropped.
  4. EFFECTIVE-N + non-independence marking over the FINAL sample.

DEGENERATE-INPUT HONESTY (criterion 4) - NEVER silent relaxation
----------------------------------------------------------------
If the universe is so concentrated that the cap cannot be met at the requested N (e.g. a
mega-vendor is 90% of the universe and the tail cannot backfill), the global cap pass
admits FEWER than N pairs. We DO NOT relax the cap to hit N. Instead the achievable
(smaller) sample is returned WITH a ``concentration_warning`` carrying the math: the
dominating cluster, its universe share, the cap, the ceiling, how many pairs were dropped
to honor the cap, and the achieved effective-N. The caller sees the true denominator.

THE GENERALIZATION RULE (binding - the mandate)
-----------------------------------------------
PURE selection logic. There is NO vendor/site-keyed branch anywhere: "Google", "google.com",
"onetrust", site names - none appear. Every decision keys on the GENERAL attributes of a
pair (its entity token, its text hash, its prevalence tercile, its category, its
governs_service flag). A source grep for any vendor/site domain finds ZERO branches. The
caps and strata are computed from the universe's own distribution, so a synthetic universe
with entirely different vendors is handled identically.

Dependencies: stdlib (hashlib, math, random via a seeded Mersenne instance) + msgspec for
the record structs. No network, no LLM, no randomness beyond the seed. Linear in pairs.
"""
from __future__ import annotations

import hashlib
import math
from typing import Dict, List, Optional, Sequence, Tuple

import msgspec

try:
    from scraper_v2 import entitynorm  # P1-7: canonical entity key (no import cycle)
except ImportError:  # pragma: no cover
    import entitynorm  # type: ignore

# --------------------------------------------------------------------------- #
# Controlled vocabulary
# --------------------------------------------------------------------------- #
STRATUM_HEAD = "head"          # top prevalence tercile
STRATUM_MID = "mid"
STRATUM_TAIL = "tail"          # bottom prevalence tercile
PREVALENCE_TERCILES = (STRATUM_HEAD, STRATUM_MID, STRATUM_TAIL)

GOVERNS_PARENT = "parent_corporate"   # mirrors vendormap.GOVERNS_PARENT (its own stratum)

UNKNOWN_CATEGORY = "(uncategorized)"
UNKNOWN_ENTITY = "(no-entity)"


# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #
class SampleConfig(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """The sampler's configuration - recorded verbatim in the run manifest (criterion 1d).

      * ``entity_cap`` - max share of the sample any single vendor ENTITY may hold (0..1).
      * ``text_cap``   - max share any single vendor POLICY-TEXT (content hash) may hold.
      * ``seed``       - determinism seed; same seed+config+universe => identical output.
      * ``target_n``   - desired sample size; None means "as large as the caps allow"
                         (the full capped pool). A target larger than the capped pool is
                         honestly clamped (you cannot manufacture pairs).
      * ``n_terciles`` - number of prevalence strata (default 3 = head/mid/tail).
      * ``min_ceiling`` - the floor on a per-cluster ceiling so a tiny N still admits >=1
                         per cluster (prevents a 0-ceiling lockout on small samples).
    """
    entity_cap: float = 0.10
    text_cap: float = 0.10
    seed: int = 0
    target_n: Optional[int] = None
    n_terciles: int = 3
    min_ceiling: int = 1


# --------------------------------------------------------------------------- #
# Universe model - ONE candidate pair (decoupled from schema for testability)
# --------------------------------------------------------------------------- #
class PairCandidate(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """One (site, vendor) candidate pair - the atom of the universe.

    Decoupled from schema.SiteRecord so the sampler is unit-testable with plain structs
    and runs over BOTH v1 rows and v2 records via thin adapters. Required fields are the
    minimum the caps + strata need; the rest carry provenance for the effective-N report.

      * ``pair_id``        - stable id (v1 pair_id, or "<site>__<vendor>" for v2).
      * ``site_etld1``     - the first-party site eTLD+1.
      * ``site_text_hash`` - content hash of the SITE policy text (site-side clustering /
                             n_distinct_site_texts). May be None (then site_etld1 is used).
      * ``site_category``  - the site's category (stratification axis).
      * ``vendor_etld1``   - the vendor (third-party) eTLD+1.
      * ``vendor_entity``  - the vendor's controlling entity (the ENTITY-cap key).
      * ``vendor_text_hash`` - content hash of the VENDOR policy text == cleaned_sha256
                             (the TEXT-cap key + cluster_id). This is the F2 fix.
      * ``vendor_prevalence`` - observed tracker prevalence (head/mid/tail tercile axis).
      * ``governs_service`` - P0-1 mapping verdict; ``parent_corporate`` pairs form their
                             own stratum (reported, not hidden).
      * ``vendor_pick_rank`` - optional v1 pick_rank (top/bottom/only) - provenance only.
    """
    pair_id: str
    site_etld1: str
    vendor_etld1: str
    vendor_entity: Optional[str] = None
    vendor_text_hash: Optional[str] = None
    site_text_hash: Optional[str] = None
    site_category: Optional[str] = None
    vendor_prevalence: Optional[float] = None
    governs_service: Optional[str] = None
    vendor_pick_rank: Optional[str] = None

    # --- normalized cluster keys (filled by build_pairs; never trusted from input) --- #
    def _entity_key(self) -> str:
        # P1-7 / F30: the entity-cap cluster key is the CANONICAL entity, not the raw label.
        # v1 keyed on the raw string, so "Google LLC" / "Google" / "Google Inc" formed THREE
        # clusters and a mega-vendor slipped three small clusters past the single-entity
        # ceiling. entitynorm.canonical_key collapses the safe should-merge variants to one
        # base; distinct entities stay distinct (the conservative merge guards the cap).
        e = (self.vendor_entity or "").strip()
        if not e or e.lower() in ("none", "(no-entity)", ""):
            # fall back to the vendor eTLD+1 so a null-entity vendor is still capped as a
            # distinct unit (it is NOT pooled with all other null-entity vendors).
            return f"{UNKNOWN_ENTITY}:{(self.vendor_etld1 or '').strip().lower()}"
        key = entitynorm.canonical_key(e)
        if key == "(no-entity)":
            # the label normalized to empty (pure punctuation/placeholder) -> treat as null.
            return f"{UNKNOWN_ENTITY}:{(self.vendor_etld1 or '').strip().lower()}"
        return key

    def _text_key(self) -> str:
        h = (self.vendor_text_hash or "").strip()
        # a pair with NO vendor text hash is keyed by its vendor URL/eTLD+1 so it forms its
        # own text cluster (we never collapse all hash-less pairs into one giant cluster).
        return h if h else f"notext:{(self.vendor_etld1 or self.pair_id).strip().lower()}"

    def _site_text_key(self) -> str:
        h = (self.site_text_hash or "").strip()
        return h if h else f"site:{(self.site_etld1 or self.pair_id).strip().lower()}"


# --------------------------------------------------------------------------- #
# Output records
# --------------------------------------------------------------------------- #
class SampledPair(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """One pair in the FINAL sample + its independence marking (criterion 2)."""
    pair_id: str
    site_etld1: str
    vendor_etld1: str
    vendor_entity: str
    vendor_text_hash: str             # the cluster_id key (cleaned_sha256 or notext:...)
    cluster_id: str                   # == vendor_text_hash cluster (text identity)
    site_cluster_id: str              # site-text cluster (site-side clustering, completeness)
    non_independent: bool             # True iff this pair shares its vendor-text cluster
    stratum: str                      # "<tercile>|<category>|<governs>" - the assigned stratum
    prevalence_tercile: str
    site_category: str
    governs_service: str
    vendor_prevalence: Optional[float] = None
    vendor_pick_rank: Optional[str] = None


class EffectiveN(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """The honest effective-denominator surface (criterion 2)."""
    n_pairs: int
    n_distinct_vendor_entities: int
    n_distinct_vendor_texts: int      # by vendor cleaned_sha256 content hash
    n_distinct_site_texts: int
    max_vendor_share: float           # max share over vendor-TEXT clusters (the cap target)
    max_entity_share: float           # max share over vendor-ENTITY clusters
    concentration_index: float        # HHI over vendor-TEXT shares (named choice)
    concentration_index_kind: str = "HHI_vendor_text_share"
    gini_vendor_text: float = 0.0     # secondary descriptor (Gini over text-cluster counts)
    n_non_independent_pairs: int = 0  # pairs in a vendor-text cluster of size >= 2
    n_text_clusters_ge2: int = 0      # how many vendor-text clusters have >= 2 pairs
    effective_n_independent_texts: int = 0  # == n_distinct_vendor_texts (independent units)


class ConcentrationWarning(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """Explicit, math-bearing warning when the cap could not be met (criterion 4)."""
    triggered: bool
    kind: str                         # "text_cap" | "entity_cap" | "both" | "none"
    dominating_cluster: Optional[str] = None
    dominating_cluster_kind: Optional[str] = None   # "text" | "entity"
    universe_share: float = 0.0       # the dominating cluster's share of the UNIVERSE
    cap: float = 0.0                  # the configured cap that bound it
    ceiling_count: int = 0            # floor(cap * target_n) - the admitted ceiling
    universe_count: int = 0           # how many universe pairs are in the cluster
    target_n: int = 0
    achieved_n: int = 0
    dropped_to_honor_cap: int = 0     # universe pairs refused to keep the cap
    message: str = ""


class StratumFill(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """Per-stratum fill report (strata are reported, never hidden - criterion 1c)."""
    stratum: str
    prevalence_tercile: str
    site_category: str
    governs_service: str
    universe_count: int               # candidates in this stratum in the universe
    capped_count: int                 # survivors of the global cap pass
    sampled_count: int                # in the final sample


class PairSample(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """The full sampler output (criterion 1 + 2 + 4 + manifest fields)."""
    pairs: List[SampledPair]
    effective_n: EffectiveN
    strata: List[StratumFill]
    concentration_warning: ConcentrationWarning
    config: SampleConfig              # echoed for the run manifest (criterion 1d)
    universe_size: int
    capped_pool_size: int
    seed: int
    caps_hold: bool                   # True iff BOTH realized shares <= caps (+tolerance)
    tercile_edges: List[float] = msgspec.field(default_factory=list)  # prevalence cut points


# --------------------------------------------------------------------------- #
# Deterministic seeded ordering (no global random state)
# --------------------------------------------------------------------------- #
def _stable_rank(seed: int, key: str) -> str:
    """A deterministic, seed-dependent sort key for a candidate.

    We hash (seed, key) to a hex digest; sorting by that digest is a deterministic
    pseudo-random permutation that DOES NOT touch global RNG state and is reproducible
    across processes/Python versions (sha256 is stable). Same seed => same order.
    """
    h = hashlib.sha256(f"{seed}\x00{key}".encode("utf-8")).hexdigest()
    return h


def _ordered(seed: int, cands: Sequence[PairCandidate]) -> List[PairCandidate]:
    """Deterministic seed-shuffled order: sort by (stable_rank, pair_id) for total order."""
    return sorted(cands, key=lambda c: (_stable_rank(seed, c.pair_id), c.pair_id))


# --------------------------------------------------------------------------- #
# Prevalence terciles (head/mid/tail) - computed from the universe distribution
# --------------------------------------------------------------------------- #
def _tercile_edges(prevs: Sequence[float], n_terciles: int) -> List[float]:
    """Cut points splitting the prevalence range into n equal-count terciles.

    Computed from the universe's own prevalence values (a GENERAL rule, no vendor keys).
    Returns the (n_terciles - 1) interior quantile edges. With <2 distinct values, edges
    collapse and all pairs fall in one tercile (handled honestly downstream).
    """
    vals = sorted(p for p in prevs if p is not None)
    if not vals or n_terciles < 2:
        return []
    edges = []
    for i in range(1, n_terciles):
        q = i / n_terciles
        # nearest-rank quantile (deterministic, no interpolation ambiguity).
        idx = min(len(vals) - 1, int(math.ceil(q * len(vals))) - 1)
        idx = max(0, idx)
        edges.append(vals[idx])
    return edges


def _tercile_of(prev: Optional[float], edges: Sequence[float]) -> str:
    """Map a prevalence value to head/mid/tail using the universe edges.

    HEAD = highest prevalence (above the top edge), TAIL = lowest. A None prevalence is
    placed in TAIL (unknown prevalence is treated as long-tail - the conservative bucket).
    """
    if prev is None:
        return STRATUM_TAIL
    if not edges:
        return STRATUM_MID  # degenerate: one tercile -> call it mid
    # edges are ascending interior cut points; head is the top band.
    # With 3 terciles: edges=[e1,e2]; >e2 -> head, >e1 -> mid, else tail.
    labels = list(PREVALENCE_TERCILES[: len(edges) + 1])
    # labels go head..tail but bands go low..high; reverse so the highest band -> head.
    for i, e in enumerate(reversed(edges)):
        if prev > e:
            return labels[i]
    return labels[-1]


# --------------------------------------------------------------------------- #
# Concentration measures (HHI named; Gini secondary). Recomputed by the verifier.
# --------------------------------------------------------------------------- #
def hhi(counts: Sequence[int]) -> float:
    """Herfindahl-Hirschman Index over share counts: sum (n_i / N)^2. [1/k, 1]."""
    n = sum(counts)
    if n <= 0:
        return 0.0
    return sum((c / n) ** 2 for c in counts)


def gini(counts: Sequence[int]) -> float:
    """Gini coefficient over the cluster-count distribution (inequality among clusters)."""
    vals = sorted(c for c in counts if c > 0)
    n = len(vals)
    if n == 0:
        return 0.0
    if n == 1:
        return 0.0
    cum = 0
    total = sum(vals)
    if total == 0:
        return 0.0
    # standard Gini via the ordered formula.
    weighted = sum((i + 1) * v for i, v in enumerate(vals))
    return (2 * weighted) / (n * total) - (n + 1) / n


# --------------------------------------------------------------------------- #
# Effective-N over a final pair set.
# --------------------------------------------------------------------------- #
def _effective_n(sampled: Sequence[SampledPair]) -> EffectiveN:
    n = len(sampled)
    ent_counts: Dict[str, int] = {}
    text_counts: Dict[str, int] = {}
    site_text: Dict[str, int] = {}
    for p in sampled:
        ent_counts[p.vendor_entity] = ent_counts.get(p.vendor_entity, 0) + 1
        text_counts[p.cluster_id] = text_counts.get(p.cluster_id, 0) + 1
        site_text[p.site_cluster_id] = site_text.get(p.site_cluster_id, 0) + 1
    max_text = max(text_counts.values()) if text_counts else 0
    max_ent = max(ent_counts.values()) if ent_counts else 0
    n_ge2 = sum(1 for c in text_counts.values() if c >= 2)
    non_indep = sum(c for c in text_counts.values() if c >= 2)
    return EffectiveN(
        n_pairs=n,
        n_distinct_vendor_entities=len(ent_counts),
        n_distinct_vendor_texts=len(text_counts),
        n_distinct_site_texts=len(site_text),
        max_vendor_share=(max_text / n) if n else 0.0,
        max_entity_share=(max_ent / n) if n else 0.0,
        concentration_index=hhi(list(text_counts.values())),
        concentration_index_kind="HHI_vendor_text_share",
        gini_vendor_text=gini(list(text_counts.values())),
        n_non_independent_pairs=non_indep,
        n_text_clusters_ge2=n_ge2,
        effective_n_independent_texts=len(text_counts),
    )


# --------------------------------------------------------------------------- #
# THE PUBLIC ENTRY POINT.
# --------------------------------------------------------------------------- #
def build_pairs(pairs: Sequence[PairCandidate], config: SampleConfig) -> PairSample:
    """Build a de-biased, stratified pair sample with hard caps + effective-N (criterion 1).

    Order of operations (documented in the module header): (1) cluster, (2) GLOBAL cap pass
    over a seed-shuffled order, (3) stratify within what remains, (4) effective-N + non-
    independence marking. NEVER silently relaxes the cap (criterion 4).
    """
    universe = list(pairs)
    U = len(universe)
    cfg = config

    # ---- target N: requested, else the full universe (capped pool decides the rest). ---
    target_n = cfg.target_n if cfg.target_n is not None else U
    target_n = max(0, min(target_n, U))

    # ---- cluster the UNIVERSE (text + entity), record universe shares for the warning. --
    text_key = {c.pair_id: c._text_key() for c in universe}
    ent_key = {c.pair_id: c._entity_key() for c in universe}
    site_key = {c.pair_id: c._site_text_key() for c in universe}

    univ_text_counts: Dict[str, int] = {}
    univ_ent_counts: Dict[str, int] = {}
    for c in universe:
        univ_text_counts[text_key[c.pair_id]] = univ_text_counts.get(text_key[c.pair_id], 0) + 1
        univ_ent_counts[ent_key[c.pair_id]] = univ_ent_counts.get(ent_key[c.pair_id], 0) + 1

    # ---- (2) GLOBAL CAP PASS - WATER-FILL to a SELF-CONSISTENT sample size. -------------
    # The cap is on the realized SHARE of the FINAL sample: count_c / N_sample <= cap. The
    # naive "ceiling = floor(cap * target_n)" bounds count_c, but when the universe is over-
    # concentrated the admitted pool is SMALLER than target_n, so count_c / N_admitted can
    # exceed the cap (e.g. one text capped to floor(0.1*1000)=100 while the tail only adds
    # 100 -> N=200, share 0.5). That would be a SILENT cap break. To honor the cap as a
    # SHARE constraint we find the LARGEST sample size N* (<= target_n) for which greedy
    # admission with per-cluster ceiling floor(cap * N*) admits at least N* pairs. At that
    # N* the realized share is count_c / N* <= floor(cap*N*) / N* <= cap by construction.
    #
    # achieved(N) (greedy admit, ceiling floor(cap*N), stop at N) is non-decreasing in N and
    # achieved(N) <= N always, so {N : achieved(N) >= N} is a downward-closed prefix; the
    # largest such N is found by binary search (deterministic, seed-stable order). When even
    # N=1 cannot be made self-consistent (only at the unavoidable tiny-universe / min_ceiling
    # floor) we fall back to admitting with the min_ceiling floor and the warning carries it.
    ordered = _ordered(cfg.seed, universe)

    def _admit(n_target: int, *, use_floor: bool):
        """Greedy admit up to n_target with ceilings floor(cap*n_target). Returns the list
        + per-cap drop counts. ``use_floor`` applies min_ceiling so a tiny n still admits."""
        if n_target <= 0:
            return [], 0, 0
        tc = int(math.floor(cfg.text_cap * n_target))
        ec = int(math.floor(cfg.entity_cap * n_target))
        if use_floor:
            tc = max(cfg.min_ceiling, tc)
            ec = max(cfg.min_ceiling, ec)
        t_used: Dict[str, int] = {}
        e_used: Dict[str, int] = {}
        out: List[PairCandidate] = []
        d_t = d_e = 0
        for c in ordered:
            if len(out) >= n_target:
                break
            tk, ek = text_key[c.pair_id], ent_key[c.pair_id]
            t_ok = t_used.get(tk, 0) < tc
            e_ok = e_used.get(ek, 0) < ec
            if t_ok and e_ok:
                out.append(c)
                t_used[tk] = t_used.get(tk, 0) + 1
                e_used[ek] = e_used.get(ek, 0) + 1
            else:
                if not t_ok:
                    d_t += 1
                elif not e_ok:
                    d_e += 1
        return out, d_t, d_e

    # Fast path: does the requested target_n already satisfy the cap as a share? (healthy.)
    capped, dropped_text, dropped_entity = _admit(target_n, use_floor=False)
    if len(capped) < target_n and target_n > 0:
        # Over-concentrated: water-fill the largest self-consistent N* by binary search.
        lo, hi, best = 0, target_n, 0
        while lo <= hi:
            mid = (lo + hi) // 2
            if mid == 0:
                lo = mid + 1
                continue
            adm, _, _ = _admit(mid, use_floor=False)
            if len(adm) >= mid:           # self-consistent at mid -> shares within cap
                best = mid
                lo = mid + 1
            else:
                hi = mid - 1
        if best > 0:
            capped, dropped_text, dropped_entity = _admit(best, use_floor=False)
            # admission may overshoot best by 0 (we stop at best); trim defensively.
            capped = capped[:best]
        else:
            # even N=1 not strictly satisfiable under the share cap (e.g. a single cluster
            # universe): admit with the min_ceiling floor (1 per cluster) - the unavoidable
            # tiny-N floor. The concentration_warning carries the math; caps_hold reflects it.
            capped, dropped_text, dropped_entity = _admit(target_n, use_floor=True)

    capped_pool_size = len(capped)

    # ---- (3) STRATIFY the capped pool. -------------------------------------------------
    edges = _tercile_edges([c.vendor_prevalence for c in universe], cfg.n_terciles)

    def stratum_of(c: PairCandidate) -> Tuple[str, str, str, str]:
        terc = _tercile_of(c.vendor_prevalence, edges)
        cat = (c.site_category or UNKNOWN_CATEGORY).strip() or UNKNOWN_CATEGORY
        gov = GOVERNS_PARENT if (c.governs_service or "") == GOVERNS_PARENT else (
            (c.governs_service or "other") or "other")
        return f"{terc}|{cat}|{gov}", terc, cat, gov

    # universe stratum tallies (for the fill report).
    univ_stratum: Dict[str, int] = {}
    for c in universe:
        s, *_ = stratum_of(c)
        univ_stratum[s] = univ_stratum.get(s, 0) + 1
    capped_stratum: Dict[str, int] = {}
    for c in capped:
        s, *_ = stratum_of(c)
        capped_stratum[s] = capped_stratum.get(s, 0) + 1

    # If the requested target_n is smaller than the capped pool, draw PROPORTIONALLY across
    # strata so no stratum is silently dropped; otherwise keep the whole capped pool. The
    # caps already bound shares, so proportional stratified draw preserves them (it only
    # removes pairs, which cannot increase a share above its ceiling/target ratio... but to
    # be safe we keep the cap invariant by drawing within ceilings - see below).
    final: List[PairCandidate]
    if capped_pool_size <= target_n:
        final = list(capped)
    else:
        final = _stratified_draw(capped, target_n, stratum_of, cfg.seed)

    # ---- (4) build SampledPair records with non-independence marking. ------------------
    final_text_counts: Dict[str, int] = {}
    final_site_counts: Dict[str, int] = {}
    for c in final:
        final_text_counts[text_key[c.pair_id]] = final_text_counts.get(text_key[c.pair_id], 0) + 1
        final_site_counts[site_key[c.pair_id]] = final_site_counts.get(site_key[c.pair_id], 0) + 1

    sampled: List[SampledPair] = []
    for c in final:
        s, terc, cat, gov = stratum_of(c)
        tk = text_key[c.pair_id]
        sk = site_key[c.pair_id]
        sampled.append(SampledPair(
            pair_id=c.pair_id,
            site_etld1=c.site_etld1,
            vendor_etld1=c.vendor_etld1,
            vendor_entity=ent_key[c.pair_id],
            vendor_text_hash=tk,
            cluster_id=tk,
            site_cluster_id=sk,
            non_independent=final_text_counts.get(tk, 0) >= 2,
            stratum=s,
            prevalence_tercile=terc,
            site_category=cat,
            governs_service=gov,
            vendor_prevalence=c.vendor_prevalence,
            vendor_pick_rank=c.vendor_pick_rank,
        ))
    # deterministic output order: by (stratum, stable_rank, pair_id).
    sampled.sort(key=lambda p: (p.stratum, _stable_rank(cfg.seed, p.pair_id), p.pair_id))

    eff = _effective_n(sampled)

    # ---- strata fill report. -----------------------------------------------------------
    sampled_stratum: Dict[str, int] = {}
    stratum_meta: Dict[str, Tuple[str, str, str]] = {}
    for c in final:
        s, terc, cat, gov = stratum_of(c)
        sampled_stratum[s] = sampled_stratum.get(s, 0) + 1
        stratum_meta[s] = (terc, cat, gov)
    for c in universe:
        s, terc, cat, gov = stratum_of(c)
        stratum_meta.setdefault(s, (terc, cat, gov))
    strata = []
    for s in sorted(univ_stratum.keys() | capped_stratum.keys() | sampled_stratum.keys()):
        terc, cat, gov = stratum_meta.get(s, ("?", "?", "?"))
        strata.append(StratumFill(
            stratum=s, prevalence_tercile=terc, site_category=cat, governs_service=gov,
            universe_count=univ_stratum.get(s, 0),
            capped_count=capped_stratum.get(s, 0),
            sampled_count=sampled_stratum.get(s, 0),
        ))

    # ---- (4b) DEGENERATE-INPUT HONESTY: did we fail to fill target_n because of a cap? --
    # The warning explains the failure to reach the REQUESTED target_n, so its ceiling math
    # is the target-N ceiling floor(cap*target_n) (the count a cluster could hold IF we hit
    # target_n) - that is the number the auditor reasons about ("to reach 1000 the mega text
    # could hold at most 100, but the rest of the universe cannot backfill the other 900").
    warn_text_ceiling = max(cfg.min_ceiling, int(math.floor(cfg.text_cap * target_n))) \
        if target_n > 0 else 0
    warn_ent_ceiling = max(cfg.min_ceiling, int(math.floor(cfg.entity_cap * target_n))) \
        if target_n > 0 else 0
    warning = _build_warning(
        universe_size=U, target_n=target_n, achieved_n=len(sampled),
        univ_text_counts=univ_text_counts, univ_ent_counts=univ_ent_counts,
        text_ceiling=warn_text_ceiling, ent_ceiling=warn_ent_ceiling,
        text_cap=cfg.text_cap, entity_cap=cfg.entity_cap,
        dropped_text=dropped_text, dropped_entity=dropped_entity,
    )

    # ---- caps_hold check (the realized share is <= cap, modulo the min_ceiling floor on
    # tiny N where a single mandatory pair can exceed the share - that case is reported,
    # not hidden). We compute it honestly against the achieved n.
    caps_hold = _caps_hold(eff, cfg)

    return PairSample(
        pairs=sampled,
        effective_n=eff,
        strata=strata,
        concentration_warning=warning,
        config=cfg,
        universe_size=U,
        capped_pool_size=capped_pool_size,
        seed=cfg.seed,
        caps_hold=caps_hold,
        tercile_edges=list(edges),
    )


def _stratified_draw(capped: Sequence[PairCandidate], target_n: int,
                     stratum_of, seed: int) -> List[PairCandidate]:
    """Draw target_n from the capped pool PROPORTIONALLY across strata (deterministic).

    Largest-remainder apportionment over strata by their capped count, then within each
    stratum take the first k in seed-shuffled order. No stratum with capped pairs is
    silently zeroed unless apportionment rounds it to 0 (and then only the smallest strata,
    last). The cap invariant is preserved because we only REMOVE pairs.
    """
    by_stratum: Dict[str, List[PairCandidate]] = {}
    for c in capped:
        s, *_ = stratum_of(c)
        by_stratum.setdefault(s, []).append(c)
    total = len(capped)
    if total == 0 or target_n <= 0:
        return []
    # proportional quota per stratum + largest-remainder rounding (deterministic).
    quotas = {}
    remainders = []
    assigned = 0
    for s in sorted(by_stratum):
        exact = target_n * len(by_stratum[s]) / total
        base = int(math.floor(exact))
        base = min(base, len(by_stratum[s]))
        quotas[s] = base
        assigned += base
        remainders.append((exact - math.floor(exact), s))
    # distribute the leftover by largest remainder (ties broken by stratum name).
    leftover = target_n - assigned
    remainders.sort(key=lambda t: (-t[0], t[1]))
    ri = 0
    while leftover > 0 and remainders:
        _, s = remainders[ri % len(remainders)]
        if quotas[s] < len(by_stratum[s]):
            quotas[s] += 1
            leftover -= 1
        ri += 1
        if ri > len(remainders) * (max(len(v) for v in by_stratum.values()) + 1):
            break  # safety: cannot place more (all strata full)
    out: List[PairCandidate] = []
    for s in sorted(by_stratum):
        members = sorted(by_stratum[s], key=lambda c: (_stable_rank(seed, c.pair_id), c.pair_id))
        out.extend(members[: quotas[s]])
    return out


def _build_warning(*, universe_size: int, target_n: int, achieved_n: int,
                   univ_text_counts: Dict[str, int], univ_ent_counts: Dict[str, int],
                   text_ceiling: int, ent_ceiling: int, text_cap: float, entity_cap: float,
                   dropped_text: int, dropped_entity: int) -> ConcentrationWarning:
    """Build the math-bearing concentration warning (criterion 4) - NO silent relaxation.

    The warning TRIGGERS when we could not reach target_n AND a cap is the cause (a cluster
    in the universe exceeds its ceiling, so admitting its surplus would have broken the cap).
    We report the dominating cluster, its universe share, the cap, the ceiling, and how many
    pairs we refused to honor the cap.
    """
    shortfall = target_n - achieved_n
    # the dominating clusters (by universe count) and whether they exceed their ceilings.
    dom_text = max(univ_text_counts.items(), key=lambda kv: kv[1], default=(None, 0))
    dom_ent = max(univ_ent_counts.items(), key=lambda kv: kv[1], default=(None, 0))
    text_over = dom_text[1] > text_ceiling
    ent_over = dom_ent[1] > ent_ceiling

    triggered = shortfall > 0 and (text_over or ent_over or dropped_text or dropped_entity)
    if not triggered:
        return ConcentrationWarning(triggered=False, kind="none", target_n=target_n,
                                    achieved_n=achieved_n)

    # choose the more binding cap to headline.
    text_excess = max(0, dom_text[1] - text_ceiling)
    ent_excess = max(0, dom_ent[1] - ent_ceiling)
    if text_excess >= ent_excess and text_over:
        kind, dk, cluster, ucount, cap, ceil = (
            "text_cap", "text", dom_text[0], dom_text[1], text_cap, text_ceiling)
    elif ent_over:
        kind, dk, cluster, ucount, cap, ceil = (
            "entity_cap", "entity", dom_ent[0], dom_ent[1], entity_cap, ent_ceiling)
    else:
        kind, dk, cluster, ucount, cap, ceil = (
            "text_cap", "text", dom_text[0], dom_text[1], text_cap, text_ceiling)
    if text_over and ent_over:
        kind = "both"
    ushare = (ucount / universe_size) if universe_size else 0.0
    msg = (
        f"Universe too concentrated to fill target_n={target_n} at the configured caps. "
        f"Dominating {dk} cluster {cluster!r} holds {ucount}/{universe_size} "
        f"({ushare:.3f}) of the universe; the cap is {cap:.3f}, so its sample ceiling is "
        f"floor({cap}*{target_n})={ceil}. Admitting its surplus ({max(0, ucount - ceil)} "
        f"pairs) would have broken the cap. We refused {dropped_text + dropped_entity} pairs "
        f"({dropped_text} text-capped, {dropped_entity} entity-capped) and returned the "
        f"achievable sample of {achieved_n} (shortfall {shortfall}). NO silent relaxation: "
        f"the cap holds; the denominator is {achieved_n}, not {target_n}.")
    return ConcentrationWarning(
        triggered=True, kind=kind, dominating_cluster=str(cluster),
        dominating_cluster_kind=dk, universe_share=round(ushare, 6), cap=cap,
        ceiling_count=ceil, universe_count=ucount, target_n=target_n,
        achieved_n=achieved_n, dropped_to_honor_cap=dropped_text + dropped_entity,
        message=msg)


def _caps_hold(eff: EffectiveN, cfg: SampleConfig) -> bool:
    """Do the realized shares honor the caps? (the gate the verifier recomputes).

    On a healthy sample both max shares are <= cap. On a TINY sample where a cluster's
    mandatory single pair exceeds the share (e.g. n=3, one pair = 0.33 > cap 0.10) the
    min_ceiling=1 floor means one pair had to be admitted; this is reported via the
    concentration_warning and is NOT a silent break. We return True only when the share is
    within the cap OR within the unavoidable 1/n floor (a single pair). Strictly: a share
    is OK if count <= max(ceiling, 1) which for a single pair means share <= 1/n.
    """
    n = eff.n_pairs
    if n == 0:
        return True
    # the per-cluster ceiling realized at this n (mirrors build's ceiling math with n).
    one_pair_share = 1.0 / n
    text_ok = eff.max_vendor_share <= cfg.text_cap + 1e-9 or \
        eff.max_vendor_share <= one_pair_share + 1e-9
    ent_ok = eff.max_entity_share <= cfg.entity_cap + 1e-9 or \
        eff.max_entity_share <= one_pair_share + 1e-9
    return bool(text_ok and ent_ok)


# --------------------------------------------------------------------------- #
# Adapters: build the universe from v2 SiteRecords and from v1 fed-pair rows.
# --------------------------------------------------------------------------- #
def pairs_from_site_records(site_records: Sequence, *,
                            text_hash_fn=None) -> List[PairCandidate]:
    """Build the universe from v2 schema.SiteRecord objects (criterion: consumes v2).

    For each SiteRecord, each ThirdPartyRecord with a fetched ``policy_document`` becomes a
    PairCandidate. The vendor TEXT hash is the policy document's ``cleaned_sha256`` (the
    P0-9 content identity - the per-text cap key). The site text hash is the site's own
    home/policy document cleaned_sha256 when available. Duck-typed; no schema import here so
    pairsample stays decoupled (and the test can pass plain objects).

    ``text_hash_fn`` is an OPTIONAL override (doc -> hash) for callers that compute the hash
    differently; default reads ``policy_document.cleaned_sha256``.
    """
    out: List[PairCandidate] = []
    for sr in site_records:
        site = getattr(sr, "site", None) or getattr(sr, "site_etld1", "") or ""
        site_cat = getattr(sr, "category", None)
        # site-side text hash: first OK document's cleaned_sha256, if any.
        site_hash = None
        for d in (getattr(sr, "documents", None) or []):
            h = getattr(d, "cleaned_sha256", None)
            if h:
                site_hash = h
                break
        for tp in (getattr(sr, "third_parties", None) or []):
            vendor = getattr(tp, "tp_domain", "") or ""
            mapping = getattr(tp, "mapping", None)
            governs = getattr(mapping, "governs_service", None) if mapping else None
            entity = getattr(tp, "observed_entity", None)
            prevalence = getattr(tp, "prevalence", None)
            pol = getattr(tp, "policy_document", None)
            if pol is None:
                # no fetched vendor policy -> not a usable pair (honest: skip, not invent).
                continue
            if text_hash_fn is not None:
                vhash = text_hash_fn(pol)
            else:
                vhash = getattr(pol, "cleaned_sha256", None) or getattr(pol, "raw_sha256", None)
            out.append(PairCandidate(
                pair_id=f"{site}__{vendor}",
                site_etld1=site,
                vendor_etld1=vendor,
                vendor_entity=entity,
                vendor_text_hash=vhash,
                site_text_hash=site_hash,
                site_category=site_cat,
                vendor_prevalence=prevalence,
                governs_service=governs,
            ))
    return out


def cleaned_text_sha256(text: str, *, clean_fn=None) -> str:
    """Compute the cleaned_sha256 of a raw policy TEXT the way the v2 pipeline does.

    The v2 pipeline cleans the extracted text (textclean.clean_dirty_text) then hashes the
    cleaned form with io.sha256_text. The v1 adapter reuses EXACTLY that so the per-text cap
    is keyed on the same content identity P0-9 produces. ``clean_fn`` overrides the cleaner
    (the v1 measure passes textclean.clean_dirty_text); default falls back to a plain
    whitespace-normalized hash if no cleaner is provided (still deterministic, but the
    pipeline-consistent path uses the real cleaner).
    """
    if clean_fn is not None:
        cleaned = clean_fn(text or "")
        if hasattr(cleaned, "cleaned_text"):
            cleaned = cleaned.cleaned_text
    else:
        cleaned = " ".join((text or "").split())
    return hashlib.sha256((cleaned or "").encode("utf-8", "replace")).hexdigest()


def pairs_from_v1_rows(rows: Sequence[dict], *, clean_fn=None,
                       text_hash_cache: Optional[dict] = None) -> List[PairCandidate]:
    """Adapt v1 cross_policy_pairs_*.jsonl rows into PairCandidate (the v1 contrast adapter).

    Maps each v1 fed-pair row to the universe model. The vendor TEXT hash is the
    cleaned_sha256 of the row's ``vendor_policy_text`` (cleaned the same way the v2 pipeline
    cleans - so the per-text cap is keyed by P0-9-equivalent content identity, NOT by URL).
    This is the F2 fix made measurable: the audit's "one Google text in 58/100" is a
    text-hash concentration, which this adapter reproduces exactly.

    ``clean_fn`` should be ``textclean.clean_dirty_text`` (passed by the measure script so
    pairsample has no textclean import dependency). ``text_hash_cache`` memoizes hashing of
    identical raw texts (the v1 set has byte-identical Google texts repeated thousands of
    times - caching makes the full 5322/5372-row pass fast).
    """
    cache = text_hash_cache if text_hash_cache is not None else {}
    out: List[PairCandidate] = []
    for r in rows:
        site = r.get("site_etld1") or ""
        vendor = r.get("vendor_etld1") or ""
        # vendor text hash by cleaned content (the per-TEXT cap key).
        vtext = r.get("vendor_policy_text") or ""
        vraw = r.get("vendor_policy_url") or ""
        # cache key on the RAW text identity (byte-identical Google texts collapse here).
        vkey = hashlib.sha256(vtext.encode("utf-8", "replace")).hexdigest() if vtext else f"url:{vraw}"
        if vkey in cache:
            vhash = cache[vkey]
        else:
            vhash = cleaned_text_sha256(vtext, clean_fn=clean_fn) if vtext else None
            cache[vkey] = vhash
        stext = r.get("site_policy_text") or ""
        skey = hashlib.sha256(stext.encode("utf-8", "replace")).hexdigest() if stext else None
        out.append(PairCandidate(
            pair_id=str(r.get("pair_id") or f"{site}__{vendor}"),
            site_etld1=site,
            vendor_etld1=vendor,
            vendor_entity=r.get("vendor_entity"),
            vendor_text_hash=vhash,
            site_text_hash=skey,
            site_category=r.get("site_main_category"),
            vendor_prevalence=r.get("vendor_prevalence") or r.get("tracker_radar_prevalence"),
            governs_service=None,  # v1 has no governs flag; P0-1 would supply it for v2.
            vendor_pick_rank=r.get("vendor_pick_rank"),
        ))
    return out


# --------------------------------------------------------------------------- #
# Encode/decode helpers (parity with the rest of the package).
# --------------------------------------------------------------------------- #
_PS_ENCODER = msgspec.json.Encoder()
_PS_DECODER = msgspec.json.Decoder(PairSample)


def encode_sample(s: PairSample) -> bytes:
    return _PS_ENCODER.encode(s)


def decode_sample(data: bytes | str) -> PairSample:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return _PS_DECODER.decode(data)
