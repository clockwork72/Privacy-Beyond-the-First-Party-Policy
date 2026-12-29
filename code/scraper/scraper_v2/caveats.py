"""
scraper_v2.caveats — per-pair caveat-flag aggregation (P1-1, F40/F41).

WHY this exists (F40 / F41 — the datasheet/caveat-propagation defect)
--------------------------------------------------------------------
v1 shipped ``cross_policy_pairs_2per_site.jsonl`` with NO datasheet and NO per-pair
caveat flags: a consumer handed the pairs could not learn that a pair was an EU-site
vs US-vendor jurisdiction mismatch (F25/P0-7), a years-stale archive snapshot paired
against fresh trackers (F22/P1-10), a parent-corporate vendor doc rather than the
service-governing one (F1/P0-1), a non-English doc filtered out of the research set
(F23/P1-4), a non-independent repeated-vendor-text pair (F2/F51/P0-8), or a doc
captured behind a consent/anti-bot WALL (F14/F15). Each of those facts was COMPUTED
by an upstream tier and lived on a different sub-struct of the record — the consumer
had to re-derive every one of them.

WHAT THIS MODULE DOES (P1-1 criterion 2)
----------------------------------------
``derive_pair_caveats(site_record, tp_record, *, cfg=...)`` AGGREGATES the flags the
tiers already computed onto ONE ``PairCaveats`` struct, so a downstream consumer sees
every caveat that applies to a (site, vendor) pair WITHOUT re-deriving it. It reads —
never recomputes — the upstream verdicts:

  * jurisdiction_mismatch   <- ThirdPartyRecord.jurisdiction_mismatch     (P0-7)
  * temporal_mismatch       <- ThirdPartyRecord.temporal_mismatch         (P0-9)
  * parent_corporate        <- ThirdPartyRecord.mapping.governs_service   (P0-1)
  * language_filtered       <- any doc on the pair with language_filtered (P1-4)
  * web_archive             <- any doc on the pair with source_type=web_archive (P1-10)
  * wall_blocking           <- any doc on the pair with wall_blocking      (FND-2/P1-2)
  * non_independent         <- supplied by the pair SAMPLER (P0-8); aggregated when known
  * how_obtained            <- the vendor policy doc's how_obtained        (P1-6, F37)

DESIGN DISCIPLINE (the honesty + generalization gates)
------------------------------------------------------
  * READ, NEVER RECOMPUTE. Every flag is lifted from the field the producing tier set.
    A flag this module cannot read (the upstream value is absent) is reported as an
    HONEST ABSENCE (the boolean stays False, but ``unknown_inputs`` names what could not
    be read) — NEVER a fabricated True/False. This is the same discipline as the F16
    TPObservation.source: the label is set BY the producing code, so it cannot be
    mislabeled here.
  * NO SITE KEYS. ``derive_pair_caveats`` keys on record STRUCTURE (field values), never
    on a site/vendor domain. A source grep for any concrete domain finds ZERO branches.
  * DETERMINISTIC + PURE. No I/O, no randomness, no wall-clock — same record in, same
    PairCaveats out (so the datasheet generator that calls it is reproducible, P1-6).
  * COMPLETENESS-ATTACK PROOF. ``applicable_flags`` enumerates EVERY caveat that fires
    for the pair; ``audit_pair_completeness`` re-derives the same set independently and
    asserts no applicable flag was dropped — the adversarial caveat-completeness attack
    (a pair missing an applicable flag = FAIL) runs against this.

Duck-typed (``getattr`` access) so the aggregator is unit-testable with plain structs
AND consumes real ``schema`` records without importing schema (no cycle).
"""
from __future__ import annotations

from typing import List, Optional, Sequence

import msgspec

# --------------------------------------------------------------------------- #
# Vocabulary mirrors (kept local so caveats.py imports nothing heavy / no cycle).
# These MUST match the upstream producers; the values are asserted in test_p11.
# --------------------------------------------------------------------------- #
GOVERNS_PARENT = "parent_corporate"      # mirrors vendormap.GOVERNS_PARENT (P0-1)
SOURCE_WEB_ARCHIVE = "web_archive"       # mirrors archivesource.SOURCE_WEB_ARCHIVE (P1-10)

# The controlled caveat-flag vocabulary (one name per propagated fact). A consumer
# reads EXACTLY these keys; the datasheet schema section documents each.
CAVEAT_JURISDICTION = "jurisdiction_mismatch"     # P0-7  — disjoint site vs vendor scopes
CAVEAT_TEMPORAL = "temporal_mismatch"             # P0-9  — site/vendor effective dates diverge >threshold
CAVEAT_PARENT_CORPORATE = "parent_corporate"      # P0-1  — vendor doc is the parent corporate policy
CAVEAT_NON_INDEPENDENT = "non_independent"        # P0-8  — pair shares a repeated vendor-text cluster
CAVEAT_LANGUAGE_FILTERED = "language_filtered"    # P1-4  — a doc on the pair is out-of-research-language
CAVEAT_WEB_ARCHIVE = "web_archive"                # P1-10 — a doc on the pair is a web-archive snapshot
CAVEAT_WALL_BLOCKING = "wall_blocking"            # FND-2/P1-2 — a doc was actually wall-blocked

CAVEAT_FLAG_NAMES = (
    CAVEAT_JURISDICTION,
    CAVEAT_TEMPORAL,
    CAVEAT_PARENT_CORPORATE,
    CAVEAT_NON_INDEPENDENT,
    CAVEAT_LANGUAGE_FILTERED,
    CAVEAT_WEB_ARCHIVE,
    CAVEAT_WALL_BLOCKING,
)

# Each caveat -> the tier (requirement id) that COMPUTES it. The datasheet's
# provenance section cites this map so every propagated flag traces to its source tier.
CAVEAT_SOURCE_TIER = {
    CAVEAT_JURISDICTION: "P0-7",
    CAVEAT_TEMPORAL: "P0-9",
    CAVEAT_PARENT_CORPORATE: "P0-1",
    CAVEAT_NON_INDEPENDENT: "P0-8",
    CAVEAT_LANGUAGE_FILTERED: "P1-4",
    CAVEAT_WEB_ARCHIVE: "P1-10",
    CAVEAT_WALL_BLOCKING: "FND-2",
}


class PairCaveats(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """The aggregated caveat flags for ONE (site, vendor) pair (P1-1 criterion 2).

    A flat, msgspec-validated surface a consumer reads directly. Every boolean is a
    flag a tier COMPUTED (read here, never recomputed); the reason fields carry the
    upstream adjudication so the *why* travels with the *what*. ``unknown_inputs``
    records inputs that could not be read (honest absence — a False there is "we
    could not read this", NOT "we proved it does not apply").

      * ``pair_id``            — "<site>__<vendor>" (matches pairsample.SampledPair.pair_id).
      * the seven booleans      — the propagated flags (see module vocabulary).
      * the *_reason fields      — the upstream human-readable adjudication, when present.
      * ``how_obtained``        — the vendor policy doc's obtaining mechanism (P1-6/F37).
      * ``governs_service``     — the raw P0-1 verdict (full|parent_corporate|unknown).
      * ``applicable_flags``    — the SET of caveat names that fired (the completeness
                                  surface the adversarial attack checks).
      * ``unknown_inputs``      — inputs that could not be read (honest absence).
    """
    pair_id: str
    site_etld1: str
    vendor_etld1: str

    jurisdiction_mismatch: bool = False
    jurisdiction_reason: Optional[str] = None
    temporal_mismatch: bool = False
    temporal_reason: Optional[str] = None
    parent_corporate: bool = False
    non_independent: bool = False
    language_filtered: bool = False
    language_filter_reason: Optional[str] = None
    web_archive: bool = False
    web_archive_reason: Optional[str] = None
    wall_blocking: bool = False
    wall_reason: Optional[str] = None

    # raw upstream verdicts carried for provenance (not flags themselves).
    governs_service: Optional[str] = None
    how_obtained: Optional[str] = None

    applicable_flags: List[str] = msgspec.field(default_factory=list)
    unknown_inputs: List[str] = msgspec.field(default_factory=list)

    def has_any_caveat(self) -> bool:
        """True iff at least one caveat flag fired (a clean pair returns False)."""
        return bool(self.applicable_flags)


def _docs_for_pair(tp_record) -> List[object]:
    """All DocumentRecords that belong to a pair: the vendor policy doc itself.

    The vendor (third-party) side of the pair is the ``policy_document`` on the
    ThirdPartyRecord. Caveats that live on a document (language_filtered, web_archive,
    wall_blocking, how_obtained) are read from it. Returns [] when no policy was mapped
    (the pair is then not usable — see derive_pair_caveats honesty note).
    """
    pol = getattr(tp_record, "policy_document", None)
    return [pol] if pol is not None else []


def _site_docs(site_record) -> List[object]:
    """The site-side DocumentRecords (home/policy) — the first-party documents."""
    return list(getattr(site_record, "documents", None) or [])


def derive_pair_caveats(site_record, tp_record, *,
                        non_independent: Optional[bool] = None,
                        non_independent_cluster_id: Optional[str] = None,
                        ) -> PairCaveats:
    """AGGREGATE the per-tier caveat flags onto ONE PairCaveats for a (site, vendor) pair.

    READS (never recomputes) the verdicts the tiers set:

      * ``jurisdiction_mismatch`` / ``mismatch_reason``      from the ThirdPartyRecord (P0-7).
      * ``temporal_mismatch`` / ``temporal_mismatch_reason`` from the ThirdPartyRecord (P0-9).
      * ``governs_service == parent_corporate``               from tp.mapping (P0-1).
      * ``language_filtered`` on ANY doc of the pair (the vendor policy doc OR a site doc) (P1-4).
      * ``source_type == web_archive`` on ANY doc of the pair (P1-10).
      * ``wall_blocking`` on ANY doc of the pair (FND-2/P1-2).
      * ``non_independent`` — supplied by the caller (the pair SAMPLER computes the
        repeated-vendor-text cluster, P0-8); aggregated here when the caller passes it.
      * ``how_obtained`` of the vendor policy doc (P1-6/F37) — carried for provenance.

    HONESTY: a flag whose upstream input is ABSENT (e.g. no policy_document so no doc-level
    flags are readable, or the pair sampler did not supply non_independent) is reported in
    ``unknown_inputs`` and its boolean stays False — an honest "could not read", never a
    fabricated verdict. ``applicable_flags`` lists exactly the flags that FIRED True.
    """
    site = (getattr(site_record, "site", None)
            or getattr(site_record, "site_etld1", None) or "")
    vendor = getattr(tp_record, "tp_domain", "") or ""
    pair_id = f"{site}__{vendor}"

    unknown: List[str] = []
    flags: List[str] = []

    # --- P0-7 jurisdiction_mismatch (read the TP-record verdict) -------------- #
    juris = bool(getattr(tp_record, "jurisdiction_mismatch", False))
    juris_reason = getattr(tp_record, "mismatch_reason", None)
    if juris:
        flags.append(CAVEAT_JURISDICTION)

    # --- P0-9 temporal_mismatch ---------------------------------------------- #
    temporal = bool(getattr(tp_record, "temporal_mismatch", False))
    temporal_reason = getattr(tp_record, "temporal_mismatch_reason", None)
    if temporal:
        flags.append(CAVEAT_TEMPORAL)

    # --- P0-1 parent_corporate (governs_service verdict) --------------------- #
    mapping = getattr(tp_record, "mapping", None)
    governs = getattr(mapping, "governs_service", None) if mapping is not None else None
    if mapping is None:
        unknown.append("mapping (governs_service unreadable)")
    parent_corp = (governs == GOVERNS_PARENT)
    if parent_corp:
        flags.append(CAVEAT_PARENT_CORPORATE)

    # --- pair-level document set: vendor policy doc + site docs -------------- #
    vendor_docs = _docs_for_pair(tp_record)
    if not vendor_docs:
        unknown.append("policy_document (vendor doc-level flags unreadable)")
    all_docs = vendor_docs + _site_docs(site_record)

    # --- P1-4 language_filtered (any doc on the pair) ------------------------ #
    lang_filtered = False
    lang_reason = None
    for d in all_docs:
        if bool(getattr(d, "language_filtered", False)):
            lang_filtered = True
            lang_reason = getattr(d, "language_filter_reason", None) or lang_reason
            break
    if lang_filtered:
        flags.append(CAVEAT_LANGUAGE_FILTERED)

    # --- P1-10 web_archive (any doc on the pair) ----------------------------- #
    web_arch = False
    web_arch_reason = None
    for d in all_docs:
        if getattr(d, "source_type", "direct") == SOURCE_WEB_ARCHIVE:
            web_arch = True
            svc = getattr(d, "archive_service", None)
            snap = getattr(d, "snapshot_date", None)
            web_arch_reason = (
                f"source_type=web_archive service={svc} snapshot_date={snap}")
            break
    if web_arch:
        flags.append(CAVEAT_WEB_ARCHIVE)

    # --- FND-2/P1-2 wall_blocking (any doc on the pair) ---------------------- #
    wall = False
    wall_reason = None
    for d in all_docs:
        if bool(getattr(d, "wall_blocking", False)):
            wall = True
            wv = getattr(d, "wall_vendor", None)
            wall_reason = f"wall_blocking=True wall_vendor={wv}"
            break
    if wall:
        flags.append(CAVEAT_WALL_BLOCKING)

    # --- P0-8 non_independent (supplied by the pair sampler) ----------------- #
    if non_independent is None:
        unknown.append("non_independent (pair sampler not supplied)")
        non_indep = False
    else:
        non_indep = bool(non_independent)
        if non_indep:
            flags.append(CAVEAT_NON_INDEPENDENT)

    # --- P1-6/F37 how_obtained of the vendor policy doc (provenance only) ---- #
    how_obtained = None
    if vendor_docs:
        how_obtained = getattr(vendor_docs[0], "how_obtained", None)

    # deterministic flag order (vocabulary order), de-duplicated.
    ordered = [f for f in CAVEAT_FLAG_NAMES if f in set(flags)]

    return PairCaveats(
        pair_id=pair_id,
        site_etld1=site,
        vendor_etld1=vendor,
        jurisdiction_mismatch=juris,
        jurisdiction_reason=juris_reason,
        temporal_mismatch=temporal,
        temporal_reason=temporal_reason,
        parent_corporate=parent_corp,
        non_independent=non_indep,
        language_filtered=lang_filtered,
        language_filter_reason=lang_reason,
        web_archive=web_arch,
        web_archive_reason=web_arch_reason,
        wall_blocking=wall,
        wall_reason=wall_reason,
        governs_service=governs,
        how_obtained=how_obtained,
        applicable_flags=ordered,
        unknown_inputs=unknown,
    )


def derive_all_pair_caveats(site_record, *,
                            non_independent_by_pair: Optional[dict] = None,
                            ) -> List[PairCaveats]:
    """Derive PairCaveats for EVERY (site, vendor) pair on a SiteRecord.

    One PairCaveats per ThirdPartyRecord that carries a fetched ``policy_document``
    (the usable pairs — same predicate as pairsample.pairs_from_site_records). A TP with
    no policy doc is NOT a usable pair and is skipped (honest: not invented). When the
    caller has the sampler's non-independence verdict, it passes
    ``non_independent_by_pair[pair_id] -> bool`` so that flag aggregates too.
    """
    nib = non_independent_by_pair or {}
    out: List[PairCaveats] = []
    site = (getattr(site_record, "site", None)
            or getattr(site_record, "site_etld1", None) or "")
    for tp in (getattr(site_record, "third_parties", None) or []):
        if getattr(tp, "policy_document", None) is None:
            continue
        vendor = getattr(tp, "tp_domain", "") or ""
        pid = f"{site}__{vendor}"
        out.append(derive_pair_caveats(
            site_record, tp,
            non_independent=nib.get(pid),
        ))
    return out


# --------------------------------------------------------------------------- #
# Completeness audit (the adversarial caveat-completeness attack runs THIS).
# --------------------------------------------------------------------------- #

def _independent_applicable_set(site_record, tp_record, *,
                                non_independent: Optional[bool]) -> set:
    """Re-derive — by a SEPARATE code path — the set of flags that SHOULD apply.

    Used ONLY by ``audit_pair_completeness``: an independent recomputation of which
    caveats are applicable for the pair, so the audit can prove the aggregator dropped
    none. This deliberately re-reads the same upstream fields with simple inline tests
    (no shared helper with derive_pair_caveats) — the two must agree.
    """
    s = set()
    if bool(getattr(tp_record, "jurisdiction_mismatch", False)):
        s.add(CAVEAT_JURISDICTION)
    if bool(getattr(tp_record, "temporal_mismatch", False)):
        s.add(CAVEAT_TEMPORAL)
    mapping = getattr(tp_record, "mapping", None)
    if mapping is not None and getattr(mapping, "governs_service", None) == GOVERNS_PARENT:
        s.add(CAVEAT_PARENT_CORPORATE)
    pol = getattr(tp_record, "policy_document", None)
    docs = ([pol] if pol is not None else []) + list(
        getattr(site_record, "documents", None) or [])
    for d in docs:
        if bool(getattr(d, "language_filtered", False)):
            s.add(CAVEAT_LANGUAGE_FILTERED)
        if getattr(d, "source_type", "direct") == SOURCE_WEB_ARCHIVE:
            s.add(CAVEAT_WEB_ARCHIVE)
        if bool(getattr(d, "wall_blocking", False)):
            s.add(CAVEAT_WALL_BLOCKING)
    if non_independent:
        s.add(CAVEAT_NON_INDEPENDENT)
    return s


def audit_pair_completeness(site_record, tp_record, *,
                            non_independent: Optional[bool] = None) -> dict:
    """Verify the aggregator emitted EVERY applicable flag for one pair (criterion 5).

    Returns ``{complete, expected, got, missing, extra}``. ``complete`` is True iff the
    aggregator's ``applicable_flags`` equals the independently re-derived applicable set
    (no missing applicable flag, no spurious extra). This is the per-pair unit the
    adversarial caveat-completeness attack runs against EVERY pair in the sample.
    """
    pc = derive_pair_caveats(site_record, tp_record, non_independent=non_independent)
    expected = _independent_applicable_set(
        site_record, tp_record, non_independent=non_independent)
    got = set(pc.applicable_flags)
    missing = sorted(expected - got)
    extra = sorted(got - expected)
    return {
        "pair_id": pc.pair_id,
        "complete": not missing and not extra,
        "expected": sorted(expected),
        "got": sorted(got),
        "missing": missing,
        "extra": extra,
    }


def audit_sample_completeness(pairs: Sequence[tuple]) -> dict:
    """Run the completeness audit over a SAMPLE of pairs (criterion 5).

    ``pairs`` is a sequence of ``(site_record, tp_record, non_independent)`` tuples.
    Returns ``{n_pairs, n_complete, n_incomplete, incomplete: [...], all_complete}``.
    A single incomplete pair fails the gate (an applicable flag was dropped).
    """
    results = []
    incomplete = []
    for tup in pairs:
        if len(tup) == 3:
            sr, tp, ni = tup
        else:
            sr, tp = tup
            ni = None
        r = audit_pair_completeness(sr, tp, non_independent=ni)
        results.append(r)
        if not r["complete"]:
            incomplete.append(r)
    return {
        "n_pairs": len(results),
        "n_complete": sum(1 for r in results if r["complete"]),
        "n_incomplete": len(incomplete),
        "incomplete": incomplete,
        "all_complete": not incomplete,
    }


# --------------------------------------------------------------------------- #
# Encode/decode helpers (parity with the rest of the package).
# --------------------------------------------------------------------------- #
_PC_ENCODER = msgspec.json.Encoder()
_PC_DECODER = msgspec.json.Decoder(PairCaveats)


def encode_caveats(pc: PairCaveats) -> bytes:
    return _PC_ENCODER.encode(pc)


def decode_caveats(data: bytes | str) -> PairCaveats:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return _PC_DECODER.decode(data)
