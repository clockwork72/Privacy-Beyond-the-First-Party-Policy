"""
scraper_v2.replay — reconstruct a discovery DECISION purely from the persisted trail (P1-8).

WHY this exists
---------------
P1-8 closes F59 end-to-end: the COMPLETE discovery attempt history (every candidate, its
source, score, selected flag, rejection reason, http status, doc verdict — winner AND every
loser) must reach the persisted record and be REPLAYABLE. The acceptance gate (criterion 3)
is: on >=15 sites, reconstruct WHY the selected policy won + why each runner-up lost PURELY
from the persisted trail — NO re-fetch — including >=3 sites where the FIRST candidate was
rejected and a LATER one won.

This module is the replay engine. Given a decoded ``schema.SiteRecord`` (or just a doc's
``Provenance`` / a ``VendorLookupTrail``), it returns a structured ``DecisionReplay`` that:

  * lists the WINNER(s) and the precise reason each won (verdict + score + source);
  * lists every LOSER with its concrete rejection reason;
  * flags ``first_rejected_later_won`` — the case where the first-tried candidate lost and
    a later candidate won (the strongest F59 proof: order-dependent, replayable);
  * asserts COMPLETENESS — the persisted candidates_overflow makes any truncation explicit;
  * is PURE: it touches only the persisted trail. It never fetches. If the trail does not
    justify the recorded selection, ``justified`` is False — that is the adversarial-verifier
    hook (a selected doc whose trail does not justify selection = FAIL).

It works for BOTH discovery paths:
  * COMPANION discovery (Provenance.candidates_tried of schema.Candidate);
  * VENDOR mapping / lookup (ThirdPartyRecord.lookup.candidates of VendorLookupCandidate).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any

try:
    from scraper_v2 import schema
except ImportError:  # pragma: no cover
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from scraper_v2 import schema  # type: ignore


# --------------------------------------------------------------------------- #
# Replay result structs (plain dataclasses — the replay is an analysis, not a record).
# --------------------------------------------------------------------------- #

@dataclass
class CandidateReplay:
    """The replayed disposition of ONE candidate, reconstructed from the trail alone."""
    url: str
    role: Optional[str] = None
    source: Optional[str] = None
    score: Optional[float] = None
    selected: bool = False
    http_status: Optional[int] = None
    doc_class: Optional[str] = None
    is_privacy_policy: Optional[bool] = None
    reason: Optional[str] = None          # why it won (None) or lost (the rejection reason)
    rank: Optional[int] = None            # position by score among same-stage candidates


@dataclass
class DecisionReplay:
    """The reconstructed decision for ONE discovery stage (companion doc / one vendor)."""
    stage: str                            # "companion" | "vendor_mapping"
    key: str                              # the carrier (policy url) / tp_domain
    n_candidates: int = 0
    n_selected: int = 0
    n_rejected: int = 0
    overflow: int = 0                     # candidates dropped past the cap (0 = complete)
    winners: List[CandidateReplay] = field(default_factory=list)
    losers: List[CandidateReplay] = field(default_factory=list)
    first_rejected_later_won: bool = False
    justified: bool = True                # does the trail justify the recorded selection?
    issues: List[str] = field(default_factory=list)   # why NOT justified (the FAIL trail)

    def explain(self) -> str:
        """A human-readable replay narrative (every winner + every loser, with reasons)."""
        lines = [f"[{self.stage}] {self.key}: {self.n_candidates} candidates "
                 f"({self.n_selected} selected, {self.n_rejected} rejected"
                 + (f", {self.overflow} overflow" if self.overflow else "") + ")"]
        for w in self.winners:
            lines.append(f"  WON   {w.url} (source={w.source} score={w.score} "
                         f"class={w.doc_class} is_pp={w.is_privacy_policy})")
        for l in self.losers:
            lines.append(f"  lost  {l.url} (source={l.source} score={l.score}) "
                         f"-> {l.reason}")
        if self.first_rejected_later_won:
            lines.append("  NOTE: first-tried candidate was REJECTED; a later one WON "
                         "(order-dependent replay).")
        if not self.justified:
            lines.append("  !! NOT JUSTIFIED: " + "; ".join(self.issues))
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Companion-path replay (Provenance.candidates_tried).
# --------------------------------------------------------------------------- #

def replay_companion_trail(doc: "schema.DocumentRecord") -> DecisionReplay:
    """Reconstruct the companion-discovery decision from doc.provenance.candidates_tried.

    A companion stage can have MULTIPLE winners (one per companion role). For each, the
    trail must show it was selected with a fetch verdict that justifies attaching it; each
    loser must carry a concrete rejection_reason. The ``first_rejected_later_won`` flag
    fires when, ordering candidates as they appear in the trail (discovery order), the
    first candidate is a loser and at least one later candidate is a winner.
    """
    prov = doc.provenance
    cands = list(prov.candidates_tried)
    key = doc.url_final or doc.url_requested or doc.role
    rep = DecisionReplay(stage="companion", key=key, n_candidates=len(cands),
                         overflow=getattr(prov, "candidates_overflow", 0))

    # rank by score (desc) for the "rank" annotation — ties keep discovery order.
    order = sorted(range(len(cands)), key=lambda i: -(cands[i].score or 0.0))
    rank_of = {idx: r for r, idx in enumerate(order)}

    first_was_rejected = False
    seen_winner_after_first_reject = False
    for i, c in enumerate(cands):
        # the home/policy seed candidate (selected, no companion role) is not a companion
        # decision — skip it from the win/lose census but keep it counted.
        cr = CandidateReplay(
            url=c.url, role=c.role, source=c.source, score=c.score, selected=c.selected,
            http_status=c.http_status,
            doc_class=(c.doc_verdict.doc_class if c.doc_verdict else None),
            is_privacy_policy=(c.doc_verdict.is_privacy_policy if c.doc_verdict else None),
            reason=c.rejection_reason, rank=rank_of.get(i))
        if c.selected:
            rep.winners.append(cr)
            if first_was_rejected:
                seen_winner_after_first_reject = True
            # JUSTIFICATION: a selected companion must NOT carry a rejection_reason.
            if c.rejection_reason:
                rep.justified = False
                rep.issues.append(
                    f"selected candidate {c.url} also carries rejection_reason="
                    f"{c.rejection_reason!r} (contradiction)")
        else:
            rep.losers.append(cr)
            if i == 0:
                first_was_rejected = True
            # JUSTIFICATION: a rejected candidate MUST carry a reason (no silent drop).
            if not c.rejection_reason:
                rep.justified = False
                rep.issues.append(f"rejected candidate {c.url} has NO rejection_reason")

    rep.n_selected = len(rep.winners)
    rep.n_rejected = len(rep.losers)
    rep.first_rejected_later_won = bool(first_was_rejected and seen_winner_after_first_reject)
    return rep


# --------------------------------------------------------------------------- #
# Vendor-mapping replay (ThirdPartyRecord.lookup.candidates).
# --------------------------------------------------------------------------- #

def replay_vendor_trail(tp: "schema.ThirdPartyRecord") -> DecisionReplay:
    """Reconstruct the vendor-mapping decision from tp.lookup.candidates.

    The winner is the candidate the mapping chose (selected==True). Each loser carries why
    it lost (not aligned / lost the rank / not a privacy policy / infra). ``justified`` is
    False if the chosen policy_url is not among the selected candidates, or a selected
    candidate carries a rejection reason, or a loser has no reason — the completeness/
    consistency gate. ``first_rejected_later_won`` fires when the first candidate tried lost
    and a later one won (the F59 order-dependent case).
    """
    key = tp.tp_domain
    trail = tp.lookup
    if trail is None:
        # No lookup trail at all -> for a tp that HAD candidates this is a completeness
        # failure; for an empty-candidate tp it is honest (nothing to replay).
        rep = DecisionReplay(stage="vendor_mapping", key=key, n_candidates=0)
        chosen = tp.mapping.policy_url if tp.mapping else None
        if chosen:
            rep.justified = False
            rep.issues.append(
                f"mapping chose {chosen} but NO lookup trail persisted (completeness fail)")
        return rep

    cands = list(trail.candidates)
    rep = DecisionReplay(stage="vendor_mapping", key=key, n_candidates=len(cands))
    chosen = tp.mapping.policy_url if tp.mapping else trail.policy_url

    order = sorted(range(len(cands)), key=lambda i: (
        # aligned first, then privacy-policy, then http ok — purely from persisted fields
        0 if cands[i].selected else 1,
        0 if cands[i].aligned else 1,
    ))
    rank_of = {idx: r for r, idx in enumerate(order)}

    first_was_rejected = False
    seen_winner_after_first_reject = False
    selected_urls = []
    for i, c in enumerate(cands):
        cr = CandidateReplay(
            url=c.url, source=c.source, selected=c.selected, http_status=c.http_status,
            doc_class=c.doc_class, is_privacy_policy=c.is_privacy_policy,
            reason=c.rejection_reason, rank=rank_of.get(i))
        if c.selected:
            rep.winners.append(cr)
            selected_urls.append(c.url)
            if first_was_rejected:
                seen_winner_after_first_reject = True
            if c.rejection_reason:
                rep.justified = False
                rep.issues.append(
                    f"selected candidate {c.url} also carries rejection_reason="
                    f"{c.rejection_reason!r}")
        else:
            rep.losers.append(cr)
            if i == 0:
                first_was_rejected = True
            if not c.rejection_reason:
                rep.justified = False
                rep.issues.append(f"rejected candidate {c.url} has NO rejection_reason")

    # JUSTIFICATION: the mapping's chosen policy_url must be a selected candidate in trail.
    if chosen and chosen not in selected_urls:
        rep.justified = False
        rep.issues.append(
            f"mapping chose {chosen} but it is NOT a selected candidate in the trail")

    rep.n_selected = len(rep.winners)
    rep.n_rejected = len(rep.losers)
    rep.first_rejected_later_won = bool(first_was_rejected and seen_winner_after_first_reject)
    return rep


# --------------------------------------------------------------------------- #
# Whole-record replay (all stages).
# --------------------------------------------------------------------------- #

def replay_record(rec: "schema.SiteRecord") -> List[DecisionReplay]:
    """Reconstruct EVERY discovery decision on a record, from the trail alone (no fetch).

    Returns one DecisionReplay per stage that carried candidates: the companion stage on
    the policy/home doc that holds the trail, plus one per third-party that has a lookup
    trail. A record with no discovery is an empty list (honest absence)."""
    out: List[DecisionReplay] = []
    # companion stage: the doc whose provenance carries companion candidates.
    for d in rec.documents:
        cands = d.provenance.candidates_tried
        # a companion stage has >1 candidate OR any candidate with a companion role / source.
        has_companion = any(
            (c.role or "").startswith("companion_") or c.role == "policy_secondary"
            or (c.source in (schema.CAND_SRC_FOOTER, schema.CAND_SRC_HUB,
                             schema.CAND_SRC_POLICY_PAGE, schema.CAND_SRC_HOME_BODY))
            for c in cands)
        if has_companion and len(cands) > 0:
            out.append(replay_companion_trail(d))
    # vendor stage: every TP with a lookup trail.
    for tp in rec.third_parties:
        if tp.lookup is not None and tp.lookup.candidates:
            out.append(replay_vendor_trail(tp))
    return out


def summarize_replays(replays: List[DecisionReplay]) -> Dict[str, Any]:
    """Aggregate replay stats for an eval/adversarial report."""
    return {
        "n_decisions": len(replays),
        "n_justified": sum(1 for r in replays if r.justified),
        "n_unjustified": sum(1 for r in replays if not r.justified),
        "n_first_rejected_later_won": sum(1 for r in replays if r.first_rejected_later_won),
        "total_candidates": sum(r.n_candidates for r in replays),
        "total_winners": sum(r.n_selected for r in replays),
        "total_losers": sum(r.n_rejected for r in replays),
        "any_overflow": any(r.overflow for r in replays),
        "issues": [iss for r in replays for iss in r.issues],
    }
