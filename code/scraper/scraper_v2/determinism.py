"""
scraper_v2.determinism - the pair-run differ + the ENUMERATED volatile-field set (P1-6 F36).

The P1-6 determinism gate (criterion 2): the SAME input run twice with the SAME seeds must
produce BYTE-IDENTICAL records MODULO an explicitly-enumerated set of honestly-volatile fields.
This module owns that enumeration and the differ that applies it, so:

  * the volatile set is in ONE auditable place (no consumer can quietly widen it);
  * a verifier can read exactly WHICH fields are allowed to vary and WHY (each is justified);
  * the differ proves everything ELSE is deterministic by canonicalising both runs' records
    with the volatile fields masked and asserting byte-equality.

WHY these fields are volatile (the honest non-determinism, per the GENERALIZATION MANDATE)
-----------------------------------------------------------------------------------------
Determinism here is a property of the CODE, not the live web. Two classes of field legitimately
vary between two real runs and are NOT code non-determinism:

  1. WALL-CLOCK fields - the moment WE fetched: ``fetch_ts`` (per fetch), ``started_ts`` /
     ``finished_ts`` / ``elapsed_s`` / ``created_ts`` (per record/run), and the per-attempt
     ``elapsed_s`` / ``window_s``. These are timestamps + durations; identical code at two
     wall-clock moments writes two different clocks. Justified: time is not an input.
  2. LIVE-CONTENT fields - what the live server returned: the fetched bytes + everything
     DERIVED from them (``raw_sha256`` / ``cleaned_sha256`` / ``*_text_len`` / ``raw_bytes`` /
     ``word_count`` / ``archive_ref`` / server ``http_*`` headers / ``resolved_ips`` ...).
     A site can change its policy text or a CDN can vary bytes between two runs; that is the
     LIVE WEB changing, not our code. Justified ONLY for live runs - a determinism eval that
     wants to prove CODE determinism feeds STUBBED/CACHED content (mask_live_content=False),
     so these fields must ALSO be byte-stable. The eval runs in that mode (see scripts/p16).

Everything NOT in the enumerated set - verdicts, roles, source_type, how_obtained, candidate
sources, jurisdiction scopes, mapping decisions, the whole discovery trail - MUST be byte-
identical run-to-run, or the run is non-deterministic and the gate FAILS.
"""

from __future__ import annotations

import json
from typing import Dict, List, Optional

# --------------------------------------------------------------------------- #
# The ENUMERATED volatile-field set (criterion 2). Field NAMES, matched anywhere
# in the nested record tree (a field of this name at any depth is masked).
# --------------------------------------------------------------------------- #

# Class 1: wall-clock - timestamps + durations. ALWAYS volatile (time is not an input).
VOLATILE_WALLCLOCK = frozenset({
    "fetch_ts", "started_ts", "finished_ts", "created_ts",
    "elapsed_s", "window_s", "recorded_at", "file_mtime_iso",
})

# Class 2: live-content - the fetched bytes + everything DERIVED from them. Volatile ONLY for
# LIVE runs; a CODE-determinism eval feeds stubbed/cached content so these are byte-stable too.
VOLATILE_LIVE_CONTENT = frozenset({
    "raw_sha256", "cleaned_sha256", "raw_bytes", "raw_text_len", "cleaned_text_len",
    "word_count", "archive_ref", "archive_encoding", "body_bytes", "text_len",
    "http_last_modified", "http_etag", "resolved_ips", "redirect_chain", "redirect_hosts",
    "content_type", "effective_date", "date_evidence", "snapshot_date",
    "size_bytes", "n_entries", "upstream_commit", "upstream_committed_at",
    # v19/P2-3: the multi-load TP union + per-load provenance is computed from LIVE observed
    # requests (live ad rotation varies them between runs - the very instability P2-3 reduces
    # but cannot eliminate). The DECODE provenance n_bytes is the live byte count. These are
    # live-content-derived, so they are volatile for LIVE pair-runs (masked); a stubbed CODE-
    # determinism eval feeds identical bytes/observations so they are byte-stable there too.
    "union_hosts", "host_provenance", "per_load", "cookie_union_hosts",
    "cookie_host_provenance", "max_single_load", "max_single_load_id", "union_gain",
    "tp_request_hosts", "tp_host_count", "tp_cookie_hosts", "tp_cookie_count",
    "multi_load_union", "n_bytes",
})

# run_id is derived from the manifest identity (code+deps+seeds+config); for a CODE-determinism
# pair-run on identical inputs it is STABLE, so it is NOT volatile. It is listed here only to be
# masked when comparing two runs whose manifests intentionally differ (different site_manifest
# path in `extra`) - the differ exposes a `mask_run_id` toggle for that case.
RUN_ID_FIELDS = frozenset({"run_id"})


def volatile_fields(*, mask_live_content: bool = True,
                    mask_run_id: bool = False) -> frozenset:
    """The active volatile set for a comparison.

    * ``mask_live_content=True`` (default) - a LIVE pair-run: mask wall-clock AND live-content.
    * ``mask_live_content=False`` - a CODE-determinism eval with stubbed/cached content: mask
      ONLY wall-clock; live-content fields MUST be byte-stable (the strong gate).
    * ``mask_run_id`` - also mask run_id (only when the two runs' manifests intentionally differ).
    """
    s = set(VOLATILE_WALLCLOCK)
    if mask_live_content:
        s |= VOLATILE_LIVE_CONTENT
    if mask_run_id:
        s |= RUN_ID_FIELDS
    return frozenset(s)


_MASK = "<volatile>"


def mask_volatile(obj, vol: frozenset):
    """Recursively replace every value whose KEY is in ``vol`` with a sentinel.

    Returns a NEW structure (does not mutate the input). A list/dict is walked fully so a
    volatile field at ANY depth (e.g. fetch_evidence.fetch_ts, attempts[].elapsed_s) is masked.
    """
    if isinstance(obj, dict):
        return {k: (_MASK if k in vol else mask_volatile(v, vol)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask_volatile(v, vol) for v in obj]
    return obj


def canonical_masked(record: dict, vol: frozenset) -> str:
    """Canonical JSON of a record with the volatile set masked (the comparison key)."""
    return json.dumps(mask_volatile(record, vol), sort_keys=True, separators=(",", ":"))


def diff_records(a: dict, b: dict, vol: frozenset) -> List[str]:
    """Return the list of dotted paths where two records differ AFTER masking ``vol``.

    Empty list == byte-identical modulo the volatile set (the determinism PASS condition).
    """
    out: List[str] = []

    def _walk(pa, pb, path):
        if isinstance(pa, dict) and isinstance(pb, dict):
            for k in sorted(set(pa) | set(pb)):
                if k in vol:
                    continue
                np = f"{path}.{k}" if path else k
                if k not in pa:
                    out.append(f"{np} [only in B]")
                elif k not in pb:
                    out.append(f"{np} [only in A]")
                else:
                    _walk(pa[k], pb[k], np)
        elif isinstance(pa, list) and isinstance(pb, list):
            if len(pa) != len(pb):
                out.append(f"{path} [len {len(pa)} != {len(pb)}]")
            else:
                for i, (x, y) in enumerate(zip(pa, pb)):
                    _walk(x, y, f"{path}[{i}]")
        else:
            if pa != pb:
                out.append(f"{path} [{pa!r} != {pb!r}]")

    _walk(a, b, "")
    return out


def compare_runs(records_a: List[dict], records_b: List[dict], *,
                 key: str = "site",
                 mask_live_content: bool = True,
                 mask_run_id: bool = False) -> Dict[str, object]:
    """Pair-run differ: compare two runs' record sets keyed by ``site``.

    Returns {identical: bool, n_compared, only_in_a, only_in_b, mismatches: {site:[paths]},
    volatile_fields: [...]}. ``identical`` is True iff every shared key's records are
    byte-identical AFTER masking the active volatile set AND both runs cover the same keys.
    This is the criterion-2 gate: same input + same seeds -> byte-identical modulo the
    enumerated volatile set; any non-volatile mismatch is a determinism FAILURE.
    """
    vol = volatile_fields(mask_live_content=mask_live_content, mask_run_id=mask_run_id)
    by_a = {r.get(key): r for r in records_a}
    by_b = {r.get(key): r for r in records_b}
    only_a = sorted(k for k in by_a if k not in by_b)
    only_b = sorted(k for k in by_b if k not in by_a)
    mismatches: Dict[str, list] = {}
    shared = sorted(k for k in by_a if k in by_b)
    for k in shared:
        d = diff_records(by_a[k], by_b[k], vol)
        if d:
            mismatches[str(k)] = d
    return {
        "identical": not mismatches and not only_a and not only_b,
        "n_compared": len(shared),
        "only_in_a": only_a,
        "only_in_b": only_b,
        "mismatches": mismatches,
        "volatile_fields": sorted(vol),
        "mask_live_content": mask_live_content,
        "mask_run_id": mask_run_id,
    }
