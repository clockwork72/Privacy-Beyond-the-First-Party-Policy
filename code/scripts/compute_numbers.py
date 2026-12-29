#!/usr/bin/env python3
"""Recompute Section 6 aggregates from released candidate and pair records."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "code" / "scripts"))
import aggregate as AGG  # noqa: E402

PATTERNS = ("Π₁", "Π₂", "Π₃", "Π₄")
PATTERN_ALIAS = {"Π₁": "P1", "Π₂": "P2", "Π₃": "P3", "Π₄": "P4"}

def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(data_dir: Path):
    cands = list(csv.DictReader((data_dir / "semantic_candidates.csv").open()))
    manifest = {p["pair_id"]: p for p in map(json.loads, (data_dir / "pairs.jsonl").read_text().splitlines())}
    meta = json.loads((data_dir / "category_metadata.json").read_text())
    directions = {}
    for r in csv.DictReader((data_dir / "candidate_directions.csv").open()):
        directions[(r["pair_id"], r["inconsistency_id"])] = r
    return cands, manifest, meta, directions


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", choices=["archived", "secondary"], default="archived")
    ap.add_argument("--data", type=Path, default=REPO / "data" / "raw")
    ap.add_argument("--out", type=Path, default=None)
    a = ap.parse_args()
    if a.out is None:
        a.out = REPO / "out" / f"numbers_{a.labels}.json"

    cands, manifest, meta, directions = load(a.data)
    if len(cands) != 31098:
        raise SystemExit(f"expected 31,098 candidate records, found {len(cands)}")

    observed = Counter(r["pair_id"] for r in cands)
    if set(observed) - manifest.keys() or any(observed[k] != v["candidates"] for k, v in manifest.items()):
        raise ValueError("Candidate counts do not match the pair manifest")
    if len(directions) != len(cands):
        raise ValueError("Incomplete direction records")

    def is_confirmed(r):
        if a.labels == "archived":
            return r["archived_verdict"] == "inconsistent"
        return r["relation"] in ("contradiction", "difference")

    conf = [r for r in cands if is_confirmed(r)]
    n = len(conf)
    out = {
        "labels": a.labels,
        "pipeline_commit": (REPO / "code" / "pipeline" / "COMMIT").read_text().strip(),
        "candidates_sha256": sha256(a.data / "semantic_candidates.csv"),
        "n_candidates": len(cands),
        "n_confirmed": n,
    }

    # --- Table 3: comparison outcome per pattern -------------------------------
    table = {}
    for p in PATTERNS + ("Total",):
        sel = conf if p == "Total" else [r for r in conf if r["pattern"] == p]
        table[p] = {
            "candidates": sum(1 for r in cands if p == "Total" or r["pattern"] == p),
            "confirmed": len(sel),
            "pairs": len({r["pair_id"] for r in sel}),
            "websites_1P": len({r["site"] for r in sel}),
            "third_parties_3P": len({r["vendor_domain"] for r in sel}),
        }
    out["pattern_table"] = table
    out["pairs_with_mismatch"] = table["Total"]["pairs"]
    out["pairs_with_mismatch_pct"] = round(100 * table["Total"]["pairs"] / len(manifest), 1)
    out["websites_with_mismatch"] = table["Total"]["websites_1P"]
    out["websites_with_mismatch_pct"] = round(100 * table["Total"]["websites_1P"] / len({x["site"] for x in manifest.values()}), 1)
    out["third_parties_with_mismatch"] = table["Total"]["third_parties_3P"]

    mp = table[PATTERNS[0]]["confirmed"] + table[PATTERNS[1]]["confirmed"]
    out["modality_plus_purpose"] = {"n": mp, "of": n, "pct": round(100 * mp / max(n, 1))}
    out["retention"] = {"confirmed": table[PATTERNS[3]]["confirmed"],
                        "third_parties": table[PATTERNS[3]]["third_parties_3P"]}

    # --- Section 6.2.2: direction of each confirmed mismatch -------------------
    per_pattern = defaultdict(Counter)
    unmatched = 0
    for r in conf:
        m = directions.get((r["pair_id"], r["inconsistency_id"]))
        if m is None:
            unmatched += 1
            continue
        if m["pattern"] != PATTERN_ALIAS[r["pattern"]]:
            raise SystemExit(f"pattern mismatch for {r['pair_id']}/{r['inconsistency_id']}")
        per_pattern[r["pattern"]][m["direction"]] += 1
        per_pattern["ALL"][m["direction"]] += 1
    out["directions"] = {k: dict(v) for k, v in per_pattern.items()}
    out["directions_unmatched"] = unmatched
    allc = per_pattern["ALL"]
    out["directions_pct"] = {k: round(100 * v / max(n, 1), 1) for k, v in allc.items()}

    # --- Section 6.2.2: types, only defined under the re-classification labels --
    out["secondary_on_confirmed"] = dict(Counter(r["relation"] for r in conf))
    if a.labels == "secondary":
        out["types"] = dict(Counter(r["relation"] for r in conf))

    # --- Sections 6.2.3 / 6.2.4: objects, actions, categories ------------------
    # aggregate() expects a `relation` column; recreate it from the chosen labels
    # so one aggregation path serves both label sets.
    shaped = [dict(r, relation="difference" if is_confirmed(r) else "compatible") for r in cands]
    agg = AGG.aggregate(manifest, meta, shaped)

    objects = agg["object_pattern_matrix"]["objects"]
    out["objects"] = {
        "distinct_types_with_mismatch": len(objects),
        "ontology_types_total": len(meta.get("object_ontology", [])) or None,
        "personal_data": sum(objects.get("personal data", {}).values()),
        "top": {o: sum(v.values()) for o, v in list(objects.items())[:15]},
    }

    actions = agg["details"]["action_statement_occurrences"]
    total_actions = sum(actions.values())
    out["actions"] = {
        "statement_occurrences": total_actions,
        "counts": dict(sorted(actions.items(), key=lambda kv: -kv[1])),
        "pct": {k: round(100 * v / total_actions, 1) for k, v in actions.items()},
    }

    verticals = agg["vertical_pattern_matrix"]["categories"]
    out["website_categories"] = {
        c: {
            "pairs": g["n_pairs"],
            "with_mismatch": g["n_conflicted"],
            "pct": round(100 * g["n_conflicted"] / g["n_pairs"], 1) if g["n_pairs"] else None,
            "mean_per_affected_pair": round(g["confirmed_total"] / g["n_conflicted"], 2) if g["n_conflicted"] else None,
        }
        for c, g in sorted(verticals.items(), key=lambda kv: -kv[1]["n_pairs"])
    }
    cells = agg["fp_tp_heatmap_matrix"]
    out["heatmap_cells"] = {
        k: {"n": v["n"], "with_mismatch": v["conflicted"], "pct": round(100 * v["conflicted"] / v["n"], 1)}
        for k, v in cells.items() if v["n"] >= 10
    }
    out["_matrices"] = {k: agg[k] for k in ("object_pattern_matrix", "vertical_pattern_matrix", "fp_tp_heatmap_matrix")}

    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(out, indent=1, ensure_ascii=False, default=dict) + "\n")
    brief = {k: v for k, v in out.items() if k not in ("_matrices", "heatmap_cells", "website_categories")}
    print(json.dumps(brief, indent=1, ensure_ascii=False, default=dict))
    print(f"\nwrote {a.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
