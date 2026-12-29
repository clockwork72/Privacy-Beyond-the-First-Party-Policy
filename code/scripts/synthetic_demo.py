"""Replay the graph and pattern stage on invented policies and saved statements."""
import csv
import io
import json
import sys
from collections import Counter, defaultdict
from contextlib import redirect_stdout
from pathlib import Path

import _bootstrap
from graph import build_graph, merge_graphs
from patterns import run_cross_patterns
from schema import PPS
from direct import PROMPT, parse

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data/raw/synthetic"
sys.path.insert(0, str(ROOT / "code/scraper"))
from scraper_v2 import psl, segment


def load_statements():
    cases = defaultdict(list)
    clauses = {}
    for line in (DATA / "clauses.jsonl").read_text().splitlines():
        r = json.loads(line)
        clauses[r["clause_id"]] = r["text"]
        side = r["doc"]
        for j, statement in enumerate(r["statements"]):
            cases[r["pair_id"], side].append(PPS.from_dict(dict(
                statement, id=f"{r['clause_id']}_s{j}", source_text=r["text"],
                source_section=r["section"], policy_source="first_party" if side == "fp" else "third_party")))
    return cases, clauses


def main():
    if psl.registrable_domain("https://sub.example.co.uk") != "example.co.uk":
        raise ValueError("Public suffix check failed")
    cases, clauses = load_statements()
    with (DATA / "items.csv").open() as f:
        items = list(csv.DictReader(f))
    ids = sorted({r["pair_id"] for r in items})
    counts = Counter()
    manifest = []
    for pid in ids:
        site, vendor = pid.split("__")
        paths = {k: DATA / f"{pid}__{k}.txt" for k in ("fp", "tp")}
        texts = {k: segment.segment_privacy(p.read_text()).segment_text for k,p in paths.items()}
        for item in (r for r in items if r["pair_id"] == pid):
            for side in paths:
                clause = item[f"{side}_clause_id"]
                if clause and clauses[clause] not in texts[side]:
                    raise ValueError(f"Missing synthetic clause {clause}")
        prompt = PROMPT.format(site=site, vendor=vendor, fp_text=texts["fp"], tp_text=texts["tp"])
        if not all(t in prompt for t in texts.values()) or parse("[]") != []:
            raise ValueError("Direct comparison prompt failed")
        manifest.append(dict(site=site, vendor_name=vendor, pair_id=pid,
                             **{s: {"file": str(p.relative_to(ROOT))} for s,p in paths.items()}))
        with redirect_stdout(io.StringIO()):
            graph = merge_graphs(build_graph(cases[pid,"fp"], "website"),
                                 build_graph(cases[pid,"tp"], "vendor"), vendor)
            links = [(u,v) for u,v,d in graph.edges(data=True) if d.get("edge_type") == "ALIGNED_TO"]
            if not links or any(graph.nodes[n]["node_type"] != "DataType" for uv in links for n in uv):
                raise ValueError("Invalid data-type alignment")
            counts.update(x.pattern_id for x in run_cross_patterns(graph))
    if len(ids) != 20 or len(clauses) != 820 or len(counts) != 4:
        raise ValueError(f"Unexpected fixture coverage {len(ids)}, {len(clauses)}, {counts}")
    out = ROOT / "out"
    out.mkdir(exist_ok=True)
    (out / "synthetic.json").write_text(json.dumps({"pairs": manifest}, indent=2))
    print(f"{len(ids)} synthetic pairs, {len(clauses)} clauses, unverified pattern candidates {dict(counts)}")


if __name__ == "__main__":
    main()
