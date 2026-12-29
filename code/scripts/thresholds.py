"""Compare candidate counts as one threshold at a time changes on synthetic inputs."""
import csv
import io
from collections import Counter
from contextlib import redirect_stdout
from unittest.mock import patch

from synthetic_demo import ROOT, load_statements
import patterns
from graph import build_graph, merge_graphs

# The names in the original implementation predate the paper's pattern numbering.
GRID = {
    "PI2_MAX_PER_EXCLUSIVE_CLAUSE": (1, 2, 3, 5),
    "PI4_STRICTNESS_GAP_MIN": (2, 3, 4, 5),
    "PI5_DURATION_RATIO_MIN": (1.5, 2.0, 3.0, 4.0),
    "PI8_MAX_PER_WEBSITE_SENTENCE": (1, 2, 3, 5),
    "PI8_WEBSITE_STRICTNESS_MIN": (2, 3, 4, 5),
}
PATTERNS = ("Π₁", "Π₂", "Π₃", "Π₄")


def evaluate(graphs):
    counts = Counter()
    for graph in graphs:
        counts.update(item.pattern_id for item in patterns.run_cross_patterns(graph))
    return [counts[k] for k in PATTERNS]


def sweep():
    cases, _ = load_statements()
    graphs = []
    for pid in sorted({pid for pid, _ in cases}):
        graphs.append(merge_graphs(build_graph(cases[pid, "fp"], "website"),
                                   build_graph(cases[pid, "tp"], "vendor"),
                                   pid.split("__")[1]))
    baseline = evaluate(graphs)
    if len(graphs) != 20 or baseline != [161, 35, 23, 63]:
        raise ValueError(f"Unexpected default candidate counts {baseline}")
    rows = []
    for setting, values in GRID.items():
        default = getattr(patterns, setting)
        for value in values:
            with patch.object(patterns, setting, value):
                counts = evaluate(graphs)
            if value == default and counts != baseline:
                raise ValueError(f"{setting} default run disagrees with baseline")
            rows.append([setting, value, default, *counts, sum(counts), sum(counts)-sum(baseline)])
    return rows


if __name__ == "__main__":
    with redirect_stdout(io.StringIO()):
        rows = sweep()
    path = ROOT / "out/thresholds.csv"
    path.parent.mkdir(exist_ok=True)
    with path.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["setting", "value", "default", *PATTERNS, "total", "change"])
        writer.writerows(rows)
    print(f"Wrote {len(rows)} synthetic threshold comparisons to {path.name}")
