"""Check paper tables against saved metrics, with separate missing-run sensitivity."""
from collections import Counter
from pathlib import Path
import json
import csv

DATA = Path(__file__).resolve().parents[2] / "data" / "raw"


def load(name):
    return json.loads((DATA / name).read_text())


def f1(recall, precision):
    return 2 * recall * precision / (recall + precision) if recall + precision else 0.


def score(rows, include_missing=False):
    covered = [r for r in rows if include_missing or set(r["runs"]) != {"missing"}]
    hits = sum(r["TP"] for r in covered)
    flags = hits + sum(r[k] for r in covered for k in ("FP_consistent", "FP_cross", "Fabricated"))
    recall = sum(r["mism_found"] for r in covered) / sum(r["n_mism"] for r in covered)
    return f1(recall, hits / flags if flags else 0.)


def check(c):
    s = "Table 2 — benchmarks"
    models = {"A1": ("Pipeline", 80.5, 99.0, 0.02),
              "A7-gemma-4-31b": ("Gemma", 84.4, 74.5, 0.34),
              "A7-gpt-oss-120b": ("GPT-OSS-120B", 65.6, 93.3, 0.28)}
    long = load("longpolicy_table.json")
    for key, (label, rec, prec, drop) in models.items():
        def rates(group):
            row = long[group][key]
            return tuple(row[k]["k"] / row[k]["n"] for k in ("recall", "precision_inserted"))
        r, p = rates("all_bins")
        c.anchored(s, label + " long recall %", rec, round(100*r, 1))
        c.anchored(s, label + " inserted precision %", prec, round(100*p, 1))
        c.anchored(s, label + " F1 drop", drop, round(f1(*rates("B1")) - f1(*rates("B4")), 2))
    for model, drop, n in (("gpt-oss-20b", .64, 8), ("qwen3-vl-32b", .10, 6)):
        rows = load(f"stage11/{model}/scores.json")
        short, long_rows = ([r for r in rows if r["bin"] == b] for b in (1, 4))
        count = sum(set(r["runs"]) != {"missing"} for r in long_rows)
        c.computed(s, model + " longest pairs observed", n, count)
        c.computed(s, model + " F1 drop", drop, round(score(short)-score(long_rows), 2))
        if count < len(long_rows):
            print(f"{model} sensitivity including missing pairs as misses: "
                  f"{score(short)-score(long_rows, True):.2f} drop")
    s = "Table 7 — extraction"
    t = load("extraction_scores.json")
    c.anchored(s, "clauses", 100, t["n_clauses"])
    c.anchored(s, "reference statements", 141, t["n_gold_pps"])
    expected = {
        "privbert-ft": (.504, 52.5, .004), "roberta-base-ft": (.444, 58.2, .007),
        "deberta-squad-m1m5-e3": (.413, 62.4, .069), "e5-pure-bert-e2e3": (.083, 92.9, .032),
        "poligraph": (.377, 73.8, 4.970), "qwen3-8b-lora": (.868, 19.1, 2.258),
        "qwen2.5-7b-instruct-lora": (.876, 16.3, 1.640), "gpt-oss-20b-lora": (.854, 22.7, 2.618),
        "qwen3-vl-32b-instruct": (.807, 19.9, 1.814), "gpt-oss-20b": (.856, 15.6, 4.781),
        "gpt-oss-120b": (.902, 5., 4.182), "gemma4-31b-it-nothink-p1106": (.913, 3.5, 4.088),
        "gemma4-31b-it-reflection-p1106": (.910, 2.1, 5.045)}
    lookup = {v["configuration"]: v for v in t["rows"]}
    for key, (adj, miss, latency) in expected.items():
        row = lookup[key]
        c.anchored(s, key + " F1", adj, round(row["adjusted"]["f1"], 3))
        c.anchored(s, key + " miss %", miss, round(100*row["miss"], 1))
        c.anchored(s, key + " mean s", latency, round(row["latency_mean_s"], 3))
    s = "Table 8 — constructed pairs"
    with (DATA / "synthetic/items.csv").open() as f:
        items = list(csv.DictReader(f))
    counts = Counter("stricter" if r["subtype"] == "vendor_stricter" else r["type"] for r in items)
    c.computed(s, "pairs", 20, len({r["pair_id"] for r in items}))
    c.computed(s, "items", 300, len({r["item_id"] for r in items}))
    for label, number in [("1",80),("2",80),("scoped_violated",20),("stricter",9),
                          ("consistent",71),("scoped_not_violated",20),("silent",20)]:
        c.computed(s, "item type " + label, number, counts[label])
    pos = sum(counts[t] for t in ("1", "2", "scoped_violated", "stricter"))
    c.computed(s, "mismatches", 189, pos)
    c.computed(s, "controls", 111, len(items)-pos)
