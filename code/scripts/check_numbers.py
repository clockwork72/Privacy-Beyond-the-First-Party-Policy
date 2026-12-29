#!/usr/bin/env python3
"""Check selected reported values against what the shipped data produces.

    python code/scripts/check_numbers.py

Each row prints the value in the paper next to the value computed here. A row
is OK only when the two agree exactly.

Two provenance classes are distinguished, because they are not equally
strong evidence:

  computed  recomputed from the candidate-level or pair-level records shipped
            in data/raw by the code in this repository.
  anchored  read from a frozen analysis output produced by the measurement run
            (for example the crawl funnel), which this repository ships but
            does not recompute from the raw crawl.
"""
from __future__ import annotations

import csv
from collections import Counter
import check_experiments
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DATA = REPO / "data" / "raw"
OUT = REPO / "out"

GREEN, RED, YELLOW, DIM, RESET = "\033[32m", "\033[31m", "\033[33m", "\033[2m", "\033[0m"


class Checker:
    def __init__(self) -> None:
        self.rows: list[tuple] = []

    def computed(self, section, name, paper, got):
        self.rows.append(("computed", section, name, paper, got, paper == got))

    def anchored(self, section, name, paper, got):
        self.rows.append(("anchored", section, name, paper, got, paper == got))

    def report(self) -> int:
        width = max(len(r[2]) for r in self.rows)
        last = None
        for kind, section, name, paper, got, ok in self.rows:
            if section != last:
                print(f"\n{DIM}{section}{RESET}")
                last = section
            mark = f"{GREEN}OK  {RESET}" if ok else f"{RED}FAIL{RESET}"
            tag = "" if kind == "computed" else f" {DIM}(anchored){RESET}"
            print(f"  {mark} {name:<{width}}  paper={paper!s:<10} got={got!s:<10}{tag}")
        checked = self.rows
        failed = [r for r in checked if not r[5]]
        n = sum(r[0] == "computed" for r in checked)
        print(f"\n{len(checked)-len(failed)}/{len(checked)} values match "
              f"({n} computed, {len(checked)-n} anchored)")
        if failed:
            print(f"{RED}FAILED{RESET}: " + ", ".join(r[2] for r in failed))
            return 1
        print(f"{GREEN}PASSED{RESET} — every checked number matches the paper.")
        return 0


def collect() -> Checker:
    numbers_path = OUT / "numbers_archived.json"
    if not numbers_path.exists():
        raise SystemExit("run code/scripts/compute_numbers.py first")
    n = json.loads(numbers_path.read_text())
    import hashlib
    if n["candidates_sha256"] != hashlib.sha256((DATA / "semantic_candidates.csv").read_bytes()).hexdigest():
        raise ValueError("Candidate file changed. Recompute the numbers first.")
    anchors = json.loads((DATA / "availability_gradient.json").read_text())["anchors"]
    silence = json.loads((DATA / "silence_counts.json").read_text())
    cohort = json.loads((DATA / "cohort_reconciliation.json").read_text())
    corpus = json.loads((DATA / "corpus_summary.json").read_text())
    human = json.loads((DATA / "validation.json").read_text())

    c = Checker()
    tab = n["pattern_table"]
    T = tab["Total"]

    # ---- Section 6.1.1  Availability of privacy policies ---------------------
    s = "Section 6.1.1 — availability (Table: none; prose)"
    c.anchored(s, "1P population", 7488, anchors["population_crux_passing"]["observed"])
    c.anchored(s, "1Ps the crawler reached", 5827, anchors["crawler_reached"]["observed"])
    c.anchored(s, "1Ps with a validated policy", 4314, anchors["sites_validated_policy_any_lang"]["observed"])
    c.anchored(s, "1Ps with an English policy", 3334, anchors["sites_validated_policy_en"]["observed"])
    c.anchored(s, "observed 3P domains", 8622, anchors["tp_observed_recipient_domains"]["observed"])
    c.anchored(s, "3P domains with a validated policy", 1521, anchors["tp_with_validated_policy"]["observed"])
    a = anchors
    c.computed(s, "1P availability %", 57.6,
               round(100 * a["sites_validated_policy_any_lang"]["observed"] / a["population_crux_passing"]["observed"], 1))
    c.computed(s, "1P availability % of reached", 74.0,
               round(100 * a["sites_validated_policy_any_lang"]["observed"] / a["crawler_reached"]["observed"], 1))
    c.computed(s, "3P availability %", 17.6,
               round(100 * a["tp_with_validated_policy"]["observed"] / a["tp_observed_recipient_domains"]["observed"], 1))

    with (DATA / "cohort_pair_ledger.csv").open() as f:
        stages = Counter(r["status"] for r in csv.DictReader(f))
    if stages != cohort["mutually_exclusive_statuses"]:
        raise ValueError("Cohort ledger differs from the archived funnel")
    observed_pairs = sum(stages.values())
    no_tp, ready = stages["no_vendor_manifest_document"], stages["ready"]
    c.computed(s, "observed 1P-3P pairs", 23692, observed_pairs)
    c.computed(s, "pairs with no validated 3P policy", 16750, no_tp)
    c.computed(s, "pairs with no 3P policy %", 70.7, round(100 * no_tp / observed_pairs, 1))
    c.computed(s, "pairs compared", 5910, ready)
    c.computed(s, "pairs compared %", 24.9, round(100 * ready / observed_pairs, 1))
    c.computed(s, "pairs with no usable 1P policy", 1032, observed_pairs - no_tp - ready)
    c.anchored(s, "validated 1P documents (Ethics)", 6621, corpus["admitted"])
    c.anchored(s, "1P policies excluded, not English", 980,
               a["sites_validated_policy_any_lang"]["observed"] - a["sites_validated_policy_en"]["observed"])

    # ---- Section 6.1.2  Disclosure of third-party recipients -----------------
    s = "Section 6.1.2 — recipient disclosure"
    recipients = json.loads((DATA / "recipients.json").read_text())
    total = recipients["eu-recipient-observations-total"]
    named, category, absent = [recipients[f"eu-{key}-count"] for key in ("named","category-only","absent")]
    if total != named + category + absent:
        raise ValueError("Recipient counts do not add up")
    c.anchored(s, "recipient observations", 65857, total)
    for name, number, share in (("named", named, 24.6), ("category-only", category, 73.8),
                                ("absent", absent, 1.6), ("not individually named", category+absent, 75.4)):
        c.anchored(s, name + " %", share, round(100 * number / total, 1))

    # ---- Section 6.2.1  General results (Table 3) ----------------------------
    s = "Section 6.2.1 — general results (Table 3)"
    c.computed(s, "candidate statement pairs", 31098, n["n_candidates"])
    c.computed(s, "confirmed mismatches", 5740, n["n_confirmed"])
    c.computed(s, "pairs with >=1 mismatch", 2438, n["pairs_with_mismatch"])
    c.computed(s, "pairs with >=1 mismatch %", 41.3, n["pairs_with_mismatch_pct"])
    c.computed(s, "websites with >=1 mismatch", 821, n["websites_with_mismatch"])
    c.computed(s, "websites with >=1 mismatch %", 60.4, n["websites_with_mismatch_pct"])
    c.computed(s, "3P domains with >=1 mismatch", 161, n["third_parties_with_mismatch"])
    c.computed(s, "modality + purpose confirmed", 4415, n["modality_plus_purpose"]["n"])
    c.computed(s, "modality + purpose %", 77, n["modality_plus_purpose"]["pct"])
    c.computed(s, "retention confirmed", 347, n["retention"]["confirmed"])
    c.computed(s, "retention distinct 3Ps", 27, n["retention"]["third_parties"])
    for key, label, cand, conf, pairs, fps, tps in [
        ("Π₁", "modality", 11134, 2123, 1073, 403, 107),
        ("Π₂", "purpose-exclusivity", 12197, 2292, 1347, 535, 109),
        ("Π₃", "condition", 3706, 978, 784, 404, 92),
        ("Π₄", "retention", 4061, 347, 111, 60, 27),
    ]:
        c.computed(s, f"{label} candidates", cand, tab[key]["candidates"])
        c.computed(s, f"{label} confirmed", conf, tab[key]["confirmed"])
        c.computed(s, f"{label} pairs", pairs, tab[key]["pairs"])
        c.computed(s, f"{label} 1Ps", fps, tab[key]["websites_1P"])
        c.computed(s, f"{label} 3Ps", tps, tab[key]["third_parties_3P"])

    # ---- Section 6.2.2  Types and directions ---------------------------------
    s = "Section 6.2.2 — types and directions"
    d = n["directions"]["ALL"]
    c.computed(s, "1P more protective", 4108, d["FP-stricter"])
    c.computed(s, "1P more protective %", 71.6, n["directions_pct"]["FP-stricter"])
    c.computed(s, "3P more protective", 1485, d["TP-stricter"])
    c.computed(s, "3P more protective %", 25.9, n["directions_pct"]["TP-stricter"])
    c.computed(s, "direction unclear", 147, d["undetermined"])
    tr = n["secondary_on_confirmed"]
    c.computed(s, "typed by second classification", 967, tr["contradiction"] + tr["difference"])
    c.computed(s, "direct contradictions", 171, tr["contradiction"])
    c.computed(s, "disclosure asymmetries", 796, tr["difference"])
    c.computed(s, "disclosure asymmetries %", 82.3,
               round(100 * tr["difference"] / (tr["contradiction"] + tr["difference"]), 1))
    c.computed(s, "not same processing", 4305, tr["not_comparable"])
    c.computed(s, "compatible", 411, tr["compatible"])
    # Table 4 — practices described in only one policy
    # NOTE: the three rows of Table 4 do not use the same silence variant.
    # Retention is the pattern-specific axis (P4); consent and sharing are the
    # general axis (G). See the data dictionary for each axis.
    for axis, variant, label, only_fp, only_tp, pairs, sites in [
        ("retention", "P4", "Retention", 6064, 4855, 3895, 1143),
        ("consent", "G", "Consent", 47856, 33762, 5812, 1319),
        ("sharing", "G", "Sharing", 31258, 30776, 5777, 1320),
    ]:
        g = silence["analyses"][f"paired_policy|{axis}|{variant}"]
        c.anchored(s, f"{label} only 1P", only_fp, g["fp_states_other_silent"])
        c.anchored(s, f"{label} only 3P", only_tp, g["tp_states_other_silent"])
        c.anchored(s, f"{label} pairs", pairs, g["pairs"])
        c.anchored(s, f"{label} websites", sites, g["sites"])
    c.anchored(s, "retention silence % of pairs", 65.9,
               round(100 * silence["analyses"]["paired_policy|retention|P4"]["pairs"] / 5910, 1))

    # ---- Section 6.2.3  What the mismatches are about ------------------------
    s = "Section 6.2.3 — objects and actions"
    c.computed(s, "data types with a mismatch", 51, n["objects"]["distinct_types_with_mismatch"])
    c.computed(s, "mismatches on personal data", 3710, n["objects"]["personal_data"])
    c.computed(s, "statement occurrences (Table 5)", 11480, n["actions"]["statement_occurrences"])

    for action, count, pct_val in [("share",3848,33.5),("process",3587,31.2),("collect",1936,16.9),
                                  ("use",726,6.3),("retain",698,6.1),("sell",537,4.7),
                                  ("transfer",90,0.8),("delete",58,0.5)]:
        c.computed(s, action + " count", count, n["actions"]["counts"][action])
        c.computed(s, action + " %", pct_val, n["actions"]["pct"][action])

    # ---- Section 6.2.4  Across categories ------------------------------------
    s = "Section 6.2.4 — categories"
    cats = n["website_categories"]
    for label, pct in [("Gambling", 73.2), ("Adult", 59.1), ("News & Media", 54.1),
                       ("Government", 53.8), ("Web Infrastructure", 28.0)]:
        got = cats.get(label, {}).get("pct")
        c.computed(s, f"{label} pairs with a mismatch %", pct, got)
    c.computed(s, "News & Media pairs", 1067, cats.get("News & Media", {}).get("pairs"))
    cells = n["heatmap_cells"]
    for cell, pct in [("News & Media||Unclassified", 63.2), ("News & Media||Analytics", 57.7),
                      ("News & Media||Advertising", 53.2)]:
        c.computed(s, f"cell {cell} %", pct, cells.get(cell, {}).get("pct"))

    # ---- Section 5  Evaluation ------------------------------------------------
    s = "Section 5 — evaluation"
    yes = sum(r["answer"] == "Yes" for r in human)
    c.computed(s, "legal review yes", 116, yes)
    c.computed(s, "legal review sample", 120, len(human))
    c.computed(s, "legal review yes %", 96.7, round(100 * yes / len(human), 1))
    sub = [r for r in human if r["relation"] == "not_comparable"]
    c.computed(s, "reviewed, classified as not comparable", 75, len(sub))
    c.computed(s, "yes among these", 72, sum(r["answer"] == "Yes" for r in sub))
    v = json.loads((DATA / "verifier.json").read_text())
    c.anchored(s, "unlabelled pairs", 30, v["pairs"])
    for key, count in (("without_verifier",81), ("with_verifier",52)):
        c.anchored(s, key, count, v["systems"][key]["distinct_findings"])
    bench = json.loads((DATA / "benchmark_table.json").read_text())["halves"]["ALL"]["metrics"]

    def pct(row, field):
        return round(100 * bench[row][field]["value"], 1)

    # Table 2a -- contribution of each pipeline step on the 20 constructed pairs
    c.anchored(s, "pipeline recall %", 93.1, pct("A1", "recall_mismatch"))
    c.anchored(s, "pipeline precision %", 98.9, pct("A1", "precision"))
    c.anchored(s, "pipeline F1", 0.959, round(bench["A1"]["f1"], 3))
    c.anchored(s, "extraction+patterns F1", 0.887, round(bench["A4"]["f1"], 3))
    c.anchored(s, "PoliGraph-er recall %", 13.2, pct("A6a", "recall_mismatch"))
    c.anchored(s, "PoliGraph-er F1", 0.231, round(bench["A6a"]["f1"], 3))
    # Table 2b -- LLMs alone (A7) and as verifier (A8)
    for model, alone, as_verifier in [("Gemma 4 31B", 0.901, 0.959), ("Qwen3-VL-32B", 0.858, 0.959),
                                      ("GPT-OSS-20B", 0.757, 0.942), ("GPT-OSS-120B", 0.930, 0.962)]:
        key = {"Gemma 4 31B": "gemma-4-31b", "Qwen3-VL-32B": "qwen3-vl-32b",
               "GPT-OSS-20B": "gpt-oss-20b", "GPT-OSS-120B": "gpt-oss-120b"}[model]
        c.anchored(s, f"{model} LLM-only F1", alone, round(bench[f"A7-{key}"]["f1"], 3))
        vk = "A1" if key == "gemma-4-31b" else f"A8-{key}"
        c.anchored(s, f"{model} as-verifier F1", as_verifier, round(bench[vk]["f1"], 3))

    for key, hits, false_flags in (("A1",176,2),("A4",176,32)):
        c.anchored(s, key + " detections", hits, bench[key]["recall_mismatch"]["k"])
        c.anchored(s, key + " false flags", false_flags, bench[key]["flags"] - bench[key]["precision"]["k"])
    check_experiments.check(c)
    return c


def main():
    return collect().report()


if __name__ == "__main__":
    sys.exit(main())
