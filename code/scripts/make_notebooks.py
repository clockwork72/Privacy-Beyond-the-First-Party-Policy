#!/usr/bin/env python3
"""Generate the three RQ notebooks.

Keeping the notebooks generated rather than hand-edited means the analysis
code has one home (``code/scripts``) and the notebooks stay in step with it.

    python code/scripts/make_notebooks.py
"""
from __future__ import annotations

import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
NB = REPO / "notebooks"

PRELUDE = """\
import json, sys, subprocess
from pathlib import Path
REPO = Path.cwd().parent if Path.cwd().name == 'notebooks' else Path.cwd()
sys.path.insert(0, str(REPO / 'code' / 'scripts'))
DATA, OUT = REPO / 'data' / 'raw', REPO / 'out'
if not (DATA / 'semantic_candidates.csv').exists():
    print('extracting data/dataset.tar.gz ...')
    subprocess.run([sys.executable, str(REPO / 'code' / 'scripts' / 'extract_data.py')], check=True)
if not (OUT / 'numbers_archived.json').exists():
    print('computing numbers ...')
    subprocess.run([sys.executable, str(REPO / 'code' / 'scripts' / 'compute_numbers.py'),
                    '--out', str(OUT / 'numbers_archived.json')], check=True)
N = json.loads((OUT / 'numbers_archived.json').read_text())
print('pipeline commit', N['pipeline_commit'])
print('candidates     ', N['n_candidates'], 'sha256', N['candidates_sha256'][:16])
"""

NOTEBOOKS = {
    "RQ1.ipynb": {
        "title": "RQ1 · Availability of privacy policies (Section 6.1.1)",
        "intro": (
            "How many first parties publish a policy a visitor can read, and how many of the "
            "third parties they load do the same.\n\n"
            "The crawl funnel is read from `availability_gradient.json`, a frozen output of the "
            "measurement run; the shares are recomputed from it here."
        ),
        "cells": [
            ("md", "## Crawl funnel"),
            ("code", """\
a = json.loads((DATA / 'availability_gradient.json').read_text())['anchors']
rows = [('1P population (Tranco + CrUX traffic)', a['population_crux_passing']['observed']),
        ('reached by the crawler', a['crawler_reached']['observed']),
        ('with a validated policy', a['sites_validated_policy_any_lang']['observed']),
        ('with an English policy', a['sites_validated_policy_en']['observed']),
        ('3P domains observed', a['tp_observed_recipient_domains']['observed']),
        ('3P domains with a validated policy', a['tp_with_validated_policy']['observed'])]
for k, v in rows:
    print(f'{k:42s} {v:7,d}')
print()
print(f"1P availability   {100*a['sites_validated_policy_any_lang']['observed']/a['population_crux_passing']['observed']:.1f}% of the population")
print(f"                  {100*a['sites_validated_policy_any_lang']['observed']/a['crawler_reached']['observed']:.1f}% of those reached")
print(f"3P availability   {100*a['tp_with_validated_policy']['observed']/a['tp_observed_recipient_domains']['observed']:.1f}% of observed 3P domains")"""),
            ("md", "## Pair funnel: which pairs can be compared at all"),
            ("code", """\
co = json.loads((DATA / 'cohort_reconciliation.json').read_text())
st = co['mutually_exclusive_statuses']
tot = sum(st.values())
for k, v in sorted(st.items(), key=lambda kv: -kv[1]):
    print(f'{k:40s} {v:7,d}  {100*v/tot:5.1f}%')
print(f"{'TOTAL':40s} {tot:7,d}")"""),
        ],
    },
    "RQ2.ipynb": {
        "title": "RQ2 · Verifiability and recipient disclosure (Sections 6.1.1–6.1.2)",
        "intro": (
            "Whether a first party's disclosure can be checked against a policy of the third "
            "party it loads, and whether the recipient is named at all.\n\n"
            "Recipient percentages use archived counts for 65,857 host observations. "
            "The 23,692 policy pairs have a different denominator."
        ),
        "cells": [
            ("md", "## Pairs that cannot be compared"),
            ("code", """\
co = json.loads((DATA / 'cohort_reconciliation.json').read_text())
st = co['mutually_exclusive_statuses']
tot, no_tp, ready = sum(st.values()), st['no_vendor_manifest_document'], st['ready']
print(f'observed 1P-3P pairs              {tot:7,d}')
print(f'no validated 3P policy            {no_tp:7,d}  {100*no_tp/tot:.1f}%')
print(f'both policies available           {ready:7,d}  {100*ready/tot:.1f}%')
print(f'no usable 1P policy               {tot-no_tp-ready:7,d}')"""),
            ("md", "## Recipient observations (archived counts)"),
            ("code", """\
obs = json.loads((DATA / 'recipients.json').read_text())
for label in ('named', 'category-only', 'absent'):
    n = obs[f'eu-{label}-count']
    print(label, n, round(100*n / obs['eu-recipient-observations-total'], 1), '%')"""),
        ],
    },
    "RQ3.ipynb": {
        "title": "RQ3 · Cross-policy mismatches (Section 6.2)",
        "intro": (
            "The paper's main result. Everything below is recomputed from "
            "`semantic_candidates.csv`, which carries the verdict of record for each of the "
            "31,098 candidates, by `code/scripts/compute_numbers.py`."
        ),
        "cells": [
            ("md", "## Table 3 · Comparison outcome per pattern"),
            ("code", """\
t = N['pattern_table']
names = {'\\u03a0\\u2081': 'Modality contradiction', '\\u03a0\\u2082': 'Purpose-exclusivity contradiction',
         '\\u03a0\\u2083': 'Condition asymmetry', '\\u03a0\\u2084': 'Retention period contradiction',
         'Total': 'Total'}
print(f"{'Pattern':34s}{'Cand.':>8}{'Conf.':>8}{'Pairs':>8}{'1Ps':>7}{'3Ps':>6}")
for k, label in names.items():
    r = t[k]
    pairs = f"{r['pairs']:,} ({N['pairs_with_mismatch_pct']}%)" if k == 'Total' else f"{r['pairs']:,}"
    print(f"{label:34s}{r['candidates']:>8,}{r['confirmed']:>8,}{pairs:>14}{r['websites_1P']:>7,}{r['third_parties_3P']:>6,}")
print()
print(f"{N['n_confirmed']:,} confirmed mismatches on {N['pairs_with_mismatch']:,} of 5,910 pairs "
      f"({N['pairs_with_mismatch_pct']}%), {N['websites_with_mismatch']} of 1,360 websites "
      f"({N['websites_with_mismatch_pct']}%)")"""),
            ("md", "## Section 6.2.2 · Direction of each confirmed mismatch"),
            ("code", """\
d, p = N['directions']['ALL'], N['directions_pct']
print(f"1P describes the more protective practice  {d['FP-stricter']:5,}  {p['FP-stricter']}%")
print(f"3P describes the more protective practice  {d['TP-stricter']:5,}  {p['TP-stricter']}%")
print(f"unclear                                    {d['undetermined']:5,}  {p['undetermined']}%")"""),
            ("md", "## Table 4 · Practices described in only one policy"),
            ("code", """\
s = json.loads((DATA / 'silence_counts.json').read_text())['analyses']
# NOTE: retention uses the pattern-specific axis (P4), consent and sharing the
# general axis (G) -- the paper's Table 4 mixes the two. See PAPER_NUMBERS.md.
print(f"{'Practice':12s}{'Only 1P':>10}{'Only 3P':>10}{'Pairs':>8}{'Websites':>10}")
for axis, variant, label in [('retention', 'P4', 'Retention'), ('consent', 'G', 'Consent'), ('sharing', 'G', 'Sharing')]:
    g = s[f'paired_policy|{axis}|{variant}']
    print(f"{label:12s}{g['fp_states_other_silent']:>10,}{g['tp_states_other_silent']:>10,}"
          f"{g['pairs']:>8,}{g['sites']:>10,}")"""),
            ("md", "## Sections 6.2.3–6.2.4 · Objects, actions, categories"),
            ("code", """\
o, ac = N['objects'], N['actions']
print(f"data types with at least one mismatch   {o['distinct_types_with_mismatch']}")
print(f"mismatches involving 'personal data'    {o['personal_data']:,}")
print(f"statement occurrences (Table 5)         {ac['statement_occurrences']:,}")
print()
print('top actions:', ', '.join(f'{k} {v:,}' for k, v in list(ac['counts'].items())[:5]))
print()
print(f"{'1P category':24s}{'pairs':>8}{'with mismatch':>15}")
for c, g in list(N['website_categories'].items())[:10]:
    print(f"{c:24s}{g['pairs']:>8,}{str(g['pct']) + '%':>15}")"""),
            ("md", "## Selected checks against the paper"),
            ("code", """\
r = subprocess.run([sys.executable, str(REPO / 'code' / 'scripts' / 'check_numbers.py')],
                   capture_output=True, text=True)
print(r.stdout[-7000:])
if r.returncode != 0:
    raise SystemExit('some numbers do not match the paper')"""),
        ],
    },
}


def cell(kind: str, src: str) -> dict:
    lines = src.splitlines(keepends=True)
    if kind == "md":
        return {"cell_type": "markdown", "metadata": {}, "source": lines}
    return {"cell_type": "code", "execution_count": None, "metadata": {}, "outputs": [], "source": lines}


def main() -> int:
    NB.mkdir(parents=True, exist_ok=True)
    for name, spec in NOTEBOOKS.items():
        cells = [cell("md", f"# {spec['title']}\n\n{spec['intro']}"), cell("code", PRELUDE)]
        cells += [cell(k, s) for k, s in spec["cells"]]
        for i, entry in enumerate(cells):
            entry["id"] = f"cell-{i}"
        nb = {
            "cells": cells,
            "metadata": {
                "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
                "language_info": {"name": "python", "pygments_lexer": "ipython3"},
            },
            "nbformat": 4,
            "nbformat_minor": 5,
        }
        (NB / name).write_text(json.dumps(nb, indent=1) + "\n")
        print("wrote", NB / name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
