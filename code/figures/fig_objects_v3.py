# GENERATED: complete semantic audit; model classifications, not human validation.
"""Standalone data-object panel (v3), split out of fig_objects_and_actors_v2
per user 2026-09-01: the old LEFT panel alone at one column width, for the
'What the conflicts are about' subsubsection. Style and data unchanged
(grouped log bars, once per distinct object per candidate).
Data: deepdive-20260827/object_pattern_matrix.json. Pooled, UNSEALED.
"""
import json, os
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
DD = os.path.join(HERE, "deepdive-20260827")

PATS = ["Π₁", "Π₂", "Π₃", "Π₄"]
PAT_COLOR = {"Π₁": "#cfe1f2", "Π₂": "#6aadd5",
             "Π₃": "#b77495", "Π₄": "#e1b1b4"}
PAT_LABEL = {"Π₁": "Modality", "Π₂": "Purpose-exclusivity",
             "Π₃": "Condition", "Π₄": "Retention period"}
TOP_N = 16

plt.rcParams.update({
    'font.family': 'sans-serif', 'font.size': 7.5,
    'axes.spines.top': False, 'axes.spines.right': False,
    'axes.labelsize': 7.5, 'xtick.labelsize': 6.5, 'ytick.labelsize': 6.5,
    'legend.fontsize': 6.5, 'legend.frameon': False,
    'pdf.fonttype': 42, 'ps.fonttype': 42,
})

om = json.load(open(os.path.join(DD, "object_pattern_matrix.json")))
objs = list(om["objects"].items())
head, tail = objs[:TOP_N], objs[TOP_N:]
rows = [(o, c) for o, c in head]
if tail:
    agg = {p: sum(c[p] for _, c in tail) for p in PATS}
    rows.append((f"{len(tail)} other objects", agg))
labels = [o for o, _ in rows]
V = np.array([[c[p] for p in PATS] for _, c in rows], dtype=float)

fig, ax_l = plt.subplots(figsize=(3.35, 3.0))

y = np.arange(len(labels))
totals = V.sum(axis=1)
NB = len(PATS)
h = 0.78 / NB
for j, p in enumerate(PATS):
    off = (j - (NB - 1) / 2) * h
    ax_l.barh(y + off, np.where(V[:, j] > 0, V[:, j], np.nan), height=h,
              color=PAT_COLOR[p], label=PAT_LABEL[p], zorder=2)
ax_l.set_xscale('log')
ax_l.set_yticks(y); ax_l.set_yticklabels(labels); ax_l.invert_yaxis()
ax_l.set_xlim(0.8, totals.max() * 2.6)
ax_l.set_xlabel('Mismatch records (log scale)')
ax_l.xaxis.set_major_formatter(matplotlib.ticker.ScalarFormatter())
ax_l.xaxis.set_minor_formatter(matplotlib.ticker.NullFormatter())
ax_l.grid(axis='x', which='major', color='#e8e8e8', lw=0.6, zorder=0)
ax_l.set_axisbelow(True)
for i, t in enumerate(totals):
    ax_l.text(totals.max() * 2.4, i, f'{int(t):,}', va='center', ha='right',
              fontsize=6, color='#444444')
ax_l.text(totals.max() * 2.4, -0.75, 'total', va='center', ha='right',
          fontsize=6, style='italic', color='#888888')
ax_l.legend(loc='lower center', bbox_to_anchor=(0.5, 1.01), ncol=2,
            handlelength=1.2, columnspacing=1.0, frameon=False)

fig.savefig(os.path.join(HERE, 'fig_objects_semantic.pdf'), bbox_inches='tight')
fig.savefig(os.path.join(HERE, 'fig_objects_semantic.png'), dpi=300,
            bbox_inches='tight')
print('objects shown:', len(labels))
print('ok -> fig_objects_v3')
