# GENERATED: complete semantic audit; model classifications, not human validation.
"""Category figure (v1), per user 2026-09-01: LEFT = avg confirmed conflicts
per conflicted pair by 1P category, stacked by pattern (data of
fig_conflict_fp_categories_v2, restyled to this figure's sans family);
RIGHT = the 1P-category x 3P-service-type heatmap, unchanged from
fig_objects_and_actors_v2. Overall dimensions match fig_objects_and_actors_v2.
Data: vertical_pattern_matrix.json + fp_tp_heatmap_matrix.json.
Pooled, UNSEALED.
"""
import json, os
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import Normalize
from matplotlib.patches import Rectangle
from matplotlib.path import Path
from matplotlib.collections import LineCollection
from matplotlib.cm import ScalarMappable

HERE = os.path.dirname(os.path.abspath(__file__))
DD = os.path.join(HERE, "deepdive-20260827")

PATS = ["Π₁", "Π₂", "Π₃", "Π₄"]
PAT_COLOR = {"Π₁": "#cfe1f2", "Π₂": "#6aadd5",
             "Π₃": "#b77495", "Π₄": "#e1b1b4"}
PAT_LABEL = {"Π₁": "Modality", "Π₂": "Purpose-exclusivity",
             "Π₃": "Condition", "Π₄": "Retention period"}
ABBREV = {
    "News & Media": "News", "Business & Finance": "Finance",
    "Social & Communication": "Social", "Web Infrastructure": "Web Infra.",
    "Nonprofit & Religion": "Nonprofit", "Entertainment": "Entert.",
    "Technology": "Tech.", "Government": "Gov.", "Education": "Educ.",
    "E-commerce": "E-comm.",
}

plt.rcParams.update({
    'font.family': 'sans-serif', 'font.size': 7.5,
    'axes.spines.top': False, 'axes.spines.right': False,
    'axes.labelsize': 7.5, 'xtick.labelsize': 6.5, 'ytick.labelsize': 6.5,
    'legend.fontsize': 6.5, 'legend.frameon': False,
    'pdf.fonttype': 42, 'ps.fonttype': 42,
})

# ---------------- LEFT: avg confirmed per conflicted pair by 1P category ---
matrix = json.load(open(os.path.join(
    DD, "vertical_pattern_matrix.json")))["categories"]
rows = []
for cat, a in matrix.items():
    if a["n_conflicted"] == 0:
        continue
    pat = a["confirmed_by_pattern"]
    rows.append((ABBREV.get(cat, cat), a["n_pairs"], a["n_conflicted"],
                 [pat.get(p, 0) for p in PATS]))
rows.sort(key=lambda r: -sum(r[3]) / r[2])
CATS = [(r[0], r[1]) for r in rows]
V = np.array([[c / r[2] for c in r[3]] for r in rows])
N = len(CATS)

# ---------------- RIGHT: FP x TP heatmap (unchanged) ----------------------
cell = json.load(open(os.path.join(DD, "fp_tp_heatmap_matrix.json")))
FPS = ["Entertainment", "News & Media", "Technology", "Business & Finance",
       "Education", "E-commerce", "Social & Communication", "Lifestyle",
       "Web Infrastructure", "Health"]
TPS = ["Advertising", "Analytics", "CDN & Hosting", "Social Media",
       "Embedded Content", "Tag Management", "Consent Management",
       "Identity & Payment", "Unclassified"]
TP_LABELS = ["Ads", "Analytics", "CDN", "Social", "Embed",
             "Tag Mgmt", "Consent", "ID & Pay", "Unclass."]
MIN_N, VMIN, VMAX = 10, 0, 100
M = np.full((len(FPS), len(TPS)), np.nan)
for i, fp in enumerate(FPS):
    for j, tp in enumerate(TPS):
        v = cell.get(f"{fp}||{tp}")
        if v and v["n"] >= MIN_N:
            M[i, j] = 100 * v["conflicted"] / v["n"]

fig, (ax_l, ax_r) = plt.subplots(
    1, 2, figsize=(10.5, 3.4),
    gridspec_kw={'width_ratios': [1.0, 1.05], 'wspace': 0.42},
)

x = np.arange(N)
bottom = np.zeros(N)
for j, p in enumerate(PATS):
    ax_l.bar(x, V[:, j], bottom=bottom, width=0.72,
             color=PAT_COLOR[p], label=PAT_LABEL[p], zorder=2)
    bottom += V[:, j]
ax_l.set_axisbelow(True)
ax_l.grid(axis='y', color='#ececec', lw=0.6, zorder=0)
ax_l.set_xticks(x)
ax_l.set_xticklabels([f"{n} ({c:,})" for n, c in CATS],
                     rotation=45, ha='right', rotation_mode='anchor')
ax_l.set_ylabel('Mean mismatch records\nper affected pair')
ax_l.set_xlabel('')  # x title removed per user 2026-09-01 (categories are self-evident from the tick labels)
ax_l.legend(loc='lower center', bbox_to_anchor=(0.5, 1.01), ncol=4,
            handlelength=1.2, columnspacing=1.4, frameon=False)

cmap = matplotlib.colormaps["Reds"]
norm = Normalize(vmin=VMIN, vmax=VMAX)
masked = []
for r in range(len(FPS)):
    for c in range(len(TPS)):
        v = M[r, c]
        if np.isnan(v):
            masked.append((c, r))
            ax_r.add_patch(Rectangle((c, r), 1, 1, facecolor="none",
                                     edgecolor="black", lw=1.1, zorder=3))
        else:
            ax_r.add_patch(Rectangle((c, r), 1, 1, facecolor=cmap(norm(v)),
                                     edgecolor="black", lw=1.1, zorder=2))
            ax_r.text(c + .5, r + .5, (f"{v:.1f}" if 0 < v < 1 else f"{v:.0f}"), ha='center', va='center',
                      fontsize=6, zorder=4,
                      color='white' if v >= 0.62 * VMAX else 'black')
STEP = 0.5
segs = []
for k in np.arange(-2 * len(FPS), 2 * (len(FPS) + len(TPS))):
    cst = k * STEP
    segs.append([(cst, 0), (cst + len(FPS), len(FPS))])
    segs.append([(cst, 0), (cst - len(FPS), len(FPS))])
lc = LineCollection(segs, colors="black", linewidths=0.7, zorder=2)
if masked:
    lc.set_clip_path(Path.make_compound_path(
        *[Path.unit_rectangle().transformed(
            matplotlib.transforms.Affine2D().translate(c, r))
          for c, r in masked]), ax_r.transData)
    ax_r.add_collection(lc)
ax_r.set_xlim(0, len(TPS)); ax_r.set_ylim(len(FPS), 0)
ax_r.set_xticks(np.arange(len(TPS)) + .5)
ax_r.set_xticklabels(TP_LABELS, rotation=30, ha='right',
                     rotation_mode='anchor')
ax_r.set_yticks(np.arange(len(FPS)) + .5); ax_r.set_yticklabels(FPS)
ax_r.tick_params(length=0, pad=4)
for sp in ax_r.spines.values():
    sp.set_visible(False)
cbar = fig.colorbar(ScalarMappable(norm=norm, cmap=cmap), ax=ax_r,
                    fraction=0.04, pad=0.02)
cbar.set_label('Pairs with a model-classified mismatch (%)',
               fontsize=8)
cbar.ax.tick_params(labelsize=7)

fig.savefig(os.path.join(HERE, 'fig_categories_semantic.pdf'), bbox_inches='tight')
fig.savefig(os.path.join(HERE, 'fig_categories_semantic.png'), dpi=300,
            bbox_inches='tight')
for (name, np_), t in zip(CATS, V.sum(axis=1)):
    print(f"{name:14s} pairs={np_:5d}  avg={t:.2f}")
print('hatched cells:', len(masked))
print('ok -> fig_categories_v1')
