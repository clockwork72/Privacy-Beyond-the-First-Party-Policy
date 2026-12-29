"""Interactive graph visualization - light-mode, gray-dominant, academic style.

Design goals:
  - Minimalistic. Pale background, subtle gray structural elements, small
    accent colors reserved for semantic signals (modality).
  - Information-dense hover tooltips. Every edge carries full context:
    edge type, deontic modality, action, flow direction, purpose,
    condition, retention, source text quote, pps id. All laid out in a
    structured tooltip card (not a string of <br>s).
  - Light-mode, serif typography (Georgia / Iowan Old Style) - matches
    the look of ACM / IEEE figures.
  - Node distinction by SHAPE (circle = data, square = entity,
    diamond = bridge) rather than loud colors; colors stay in gray
    shades except for a single muted accent per role.
  - Physics freezes after stabilization so the graph stops drifting.
"""

from __future__ import annotations

import html
import json
from pathlib import Path

import networkx as nx
from schema import Inconsistency


# ──────────────────────────────────────────────────────────────────────────
# Gray-dominant, light-mode palette
# ──────────────────────────────────────────────────────────────────────────

# Nodes - mostly gray with role-specific subtle tints
NODE_PALETTE = {
    "DataType_1p":    {"bg": "#E8EBEF", "border": "#7C8894"},
    "DataType_3p":    {"bg": "#EDE7F2", "border": "#8C7BA3"},
    "DataType_merged": {"bg": "#EEF0F2", "border": "#8C97A4"},
    "Entity_1p":      {"bg": "#E3ECE4", "border": "#6E8A74"},
    "Entity_3p":      {"bg": "#F0E7DE", "border": "#9F7E5F"},
    "Entity_subject": {"bg": "#EEE7EC", "border": "#8E7887"},
    "Entity_unspec":  {"bg": "#EDEFF1", "border": "#8890A0"},
    "Bridge":         {"bg": "#F5ECD4", "border": "#9D8A4F"},
}

# Muted modality palette - readable on white without being saturated
MODALITY_EDGE_COLORS = {
    "PROHIBITION": "#B54F43",
    "OBLIGATION":  "#75508A",
    "COMMITMENT":  "#3D8A5A",
    "PERMISSION":  "#C89645",
    "POSSIBILITY": "#8A8F95",
    "HEDGED":      "#9EA3A8",
    "UNSPECIFIED": "#AAB0B5",
}

# Structural edges - all gray
STRUCTURAL_EDGE_COLORS = {
    "SUBSUME":           "#BDC3C9",
    "ALIGNED_TO":        "#A89662",
    "SENDS_DATA_VIA":    "#B59B5A",
    "DATA_PROCESSED_BY": "#9F8446",
    "SHARES_WITH":       "#9A8BAC",
}

SEVERITY_COLORS = {
    "CRITICAL": "#B54F43",
    "HIGH":     "#C89645",
    "MEDIUM":   "#A89662",
    "LOW":      "#8A8F95",
}

# Used to pretty-print the modality inside tooltips as a badge
MODALITY_BADGE_CLASS = {
    "PROHIBITION": "mod-prohibition",
    "OBLIGATION":  "mod-obligation",
    "COMMITMENT":  "mod-commitment",
    "PERMISSION":  "mod-permission",
    "POSSIBILITY": "mod-possibility",
    "HEDGED":      "mod-hedged",
    "UNSPECIFIED": "mod-unspec",
}


# ──────────────────────────────────────────────────────────────────────────
# CSS - light mode, serif, gray, minimalistic. Also styles the tooltip.
# ──────────────────────────────────────────────────────────────────────────

OVERLAY_CSS = """
<style>
  :root {
    --bg: #FAFAFA;
    --panel: #FFFFFF;
    --ink: #2E3440;
    --ink-soft: #4C566A;
    --line: #D8DEE4;
    --line-soft: #E5E9EF;
    --accent: #4C6B8A;
  }
  body {
    margin: 0; background: var(--bg); color: var(--ink);
    font-family: Georgia, "Iowan Old Style", "Palatino Linotype", serif;
  }
  #graph-shell { display: flex; min-height: 100vh; }

  /* Left toolbar */
  #left-tools {
    width: 220px; min-height: 100vh; padding: 22px 18px;
    box-sizing: border-box;
    background: var(--panel); border-right: 1px solid var(--line);
    font-size: 13px;
  }
  #left-tools h2 {
    font-size: 10.5px; margin: 0 0 8px 0; color: var(--ink-soft);
    text-transform: uppercase; letter-spacing: 0.14em; font-weight: 600;
    font-family: -apple-system, "Helvetica Neue", Arial, sans-serif;
  }
  #left-tools .group { margin-bottom: 20px; }
  #left-tools .group label {
    display: flex; align-items: center; gap: 8px; cursor: pointer;
    padding: 4px 0; font-size: 13px; color: var(--ink);
  }
  #left-tools input[type=checkbox] { accent-color: var(--accent); }
  #left-tools input[type=text] {
    width: 100%; box-sizing: border-box; padding: 7px 9px;
    border-radius: 4px; border: 1px solid var(--line);
    background: var(--panel); color: var(--ink); font-size: 12.5px;
    font-family: Georgia, serif;
  }
  #left-tools button {
    width: 100%; padding: 7px 9px; margin-top: 4px; border-radius: 4px;
    border: 1px solid var(--line); background: var(--panel);
    color: var(--ink); cursor: pointer; font-size: 12.5px;
    font-family: -apple-system, "Helvetica Neue", Arial, sans-serif;
  }
  #left-tools button:hover { background: var(--line-soft); }
  #left-tools button.primary {
    background: var(--accent); border-color: var(--accent); color: #fff;
  }
  #left-tools button.primary:hover { background: #3b587a; }
  #left-tools .stats {
    padding: 10px 12px; border-radius: 4px; background: var(--line-soft);
    font-size: 11.5px; color: var(--ink-soft); line-height: 1.6;
    font-family: -apple-system, sans-serif;
  }

  /* Main canvas - clean flat paper */
  #mynetwork {
    flex: 1; height: 100vh !important; min-width: 400px;
    background: var(--bg);
  }

  /* Legend - pinned bottom-right */
  #legend {
    position: absolute; bottom: 18px; right: 18px; z-index: 20;
    background: rgba(255,255,255,0.96);
    border: 1px solid var(--line); border-radius: 4px;
    padding: 12px 16px; font-size: 11.5px; max-width: 280px;
    box-shadow: 0 1px 2px rgba(0,0,0,0.04);
    font-family: -apple-system, sans-serif;
  }
  #legend h3 {
    margin: 0 0 8px 0; font-size: 10.5px; color: var(--ink-soft);
    text-transform: uppercase; letter-spacing: 0.12em; font-weight: 600;
  }
  #legend .row {
    display: flex; align-items: center; gap: 9px; margin: 4px 0;
    color: var(--ink);
  }
  #legend .swatch {
    width: 14px; height: 14px; border-radius: 3px;
    border: 1px solid var(--ink-soft); flex-shrink: 0;
  }
  #legend .swatch.round { border-radius: 50%; }
  #legend .swatch.diamond { transform: rotate(45deg); border-radius: 2px; }
  #legend .swatch.line { height: 3px; border-radius: 1px; border: none; }
  #legend .swatch.dash {
    background: repeating-linear-gradient(90deg,var(--ink-soft) 0 4px,
                                            transparent 4px 7px);
    border: none; height: 3px;
  }
  #legend .collapsed-toggle {
    position: absolute; top: -11px; right: 10px;
    background: var(--panel); border: 1px solid var(--line);
    color: var(--ink-soft); padding: 2px 9px; border-radius: 999px;
    font-size: 10px; cursor: pointer; font-family: inherit;
  }

  /* Right inconsistency sidebar */
  #inconsistency-sidebar {
    width: 380px; min-height: 100vh; box-sizing: border-box;
    padding: 22px 22px 28px; overflow-y: auto;
    background: var(--panel); border-left: 1px solid var(--line);
    color: var(--ink);
  }
  #inconsistency-sidebar h1 {
    margin: 0 0 4px 0; font-size: 19px; color: var(--ink);
    font-weight: 500;
  }
  #inconsistency-sidebar .subtitle {
    margin: 0 0 18px 0; color: var(--ink-soft); font-size: 12.5px;
    line-height: 1.55;
  }
  .inc-item {
    border: 1px solid var(--line); border-left-width: 3px;
    border-radius: 3px; padding: 11px 13px; margin-bottom: 10px;
    background: var(--panel); cursor: pointer;
    transition: background 0.15s, transform 0.1s;
  }
  .inc-item:hover { background: var(--line-soft); transform: translateX(-2px); }
  .inc-item.active {
    background: #FFF6E0; outline: 2px solid #D4A84E;
  }
  .inc-meta {
    display: flex; gap: 6px; align-items: center; flex-wrap: wrap;
    margin-bottom: 6px; font-size: 10.5px; letter-spacing: 0.03em;
    text-transform: uppercase;
    font-family: -apple-system, sans-serif;
  }
  .badge {
    padding: 2px 7px; border-radius: 2px; color: #fff;
    font-weight: 600; font-size: 10px;
  }
  .pattern-id { color: var(--accent); font-weight: 700; }
  .inc-name {
    font-size: 14px; margin-bottom: 4px; color: var(--ink);
    font-weight: 500;
  }
  .inc-explain { color: var(--ink-soft); font-size: 13px; line-height: 1.5; }
  .evidence {
    margin-top: 8px; padding: 7px 10px; border-left: 2px solid var(--accent);
    background: var(--line-soft);
    color: var(--ink); font-size: 12px; line-height: 1.5;
    font-style: italic;
  }
  .cats { margin-top: 8px; }
  .cat-tag {
    display: inline-block; margin: 2px 3px 0 0; padding: 1px 7px;
    border-radius: 2px; background: var(--line-soft); color: var(--ink-soft);
    font-size: 10.5px; font-family: -apple-system, sans-serif;
  }
  #clear-highlight {
    display: none; margin: 10px 0 16px 0;
    padding: 7px 11px; border-radius: 4px; cursor: pointer;
    background: var(--panel); color: var(--ink); border: 1px solid var(--line);
    font-size: 12.5px; width: 100%; font-family: -apple-system, sans-serif;
  }
  #clear-highlight.visible { display: block; }
  #clear-highlight:hover { background: var(--line-soft); }

  /* ── Rich edge / node tooltip card (overrides vis-network default) ── */
  div.vis-tooltip {
    position: absolute;
    background: var(--panel) !important;
    color: var(--ink) !important;
    border: 1px solid var(--line) !important;
    border-radius: 4px !important;
    padding: 0 !important;
    box-shadow: 0 4px 12px rgba(0,0,0,0.08) !important;
    font-family: Georgia, "Iowan Old Style", serif !important;
    font-size: 12.5px !important;
    max-width: 360px;
    white-space: normal !important;
    line-height: 1.55;
    pointer-events: none;
  }
  .tooltip-card { padding: 12px 14px 10px; }
  .tooltip-card .header {
    display: flex; justify-content: space-between; align-items: center;
    border-bottom: 1px solid var(--line); padding-bottom: 8px;
    margin-bottom: 8px;
  }
  .tooltip-card .edge-type {
    font-family: -apple-system, "Helvetica Neue", Arial, sans-serif;
    font-size: 11px; font-weight: 700; letter-spacing: 0.12em;
    text-transform: uppercase; color: var(--ink);
  }
  .tooltip-card .modality-badge {
    font-family: -apple-system, sans-serif;
    font-size: 10px; font-weight: 700; letter-spacing: 0.08em;
    text-transform: uppercase;
    padding: 2px 7px; border-radius: 2px; color: #fff;
  }
  .modality-badge.mod-prohibition { background: #B54F43; }
  .modality-badge.mod-obligation  { background: #75508A; }
  .modality-badge.mod-commitment  { background: #3D8A5A; }
  .modality-badge.mod-permission  { background: #C89645; }
  .modality-badge.mod-possibility { background: #8A8F95; }
  .modality-badge.mod-hedged      { background: #9EA3A8; }
  .modality-badge.mod-unspec      { background: #B0B4B8; }

  .tooltip-card .flow {
    font-size: 13px; margin-bottom: 10px; color: var(--ink);
  }
  .tooltip-card .flow .arrow {
    color: var(--ink-soft); margin: 0 6px; font-weight: 400;
  }
  .tooltip-card .flow .endpoint {
    font-weight: 600;
  }
  .tooltip-card .props {
    display: grid; grid-template-columns: 80px 1fr;
    font-size: 12px; row-gap: 3px; column-gap: 8px;
    margin-bottom: 10px;
    font-family: -apple-system, "Helvetica Neue", Arial, sans-serif;
  }
  .tooltip-card .props .k {
    color: var(--ink-soft); text-transform: uppercase; font-size: 10.5px;
    letter-spacing: 0.05em;
  }
  .tooltip-card .props .v { color: var(--ink); }
  .tooltip-card .quote {
    font-family: Georgia, serif;
    font-style: italic; color: var(--ink);
    border-left: 2px solid var(--line); padding: 4px 10px;
    font-size: 12.5px; line-height: 1.5;
    margin-bottom: 8px;
  }
  .tooltip-card .footer {
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 10.5px; color: var(--ink-soft); letter-spacing: 0.02em;
    border-top: 1px solid var(--line-soft); padding-top: 6px;
    margin-top: 6px;
  }
</style>
"""


# ──────────────────────────────────────────────────────────────────────────
# Shape + style classification
# ──────────────────────────────────────────────────────────────────────────

def _classify_node(attrs: dict) -> tuple[str, str, int]:
    """Return (palette_key, shape, size) for a node."""
    node_type = attrs.get("node_type", "DataType")
    if node_type == "Bridge":
        return "Bridge", "diamond", 28
    if node_type == "Entity":
        pol_src = str(attrs.get("policy_source", "")).lower()
        graph_src = str(attrs.get("graph_source", "")).lower()
        label = str(attrs.get("label", "")).lower()
        if ("third_party" in pol_src or graph_src == "vendor"
                or "vendor" in label):
            return "Entity_3p", "box", 24
        if "data subject" in label or "user" == label or label in {"you", "consumer"}:
            return "Entity_subject", "box", 22
        if "first_party" in pol_src or "first" in label:
            return "Entity_1p", "box", 24
        return "Entity_unspec", "box", 22
    graph_src = str(attrs.get("graph_source", "")).lower()
    if graph_src == "vendor":
        return "DataType_3p", "dot", 18
    if graph_src == "website":
        return "DataType_1p", "dot", 18
    if graph_src == "merged":
        return "DataType_merged", "dot", 18
    return "DataType_1p", "dot", 16


def _edge_style(edge_type: str, modality: str, flagged: bool) -> dict:
    dashes = False
    color = "#AAB0B5"
    width = 1.6

    if edge_type == "SUBSUME":
        color = STRUCTURAL_EDGE_COLORS["SUBSUME"]
        dashes = True
        width = 1.0
    elif edge_type == "ALIGNED_TO":
        color = STRUCTURAL_EDGE_COLORS["ALIGNED_TO"]
        dashes = True
        width = 1.6
    elif edge_type in ("SENDS_DATA_VIA", "DATA_PROCESSED_BY"):
        color = STRUCTURAL_EDGE_COLORS[edge_type]
        width = 2.4
    elif edge_type == "SHARES_WITH":
        color = STRUCTURAL_EDGE_COLORS["SHARES_WITH"]
        width = 1.6
    elif edge_type.startswith("NOT_"):
        color = MODALITY_EDGE_COLORS["PROHIBITION"]
        dashes = True
        width = 2.2
    else:
        color = MODALITY_EDGE_COLORS.get(modality, "#AAB0B5")
        width = 1.8

    if flagged:
        color = "#B54F43"
        width = 3.8

    return {"color": color, "width": width, "dashes": dashes}


def _edge_category(edge_type: str) -> str:
    if edge_type == "SUBSUME": return "subsume"
    if edge_type == "ALIGNED_TO": return "aligned"
    if edge_type in ("SENDS_DATA_VIA", "DATA_PROCESSED_BY"): return "bridge"
    if edge_type == "SHARES_WITH": return "shares_with"
    if edge_type.startswith("NOT_"): return "prohibit"
    return "practice"


# ──────────────────────────────────────────────────────────────────────────
# Tooltip builders - rich HTML cards instead of <br>-separated strings
# ──────────────────────────────────────────────────────────────────────────

def _condition_pretty(c: str) -> str:
    c = str(c or "").replace("_", " ").strip()
    return c.capitalize() if c else "unspecified"


def _temporality_pretty(t: str, value: str) -> str:
    t = str(t or "").replace("_", " ").strip()
    if not t or t == "unspecified":
        return "N/A"
    if value:
        return f"{value} ({t})"
    return t.capitalize()


# Internal keys to NEVER show in tooltips (pyvis/vis-network plumbing + our
# own overlay machinery). We also skip `pps` because it duplicates the flat
# fields. Everything else defined on an edge is rendered.
_EDGE_SKIP_KEYS = frozenset({
    # identifiers handled by header/flow/footer
    "id", "from", "to", "label",
    # pyvis/vis-network visual attributes
    "color", "width", "dashes", "arrows", "title", "font", "smooth",
    "hoverWidth", "selectionWidth", "shadow",
    # our overlay internals (leading underscore is also filtered below)
    "_category", "_ppsId", "_origColor",
    # duplicative / already rendered
    "pps", "edge_type", "modality", "source_text", "pps_id",
})

# Preferred ordering for edge properties - keys not listed here fall through
# alphabetically at the end.
_EDGE_KEY_ORDER = [
    "action",
    "purpose",
    "condition",
    "temporality",
    "temporality_value",
    "recipient",
    "scope",
    "is_negative",
    "policy_source",
    "policy_label",
    "source_section",
    "graph_source",
    "gdpr_categories",
]

# Pretty labels for known keys. Others get Title-Case fallback.
_KEY_LABELS = {
    "action":           "Action",
    "purpose":          "Purpose",
    "condition":        "Condition",
    "temporality":      "Retention",
    "temporality_value": "Duration",
    "recipient":        "Recipient",
    "scope":            "Scope",
    "is_negative":      "Negated",
    "policy_source":    "Policy side",
    "policy_label":     "Policy label",
    "source_section":   "Source section",
    "graph_source":     "Graph side",
    "gdpr_categories":  "GDPR",
}


def _format_edge_value(key: str, value) -> str:
    """Pretty-print a value for the tooltip grid."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (list, tuple, set)):
        return ", ".join(str(x) for x in value) if value else ""
    s = str(value).strip()
    if key in ("condition",):
        return _condition_pretty(s)
    if key in ("temporality",):
        return s.replace("_", " ").capitalize() if s else ""
    return s


def _edge_tooltip_card(
    edge_type: str,
    attrs: dict,
    source_label: str,
    target_label: str,
    pps_id: str,
) -> str:
    """Build a rich HTML tooltip card showing ALL defined edge properties.

    Structure:
      header       edge_type  +  [modality badge]
      flow         source  →  target
      props        every non-internal key/value pair, in _EDGE_KEY_ORDER
                   then anything else alphabetically
      quote        source_text in italics
      footer       pps_id (plus any other small identifiers worth pinning)
    """
    modality = str(attrs.get("modality", "UNSPECIFIED")).upper()
    badge_class = MODALITY_BADGE_CLASS.get(modality, "mod-unspec")
    display_mod = modality.replace("_", " ").title() if modality else ""

    # header
    header_bits = [
        f'<span class="edge-type">{html.escape(edge_type or "edge")}</span>'
    ]
    if modality and modality != "UNSPECIFIED" and not edge_type.startswith(
            ("SUBSUME", "ALIGNED", "SENDS", "DATA_PROCESSED", "SHARES")):
        header_bits.append(
            f'<span class="modality-badge {badge_class}">'
            f'{html.escape(display_mod)}</span>'
        )
    header_html = f'<div class="header">{"".join(header_bits)}</div>'

    # flow direction
    flow_html = (
        '<div class="flow">'
        f'<span class="endpoint">{html.escape(source_label)}</span>'
        '<span class="arrow">→</span>'
        f'<span class="endpoint">{html.escape(target_label)}</span>'
        '</div>'
    )

    # ── props grid: every defined edge property, preferred order first ──
    rows: list[tuple[str, str]] = []
    seen_keys: set[str] = set()

    def add_row(key: str, value):
        if key in _EDGE_SKIP_KEYS or key.startswith("_"):
            return
        if key in seen_keys:
            return
        rendered = _format_edge_value(key, value)
        if not rendered:  # skip empty / "unspecified" / empty lists
            return
        if rendered.lower() in ("unspecified", "none"):
            return
        label = _KEY_LABELS.get(key, key.replace("_", " ").capitalize())
        rows.append((label, rendered))
        seen_keys.add(key)

    for k in _EDGE_KEY_ORDER:
        if k in attrs:
            add_row(k, attrs[k])
    # Fall-through: any remaining attrs not in the preferred list, alphabetically
    for k in sorted(attrs.keys()):
        if k in seen_keys or k in _EDGE_SKIP_KEYS or k.startswith("_"):
            continue
        add_row(k, attrs[k])

    if rows:
        props_html = '<div class="props">' + "".join(
            f'<span class="k">{html.escape(k)}</span>'
            f'<span class="v">{html.escape(v)}</span>'
            for k, v in rows
        ) + "</div>"
    else:
        props_html = ""

    # source quote
    source_text = str(attrs.get("source_text", "")).strip()
    quote_html = ""
    if source_text:
        snippet = source_text if len(source_text) <= 320 else source_text[:320] + "…"
        quote_html = f'<div class="quote">&ldquo;{html.escape(snippet)}&rdquo;</div>'

    # footer
    footer_bits = []
    if pps_id:
        footer_bits.append(f"pps: {html.escape(pps_id)}")
    footer_html = (
        f'<div class="footer">{" · ".join(footer_bits)}</div>'
        if footer_bits else ""
    )

    return (
        '<div class="tooltip-card">'
        + header_html + flow_html + props_html + quote_html + footer_html
        + '</div>'
    )


def _node_tooltip_card(node_id: str, attrs: dict, in_deg: int, out_deg: int) -> str:
    label = str(attrs.get("label", node_id))
    node_type = str(attrs.get("node_type", "Unknown"))
    graph_src = str(attrs.get("graph_source", "")).strip()
    pol_src = str(attrs.get("policy_source", "")).strip()
    policy_lbl = str(attrs.get("policy_label", "")).strip()

    rows = [("Type", node_type)]
    if graph_src:
        rows.append(("Graph", graph_src))
    if pol_src:
        rows.append(("Policy side", pol_src))
    if policy_lbl:
        rows.append(("Policy label", policy_lbl))
    rows.append(("Edges in / out", f"{in_deg} / {out_deg}"))

    props_html = '<div class="props">' + "".join(
        f'<span class="k">{html.escape(k)}</span>'
        f'<span class="v">{html.escape(str(v))}</span>'
        for k, v in rows
    ) + "</div>"

    return (
        '<div class="tooltip-card">'
        f'<div class="header"><span class="edge-type">{html.escape(label)}</span></div>'
        + props_html
        + f'<div class="footer">id: {html.escape(node_id)}</div>'
        + '</div>'
    )


# ──────────────────────────────────────────────────────────────────────────
# Toolbar / Legend / Sidebar HTML
# ──────────────────────────────────────────────────────────────────────────

def _build_toolbar_html(stats: dict) -> str:
    return f"""
    <div id="left-tools">
      <h2>View</h2>
      <div class="group">
        <label><input type="checkbox" id="tgl-subsume" checked>
          Ontology (SUBSUME)</label>
        <label><input type="checkbox" id="tgl-aligned" checked>
          Aligned (ALIGNED_TO)</label>
        <label><input type="checkbox" id="tgl-bridge" checked>
          Bridge flows</label>
        <label><input type="checkbox" id="tgl-shares" checked>
          SHARES_WITH</label>
        <label><input type="checkbox" id="tgl-practice" checked>
          Practice edges</label>
        <label><input type="checkbox" id="tgl-prohibit" checked>
          Prohibitions (NOT_*)</label>
      </div>
      <h2>Find</h2>
      <div class="group">
        <input type="text" id="search-box" placeholder="Search node label...">
        <button id="search-btn">Find</button>
      </div>
      <h2>Physics</h2>
      <div class="group">
        <button id="btn-settle">Re-stabilize</button>
        <button id="btn-freeze" class="primary">Freeze</button>
        <button id="btn-png">Export PNG</button>
      </div>
      <h2>Stats</h2>
      <div class="stats">
        <div>Nodes: <b>{stats['n_nodes']}</b></div>
        <div>Edges: <b>{stats['n_edges']}</b></div>
        <div>DataType: {stats['n_data']}</div>
        <div>Entity: {stats['n_entity']}</div>
        <div>Bridge: {stats['n_bridge']}</div>
        <div>Prohibit: {stats['n_prohibit']}</div>
      </div>
    </div>
    """


def _build_legend_html() -> str:
    return """
    <div id="legend">
      <button class="collapsed-toggle" onclick="toggleLegend()">collapse</button>
      <h3>Legend</h3>
      <div id="legend-body">
      <div class="row"><div class="swatch round" style="background:#E8EBEF;border-color:#7C8894"></div>
        Data type (website)</div>
      <div class="row"><div class="swatch round" style="background:#EDE7F2;border-color:#8C7BA3"></div>
        Data type (vendor)</div>
      <div class="row"><div class="swatch" style="background:#E3ECE4;border-color:#6E8A74"></div>
        Entity (first party)</div>
      <div class="row"><div class="swatch" style="background:#F0E7DE;border-color:#9F7E5F"></div>
        Entity (third party)</div>
      <div class="row"><div class="swatch diamond" style="background:#F5ECD4;border-color:#9D8A4F"></div>
        Bridge (vendor alignment)</div>
      <div class="row" style="margin-top:8px;">
        <div class="swatch line" style="background:#3D8A5A"></div>
        COMMITMENT</div>
      <div class="row"><div class="swatch line" style="background:#B54F43"></div>
        PROHIBITION</div>
      <div class="row"><div class="swatch line" style="background:#C89645"></div>
        PERMISSION</div>
      <div class="row"><div class="swatch line" style="background:#75508A"></div>
        OBLIGATION</div>
      <div class="row"><div class="swatch dash"></div>
        SUBSUME / ALIGNED / NOT_*</div>
      <div class="row" style="margin-top:8px;">
        <div class="swatch line" style="background:#B59B5A"></div>
        Bridge: SENDS_VIA / PROCESSED_BY</div>
      </div>
    </div>
    """


def _build_sidebar_html(title: str, inconsistencies: list[Inconsistency]) -> str:
    if not inconsistencies:
        return ""
    blocks: list[str] = []
    for i, inc in enumerate(inconsistencies):
        severity_color = SEVERITY_COLORS.get(inc.severity.value, "#8A8F95")
        evidence_html = "".join(
            f'<div class="evidence">&ldquo;{html.escape(span[:220])}'
            f'{"…" if len(span) > 220 else ""}&rdquo;</div>'
            for span in inc.evidence_spans[:2]
        )
        categories_html = "".join(
            f'<span class="cat-tag">{html.escape(c)}</span>'
            for c in inc.gdpr_categories[:4]
        )
        pps1 = inc.statement_1.id if getattr(inc, "statement_1", None) else ""
        pps2 = inc.statement_2.id if getattr(inc, "statement_2", None) else ""
        blocks.append(f"""
            <div class="inc-item" data-index="{i}"
                 data-pps1="{html.escape(pps1)}" data-pps2="{html.escape(pps2)}"
                 style="border-left-color:{severity_color}">
                <div class="inc-meta">
                    <span class="badge" style="background:{severity_color}">
                      {html.escape(inc.severity.value)}</span>
                    <span class="pattern-id">{html.escape(inc.pattern_id)}</span>
                    <span>{html.escape(inc.verdict.value.replace("_", " "))}</span>
                </div>
                <div class="inc-name">{html.escape(inc.pattern_name)}</div>
                <div class="inc-explain">{html.escape(inc.explanation)}</div>
                {evidence_html}
                <div class="cats">{categories_html}</div>
            </div>
            """)
    return f"""
    <div id="inconsistency-sidebar">
      <h1>{html.escape(title)}</h1>
      <div class="subtitle">
        {len(inconsistencies)} detected inconsistencies. Click one to highlight
        the evidence edges in the graph.
      </div>
      <button id="clear-highlight">× Clear highlight</button>
      {''.join(blocks)}
    </div>
    """


# ──────────────────────────────────────────────────────────────────────────
# JavaScript - filtering, search, highlight, physics controls, export
# ──────────────────────────────────────────────────────────────────────────

OVERLAY_JS = r"""
<script>
document.addEventListener("DOMContentLoaded", function () {
  function whenReady(cb) {
    if (typeof network !== "undefined" && typeof nodes !== "undefined"
        && typeof edges !== "undefined") { cb(); return; }
    setTimeout(function () { whenReady(cb); }, 50);
  }
  whenReady(function () {
    // Edge filtering
    function applyFilters() {
      const f = {
        subsume:     document.getElementById("tgl-subsume").checked,
        aligned:     document.getElementById("tgl-aligned").checked,
        bridge:      document.getElementById("tgl-bridge").checked,
        shares_with: document.getElementById("tgl-shares").checked,
        practice:    document.getElementById("tgl-practice").checked,
        prohibit:    document.getElementById("tgl-prohibit").checked,
      };
      const updates = [];
      edges.forEach(function (e) {
        const cat = e.__category || "practice";
        updates.push({ id: e.id, hidden: !f[cat] });
      });
      edges.update(updates);
    }
    ["tgl-subsume","tgl-aligned","tgl-bridge","tgl-shares","tgl-practice","tgl-prohibit"]
      .forEach(function (id) {
        document.getElementById(id).addEventListener("change", applyFilters);
      });

    // Search
    function runSearch() {
      const q = document.getElementById("search-box").value.trim().toLowerCase();
      if (!q) return;
      let found = null;
      nodes.forEach(function (n) {
        if (found) return;
        if ((n.label || "").toLowerCase().includes(q)) found = n.id;
      });
      if (found) {
        network.selectNodes([found]);
        network.focus(found, { scale: 1.6, animation: true });
      } else {
        alert("Not found: " + q);
      }
    }
    document.getElementById("search-btn").addEventListener("click", runSearch);
    document.getElementById("search-box").addEventListener("keyup", function (e) {
      if (e.key === "Enter") runSearch();
    });

    // Physics controls
    document.getElementById("btn-settle").addEventListener("click", function () {
      network.setOptions({ physics: { enabled: true } });
      network.stabilize(200);
      setTimeout(function () {
        network.setOptions({ physics: { enabled: false } });
      }, 2500);
    });
    document.getElementById("btn-freeze").addEventListener("click", function () {
      network.setOptions({ physics: { enabled: false } });
    });
    document.getElementById("btn-png").addEventListener("click", function () {
      const canvas = document.querySelector("#mynetwork canvas");
      if (!canvas) return alert("No canvas");
      const url = canvas.toDataURL("image/png");
      const a = document.createElement("a");
      a.download = "graph.png"; a.href = url; a.click();
    });

    network.once("stabilizationIterationsDone", function () {
      network.setOptions({ physics: { enabled: false } });
    });

    // Inconsistency highlighting
    const clearBtn = document.getElementById("clear-highlight");
    function dimAll() {
      const eUpd = [];
      edges.forEach(function (e) {
        eUpd.push({ id: e.id, color: { color: "rgba(170,176,181,0.18)", inherit: false } });
      });
      edges.update(eUpd);
      const nUpd = [];
      nodes.forEach(function (n) {
        nUpd.push({ id: n.id,
          color: { background: "rgba(220,224,228,0.3)",
                    border: "rgba(170,176,181,0.35)" },
          font: { color: "rgba(76,86,106,0.3)" } });
      });
      nodes.update(nUpd);
    }
    function restoreColors() {
      const eUpd = [];
      edges.forEach(function (e) {
        eUpd.push({ id: e.id, color: e.__origColor });
      });
      edges.update(eUpd);
      const nUpd = [];
      nodes.forEach(function (n) {
        nUpd.push({ id: n.id, color: n.__origColor, font: { color: "#2E3440" } });
      });
      nodes.update(nUpd);
    }
    function highlight(ppsIds) {
      dimAll();
      const nodeHits = new Set();
      const edgeUpd = [];
      edges.forEach(function (e) {
        if (ppsIds.indexOf(e.__ppsId) !== -1) {
          edgeUpd.push({ id: e.id,
            color: { color: "#B54F43", inherit: false },
            width: (e.width || 2) + 3 });
          nodeHits.add(e.from); nodeHits.add(e.to);
        }
      });
      edges.update(edgeUpd);
      if (nodeHits.size > 0) {
        const nUpd = [];
        nodeHits.forEach(function (id) {
          const n = nodes.get(id);
          if (n) nUpd.push({ id: id, color: n.__origColor, font: { color: "#B54F43" } });
        });
        nodes.update(nUpd);
        network.fit({ nodes: Array.from(nodeHits), animation: true });
      }
      clearBtn.classList.add("visible");
    }
    clearBtn.addEventListener("click", function () {
      restoreColors();
      document.querySelectorAll(".inc-item").forEach(function (it) {
        it.classList.remove("active");
      });
      clearBtn.classList.remove("visible");
    });
    document.querySelectorAll(".inc-item").forEach(function (item) {
      item.addEventListener("click", function () {
        document.querySelectorAll(".inc-item").forEach(function (x) {
          x.classList.remove("active");
        });
        item.classList.add("active");
        const ids = [item.dataset.pps1, item.dataset.pps2].filter(Boolean);
        highlight(ids);
      });
    });
  });
});

function toggleLegend() {
  const body = document.getElementById("legend-body");
  const btn = document.querySelector("#legend .collapsed-toggle");
  if (body.style.display === "none") {
    body.style.display = "block"; btn.textContent = "collapse";
  } else {
    body.style.display = "none"; btn.textContent = "expand";
  }
}
</script>
"""


# ──────────────────────────────────────────────────────────────────────────
# Main entry
# ──────────────────────────────────────────────────────────────────────────

def visualize_graph(
    graph: nx.MultiDiGraph,
    output_path: str | Path,
    title: str = "Policy Graph",
    inconsistencies: list[Inconsistency] | None = None,
    height: str = "100vh",
    width: str = "100%",
) -> None:
    """Light-mode, gray-dominant academic visualization with rich edge tooltips."""
    try:
        from pyvis.network import Network
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            "The 'pyvis' package is not installed. "
            "Run 'pip install -r requirements.txt' first."
        ) from exc

    output = Path(output_path)
    inconsistencies = inconsistencies or []

    network = Network(
        height=height, width=width, directed=True,
        bgcolor="#FAFAFA", font_color="#2E3440",
        heading="",
    )
    network.set_options(json.dumps({
        "physics": {
            "enabled": True,
            "solver": "forceAtlas2Based",
            "forceAtlas2Based": {
                "gravitationalConstant": -75,
                "centralGravity": 0.012,
                "springLength": 160,
                "springConstant": 0.045,
                "damping": 0.55,
                "avoidOverlap": 0.4,
            },
            "stabilization": {
                "enabled": True, "iterations": 400,
                "updateInterval": 25, "fit": True,
            },
            "minVelocity": 0.1,
        },
        "interaction": {
            "hover": True,
            "tooltipDelay": 120,
            "navigationButtons": True,
            "keyboard": True,
        },
        "edges": {
            "smooth": {"type": "dynamic", "roundness": 0.35},
            "arrows": {"to": {"enabled": True, "scaleFactor": 0.65}},
            "font": {"size": 0},  # hide edge labels on canvas
            "hoverWidth": 1.4,
            "selectionWidth": 1.6,
        },
        "nodes": {
            "font": {"size": 12, "color": "#2E3440",
                      "face": "Georgia, Iowan Old Style, serif"},
            "borderWidth": 1.4,
            "shadow": False,
        },
    }))

    flagged_pps_ids = (
        {i.statement_1.id for i in inconsistencies
         if getattr(i, "statement_1", None)}
        | {i.statement_2.id for i in inconsistencies
           if getattr(i, "statement_2", None)}
    )

    # Pre-compute degrees for node tooltips
    in_degrees = dict(graph.in_degree())
    out_degrees = dict(graph.out_degree())

    # Pre-compute id → label for flow arrow in edge tooltips
    id_to_label: dict[str, str] = {}
    for nid, attrs in graph.nodes(data=True):
        id_to_label[nid] = str(attrs.get("label", nid))

    stats = {"n_nodes": 0, "n_edges": 0, "n_data": 0, "n_entity": 0,
             "n_bridge": 0, "n_prohibit": 0}

    for node_id, attrs in graph.nodes(data=True):
        palette_key, shape, size = _classify_node(attrs)
        palette = NODE_PALETTE.get(palette_key, NODE_PALETTE["DataType_1p"])
        color = {"background": palette["bg"], "border": palette["border"]}
        label = str(attrs.get("label", node_id))
        if shape == "box" and len(label) > 22:
            words = label.split()
            lines, cur = [], ""
            for w in words:
                if len(cur) + len(w) + 1 > 22:
                    lines.append(cur); cur = w
                else:
                    cur = w if not cur else cur + " " + w
            if cur: lines.append(cur)
            label = "\n".join(lines)

        tooltip = _node_tooltip_card(
            node_id, attrs,
            in_degrees.get(node_id, 0), out_degrees.get(node_id, 0),
        )
        network.add_node(
            node_id, label=label, color=color, shape=shape, size=size,
            title=tooltip, _palette_key=palette_key,
        )
        stats["n_nodes"] += 1
        nt = attrs.get("node_type", "DataType")
        if nt == "DataType":  stats["n_data"] += 1
        elif nt == "Entity":  stats["n_entity"] += 1
        elif nt == "Bridge":  stats["n_bridge"] += 1

    for u, v, _key, attrs in graph.edges(keys=True, data=True):
        edge_type = attrs.get("edge_type", "")
        modality = attrs.get("modality", "UNSPECIFIED")
        pps_id = attrs.get("pps_id", "")
        flagged = pps_id in flagged_pps_ids

        style = _edge_style(edge_type, modality, flagged)
        category = _edge_category(edge_type)
        if category == "prohibit":
            stats["n_prohibit"] += 1

        tooltip = _edge_tooltip_card(
            edge_type, attrs,
            id_to_label.get(u, u), id_to_label.get(v, v), pps_id,
        )

        network.add_edge(
            u, v,
            color=style["color"], width=style["width"],
            dashes=style["dashes"],
            title=tooltip,
            arrows={"to": {"enabled": not style["dashes"]
                            and edge_type != "ALIGNED_TO"}},
            _category=category, _ppsId=pps_id,
            _origColor={"color": style["color"]},
        )
        stats["n_edges"] += 1

    network.save_graph(str(output))

    html_content = output.read_text(encoding="utf-8")

    toolbar = _build_toolbar_html(stats)
    legend = _build_legend_html()
    sidebar = _build_sidebar_html(title, inconsistencies)

    injection = f"""
    {OVERLAY_CSS}
    <script>
      // Critical: vis-network renders string `title` as ESCAPED text for XSS
      // safety. To render our rich HTML tooltip cards we must convert the
      // string to a real HTMLElement after the DataSets are constructed.
      (function () {{
        function htmlStringToElement(s) {{
          const wrap = document.createElement("div");
          wrap.innerHTML = s;
          return wrap.firstChild || wrap;
        }}
        function setup() {{
          if (typeof nodes === "undefined" || typeof edges === "undefined") {{
            setTimeout(setup, 50); return;
          }}
          // Stash original colors + convert title string → DOM element
          nodes.forEach(function (n) {{
            const upd = {{ id: n.id, __origColor: n.color }};
            if (typeof n.title === "string" && n.title.indexOf("tooltip-card") !== -1) {{
              upd.title = htmlStringToElement(n.title);
            }}
            nodes.update(upd);
          }});
          edges.forEach(function (e) {{
            const upd = {{ id: e.id, __origColor: e.color,
                            __category: e._category, __ppsId: e._ppsId }};
            if (typeof e.title === "string" && e.title.indexOf("tooltip-card") !== -1) {{
              upd.title = htmlStringToElement(e.title);
            }}
            edges.update(upd);
          }});
        }}
        document.addEventListener("DOMContentLoaded", setup);
      }})();
    </script>
    """
    if "</head>" in html_content:
        html_content = html_content.replace("</head>", injection + "</head>", 1)
    else:
        html_content = injection + html_content

    shell_open = f'<div id="graph-shell">{toolbar}'
    shell_close = f'{legend}{sidebar}</div>{OVERLAY_JS}'
    html_content = html_content.replace("<body>", f"<body>{shell_open}", 1)
    html_content = html_content.replace("</body>", f"{shell_close}</body>", 1)

    output.write_text(html_content, encoding="utf-8")
    print(f"  Visualization saved: {output}  "
          f"({stats['n_nodes']} nodes, {stats['n_edges']} edges)")
