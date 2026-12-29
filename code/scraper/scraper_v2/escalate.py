"""
scraper_v2.escalate - the stub-suspect TRIGGER + escalation orchestration (P1-9).

WHY THIS EXISTS
---------------
v1 fetched vendor / third-party policies WITHOUT a JS render, so JS-walled AND
accordion-collapsed vendor pages yielded TRUNCATED STUBS: 3,229 vendor texts under 500
chars were accepted as "policies" (defect F21), and a tiny Meta stub was reused under many
sites. The mined v1 stub class shows the exact failure shapes - a status-200 title-only
shell ("Skip to main content", "6sense | Privacy Policy"), a redirect title, an explicit
"Document is empty" crawler error.

This module owns ONLY two things, kept deliberately thin so they are unit-testable WITHOUT
a browser:

  1. ``is_stub_suspect`` - the PURE trigger predicate. Given a fetched vendor document's
     measurements (cleaned text, doc_verdict, http_status) it decides whether the fetch is
     stub-suspect and returns the list of trigger REASONS (short_text / stub_verdict /
     low_confidence / collapsed_dom). NO site keys - generic signals only.

  2. ``escalate_document`` - the ORCHESTRATION. Given the original DocumentRecord + its
     cleaned text, it (a) checks the trigger, (b) on a hit calls the render-and-expand
     browser session (capture.render_and_expand, injectable for offline tests), (c) cleans
     the rendered text the SAME way (textclean), (d) re-runs the doc verdict, (e) builds the
     honest EscalationProvenance (before/after lengths, expansion actions, outcome) and
     decides whether to ADOPT the rendered text. It NEVER fabricates length: a render that
     adds nothing reports ``no_change`` with after == before.

The GENERIC DOM expansion itself lives in ``capture._run_generic_expansion`` (the browser
machinery); this module is the decision + provenance layer that wraps it.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Callable, List, Optional, Tuple

try:
    from scraper_v2 import docvalidate, schema, textclean
except ImportError:  # pragma: no cover - in-tree fallback
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from scraper_v2 import docvalidate, schema, textclean  # type: ignore


# --------------------------------------------------------------------------- #
# Trigger thresholds - config, not buried constants (carry-forward discipline)
# --------------------------------------------------------------------------- #

# A vendor PRIVACY policy is a long legal document. v1's 3,229-entry stub class was the
# sub-500-CHAR set; a genuine policy is thousands of chars. We escalate when the cleaned
# text is SHORT - below this char floor - because a short vendor "policy" is almost always
# a JS-walled / accordion-collapsed shell, not a real policy. Generic, not site-keyed.
STUB_SUSPECT_CHAR_FLOOR = 1200       # cleaned text shorter than this => short_text trigger
STUB_SUSPECT_WORD_FLOOR = 180        # OR fewer words than this => short_text trigger
LOW_CONFIDENCE_FLOOR = 0.55          # a non-stub verdict below this confidence => low_confidence
# After escalation, the rendered text must beat the original by at least this ratio AND this
# many chars to count as a genuine EXPANSION (so a +30-char render is honestly no_change).
MIN_UPLIFT_RATIO = 1.25              # rendered must be >= 1.25x the original length, AND
MIN_UPLIFT_CHARS = 400              # at least this many more chars, to count as expanded.


# Collapsed/accordion DOM MARKERS in raw markup - generic class/attribute SHAPES that mean
# the page has collapsed content a non-render fetch would miss. NO site keys. These mirror
# the shapes capture._run_generic_expansion expands; finding them in the served markup is a
# strong "this needs a render" signal even when the text length is borderline.
_COLLAPSED_DOM_MARKERS = [
    re.compile(r'aria-expanded\s*=\s*["\']false["\']', re.I),
    re.compile(r'<details(?![^>]*\bopen\b)[\s>]', re.I),
    re.compile(r'class\s*=\s*["\'][^"\']*\b(?:accordion|collapse|collapsed|expandable|'
               r'is-collapsed|read-more|readmore|show-more|showmore|truncat|drawer|'
               r'spoiler|disclosure)\b', re.I),
    re.compile(r'role\s*=\s*["\']tab["\']', re.I),
]

# Crawler/render-failure markers in the EXTRACTED text - the explicit "I could not render
# this" strings v1's static crawler left behind (generic across crawlers).
_RENDER_FAIL_MARKERS = re.compile(
    r"(?:document is empty|page is not fully supported|crawl4ai error|"
    r"enable javascript|requires javascript|javascript is required|"
    r"please enable js|loading\.\.\.|skip to main content)\b", re.I)


def _word_count(text: str) -> int:
    return len(re.findall(r"[^\W\d_]+", text or "", re.UNICODE))


def has_collapsed_dom(raw_html: Optional[str]) -> bool:
    """Generic: does the served markup contain a collapsed/accordion DOM shape? (no keys)."""
    if not raw_html:
        return False
    return any(p.search(raw_html) for p in _COLLAPSED_DOM_MARKERS)


def is_stub_suspect(
    *,
    cleaned_text: Optional[str],
    doc_verdict: Optional["schema.DocVerdict"],
    http_status: Optional[int] = None,
    raw_html: Optional[str] = None,
    expected_min_chars: int = STUB_SUSPECT_CHAR_FLOOR,
    role: str = "third_party_policy",
) -> Tuple[bool, List[str]]:
    """PURE trigger predicate: is this fetched vendor doc stub-suspect? Returns (fire, reasons).

    Generic signals (criterion 1) - NO site keys:
      * short_text   - the cleaned text is shorter than ``expected_min_chars`` OR fewer than
                       STUB_SUSPECT_WORD_FLOOR words (the v1 sub-500-char stub class, widened
                       to a real-policy floor so accordion-collapsed partials also fire).
      * stub_verdict - docvalidate classified it DC_STUB (stub_error) - the F13 hard floor.
      * low_confidence - a NON-stub verdict (it parsed as SOME class) but with confidence
                       below LOW_CONFIDENCE_FLOOR, i.e. the structure is too thin to trust.
      * collapsed_dom - the served markup carries a collapsed/accordion/aria-expanded shape
                       (generic), so a non-render fetch likely missed the body.
      * render_fail_marker - the extracted text literally says it needs JS / is empty
                       ("Document is empty", "enable JavaScript", "Skip to main content").

    Any signal fires the trigger. Reasons are returned for the provenance record so the
    adversarial verifier can recompute WHY each escalation ran.
    """
    reasons: List[str] = []
    text = cleaned_text or ""
    n_chars = len(text)
    n_words = _word_count(text)

    dc = doc_verdict.doc_class if doc_verdict else None
    conf = doc_verdict.confidence if doc_verdict else None

    # ---- PRIMARY signals: the text QUALITY is poor (the load-bearing stub signal) ---- #
    is_short = (n_chars < expected_min_chars or n_words < STUB_SUSPECT_WORD_FLOOR)
    is_stub_verdict = (dc == docvalidate.DC_STUB)
    is_low_conf = (dc is not None and dc != docvalidate.DC_STUB
                   and conf is not None and conf < LOW_CONFIDENCE_FLOOR)

    if is_short:
        reasons.append(
            f"short_text(chars={n_chars}<{expected_min_chars} or words={n_words}<{STUB_SUSPECT_WORD_FLOOR})")
    if is_stub_verdict:
        reasons.append("stub_verdict(doc_class=stub_error)")
    if is_low_conf:
        reasons.append(f"low_confidence(doc_class={dc},conf={conf:.2f}<{LOW_CONFIDENCE_FLOOR})")

    # ---- A CLEARLY-COMPLETE document is NEVER escalated ----------------------------- #
    # A long, high-confidence privacy/cookie/ToS doc is the FULL document already - a JS
    # render would only add chrome (nav menus, marketing), never policy text. The SECONDARY
    # DOM/marker signals (collapsed-DOM, render-fail-marker) below must NOT override that:
    # a 25k-char privacy_policy at conf 0.98 that merely CONTAINS an accordion shape or a
    # "Skip to main content" link is complete, not stub-suspect. This is the generalization
    # discipline (binding mandate) - escalate on poor TEXT QUALITY, not on incidental markup.
    REAL_DOC_CLASSES = (docvalidate.DC_PRIVACY, docvalidate.DC_COOKIE, docvalidate.DC_TOS,
                        docvalidate.DC_AUP)
    clearly_complete = (
        not is_short and not is_stub_verdict and not is_low_conf
        and dc in REAL_DOC_CLASSES
        and (conf is not None and conf >= LOW_CONFIDENCE_FLOOR))

    if not clearly_complete:
        # SECONDARY (corroborating) signals - only consulted when the doc is NOT clearly
        # complete (so they never trigger a needless render on a full policy):
        if has_collapsed_dom(raw_html):
            reasons.append("collapsed_dom(aria-expanded/details/accordion-class in markup)")
        if _RENDER_FAIL_MARKERS.search(text):
            reasons.append("render_fail_marker(text says JS-required/empty)")

    return (len(reasons) > 0), reasons


# --------------------------------------------------------------------------- #
# Escalation orchestration - wraps the render-and-expand browser session
# --------------------------------------------------------------------------- #

def _actions_to_struct(expansion_actions: dict) -> Tuple[List["schema.ExpansionAction"], int]:
    """Convert the render result's {kind:{count,sample}} dict to ExpansionAction structs."""
    out: List[schema.ExpansionAction] = []
    total = 0
    for kind, bucket in (expansion_actions or {}).items():
        n = int(bucket.get("count", 0))
        total += n
        out.append(schema.ExpansionAction(
            kind=kind, count=n, sample=list(bucket.get("sample") or [])[:8]))
    return out, total


def escalate_document(
    doc: "schema.DocumentRecord",
    *,
    cleaned_text: str,
    raw_html: Optional[str] = None,
    role: str = "third_party_policy",
    render_fn: Optional[Callable] = None,
    expected_min_chars: int = STUB_SUSPECT_CHAR_FLOOR,
    settle_window_s: float = 6.0,
) -> Tuple["schema.DocumentRecord", str]:
    """Escalate a stub-suspect vendor fetch to a full JS render + consent + generic expansion.

    Returns ``(doc, adopted_cleaned_text)`` - the doc with ``.escalation`` populated and its
    cleaned_* fields updated when the rendered text was ADOPTED; ``adopted_cleaned_text`` is
    the text the caller should use downstream (rendered when adopted, original otherwise).

    Steps (criterion 1):
      1. measure the BEFORE (original cleaned text + verdict);
      2. check ``is_stub_suspect`` - if NOT, attach a not_triggered EscalationProvenance and
         return the original UNCHANGED (honest: every vendor doc records its escalation
         decision, so the paired comparison can see the not-triggered cases too);
      3. on a hit, call ``render_fn(url, ...)`` (capture.render_and_expand; injectable for
         offline tests) to render + click consent + run the generic expansion sweep;
      4. clean the rendered text the SAME way (textclean.clean_auto) and re-run the verdict;
      5. compute the AFTER measurements, decide the OUTCOME honestly:
           - render failed / empty  -> render_failed (after == before, NO fabrication);
           - rendered text not materially longer -> no_change (after == before measurements
             of the RENDERED text, which is honest - it really did not grow);
           - rendered text materially longer -> expanded; ADOPT it when its verdict is at
             least as good (not a downgrade to stub).
    """
    render_fn = render_fn or _default_render_fn

    before_vd = doc.doc_verdict
    before_chars = len(cleaned_text or "")
    before_words = _word_count(cleaned_text or "")
    url = doc.url_final or doc.url_requested

    fire, reasons = is_stub_suspect(
        cleaned_text=cleaned_text, doc_verdict=before_vd,
        http_status=doc.http_status, raw_html=raw_html,
        expected_min_chars=expected_min_chars, role=role)

    esc = schema.EscalationProvenance(
        triggered=fire,
        trigger_reasons=reasons,
        before_text_len=before_chars,
        before_word_count=before_words,
        before_doc_class=(before_vd.doc_class if before_vd else None),
        before_confidence=(before_vd.confidence if before_vd else None),
        after_text_len=before_chars,           # default after == before (no fabrication)
        after_word_count=before_words,
        after_doc_class=(before_vd.doc_class if before_vd else None),
        after_confidence=(before_vd.confidence if before_vd else None),
        outcome=schema.ESC_NOT_TRIGGERED,
    )

    if not fire:
        esc.stage_log = ["not stub-suspect -> no escalation"]
        doc.escalation = esc
        return doc, (cleaned_text or "")

    esc.stage_log = [f"stub-suspect: reasons={reasons}"]

    # ---- 3. render + expand (the browser session) ------------------------- #
    try:
        rr = render_fn(url, settle_window_s=settle_window_s)
    except Exception as e:
        esc.outcome = schema.ESC_RENDER_FAILED
        esc.error = f"render raised: {type(e).__name__}: {e}"
        esc.stage_log.append(esc.error)
        doc.escalation = esc
        return doc, (cleaned_text or "")

    esc.engine_used = getattr(rr, "engine", "dynamic")
    esc.render_elapsed_s = getattr(rr, "elapsed_s", None)
    esc.consent_clicked = bool(getattr(rr, "consent_clicked", False))
    esc.consent_vendor = getattr(rr, "consent_vendor", None)
    actions, total = _actions_to_struct(getattr(rr, "expansion_actions", {}) or {})
    esc.expansion_actions = actions
    esc.total_expansions = total
    esc.stage_log.extend(list(getattr(rr, "stage_log", []) or [])[:40])

    rendered_text = getattr(rr, "rendered_text", "") or ""
    rendered_html = getattr(rr, "rendered_html", "") or ""

    if not rendered_text:
        # render produced nothing usable - honest render_failed, NO fabricated length.
        esc.outcome = schema.ESC_RENDER_FAILED
        esc.error = getattr(rr, "error", None) or "render produced no text"
        esc.stage_log.append(f"render produced no text (error={esc.error})")
        doc.escalation = esc
        return doc, (cleaned_text or "")

    # F21 honesty: the headless render hit a BOT WALL (the browser is more fingerprintable
    # than curl_cffi). This is render_failed, NOT a fake no_change - we KEEP the curl text.
    if getattr(rr, "wall_detected", False):
        esc.outcome = schema.ESC_RENDER_FAILED
        esc.error = f"render walled by {getattr(rr, 'wall_vendor', None)} (bot interstitial)"
        esc.stage_log.append(
            f"render WALLED ({getattr(rr, 'wall_vendor', None)}): headless browser blocked "
            f"where curl_cffi was not; keeping curl baseline (no fabrication)")
        doc.escalation = esc
        return doc, (cleaned_text or "")

    # ---- 4. clean the rendered text the SAME way + re-verdict -------------- #
    # capture.render_and_expand already returns ``rendered_text`` as the textclean-CLEANED
    # best-of(pre/post-expansion) text (measured the SAME way as the curl baseline). We use
    # it directly; we only re-clean from the raw markup if the render path handed back
    # markup but no cleaned text (e.g. a leaner injected stub). This keeps the before/after
    # comparison apples-to-apples (both via textclean) with no double-extraction drift.
    looks_markup = ("<" in rendered_text and ">" in rendered_text
                    and ("<div" in rendered_text.lower() or "<p" in rendered_text.lower()
                         or "<html" in rendered_text.lower()))
    if looks_markup and rendered_html:
        try:
            rendered_cleaned = textclean.clean_auto(rendered_html, rr.final_url or url).cleaned_text or rendered_text
        except Exception:
            rendered_cleaned = rendered_text
    else:
        rendered_cleaned = rendered_text
    after_chars = len(rendered_cleaned)
    after_words = _word_count(rendered_cleaned)

    after_vd = docvalidate.classify(
        url=(rr.final_url or url),
        title=_title_hint(rendered_cleaned),
        text=rendered_cleaned,
        http_status=rr.http_status,
        content_type=None,
        language_hint=(before_vd.language_hint if before_vd else None),
    )

    # ALWAYS record the genuinely-rendered measurements (no fabrication: these are the
    # REAL rendered text's length/verdict, whether or not we adopt them).
    esc.after_text_len = after_chars
    esc.after_word_count = after_words
    esc.after_doc_class = after_vd.doc_class
    esc.after_confidence = after_vd.confidence

    # ---- 5. honest outcome + adoption decision ---------------------------- #
    uplift_chars = max(0, after_chars - before_chars)
    uplift_words = max(0, after_words - before_words)
    materially_longer = (
        after_chars >= before_chars * MIN_UPLIFT_RATIO and uplift_chars >= MIN_UPLIFT_CHARS)
    # never ADOPT a render that DOWNGRADES a real doc to a stub.
    not_a_downgrade = not (
        after_vd.doc_class == docvalidate.DC_STUB
        and (before_vd is not None and before_vd.doc_class != docvalidate.DC_STUB))

    if materially_longer and not_a_downgrade:
        esc.outcome = schema.ESC_EXPANDED
        esc.uplift_chars = uplift_chars
        esc.uplift_words = uplift_words
        esc.adopted = True
        esc.stage_log.append(
            f"EXPANDED: {before_chars}->{after_chars} chars (+{uplift_chars}), "
            f"verdict {esc.before_doc_class}->{after_vd.doc_class} "
            f"conf {esc.before_confidence}->{after_vd.confidence}; expansions={total}; ADOPTED")
        # adopt: update the document's cleaned_* + verdict to the rendered text.
        from scraper_v2 import io as _io  # noqa: PLC0415
        doc.cleaned_text_len = after_chars
        doc.cleaned_sha256 = _io.sha256_text(rendered_cleaned)
        doc.cleaning_applied = True
        doc.raw_text_len = len(rendered_text)
        doc.doc_verdict = after_vd
        doc.escalation = esc
        return doc, rendered_cleaned

    # rendered, but NOT materially longer (or a downgrade) - HONEST no_change.
    esc.outcome = schema.ESC_NO_CHANGE
    esc.uplift_chars = uplift_chars         # report the (small) real delta, do not zero it
    esc.uplift_words = uplift_words
    esc.adopted = False
    esc.stage_log.append(
        f"no_change: rendered {before_chars}->{after_chars} chars "
        f"(uplift {uplift_chars} < min {MIN_UPLIFT_CHARS} or ratio<{MIN_UPLIFT_RATIO} "
        f"or downgrade); NOT adopted (honest)")
    doc.escalation = esc
    return doc, (cleaned_text or "")


def _title_hint(text: str) -> str:
    for line in (text or "").splitlines():
        s = line.strip().lstrip("#").strip()
        if s:
            return s[:200]
    return ""


def _default_render_fn(url: str, **kwargs):
    """Production render path: capture.render_and_expand (imported lazily - needs a browser)."""
    from scraper_v2 import capture  # noqa: PLC0415
    return capture.render_and_expand(url, **kwargs)
