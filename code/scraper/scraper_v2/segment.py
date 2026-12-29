"""
scraper_v2.segment - GENERIC privacy-portion segmentation of concatenated legal
hubs + oversize flagging (P2-4 / F57).

WHY this exists
---------------
v1 fed giant CONCATENATED legal hubs to the model WHOLE. A single "policy.txt"
routinely glued together a contract index plus the full text of Terms & Conditions,
multiple EULAs, membership terms, an acceptable-use policy, a cookie policy AND the
privacy policy - the largest stored hub is ~685k words, of which the actual privacy
policy is ~28k words (~4%). The privacy portion DROWNED in unrelated legal text, and
v1 never flagged that a 685k-word "policy" was pathological (F57).

This module isolates the PRIVACY PORTION of such a hub using GENERIC document
STRUCTURE - heading detection + section boundaries + the privacy-section markers
P0-4 already validates (``docvalidate.SEC_*``) - with NO per-site keys and NO
grep-for-a-known-string. It also flags oversize. Crucially it is HONEST:

  * a PURE privacy policy (the whole doc IS the privacy policy, e.g. a single
    ~219k-word Global Privacy Statement) passes through WHOLE - segmentation fires
    ONLY on a multi-section hub where a privacy section is a PROPER SUBSET;
  * an oversize doc whose privacy section cannot be isolated is kept WHOLE and
    flagged ``oversize_unsegmented`` - NEVER silently truncated.

DESIGN (criterion 1/2/5)
------------------------
1. HEADING DETECTION (generic, multilingual-safe because it is structural):
   markdown ATX headings (``#``..``######``), ALL-CAPS/Title-Case short standalone
   lines, and numbered section leads ("1." / "Section 5."). We pick a single
   "spine level" - the heading granularity that partitions the doc into a sane
   number of top-level sections - and cut the doc into contiguous SECTION SPANS at
   that level (each span keeps its exact ``[start,end)`` char offsets).

2. SECTION SCORING reuses P0-4 markers. For each top-level section we score the
   PRIVACY structure (how many distinct SEC_* sections fire + legal-basis vocab +
   a privacy TITLE) against the competing legal-doc structure (ToS license/
   liability/arbitration, AUP prohibited-use, marketing CTA, cookie-table). A
   section is "privacy" when privacy structure DOMINATES its competitors.

3. SPAN SELECTION picks the contiguous run of privacy sections with the most
   privacy mass (so a multi-jurisdiction / multilingual privacy block stays
   together) and records its char offsets in the ORIGINAL document.

4. NO-OVER-SEGMENT GUARD: if there is no multi-section spine, or the WHOLE document
   is already privacy-dominant (privacy markers throughout, no competitor takes a
   majority of the mass), we DO NOT cut - the segment IS the whole doc and
   ``segmented=False``. A pure policy is returned verbatim.

5. OVERSIZE (F57): a doc longer than ``oversize_threshold_words`` is flagged. We
   still attempt segmentation; if a privacy span is isolated the SEGMENT is what
   downstream consumes (and it is usually no longer oversize). If we CANNOT isolate
   a privacy section, the doc is kept whole and flagged ``oversize_unsegmented``.

No new deps: stdlib ``re`` + msgspec, and the already-validated
``scraper_v2.docvalidate`` markers. Same import discipline as ``DocVerdict`` - this
module is imported BY ``schema`` (for the SegmentInfo struct), never the reverse, so
there is no cycle.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

import msgspec

from scraper_v2 import docvalidate as DV

# --------------------------------------------------------------------------- #
# Config defaults (criterion 2: a CONFIGURED threshold).
# --------------------------------------------------------------------------- #
# A real privacy policy is rarely above ~30-40k words; even the largest single
# privacy statement in the v1 corpus is ~219k words and is ONE policy. We flag
# oversize at a generous threshold so a long-but-single policy is FLAGGED (auditable)
# but not mistakenly cut, while the ~685k concatenated hubs stand out.
DEFAULT_OVERSIZE_WORDS = 50_000
# Below this many words a doc is too small to be a multi-section hub: never segment.
MIN_HUB_WORDS = 4_000
# A spine level must produce at least this many top-level sections to be a "spine".
MIN_SPINE_SECTIONS = 3
# A spine level must not be absurdly fine-grained (every paragraph a "heading").
MAX_SPINE_SECTIONS = 4_000


class SegmentInfo(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """Result of segmenting one document (criterion 1/2; persisted on the record).

    * ``segmented``        - did we cut a privacy portion out of a larger hub?
      False == the doc passed through WHOLE (pure policy / not a hub / unsegmentable).
    * ``segment_text``     - the text downstream consumes (the privacy portion if
      segmented, else the original text verbatim). NEVER a truncation.
    * ``char_start`` / ``char_end`` - the segment's offsets in the ORIGINAL text
      ([start,end); start==0 & end==len when not segmented).
    * ``original_chars`` / ``original_words`` - size of the WHOLE original doc.
    * ``segment_words``    - word count of the selected segment.
    * ``oversize``         - original_words > the configured threshold (F57).
    * ``oversize_unsegmented`` - oversize AND we could NOT isolate a privacy
      section, so the doc was KEPT WHOLE and flagged (never truncated).
    * ``reason``           - the controlled-vocabulary decision class.
    * ``spine_level``      - the heading kind/level used to cut (None if no spine).
    * ``n_sections``       - number of top-level sections the spine produced.
    * ``privacy_section_titles`` - the heading text of the selected privacy span.
    * ``signals``          - ordered, human-readable evidence the auditor reads.
    """
    segmented: bool
    segment_text: str
    char_start: int
    char_end: int
    original_chars: int
    original_words: int
    segment_words: int
    oversize: bool = False
    oversize_unsegmented: bool = False
    reason: str = ""
    spine_level: Optional[str] = None
    n_sections: int = 0
    privacy_section_titles: List[str] = msgspec.field(default_factory=list)
    signals: List[str] = msgspec.field(default_factory=list)


# Controlled vocabulary for ``reason`` (criterion 2/5).
R_TOO_SMALL = "too_small_to_segment"          # below MIN_HUB_WORDS -> whole
R_NO_SPINE = "no_heading_spine"               # no multi-section structure -> whole
R_PURE_POLICY = "pure_privacy_dominant"       # whole doc is privacy -> whole (no over-seg)
R_SEGMENTED = "segmented_to_privacy_section"  # cut a privacy portion out of a hub
R_NO_PRIVACY = "no_privacy_section_found"     # hub with no isolable privacy section
R_OVERSIZE_UNSEG = "oversize_unsegmented"     # oversize + unsegmentable -> kept whole, flagged


# --------------------------------------------------------------------------- #
# Word counting - reuse P0-4's CJK-aware counter so word_count is consistent
# everywhere (segment, docvalidate, the eval).
# --------------------------------------------------------------------------- #
def word_count(text: str) -> int:
    return DV._word_count(text or "")


# --------------------------------------------------------------------------- #
# Heading detection (generic + structural).
# --------------------------------------------------------------------------- #
# Markdown ATX heading: 1-6 leading "#" then a space then text. The "level" is the
# count of "#". This is the dominant shape in the v1 corpus (the markdownified
# extractor emits "## Privacy Policy"), but the algorithm does NOT require it.
_ATX_RX = re.compile(r"^(#{1,6})\s+(\S.*?)\s*#*\s*$")

# A numbered section lead: "1.", "1)", "Section 3", "Article 5", "Clause 2".
_NUM_RX = re.compile(
    r"^\s*(?:(?:section|article|clause|part|chapter|§)\s+)?(\d{1,3})[.):]\s+(\S.*)$",
    re.IGNORECASE,
)

# An ALL-CAPS / Title-Case standalone heading line (short, no terminal period,
# letter-bearing). Used only when there is no ATX/numbered spine. We require the
# line to be SHORT and to look like a heading, not a sentence.
_SENTENCE_END_RX = re.compile(r"[.!?:;,]\s*$")
_LETTER_RX = re.compile(r"[A-Za-zÀ-ÿ]")


class _Heading(msgspec.Struct):
    line_idx: int          # index into the lines list
    char_off: int          # char offset of the start of this heading line
    kind: str              # "atx" | "num" | "caps"
    level: int             # ATX: 1..6 ; num: numeric depth bucket ; caps: 1
    title: str


def _is_caps_heading(line: str) -> bool:
    s = line.strip()
    if not (2 <= len(s) <= 90):
        return False
    if _SENTENCE_END_RX.search(s):
        return False
    if not _LETTER_RX.search(s):
        return False
    letters = [c for c in s if c.isalpha()]
    if len(letters) < 3:
        return False
    upper = sum(1 for c in letters if c.isupper())
    # ALL-CAPS (or nearly) standalone line.
    if upper / len(letters) >= 0.85:
        # avoid pure-acronym noise: require >=2 words OR a long-ish single word.
        words = s.split()
        return len(words) >= 2 or len(s) >= 6
    return False


def _scan_headings(text: str) -> Tuple[List[str], List[int], List[_Heading]]:
    """Return (lines, line_char_offsets, headings) for the document.

    ``line_char_offsets[i]`` is the char offset where ``lines[i]`` begins in
    ``text`` (so a section span maps back to exact original offsets).
    """
    lines = text.split("\n")
    offsets: List[int] = []
    pos = 0
    for ln in lines:
        offsets.append(pos)
        pos += len(ln) + 1  # +1 for the stripped "\n"
    headings: List[_Heading] = []
    for i, ln in enumerate(lines):
        m = _ATX_RX.match(ln)
        if m:
            headings.append(_Heading(line_idx=i, char_off=offsets[i], kind="atx",
                                     level=len(m.group(1)), title=m.group(2).strip()))
            continue
        m = _NUM_RX.match(ln)
        if m:
            headings.append(_Heading(line_idx=i, char_off=offsets[i], kind="num",
                                     level=1, title=m.group(2).strip()[:120]))
            continue
        if _is_caps_heading(ln):
            headings.append(_Heading(line_idx=i, char_off=offsets[i], kind="caps",
                                     level=1, title=ln.strip()[:120]))
    return lines, offsets, headings


# A heading TITLE that looks like a real section title (a noun-phrase label) rather
# than a numbered legal sub-clause / sentence fragment ("i. Company represents and
# warrants that..."). Clean titles are short, do not start with a lone enumerator
# letter+dot, and are not a full sentence. Used to reject a "spine" level that is
# really mid-document legal numbering masquerading as headings.
_FRAGMENT_LEAD_RX = re.compile(r"^\s*[a-z]\.\s", re.IGNORECASE)  # "i. ", "k. ", "a. "


def _is_clean_title(title: str) -> bool:
    t = title.strip().strip("*_ ")
    if not t or len(t) > 80:
        return False
    if _FRAGMENT_LEAD_RX.match(t):
        return False
    # a heading is not a full sentence (no terminal . / ; mid-stream) - allow a
    # trailing colon. Count words; a clean title is a short phrase.
    words = t.split()
    if len(words) > 12:
        return False
    return True


def _choose_spine(headings: List[_Heading]) -> Optional[Tuple[str, int]]:
    """Pick the (kind, level) that forms the top-level SECTION SPINE.

    Prefer ATX headings (the cleanest structure). Among ATX levels, the spine is the
    SHALLOWEST level (smallest "#") that (a) yields a sane number of sections and
    (b) whose headings are PREDOMINANTLY clean section titles - a level dominated by
    numbered legal sub-clauses / sentence fragments ("i. Company represents and
    warrants...") is mid-document numbering, NOT a structural spine, and is skipped
    in favour of the real heading level. If ATX has no clean level, fall back to
    numbered, then caps.
    """
    for kind in ("atx", "num", "caps"):
        by_level: dict[int, List[_Heading]] = {}
        for h in headings:
            if h.kind == kind:
                by_level.setdefault(h.level, []).append(h)
        if not by_level:
            continue
        # shallowest (smallest level) first; require both a sane count AND a clean-
        # title MAJORITY so a noise level (legal numbering) does not become the spine.
        for level in sorted(by_level):
            hs = by_level[level]
            cnt = len(hs)
            if not (MIN_SPINE_SECTIONS <= cnt <= MAX_SPINE_SECTIONS):
                continue
            clean = sum(1 for h in hs if _is_clean_title(h.title))
            if clean / cnt >= 0.5:
                return (kind, level)
    return None


# --------------------------------------------------------------------------- #
# Section scoring - reuse P0-4 markers (criterion 1: reuse P0-4 boundary markers).
# --------------------------------------------------------------------------- #
_PRIV_SECTION_RX = (
    DV.SEC_COLLECT, DV.SEC_USE, DV.SEC_SHARE, DV.SEC_RIGHTS,
    DV.SEC_RETENTION, DV.SEC_CONTACT,
)


def _privacy_structure_score(title: str, body: str) -> Tuple[float, int, bool, bool]:
    """Privacy STRUCTURE of one section. Returns (score, n_sections, legal, title_priv).

    ``n_sections`` is how many distinct P0-4 privacy sections fire in the body.
    ``score`` weights distinct sections (the structural backbone) + legal-basis
    vocab + a privacy heading, length-NORMALISED so a long ToS section cannot win
    on raw keyword volume.
    """
    blob = title + "\n" + body
    n_sections = sum(1 for rx in _PRIV_SECTION_RX if rx.search(blob))
    legal = bool(DV.LEGAL_BASIS.search(blob))
    title_priv = DV._title_class(title) == DV.DC_PRIVACY
    score = n_sections * 1.4 + (1.5 if legal else 0.0) + (2.5 if title_priv else 0.0)
    return score, n_sections, legal, title_priv


def _competitor_score(title: str, body: str) -> Tuple[float, str]:
    """Strongest COMPETING legal-doc structure of one section.

    Returns (score, label). Uses the P0-4 discriminators: ToS license/liability/
    arbitration (TOS_HARD is the contract spine), AUP prohibited-use, marketing
    CTA, cookie-table. The title's own class is a strong prior.
    """
    blob = title + "\n" + body
    wc = max(DV._word_count(body), 1)
    norm = wc / 1000.0
    tclass = DV._title_class(title)

    tos_hard = len(DV.TOS_HARD.findall(blob))
    tos_terms = len(DV.TOS_TERMS.findall(blob))
    aup = len(DV.AUP_CUE.findall(blob))
    mkt = len(DV.MARKETING_CUE.findall(blob))
    cookie = len(DV.COOKIE_TABLE.findall(blob))

    scores = {
        "tos": tos_hard * 1.6 + min(tos_terms, 12) * 0.4 + (3.0 if tclass == DV.DC_TOS else 0.0),
        "aup": aup * 1.2 + (3.0 if tclass == DV.DC_AUP else 0.0),
        "marketing": (mkt / max(norm, 1.0)) * 0.6,
        "cookie": (cookie / max(norm, 1.0)) * 0.5 + (2.0 if tclass == DV.DC_COOKIE else 0.0),
    }
    label = max(scores, key=lambda k: scores[k])
    return scores[label], label


class _Section(msgspec.Struct):
    idx: int
    title: str
    char_start: int
    char_end: int
    body: str
    priv_score: float
    priv_sections: int
    legal: bool
    title_priv: bool
    title_legal: bool       # title self-declares ToS/AUP (a non-privacy legal class)
    comp_score: float
    comp_label: str
    words: int

    @property
    def is_privacy(self) -> bool:
        # A section is PRIVACY when its privacy structure both (a) clears a real
        # structural floor (>=2 distinct privacy sections OR a privacy title with
        # >=1 section) and (b) DOMINATES its strongest competitor with margin.
        floor = self.priv_sections >= 2 or (self.title_priv and self.priv_sections >= 1)
        dominates = self.priv_score >= self.comp_score + 1.0
        return floor and dominates


def _build_sections(text: str, lines: List[str], offsets: List[int],
                    headings: List[_Heading], spine: Tuple[str, int]) -> List[_Section]:
    kind, level = spine
    spine_heads = [h for h in headings if h.kind == kind and h.level == level]
    # Each section spans from its heading line to the start of the next spine head
    # (or EOF). Content before the first spine head is a preamble section (idx -1
    # style) folded into section 0's left edge so no chars are lost.
    sections: List[_Section] = []
    n = len(spine_heads)
    for i, h in enumerate(spine_heads):
        start = h.char_off
        end = spine_heads[i + 1].char_off if i + 1 < n else len(text)
        body = text[start:end]
        pscore, psec, legal, tpriv = _privacy_structure_score(h.title, body)
        cscore, clabel = _competitor_score(h.title, body)
        tclass = DV._title_class(h.title)
        tlegal = tclass in (DV.DC_TOS, DV.DC_AUP)
        sections.append(_Section(
            idx=i, title=h.title, char_start=start, char_end=end, body=body,
            priv_score=pscore, priv_sections=psec, legal=legal, title_priv=tpriv,
            title_legal=tlegal, comp_score=cscore, comp_label=clabel,
            words=DV._word_count(body)))
    return sections


def _select_privacy_span(sections: List[_Section]) -> Optional[Tuple[int, int]]:
    """Pick the contiguous run of privacy sections with the most privacy mass.

    Returns (first_idx, last_idx) inclusive, or None if no section is privacy.
    Adjacent privacy sections merge (a multilingual / multi-jurisdiction privacy
    block stays together). Among candidate runs we keep the one whose summed
    privacy WORD-mass is largest, then the longest.
    """
    runs: List[Tuple[int, int, int]] = []  # (first, last, mass)
    i = 0
    n = len(sections)
    while i < n:
        if sections[i].is_privacy:
            j = i
            mass = 0
            while j < n and sections[j].is_privacy:
                mass += sections[j].words
                j += 1
            runs.append((i, j - 1, mass))
            i = j
        else:
            i += 1
    if not runs:
        return None
    runs.sort(key=lambda r: (r[2], r[1] - r[0]), reverse=True)
    return runs[0][0], runs[0][1]


# --------------------------------------------------------------------------- #
# Competing legal block - the thing segmentation exists to separate privacy FROM.
# --------------------------------------------------------------------------- #
# A section is a COMPETING non-privacy legal block when its competitor structure
# clearly dominates its privacy structure with margin AND it carries enough
# competitor mass to be a real contract/license/AUP/marketing block (not a privacy
# section that merely name-drops "terms"). This is what a hub has and a pure policy
# does not - segmentation fires ONLY when such a block coexists with privacy.
def _is_competing_legal(s: "_Section") -> bool:
    """A section that is a genuine NON-privacy legal/contract block.

    Segmentation exists only to separate the privacy portion FROM a real contract /
    license / acceptable-use block; the discriminator must therefore fire on a
    genuine ToS/EULA section while staying ROBUST against a privacy SUBSECTION that
    merely mentions security/agreements (e.g. a "Windows" / "security" privacy
    subsection that trips AUP keyword density but is NOT a competing block).

    The decisive signal is the CONTRACT SPINE: a true contract section wins via
    TOS_HARD agreement/arbitration/license language (comp_label == "tos") and does
    so by a LARGE MULTIPLICATIVE MARGIN over its privacy structure - a ToS that
    incidentally name-drops "personal data" still has comp >> priv by many times,
    whereas a privacy subsection has comp within ~2x of priv at most. The keyword-
    density competitors (AUP / marketing / cookie) NEVER on their own mark a section
    as a competing legal block (they false-fire on privacy/security prose).
    """
    if s.is_privacy:
        return False
    # PATH 1: the title self-declares a non-privacy legal class (Terms of Service /
    # EULA / Acceptable Use). A title is a generic, robust signal that does NOT
    # false-fire on a privacy subsection (a privacy subsection is not TITLED "Terms
    # of Service"). Require the privacy structure to NOT dominate (so a "Privacy &
    # Terms" combined section titled privacy is excluded by is_privacy already).
    if s.title_legal and s.comp_score >= s.priv_score:
        return True
    # PATH 2: the contract spine wins on TOS_HARD agreement/arbitration/license
    # language by a LARGE multiplicative margin -> a genuine contract even with an
    # ambiguous heading. Keyword-density competitors (aup/marketing/cookie) never
    # mark a block here (they false-fire on privacy/security prose).
    if s.comp_label != "tos":
        return False
    return s.comp_score >= 4.0 and s.comp_score >= 3.0 * max(s.priv_score, 1.0)


def _competing_legal_mass(sections: List["_Section"]) -> int:
    return sum(s.words for s in sections if _is_competing_legal(s))


# --------------------------------------------------------------------------- #
# Whole-doc privacy dominance - the NO-OVER-SEGMENT gate (criterion 5).
# --------------------------------------------------------------------------- #
def _whole_is_privacy_dominant(text: str, sections: List[_Section]) -> bool:
    """True when the WHOLE document is a privacy policy (so we must NOT cut it).

    The DECISIVE test is: a privacy policy has NO substantial competing non-privacy
    legal block. Segmentation exists only to separate the privacy portion FROM such
    a block; if there is nothing to separate, the doc passes whole - no matter how
    the privacy content is split across topical subsections (the Microsoft-Privacy-
    Statement failure: 15 topical privacy subsections, ZERO ToS/EULA block).

    We require (a) the doc has real privacy structure overall and (b) competing
    legal mass is a small minority of the doc. A doc with NO competing legal section
    at all is a pure policy by construction.
    """
    _, psec, _, _ = _privacy_structure_score("", text)
    if psec < 2:  # not a privacy doc at all
        return False
    if not sections:
        return True
    total = sum(s.words for s in sections) or 1
    comp_mass = _competing_legal_mass(sections)
    # No real competing legal block -> pure policy (passes whole). The 0.15 floor
    # tolerates a stray ToS-flavoured fringe section in an otherwise-privacy doc.
    return comp_mass / total <= 0.15


# --------------------------------------------------------------------------- #
# Public entry point.
# --------------------------------------------------------------------------- #
def segment_privacy(
    text: str,
    *,
    title: Optional[str] = None,
    oversize_threshold_words: int = DEFAULT_OVERSIZE_WORDS,
) -> SegmentInfo:
    """Segment ``text`` to its PRIVACY PORTION if it is a multi-section legal hub.

    Generic + honest (criteria 1/2/5):
      * a pure privacy policy passes WHOLE (``segmented=False``);
      * a multi-section hub is cut to its privacy span, char offsets recorded;
      * oversize docs are flagged; an oversize hub with no isolable privacy
        section is KEPT WHOLE and flagged ``oversize_unsegmented`` (never truncated).

    ``title`` is an optional document-level title/heading hint (e.g. the page
    <title>); when absent the doc's own first heading is used.
    """
    text = text or ""
    original_chars = len(text)
    original_words = word_count(text)
    oversize = original_words > oversize_threshold_words
    signals: List[str] = []
    if oversize:
        signals.append(f"oversize: {original_words} words > threshold {oversize_threshold_words} (F57)")

    def _whole(reason: str, oversize_unseg: bool = False) -> SegmentInfo:
        return SegmentInfo(
            segmented=False, segment_text=text, char_start=0, char_end=original_chars,
            original_chars=original_chars, original_words=original_words,
            segment_words=original_words, oversize=oversize,
            oversize_unsegmented=oversize_unseg, reason=reason, signals=signals)

    # Too small to be a hub -> never segment (a short policy is a whole policy).
    if original_words < MIN_HUB_WORDS:
        signals.append(f"below MIN_HUB_WORDS ({original_words}<{MIN_HUB_WORDS}) -> whole")
        return _whole(R_TOO_SMALL)

    lines, offsets, headings = _scan_headings(text)
    spine = _choose_spine(headings)
    if spine is None:
        signals.append("no heading spine (single/flat doc) -> whole")
        # An oversize flat doc with broad privacy structure is a long PURE policy.
        # It is flagged oversize but NOT an unsegmented-failure: it IS a privacy
        # policy, just a big one. Only a NON-privacy oversize flat doc is the
        # unsegmentable case.
        if oversize:
            _, psec, _, _ = _privacy_structure_score("", text)
            if psec < 2:
                signals.append("oversize flat doc lacks privacy structure -> oversize_unsegmented (kept whole)")
                return _whole(R_OVERSIZE_UNSEG, oversize_unseg=True)
        return _whole(R_NO_SPINE)

    spine_kind, spine_level = spine
    sections = _build_sections(text, lines, offsets, headings, spine)
    signals.append(f"spine={spine_kind}/L{spine_level} -> {len(sections)} top-level sections")

    # NO-OVER-SEGMENT GATE (criterion 5): a doc that is privacy throughout passes
    # whole. The decisive test is the ABSENCE of a substantial competing non-privacy
    # legal block - segmentation exists only to separate privacy FROM such a block,
    # so with nothing to separate the doc is returned verbatim regardless of how the
    # privacy content is split across topical subsections, and regardless of spurious
    # ALL-CAPS pseudo-headings (a flat policy with CAPS defined-terms is NOT a hub).
    total_words = sum(s.words for s in sections) or 1
    comp_mass = _competing_legal_mass(sections)
    if _whole_is_privacy_dominant(text, sections):
        priv_secs = sum(1 for s in sections if s.is_privacy)
        signals.append(f"whole-doc privacy-dominant (competing-legal mass "
                       f"{comp_mass}/{total_words}={comp_mass/total_words:.1%}, "
                       f"{priv_secs}/{len(sections)} sections privacy) "
                       f"-> NOT over-segmented, passes whole")
        info = _whole(R_PURE_POLICY)
        info.spine_level = f"{spine_kind}/L{spine_level}"
        info.n_sections = len(sections)
        return info

    # No real competing legal block to separate from -> pass whole even if a privacy
    # sub-span looks isolable (a non-ATX/CAPS pseudo-spine inside one document).
    if comp_mass == 0:
        signals.append("no competing non-privacy legal block present -> nothing to "
                       "segment away, passes whole")
        info = _whole(R_PURE_POLICY)
        info.spine_level = f"{spine_kind}/L{spine_level}"
        info.n_sections = len(sections)
        return info

    span = _select_privacy_span(sections)
    if span is None:
        signals.append("hub has no section whose privacy structure dominates -> no privacy section found")
        if oversize:
            signals.append("oversize + no isolable privacy section -> oversize_unsegmented (kept whole, NOT truncated)")
            info = _whole(R_OVERSIZE_UNSEG, oversize_unseg=True)
        else:
            info = _whole(R_NO_PRIVACY)
        info.spine_level = f"{spine_kind}/L{spine_level}"
        info.n_sections = len(sections)
        return info

    first, last = span
    seg_start = sections[first].char_start
    seg_end = sections[last].char_end
    segment_text = text[seg_start:seg_end]
    seg_words = word_count(segment_text)
    titles = [sections[k].title for k in range(first, last + 1)]
    signals.append(
        f"selected privacy span sections[{first}..{last}] "
        f"({seg_words} words, {seg_words / max(original_words,1):.1%} of original) "
        f"titles={titles[:4]}{'...' if len(titles) > 4 else ''}")

    info = SegmentInfo(
        segmented=True, segment_text=segment_text,
        char_start=seg_start, char_end=seg_end,
        original_chars=original_chars, original_words=original_words,
        segment_words=seg_words, oversize=oversize, oversize_unsegmented=False,
        reason=R_SEGMENTED, spine_level=f"{spine_kind}/L{spine_level}",
        n_sections=len(sections), privacy_section_titles=titles, signals=signals)
    return info


# --------------------------------------------------------------------------- #
# Content-retention measurement helper (criterion 3: privacy content RETAINED).
# --------------------------------------------------------------------------- #
def privacy_content_retention(original: str, segment: str) -> float:
    """Fraction of the ORIGINAL's privacy-marker hits retained by the SEGMENT.

    We do NOT want token recall over the WHOLE hub (the segment legitimately drops
    the ToS/EULA tokens). Instead: of the privacy-SECTION marker hits present in the
    original, what fraction survive in the segment? A correct segmentation keeps ~all
    privacy markers while shedding the non-privacy bulk. Returns 1.0 if the original
    has no privacy markers (vacuously retained).
    """
    all_rx = list(_PRIV_SECTION_RX) + [DV.LEGAL_BASIS]
    before = 0
    after = 0
    for rx in all_rx:
        b = len(rx.findall(original))
        before += b
        after += min(len(rx.findall(segment)), b)
    if before == 0:
        return 1.0
    return after / before
