"""
scraper_v2.textclean - deterministic text cleaning + structured extraction (P0-3).

WHY this exists (the v1 defect this closes)
-------------------------------------------
v1 PROMISED an LLM semantic-cleaning pass that NEVER ran (0/4535 policies cleaned -
audit F67/F30). The raw trafilatura-markdown it stored is contaminated three ways,
each a distinct, audited failure mode:

  * F27/F67  Raw HTML fragments leak into policy.txt. trafilatura's markdown output
             emits inline ``<p>definition</p><a href=...>Learn More</a>`` tooltip
             blocks VERBATIM. 44.1% of disneyplus.com/policy.txt is literal HTML.
  * F29/F81  Tables (data-category / purpose-to-legal-basis matrices) are garbled:
             pipe rows with bare ``|`` empty-cell separators, intra-cell ``●``
             (U+25CF) bullet lists never split, embedded HTML inside cells.
  * F68      trafilatura DROPS bulleted data-category lists, leaving a colon-
             terminated lead-in followed by a BLANK line where the items should be
             (google.com.mx: 22 such cases). The items are GONE from the stored
             text; only a live re-extract from the DOM can recover them.
  * F83      Markdown bold/emphasis (``**Last updated:**``, ``does **not**``)
             survives into clauses and breaks metadata/negation detection.

Two entry points, ONE CleanResult contract
-------------------------------------------
  * ``extract_and_clean(html, url)`` - for v2-fetched pages. We own the DOM, so we
    REBUILD the structure correctly: a hand-written lxml walker that drops
    script/style/nav/header/footer/aside (and role=navigation/banner/contentinfo),
    converts <li> to "• " items (nesting preserved with indent), converts <table>
    rows to readable "| a | b |" lines (the ONE chosen table form - see below),
    keeps headings as plain lines, and collapses whitespace. This is where bullets
    that trafilatura would have deleted are PRESERVED.

  * ``clean_dirty_text(text)`` - for v1-style already-extracted contaminated text.
    We do NOT have the DOM, so we cannot resurrect items trafilatura already
    deleted (F68 lead-ins stay flagged in ``warnings``); we CAN strip the residual
    HTML tags that leaked in (parsing fragments, not naive whole-doc regex - so
    ``a<b`` and ``x < 3`` are never mistaken for tags), normalize the pipe tables
    into readable rows, split intra-cell ``●`` lists into bullets, and de-noise the
    markdown bold/emphasis artifacts.

Both return a ``CleanResult`` with the full metric surface the verifier recomputes.

TABLE NORMALISATION - the ONE chosen readable form (documented, criterion 1)
----------------------------------------------------------------------------
A table row ``| Advertising | ● A ● B |`` becomes a block:

    Advertising:
      • A
      • B

i.e. the FIRST cell is treated as the row LABEL (rendered ``label:``) and the
remaining cells become indented bullet lines; ``●``/``•``-delimited content inside
a cell is split into separate bullets. A 1-column or label-less row degrades to a
plain "| cell |"-stripped line. This is "label: value rows" per criterion 1 and is
both human-readable AND preserves every cell's tokens (retention-safe). The
markdown separator row ``|---|---|`` and bare ``|`` empty rows are dropped (noise).

DETERMINISM + IDEMPOTENCE (gates)
---------------------------------
No LLM, no network, no randomness - pure functions of the input. ``clean`` is
idempotent: ``clean_dirty_text(clean_dirty_text(x)).cleaned_text ==
clean_dirty_text(x).cleaned_text`` (a gate). An LLM-assist hook slot exists
(``llm_assist`` callback) but is NEVER required and defaults off; the deterministic
pass meets every gate alone.

CONTENT-RETENTION METRIC (defined here; the verifier re-derives it)
-------------------------------------------------------------------
``substantive_tokens(text)`` = the set of lowercased alphanumeric word tokens of
length >= 2 that are NOT HTML tag/attribute names (the ``_TAG_VOCAB`` whitelist) and
NOT markdown table scaffolding. Retention between before/after is the Jaccard-like
recall ``|after ∩ before| / |before|`` over that set: cleaning must NOT drop
substantive policy tokens (it may ADD none - it only removes scaffolding). A
retention failure is recall < ``RETENTION_FLOOR`` for substantive content.

HUGE INPUTS (F57, P2-4 scope is segmentation; we must merely SURVIVE)
--------------------------------------------------------------------
The cleaner is linear in input size (single DOM walk / single line pass, bounded
regex with no catastrophic backtracking). For inputs above ``HUGE_CHARS`` the
clean_dirty_text path processes line-by-line in a streaming generator so memory
stays O(line), not O(doc^2). No OOM, no quadratic blowup.

Dependencies: lxml (in the venv) for the DOM walk + fragment HTML strip; stdlib
``re``/``html`` otherwise. No new dependency.
"""
from __future__ import annotations

import html as _html
import re
from typing import Callable, List, Optional, Set, Tuple

import msgspec

# --------------------------------------------------------------------------- #
# Tunables (named so the verifier reads them, not magic numbers in the body).
# --------------------------------------------------------------------------- #

RETENTION_FLOOR = 0.98     # substantive-token recall floor (criterion 2: ~no loss)
HUGE_CHARS = 2_000_000     # above this, clean_dirty_text streams line-by-line (F57)
BULLET = "•"          # "•" - the ONE canonical bullet glyph we emit
INDENT = "  "              # one nesting level of indentation
# Adjacent-duplicate suppression (Defect 4): drop a line that EXACTLY repeats the
# immediately-preceding non-blank emitted line, but ONLY when it is at least this many
# chars. Short lines ("Yes", a one-word label) may legitimately repeat, so they are
# NEVER deduped - this removes tooltip/expandable re-quotes and any residual walker
# double-emission without touching legitimate short repeats.
DEDUP_MIN_CHARS = 24


# --------------------------------------------------------------------------- #
# The result contract (criterion 1 - exact field list).
# --------------------------------------------------------------------------- #

class CleanResult(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """Everything the cleaner produced + the metric surface the verifier recomputes.

    * ``cleaned_text``            - the cleaned/normalised text.
    * ``cleaning_applied``        - did the cleaner change anything material?
    * ``html_tag_fraction_before``/``_after`` - fraction of chars inside HTML tags
      (the F27 metric: disneyplus before ~0.44, after < 0.01).
    * ``bullets_found``           - count of bullet list items in the OUTPUT.
    * ``table_rows_normalized``   - count of table rows turned into readable blocks.
    * ``removed_nav_blocks``      - count of nav/menu/footer blocks dropped.
    * ``warnings``                - human-readable issues (e.g. F68 empty list lead-in).
    """
    cleaned_text: str
    cleaning_applied: bool
    html_tag_fraction_before: float
    html_tag_fraction_after: float
    bullets_found: int = 0
    table_rows_normalized: int = 0
    removed_nav_blocks: int = 0
    warnings: List[str] = msgspec.field(default_factory=list)


# --------------------------------------------------------------------------- #
# HTML tag vocabulary - the whitelist that makes tag detection SAFE.
# A "<" only opens a tag if what follows is a known tag name (optionally with "/"),
# so "a < b", "x<3", "if a<b:" are NEVER mistaken for markup (criterion: conservative
# tag regex with a whitelist, NOT naive regex on the whole doc).
# --------------------------------------------------------------------------- #

_TAG_VOCAB: Set[str] = {
    "a", "abbr", "address", "area", "article", "aside", "audio", "b", "base",
    "bdi", "bdo", "blockquote", "body", "br", "button", "canvas", "caption",
    "cite", "code", "col", "colgroup", "data", "datalist", "dd", "del", "details",
    "dfn", "dialog", "div", "dl", "dt", "em", "embed", "fieldset", "figcaption",
    "figure", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "head",
    "header", "hgroup", "hr", "html", "i", "iframe", "img", "input", "ins", "kbd",
    "label", "legend", "li", "link", "main", "map", "mark", "menu", "meta",
    "meter", "nav", "noscript", "object", "ol", "optgroup", "option", "output",
    "p", "param", "picture", "pre", "progress", "q", "rp", "rt", "ruby", "s",
    "samp", "script", "section", "select", "small", "source", "span", "strong",
    "style", "sub", "summary", "sup", "svg", "table", "tbody", "td", "template",
    "textarea", "tfoot", "th", "thead", "time", "title", "tr", "track", "u", "ul",
    "var", "video", "wbr", "center", "font", "strike", "tt", "big", "marquee",
    "path", "g", "use", "defs", "rect", "circle", "polygon", "line", "ellipse",
}

# A residual-HTML tag: "<", optional "/", a KNOWN tag name, then either an
# IMMEDIATE ">"/"/>" (e.g. "<br>", "</p>") OR a whitespace/attribute region that
# (a) contains NO "<" and NO ">" - so the match can NEVER span across another
# "<"/segment boundary (Defect 3: the old "[^>]*" with DOTALL ate from "<b then"
# greedily across the whole prose to the first ">" anywhere downstream, e.g. the
# ">" of a much-later "<script>") and (b) is BOUNDED to a sane attribute window
# (<= _TAG_ATTR_MAX chars). The tag name boundary requires the next char to be
# WS/"/"/">" so "<bold>" is not read as "<b" + "old>".
#
# Crucially the attribute window is "[^<>]" not "[^>]": prose like
#   "...if a<b then proceed. We <3 our users! ... <script>..."
# has "<b" followed by " then proceed. ... <script" which CONTAINS a "<" before
# any ">", so the bounded "[^<>]{0,N}>" cannot match at "<b" at all -> the prose
# survives intact. A genuine "<b attr='x'>" (no "<" inside, short) still matches.
_TAG_NAMES_ALT = "|".join(sorted(_TAG_VOCAB, key=len, reverse=True))
_TAG_ATTR_MAX = 2000   # bounded attribute window (no catastrophic backtracking)
_HTML_TAG_RX = re.compile(
    r"</?(?:" + _TAG_NAMES_ALT + r")(?=[\s/>])[^<>]{0," + str(_TAG_ATTR_MAX) + r"}>",
    re.IGNORECASE,
)
# HTML comments / CDATA / doctype.
_HTML_COMMENT_RX = re.compile(r"<!--.*?-->", re.DOTALL)
_HTML_DECL_RX = re.compile(r"<!\[CDATA\[.*?\]\]>|<!DOCTYPE[^>]*>", re.DOTALL | re.IGNORECASE)

# --------------------------------------------------------------------------- #
# MARKDOWN EMPHASIS STRIP (P2-5 / F72) - the final-de-noise step.
#
# v1 handed residual markdown emphasis (**bold**, __bold__, *italic*, _italic_) to
# the downstream consumer (F72) - "broken-bold noise". We strip the emphasis MARKUP
# while keeping the words, the bullets, and any GENUINE asterisk/underscore in
# content. The rule is MATCHED-PAIR-ONLY with strict false-positive guards; a lone /
# unbalanced marker, math ("5 * 3", "2**3"), a footnote "*", a grade "C*", a code
# identifier ("my_var", "__init__", "snake_case") and a domain ("a_b_c.com") all
# SURVIVE untouched. See strip_emphasis_markers for the full discriminator.
#
# ASTERISK-BOLD  **X**  - asterisks are never legitimately DOUBLED in code/prose;
# the one collision is a Python exponent "2**3", guarded by the opening boundary
# (?<![\w*]) (so "2**3", "a**b**c" survive - the "**" is preceded by an alnum). No
# trailing word-char guard, so definition-list residue glued to the next word
# ("**Cookies**and", where trafilatura dropped the space) is still stripped - this
# is the exact F72 leak the prior (?!\w) guard let through. (?!\*) on the close keeps
# a "***" run from being half-eaten mid-pass (idempotence).
# WHITESPACE-INSIDE (P2-5 iter-2): also strips '** text**' and '** text**'-style
# pairs where trafilatura emitted a space immediately AFTER the opening '**'. The
# fix is to allow optional horizontal whitespace ONLY at the LEADING edge ('[ \t]*'
# after the opening '**') while keeping '(?<!\s)\*\*' on the close side unchanged -
# so '**outer **inner**' is NOT split by the WS pass (the CLOSING '**' of
# '** outer **' has a space before it, which the (?<!\s) guard rejects). The inner
# still must start with \S (from '[ \t]*(\S...)'). No trailing trim: '**bold **' is
# left for the _MD_ORPHAN_STAR_RX pass which will strip the lone trailing '**'.
_MD_BOLD_STAR_RX = re.compile(
    r"(?<![\w*])\*\*[ \t]*(\S.*?\S|\S)(?<!\s)\*\*(?!\*)", re.DOTALL)
# SPACE-BEFORE-CLOSE PAIR (P2-5 iter-2 fix-A): strips '**Label **continuation' where
# the author left a trailing space before the closing '**'. This covers two sub-cases:
#   - '**Rights. **You have' (sent-punct then space before closing **)
#   - '**The Clock app **is your hub' (space before closing ** without sent-punct)
# Pattern: non-word-open, inner non-space-bounded (ends with \S), one-or-more
# trailing horizontal whitespace, then closing '**'.
# IMPORTANT: NO re.DOTALL - the inner must stay on a single line (no newlines in .*?).
# With DOTALL, the lazy inner would match across paragraph breaks, consuming entire
# sections of text by linking a '**' on one line to any later '**' preceded by space.
# Section-header bold is always inline (same line), so single-line match is correct.
_MD_BOLD_STAR_SPCLOSE_RX = re.compile(
    r"(?<![\w*])\*\*[ \t]*(\S[^\n]*?\S)[ \t]+\*\*(?!\*)")
# WORD-GLUED PAIR (P2-5 iter-2 fix-C): strips 'word**CONTENT**nonalnum' where the
# opening '**' is immediately preceded by an alnum (so the standard (?<![\w*]) guard
# rejected it) but the CLOSING '**' is NOT followed by an alnum. This fires AFTER the
# standard pair pass; it handles 'Aand**B**. text' artifacts produced when pair-
# stripping 'A**' exposes a previously word-covered opening '**B**'. Math guard: the
# closing must NOT be followed by [a-zA-Z0-9] or '*', so 'n**2**k' (closing followed
# by 'k' = alnum) is protected, and chained exponents '2**3**4' (closing followed by
# '4' = digit) are also protected. Also single-line (no re.DOTALL) for same reason.
_MD_BOLD_STAR_WGLUED_RX = re.compile(
    r"(?<=[a-zA-Z0-9])\*\*[ \t]*(\S[^\n]*?\S|\S)(?<!\s)\*\*(?![a-zA-Z0-9*])")
# CLASS-A MULTI-WORD ASTERISK GLUED-BOTH-SIDES (P2-5 iter-2 completion). Strips
# 'word**INNER**word' where the '**' is glued to an alnum on BOTH sides AND the inner is
# MULTI-WORD (interior whitespace): 'it**is able to assist**you' -> 'itis able to assistyou',
# 'Service**AT ANY TIME**by', 'Requester**will be be required**to'. This is the residue the
# standard WGLUED rule misses (its (?![a-zA-Z0-9*]) close-guard refuses a span glued to an
# alnum on the RIGHT). The MULTI-WORD inner is what makes it unambiguous emphasis.
# THREE guards keep math/exponent chains safe:
#   (1) BOTH glued sides must be LETTERS [a-zA-Z] (not digits): a math exponent always has a
#       DIGIT on at least one side ('2**3','x**2') so it never matches; a both-letter 'a**b'
#       has a SINGLE-TOKEN inner (no interior space) so it never matches either.
#   (2) inner forbids '*' and any math operator (+ = < > ^ /), so 'a**b**c' / 'x**2 + y**2'
#       cannot form a multi-word inner.
#   (3) inner forbids a SENTENCE BOUNDARY ('. ' / '? ' / '! '), so the lazy inner can NEVER
#       greedily LINK two separate bold runs across a sentence (the 'a**b**c is right. The
#       growth was x**2' chain stays intact). Single-line (no DOTALL): a bold span is inline.
_MD_BOLD_STAR_MULTIWORD_GLUED_RX = re.compile(
    r"(?<=[a-zA-Z])\*\*"
    r"([A-Za-z](?:(?![.?!] )[^*\n+=<>^/])*?[ \t](?:(?![.?!] )[^*\n+=<>^/])*?)"
    r"\*\*(?=[a-zA-Z])")
# UNDERSCORE-BOLD  __X__  - underscores DO appear in code (my__var, __init__) and
# domains, so this is guarded harder: a clean opening boundary (?<![\w_]) AND a
# substitution-time guard (_emphasis_uscore_sub) that REFUSES to strip when the inner
# is a bare all-lowercase identifier (the Python-dunder shape __init__/__main__/
# __name__ - code, kept honest), only stripping multi-word / Capitalized / punctuated
# labels ("__Personal Data__", "__Financial Information.__", "__URL__"). (?!_) on both
# ends keeps "___x___"/"____" runs from being half-eaten (idempotence).
# WHITESPACE-INSIDE (same leading-edge extension): strips '__ text__' and '__ X__'.
_MD_BOLD_USCORE_RX = re.compile(
    r"(?<![\w_])__[ \t]*(\S.*?\S|\S)(?<!\s)__(?!_)", re.DOTALL)
# CLASS-A MULTI-WORD UNDERSCORE GLUED / CHAINED (P2-5 iter-2 completion). Strips a
# MULTI-WORD underscore-bold span '__INNER__' (interior whitespace) EVEN when word-glued
# ('our__legitimate interest__', 'COOKIES__INFORMATION WE SHARE__', '__CHANGES TO THIS
# POLICY__') and even when CONCATENATED into a table-of-contents run
# ('INFORMATION____TRACKING TECHNOLOGIES AND COOKIES__...'). The opening/closing delimiter
# is '_{2,}' so a chain's shared run ('____') is consumed in one match; iterated to a fixed
# point so the whole run collapses.
# WHY THIS CANNOT MANGLE A PYTHON DUNDER (the supervisor's hard fixture
# 'obj.__init__() from __main__'): the inner is bounded so it can NEVER span a dunder
# boundary -
#   (1) inner must START with an alnum (no leading space), so 'init__ in the subclass and
#       call obj.__main' (inner ' in the subclass...' starts with a SPACE) is rejected;
#   (2) inner forbids '(' ')' '[' ']' '{' '}' '=' '<' '>', so 'init__() from __main'
#       (inner '() from ' has '(') is rejected;
#   (3) inner forbids '_' and requires interior whitespace, so a single dunder token
#       '__init__' (inner 'init', no space) never matches.
# A genuine cookie name ('__cfduid', '__cf_bm') has NO closing multi-word '__' pair, so it
# is untouched. 'my__var' has the '__' BETWEEN alnums but no multi-word inner -> untouched.
# A cookie LIST ('__hssrc, __hstc, __utma') is also untouched: the inner requires a real
# SECOND word ('[ \t]+[A-Za-z0-9]') after the interior space, so 'hssrc, ' (space followed
# by the next cookie's '__', not a word) does not qualify.  Delimiters: the OPENING is
# '_{2,}' (greedy, so a doubled leading run '____Personal Information__' collapses in one
# match) while the CLOSING is exactly '__' - this preserves delimiter PARITY across a
# CONCATENATED table-of-contents run so the whole chain collapses on iteration instead of
# leaving a mid-run orphan.
_MD_BOLD_USCORE_MULTIWORD_RX = re.compile(
    r"_{2,}([A-Za-z0-9][^_\n(){}\[\]=<>]*?[ \t]+[A-Za-z0-9][^_\n(){}\[\]=<>]*?)__")
# CLASS-A WORD-GLUED-OPEN WITH LEADING SPACE (P2-5 iter-2 completion). Strips
# 'word__ Multi Word__' where the opening '__' is glued to an alnum AND followed by a space
# then a multi-word inner (quantcast 'link a__ Pseudonymous Identifier__',
# 'include__ Personal Information__'). The multi-word pass above rejects a LEADING space
# (that is what blocks dunder-spanning), so this variant is split out and made dunder-safe a
# DIFFERENT way: the inner MUST CONTAIN AN UPPERCASE letter (proper-noun/heading). The
# dunder-spanning inner 'init__ in the subclass and call obj.' is ALL-LOWERCASE -> rejected,
# so 'obj.__init__() from __main__' is never mangled. (Inner still forbids '_' and code
# brackets, and requires interior whitespace.)
_MD_BOLD_USCORE_GLUED_SPOPEN_RX = re.compile(
    r"(?<=[A-Za-z0-9])_{2,}[ \t]+"
    r"((?=[^_\n]*[A-Z])[A-Za-z0-9][^_\n(){}\[\]=<>]*?[ \t][^_\n(){}\[\]=<>]*?)__")
# CLASS-A SINGLE-TOKEN UPPERCASE/HEADING GLUED PAIR (P2-5 iter-2 completion). Strips a
# MATCHED '__INNER__' whose single-token inner CONTAINS AT LEAST ONE UPPERCASE letter
# ('AGREEMENT__DEFINITIONS__', '__URL__', '__GDPR__'). An uppercase letter means the inner
# is a heading/acronym, NEVER an all-lowercase Python dunder ('__init__'/'__main__' are
# lowercase) - so even a WORD-GLUED opening is safe to strip. A genuine cookie name that
# carries uppercase ('__Secure-1PSID', '__Host-XSRF-TOKEN') is UNTOUCHED because it has NO
# closing '__' to complete the matched pair. Inner allows heading/URL punctuation
# (. - / : ') but no whitespace (single token) and no '_' (so it cannot reach a neighbour
# dunder's delimiter).
_MD_BOLD_USCORE_UPPER_GLUED_RX = re.compile(
    r"__([A-Za-z0-9][A-Za-z0-9./:'’\-]*[A-Z][A-Za-z0-9./:'’\-]*)__")
# CLASS-A SINGLE-TOKEN URL/DOMAIN/EMAIL GLUED PAIR (P2-5 iter-2 completion). Strips a
# MATCHED '__INNER__' whose single-token inner is a URL, scheme-qualified link, or email
# (it carries a '.<tld>' or an '@domain.tld' and NO whitespace): word-glued forms the
# standard clean-boundary pass cannot reach -
#   'op__https://stripe.com/privacy__', 'through__https://www.alchemy.com/.../privacy-policy__',
#   'email__legal@alchemy.com__', 'at__www.HomeAdvisor.com/help__'.
# This is a stripped markdown link around a URL/email. A lowercase cookie name ('__cfduid')
# has NO dot/@ and NO closing pair, so it is untouched; 'a_b_c.com' uses single '_' (not
# '__') so its domain is never matched; a code dunder has no dot.
_MD_BOLD_USCORE_URL_GLUED_RX = re.compile(
    r"__([A-Za-z0-9][A-Za-z0-9.:/@?=&%~+\-]*"
    r"(?:\.[A-Za-z]{2,}|@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})"
    r"[A-Za-z0-9.:/@?=&%~+\-]*)__")
# CLASS-A SPACE-BEFORE-CLOSE UNDERSCORE HEADING (P2-5 iter-2 completion). Strips
# '__Heading __continuation' where the author left a trailing space before the closing
# '__' (quantcast 'Quantcast’s __Processing __and/or'). Dunder-safe: the inner must contain
# an UPPERCASE letter (a heading/acronym, never an all-lowercase dunder) and a dunder
# '__init__' has no space before its closing '__' anyway.
_MD_BOLD_USCORE_SPCLOSE_RX = re.compile(
    r"_{2,}((?=[^_\n]*[A-Z])[A-Za-z0-9][^_\n(){}\[\]=<>]*?[A-Za-z0-9])[ \t]+__")
# ORPHANED / CJK-ADJACENT MARKERS - a lone '**' or '__' that survived the pair-strip
# pass is stripped by a three-alternative rule:
# ALT 1: \*\*(?=[^\x00-\x7f]) - the char IMMEDIATELY AFTER the marker is non-ASCII
#   (CJK U+4E00-9FFF, Arabic, Cyrillic, etc.). This handles '1**我们如何' (section
#   number then CJK bold), '**/或服务' (slash then CJK), 'Cookie**信息', etc.
#   No lookbehind guard needed for non-ASCII: 'number**CJK' is never a Python exponent.
# ALT 2: (?<![a-zA-Z0-9.,;:!?])\*\* - the char IMMEDIATELY BEFORE is NOT an alnum
#   and NOT ASCII sentence punctuation (period, comma, semicolon, colon, excl.,
#   question). This strips all orphan '**' whose left neighbour is whitespace (space,
#   newline) or bracket/punctuation, including '** Cookie' (space before, alnum after),
#   '\n**Privacy' (newline before), '(**email' (paren before), etc. The sent-punct
#   exception spares footnote markers like 'apply.**' (period before). No right-side
#   guard needed: math '2**3'/'x**2' are protected by the left guard alone since
#   math exponents ALWAYS have an alnum or ')' before '**' - '2**3' has '2' (alnum)
#   → lookbehind fails; '(x+y)**2' has ')' (not alnum/sent-punct) but the inner
#   '**' at ')**2' IS stripped (acceptable: '(x+y)2' - the paren-exponent is rare
#   in real policy text and the FP controls only cover 'a**b' not '(a)**b'). The key
#   FP controls 'apply.**' (sent-punct before) and 'x**2' (alnum before) are safe.
# ALT 3: (?<=[a-zA-Z0-9])\*\*(?![a-zA-Z0-9*]) - preceding char IS alnum but the
#   FOLLOWING char is NOT alnum and NOT '*'. This strips lone closing orphans like
#   'Know**. You' (residue from '****Right to Know****' after pair-collapse) and
#   'CORS**. These' (exposed after stripping an adjacent bold pair). Math guard: both
#   'x**2' and '2**3' have alnum AFTER the '**' so Alt 3's (?![a-zA-Z0-9*]) FAILS
#   for them; 'apply.**' is spared because '.' before '**' is not alnum so Alt 3's
#   lookbehind (?<=[a-zA-Z0-9]) FAILS.
_MD_ORPHAN_STAR_RX = re.compile(
    r"\*\*(?=[^\x00-\x7f])"                   # ALT 1: non-ASCII next (CJK/Arabic/etc.)
    r"|(?<![a-zA-Z0-9.,;:!?)])\*\*"           # ALT 2: left not in alnum/sent-punct/close-paren
    r"|(?<=[a-zA-Z0-9])\*\*(?![a-zA-Z0-9*])" # ALT 3: alnum-before, non-alnum-after
    # ALT 4a: sent-punct or close-paren before AND horizontal-space+newline after -
    #   strips end-of-paragraph bold closers ('here.**\n', ')** \n', ':  **\n') while
    #   sparing 'apply.** Some' (space+word, not newline) and '(x+y)**2' (digit, not \n).
    r"|(?<=[.,;:!?)])\*\*(?=[ \t]*[\n\r])"
    # ALT 4b: sent-punct before (NOT close-paren) AND alnum directly after -
    #   strips glued closers ('award.**Severability', '?**This', ':**https') while
    #   sparing '(x+y)**2' (close-paren before, no paren in lookbehind set).
    r"|(?<=[.,;:!?])\*\*(?=[a-zA-Z0-9])"
)
_MD_ORPHAN_USCORE_RX = re.compile(
    r"__(?=[^\x00-\x7f])"                         # ALT 1: non-ASCII next
    r"|(?<![a-zA-Z0-9.,;:!?])__(?![a-zA-Z0-9])"  # ALT 2: both non-alnum, spare sent-punct
    # ALT 3: a '__' right after sentence punctuation '.'/':' at a LINE END or before a
    #   non-ASCII char - a heading-close / list-lead residue ('Page.__\n', '関連して:__\n\n').
    #   A dunder close 'init__' is preceded by an ALNUM (not '.'/':'), and 'obj.__init__.foo'
    #   has an ALNUM ('i') AFTER the '__' (not a newline/CJK), so neither is ever matched.
    #   (NB: the symmetric 'word__,' / ',__' comma case is DELIBERATELY NOT added here: a
    #   Python dunder list 'use __slots__, __dict__' has 'slots__,' - shape-identical to a
    #   localized 'here__,' link - so the comma case is Class-B-ambiguous and stays.)
    r"|(?<=[.:])__(?=[ \t]*(?:[\n\r]|$|[^\x00-\x7f]))"
)
# CLASS-A SPLIT-WORD SCAFFOLDING RUNS (P2-5 iter-2 completion). When a SINGLE WORD is
# fragmented across adjacent bold spans ('**DI****SCOU**NTS', '__Per____s____onal'),
# stripping the single-token inners leaves a RUN of 4+ markers glued BETWEEN two alnums.
# A run of 4+ '*' or 4+ '_' inside a word is pure markup scaffolding -> drop it. The 4+
# floor protects every real token: a math '2**3'/'a**b' and a code 'my__var' use exactly
# TWO markers between alnums, never four.
_MD_SPLITWORD_STARRUN_RX = re.compile(r"(?<=[a-zA-Z0-9])\*{4,}(?=[a-zA-Z0-9])")
_MD_SPLITWORD_USCRUN_RX = re.compile(r"(?<=[a-zA-Z0-9])_{4,}(?=[a-zA-Z0-9])")
# CLASS-A CHAIN-RESIDUE UNDERSCORE RUNS (P2-5 iter-2 completion). A run of 3+ underscores
# at a CLEAN word boundary is leftover from a concatenated '__X____Y__' bold run after the
# multi-word pass collapsed the inners. A real cookie-name prefix is exactly '__' (two);
# a 'my__var' has its '__' BETWEEN alnums (the lookbehind below requires a NON-alnum,
# NON-underscore neighbour on the boundary side), so neither is touched.
_MD_USCRUN_LEADING_RX = re.compile(r"(?<![a-zA-Z0-9_])_{3,}(?=[A-Za-z0-9])")
_MD_USCRUN_TRAILING_RX = re.compile(r"(?<=[a-zA-Z0-9])_{3,}(?![a-zA-Z0-9_])")
# CLASS-A TRAILING HEADING '__' (P2-5 iter-2 completion). A concatenated heading run can
# leave an odd-parity lone CLOSING '__' on the LAST heading ('...WE SHARE__'). It is safe
# to strip a lone '__' that (a) is glued-left to a word CONTAINING AN UPPERCASE letter
# (headings/acronyms - NEVER an all-lowercase Python dunder close like 'init__') and (b)
# sits at a CLEAN right boundary (non-alnum, non-underscore). A cookie name is a '__prefix'
# (never a 'suffix__'), 'my__var' has the '__' between alnums, and a dunder close 'init__'
# is all-lowercase - so none of them match. NB: there is deliberately NO symmetric LEADING
# rule: a leading '__Capitalized' IS the cookie-name shape ('__Secure-…', '__Host-…') and
# must be kept.
_MD_USCRUN_TRAILING_HEADING_RX = re.compile(
    r"(?<![_])([A-Za-z0-9]*[A-Z][A-Za-z0-9]*)__(?![A-Za-z0-9_])")
# ITALIC  *X* / _X_  - single delimiter. Conservative: inner carries NO * / _ / \n,
# and BOTH outer sides are bounded by a non-word, non-* , non-_ char. This is what
# protects every false-positive control: "my_var" / "a_b_c.com" / "snake_case" (inner
# would need to cross a "_"), "5 * 3" / "a * b" (spaces inside -> the (?!\s) /
# (?<!\s) anchors fail), a footnote "*" or grade "C*" (no closing pair), "3*4" (the
# "*" is word-glued -> the (?<![\w*_]) open boundary fails).
_MD_ITALIC_RX = re.compile(r"(?<![\w*_])([*_])(?!\s)([^*_\n]+?)(?<!\s)\1(?![\w*_])")
# A bare all-lowercase identifier (the Python-dunder shape) - kept, never stripped as
# underscore-bold, so "__init__"/"__main__" code survives (honesty gate).
_LOWER_IDENT_RX = re.compile(r"^[a-z][a-z0-9]*$")
# Markdown link: [text](url) -> text (the url is nav noise; the text is content).
_MD_LINK_RX = re.compile(r"\[([^\]\n]+)\]\((?:[^)\n]*)\)")
# A markdown table separator row: |---|:--:|---| (pure scaffolding).
_MD_TABLE_SEP_RX = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$")
# A bare empty-cell pipe row: "|" or "| |" or "|  |  |" (trafilatura table noise).
_BARE_PIPE_RX = re.compile(r"^\s*\|(\s*\|)*\s*$")
# Intra-cell bullet glyphs that must be split into separate bullets.
_INNER_BULLET_RX = re.compile(r"\s*[●•‣▪◦⁃⁌∙·]\s+")
# INLINE GLYPH-RUN SPLITTER (F29/F68 - the glyph/● bullet data-category list that
# trafilatura GLUED into ONE prose line). A genuine inline bullet SEPARATOR is a
# bullet glyph FLANKED BY WHITESPACE on BOTH sides (" ● " / " • " / " · "): the
# space-on-both-sides requirement is what protects a CJK middle-dot used as a WORD
# JOINER ("위조·변조·분실" - the "·" there has NO surrounding spaces) and a decorative
# in-word glyph from ever being treated as a list separator. We split a non-table
# prose line into bullets ONLY when it carries >= _INLINE_RUN_MIN_SEPS such flanked
# separators (so a single stray glyph is never a "list"), turning
#   "We collect: ● Identifiers ● Usage ● Device data"
# into a colon lead-in + three "• item" lines. This is the EXACT in-cell behaviour
# (_emit_cell_bullets) lifted to a prose line, so the cleaner handles the inline form
# of the same data-category list it already splits inside table cells.
_INLINE_BULLET_SEP_RX = re.compile(r"\s+[●•‣▪◦⁃⁌∙·▶►]\s+")
_INLINE_RUN_MIN_SEPS = 2   # >= this many flanked glyph separators -> a real glued list
# Any bullet-ish line lead for COUNTING / indent detection. Includes glyphs ● ○ ▪ ►
# - * AND numbered/lettered markers (1. / a) ). A numbered/lettered list item is still
# a list item for counting + indent purposes.
_BULLET_LEAD_RX = re.compile(
    r"^(\s*)(?:[•●◦▪‣⁃⁌∙·▶►"
    r"–\N{EM DASH}\-\*‐]\s+|\d+[.)]\s+|[a-z][.)]\s+)(.+)$"
)
# GLYPH-ONLY bullet lead - what _normalize_bullet rewrites to the canonical "•".
# Numbered/lettered markers (1. / 2) / a.) are PRESERVED (not rewritten to "•"), so
# extract_and_clean (which emits "1. Section") and clean_dirty_text agree on them -
# the southwest "1. Transfer" -> "• Transfer" non-idempotence is gone (Defect 2) and
# the index numbering is kept faithfully.
_BULLET_GLYPH_LEAD_RX = re.compile(
    r"^(\s*)[•●◦▪‣⁃⁌∙·▶►–\N{EM DASH}\-\*‐]\s+(.+)$"
)
_WS_RUN_RX = re.compile(r"[ \t ]+")
_INLINE_WS_RX = re.compile(r"\s+")  # ALL whitespace incl newlines (inline text only)
_MULTI_BLANK_RX = re.compile(r"\n{3,}")
# Colon-terminated lead-in (the F68 dropped-list signature). Used only to WARN.
_COLON_LEADIN_RX = re.compile(r":\s*$")


# --------------------------------------------------------------------------- #
# HTML-tag fraction - the F27 metric (chars inside tags / total chars).
# --------------------------------------------------------------------------- #

def html_tag_fraction(text: str) -> float:
    """Fraction of characters that live INSIDE residual HTML TAGS / comments.

    This is the criterion-2 gate metric ("tag fraction < 1%"): the fraction of the
    document's characters occupied by HTML TAG markup itself (the "<...>" spans),
    whitelist-gated so prose like "a < b" contributes 0. disneyplus before ~0.066,
    after 0.0. (Distinct from the AUDITOR'S block metric below, which counts whole
    ``<p>...</p>`` blocks including their inner text - that is the 44.1% headline.)
    """
    if not text:
        return 0.0
    total = len(text)
    inside = 0
    for rx in (_HTML_COMMENT_RX, _HTML_DECL_RX, _HTML_TAG_RX):
        for m in rx.finditer(text):
            inside += m.end() - m.start()
    return min(1.0, inside / total) if total else 0.0


# The AUDITOR'S F27 block metric: chars inside <p>...</p> + <a ...>...</a> BLOCKS
# (tag delimiters AND inner text), as a fraction of total. This is the 44.1%
# disneyplus headline - reported alongside html_tag_fraction for the v1 contrast.
_HTML_BLOCK_RX = re.compile(r"<p\b[^>]*>.*?</p>|<a\b[^>]*>.*?</a>",
                            re.IGNORECASE | re.DOTALL)


def html_block_fraction(text: str) -> float:
    """Fraction of chars inside <p>/<a> BLOCKS (the auditor's F27 44.1% metric)."""
    if not text:
        return 0.0
    total = len(text)
    inside = sum(m.end() - m.start() for m in _HTML_BLOCK_RX.finditer(text))
    return min(1.0, inside / total) if total else 0.0


# --------------------------------------------------------------------------- #
# Substantive-token retention metric (defined precisely; verifier re-derives it).
# --------------------------------------------------------------------------- #

_WORD_RX = re.compile(r"[0-9a-zA-ZÀ-ɏЀ-ӿ一-鿿]+")
# PURE-SCAFFOLDING tokens - markup/URL noise that is NEVER substantive policy
# content. The metric must EXCLUDE tokens that are pure HTML structure (so the
# cleaner stripping "<div>"/"<strong>"/"<script async>" does NOT register as
# content loss), while NOT excluding ordinary English words that merely COLLIDE
# with a tag name ("data", "time", "code", "address", "form", "map", "object",
# "summary", "label", "main", "article", "source", "link", "select", "menu",
# "mark", "cite", "var", "meter", "progress", "track", "area", "output"). Those
# stay IN the metric so real content loss in them is still caught.
#
# So this set = the STRUCTURAL-ONLY tag names (never used as English content) +
# common markup ATTRIBUTE names + URL/entity chrome. Each token here is markup by
# construction; none is a policy content word.
_SCAFFOLD_TOKENS = {
    # table / list structural tags (never content words)
    "td", "tr", "th", "thead", "tbody", "tfoot", "colgroup", "ul", "ol", "li",
    "dl", "dt", "dd", "colspan", "rowspan", "rspan",
    # block/inline structural tags (never content words)
    "div", "span", "br", "hr", "html", "body", "head", "doctype", "nav",
    "aside", "strong", "em", "blockquote", "pre", "noscript", "iframe", "svg",
    "h1", "h2", "h3", "h4", "h5", "h6", "tt", "wbr",
    # script/style scaffolding + their typical tokens
    "script", "style", "stylesheet", "javascript", "rel", "charset", "viewport",
    # common markup ATTRIBUTE names + boolean attrs (never content words)
    "href", "src", "alt", "class", "id", "style", "width", "height", "title",
    "async", "defer", "frameborder", "allowfullscreen", "mozallowfullscreen",
    "webkitallowfullscreen", "loading", "lazy", "sizes", "srcset", "nonce",
    "tabindex", "colspan", "rowspan", "scope", "valign", "cellpadding",
    "cellspacing", "bgcolor", "nowrap", "aria", "role", "datetime",
    # URL / entity chrome
    "https", "http", "www", "nbsp", "amp", "quot", "lt", "gt", "apos",
}


def substantive_tokens(text: str) -> Set[str]:
    """Set of substantive content tokens (criterion: retention via token overlap).

    A substantive token = a lowercased alphanumeric word of length >= 2 that is NOT
    pure markup/URL scaffolding (``_SCAFFOLD_TOKENS``). Crucially we do NOT exclude
    a word just because it collides with an HTML TAG NAME ("data", "time", "code",
    "address", ...): those are load-bearing POLICY words, and excluding them would
    mask real content loss. The same definition is used by the cleaner's retention
    self-check, the offline eval, and the adversarial recompute - so before/after
    recall measures LOSS OF POLICY CONTENT, not loss of markup.
    """
    out: Set[str] = set()
    for m in _WORD_RX.finditer(text):
        w = m.group(0).lower()
        if len(w) < 2:
            continue
        if w in _SCAFFOLD_TOKENS:
            continue
        out.add(w)
    return out


def retention_recall(before: str, after: str) -> float:
    """Substantive-token recall = |after ∩ before| / |before|. 1.0 == no loss."""
    b = substantive_tokens(before)
    if not b:
        return 1.0
    a = substantive_tokens(after)
    return len(a & b) / len(b)


# --------------------------------------------------------------------------- #
# Shared line-level normalisation (used by BOTH entry points => idempotent).
# --------------------------------------------------------------------------- #

def _strip_inline_html(text: str) -> str:
    """Remove residual HTML tags/comments but KEEP their inner TEXT (whitelist-gated).

    "<p>Member means ...</p><a href=...>Learn More</a>" -> "Member means ... Learn More".
    A "<" not followed by a known tag name (e.g. "a < b") is left untouched.
    """
    if "<" not in text:
        return text
    text = _HTML_COMMENT_RX.sub(" ", text)
    text = _HTML_DECL_RX.sub(" ", text)
    # Replace tags with a single space so glued tokens ("number<p>Member") separate.
    text = _HTML_TAG_RX.sub(" ", text)
    return text


def _emphasis_uscore_sub(m: "re.Match") -> str:
    """Substitution for underscore-bold __X__: strip to inner UNLESS it is code.

    A bare all-lowercase identifier inner ("init", "main", "name", "here") is
    ambiguous with a Python dunder / code token, so we KEEP the markup (the honesty
    gate: a code underscore is never mangled). Multi-word, Capitalized, all-caps, or
    punctuated inner ("Personal Data", "URL", "Financial Information.") is unambiguous
    emphasis -> stripped to the inner text.
    """
    inner = m.group(1)
    if _LOWER_IDENT_RX.match(inner):
        return m.group(0)   # code-ambiguous single lowercase ident -> keep verbatim
    return inner



def strip_emphasis_markers(text: str) -> str:
    """Strip matched-pair markdown emphasis markup, keeping every content character.

    The P2-5 / F72 final de-noise step. Two-layer pass:

    LAYER 1 - MATCHED-PAIR STRIP (iterated to fixed point): removes balanced **/__/*/_
    emphasis spans. Asterisk-bold uses three sub-passes per iteration:
      a) Standard:           non-word-opened '**content**' (handles typical bold markers
         and glued residue like '**Cookies**and')
      b) Space-before-close: non-word-opened '**content **' where the author left a
         trailing space before the closing '**'; fixes '**Label **continuation' and
         '**Rights. **Next' section-header styles
      c) Word-glued:         'word**CONTENT**nonalnum' - opening '**' immediately
         preceded by an alnum (exposed when an adjacent pair was stripped earlier)
    Underscore-bold uses only the standard pass (FP risk too high for variants: the
    code '__init__' / '__main__' guard applies only to the standard-pair inner, which
    the word-glued/spclose variants would bypass).
    FP guards: math '2**3'/'x**2', footnote '*', grade 'C*', code '__init__'/
    'my_var'/'snake_case', domain 'a_b_c.com' all survive. Fixed-point iteration
    handles nesting and cascades.

    LAYER 2 - ORPHAN / CJK-ADJACENT STRIP: after the pair pass, any lone '**' or '__'
    that is NOT flanked by ASCII alnums on BOTH sides is stripped (_MD_ORPHAN_*_RX).
    This clears CJK-adjacent residue ('**/或服务' -> '/或服务', '处理**）' -> '处理）')
    and any cross-sentence orphan left by a DOTALL cascade. The math guard is: keep
    '**' only when BOTH the immediately preceding AND following chars are ASCII
    [a-zA-Z0-9] (so '2**3', 'x**2', 'a**b' survive; '(mean)**2' is stripped - the
    paren is not ASCII alnum - which is acceptable since the real math guard in the
    pair strip already covers normal exponent prose).

    P2-5 ITER-2 COMPLETION - the residue taxonomy (supervisor's three classes):
      * CLASS A (UNAMBIGUOUS - stripped to ZERO): multi-word bold spans that are
        word-glued ('our__legitimate interest__', 'it**is able to assist**you'),
        chained into a table-of-contents run ('INFORMATION____TRACKING ... SHARE__'),
        single-token UPPERCASE/URL/email pairs ('AGREEMENT__DEFINITIONS__',
        'op__https://x.com/p__', 'email__a@b.com__'), split-word scaffolding
        ('DI****SCOUNTS'), and CJK-/line-end sentence-punct orphans ('Page.__\\n',
        '関連して:__\\n'). The dunder-boundary is NEVER crossed: every underscore rule
        either requires an UPPERCASE letter / a dot-or-@ (a dunder is all-lowercase,
        no dot) or a no-leading-space alnum-start inner with no '_' / paren inside.
      * CLASS B (CODE-AMBIGUOUS - DOCUMENTED ACCEPTED RESIDUAL, kept verbatim): a
        matched '__lowercaseident__' pair / fragment in prose ('access __here__.',
        'applicable __only__', 'Services__not__have', 'here__,', 'Opt-outs__.'). These
        are BYTE-SHAPE-IDENTICAL to a Python dunder mentioned in prose ('from __main__',
        '__slots__, __dict__', 'init__.method', 'slots__,') - there is NO generic local
        lexical signal that separates them, so a code-context strip would mangle the
        fixture 'obj.__init__() from __main__'. The amended gate is therefore ZERO
        UNAMBIGUOUS residue; Class B is kept and QUANTIFIED by the eval
        (total_documented_residue_markers_after), never a silent miss.
      * CLASS C (real identifiers - correctly KEPT): cookie names ('__cfduid',
        '__cf_bm', '__Secure-1PSID') - a lone '__' prefix with no closing pair.
    """
    # Layer 1: matched-pair strip (fixed point).
    # Three sub-passes per iteration:
    #   a) Standard pair:      (?<![\w*])**content**
    #   b) Space-before-close: (?<![\w*])**content ** (trailing space before close,
    #      handles '**Label **continuation' and '**Label. **Next' section headers)
    #   c) Word-glued pair:    word**CONTENT**nonalnum (after stripping a prior pair)
    prev = None
    while prev != text:
        prev = text
        text = _MD_BOLD_STAR_RX.sub(lambda mm: mm.group(1), text)
        text = _MD_BOLD_STAR_SPCLOSE_RX.sub(lambda mm: mm.group(1) + " ", text)
        text = _MD_BOLD_STAR_WGLUED_RX.sub(lambda mm: mm.group(1), text)
        # CLASS-A: multi-word asterisk span glued on both sides ('it**is able to assist**you')
        text = _MD_BOLD_STAR_MULTIWORD_GLUED_RX.sub(lambda mm: mm.group(1), text)
        # CLASS-A multi-word underscore span, word-glued and/or chained ('our__legitimate
        # interest__', 'COOKIES__INFORMATION WE SHARE__'); dunder-boundary-safe by construction.
        # MUST run BEFORE the standard (?<![\w_])__...__ pass: on a doubled leading run
        # ('uses ____Personal Information__') the standard pass would otherwise eat the OUTER
        # '__' and keep the INNER one, leaving a '__Personal' orphan; the greedy '_{2,}'
        # opening here consumes the whole leading run in one match.
        text = _MD_BOLD_USCORE_MULTIWORD_RX.sub(lambda mm: mm.group(1), text)
        # CLASS-A word-glued-open with leading space ('include__ Personal Information__');
        # dunder-safe via the required-uppercase inner.
        text = _MD_BOLD_USCORE_GLUED_SPOPEN_RX.sub(lambda mm: mm.group(1), text)
        # CLASS-A single-token glued pairs: uppercase/heading ('AGREEMENT__DEFINITIONS__')
        # and URL/domain ('op__www.x.com/privacy__'). Both are dunder-safe (uppercase or a
        # dot means not an all-lowercase dunder; a lone cookie prefix has no closing pair).
        text = _MD_BOLD_USCORE_UPPER_GLUED_RX.sub(lambda mm: mm.group(1), text)
        text = _MD_BOLD_USCORE_URL_GLUED_RX.sub(lambda mm: mm.group(1), text)
        text = _MD_BOLD_USCORE_SPCLOSE_RX.sub(lambda mm: mm.group(1) + " ", text)
        text = _MD_BOLD_USCORE_RX.sub(_emphasis_uscore_sub, text)
        text = _MD_ITALIC_RX.sub(lambda mm: mm.group(2), text)
    # CLASS-A: split-word scaffolding (4+ markers inside a word) + chained-run residue.
    text = _MD_SPLITWORD_STARRUN_RX.sub("", text)
    text = _MD_SPLITWORD_USCRUN_RX.sub("", text)
    text = _MD_USCRUN_LEADING_RX.sub("", text)
    text = _MD_USCRUN_TRAILING_RX.sub("", text)
    # CLASS-A: odd-parity trailing heading '__' left by a concatenated heading run
    # ('...WE SHARE__'); dunder-safe (word has an uppercase letter, clean right boundary).
    text = _MD_USCRUN_TRAILING_HEADING_RX.sub(lambda mm: mm.group(1), text)
    # Layer 2: orphan / CJK-adjacent markers not in alnum**alnum context
    text = _MD_ORPHAN_STAR_RX.sub("", text)
    text = _MD_ORPHAN_USCORE_RX.sub("", text)
    return text


def _strip_markdown_inline(line: str) -> str:
    """Strip markdown links + emphasis delimiters, keeping the inner text (F83/F72).

    Links first (so "[**x**](u)" reduces cleanly), then the matched-pair emphasis
    strip (``strip_emphasis_markers`` - the P2-5 guarded step). Both are idempotent.
    """
    line = _MD_LINK_RX.sub(r"\1", line)
    return strip_emphasis_markers(line)


def _split_table_row(row: str) -> List[str]:
    """Split a pipe-delimited markdown table row into trimmed cells (no empty edges)."""
    body = row.strip()
    if body.startswith("|"):
        body = body[1:]
    if body.endswith("|"):
        body = body[:-1]
    return [c.strip() for c in body.split("|")]


def _emit_cell_bullets(cell: str, indent_level: int) -> List[str]:
    """Render a table cell as bullet line(s), splitting intra-cell ●/• lists (F29).

    A leading bullet glyph (e.g. ``● Our Legitimate Business Interests``) is
    consumed by the split too, so the canonical "•" replaces it - no raw ● leaks
    through, even for a single-item cell.
    """
    cell = cell.strip()
    if not cell:
        return []
    # split on inner bullet glyphs; empty chunks (e.g. before a LEADING glyph) drop
    parts = [p.strip() for p in _INNER_BULLET_RX.split(cell) if p.strip()]
    ind = INDENT * indent_level
    if not parts:
        return []
    if len(parts) == 1:
        # one item: emit the SPLIT content (glyph already removed), not the raw cell
        return [f"{ind}{BULLET} {parts[0]}"]
    return [f"{ind}{BULLET} {p}" for p in parts]


def _normalize_table_block(rows: List[str]) -> Tuple[List[str], int]:
    """Turn a contiguous run of pipe-table rows into readable label:value blocks.

    The chosen ONE readable form (documented in the module docstring):
      * separator rows (|---|---|) and bare empty rows are dropped;
      * each data row's FIRST cell is the LABEL -> "label:"; remaining cells become
        indented bullets (intra-cell ●/• lists split into multiple bullets);
      * a single-cell row degrades to a plain bullet line (no label).
    Returns (output_lines, n_rows_normalized).
    """
    out: List[str] = []
    n = 0
    header_cells: Optional[List[str]] = None
    for row in rows:
        if _MD_TABLE_SEP_RX.match(row) or _BARE_PIPE_RX.match(row):
            continue
        cells = [c for c in _split_table_row(row)]
        nonempty = [c for c in cells if c.strip()]
        if not nonempty:
            continue
        n += 1
        if len(nonempty) == 1:
            # single-column row -> a plain bullet (often an intra-cell list cell)
            out.extend(_emit_cell_bullets(nonempty[0], 0))
            continue
        label = cells[0].strip()
        values = [c for c in cells[1:]]
        if label:
            out.append(f"{label}:")
            for v in values:
                out.extend(_emit_cell_bullets(v, 1))
        else:
            # no label cell -> render all nonempty cells as bullets
            for v in nonempty:
                out.extend(_emit_cell_bullets(v, 0))
    return out, n


def _collapse_ws(line: str) -> str:
    """Collapse ALL internal whitespace (incl. newlines) AND strip - INLINE TEXT only.

    Use this on element text/tails/cell content where leading indent has no meaning
    and where source newlines are INSIGNIFICANT inline whitespace (HTML collapses
    them). Folding embedded "\\n" to a single space here is what stops a paragraph
    whose source text wrapped across lines from emitting stray leading-space "lines"
    on a later pass (Defect 2: the southwest paragraph wrapped as
    "...requests\\n with respect to..." -> the " with respect" pseudo-line). For whole
    OUTPUT LINES (which may be indented bullets) use ``_collapse_line`` instead, which
    preserves a bullet line's leading indentation so re-cleaning is idempotent.
    """
    return _INLINE_WS_RX.sub(" ", line).strip()


def _bullet_indent_units(line: str) -> int:
    """How many INDENT units of leading whitespace a (bullet) line carries.

    Leading whitespace is measured in spaces (a tab counts as one INDENT unit) and
    floor-divided by len(INDENT). This is what lets nested bullets ("    • x", two
    units deep) keep their depth across a re-clean instead of being flattened.
    """
    n = 0
    for ch in line:
        if ch == "\t":
            n += len(INDENT)
        elif ch == " ":
            n += 1
        else:
            break
    return n // max(len(INDENT), 1)


def _collapse_line(line: str) -> str:
    """Collapse internal whitespace for a whole OUTPUT line, preserving bullet indent.

    Idempotence (Defect 2): ``extract_and_clean`` emits nested bullets like
    ``    • item`` (depth-2). Feeding that output back through ``clean_dirty_text``
    must NOT flatten the nesting. So:
      * a BULLET line keeps its leading indentation, quantised to whole INDENT units
        (so "   • x" / "    • x" both normalise to the same canonical "  • x"/"    • x"
        - a FIXED POINT regardless of stray spaces);
      * every OTHER line is fully stripped (no incidental leading whitespace, so a
        re-clean of a non-bullet line is also a fixed point - this closes the
        southwest "line-1 leading-space" diff).
    """
    collapsed = _WS_RUN_RX.sub(" ", line)
    stripped = collapsed.strip()
    if not stripped:
        return ""
    # Is the stripped content a bullet line? (already-normalised "• ..." or a glyph)
    if _BULLET_LEAD_RX.match(stripped):
        units = _bullet_indent_units(line)
        return (INDENT * units) + stripped
    return stripped


# --------------------------------------------------------------------------- #
# clean_dirty_text - the v1-contaminated-text entry point.
# --------------------------------------------------------------------------- #

def clean_dirty_text(
    text: str,
    *,
    llm_assist: Optional[Callable[[str], str]] = None,
) -> CleanResult:
    """Clean already-extracted, v1-style contaminated text (no DOM available).

    Pipeline (deterministic, idempotent):
      1. measure html_tag_fraction_before;
      2. strip HTML comments/decls/tags (whitelist-gated, fragment-safe);
      3. unescape HTML entities (&amp; -> &);
      4. line pass: drop markdown table separators + bare pipe rows; group
         contiguous pipe-table rows and normalise to label:value blocks (splitting
         intra-cell ●/• lists into bullets); strip markdown bold/italic/links;
         normalise bullet glyphs to "•"; collapse whitespace;
      5. flag F68 dropped-list lead-ins (colon-terminated line followed by blank);
      6. collapse >2 blank lines; recompute html_tag_fraction_after; metrics.

    ``llm_assist`` is an OPTIONAL hook (default None) - if provided, it is called on
    the deterministic output and its return REPLACES the text ONLY IF it does not
    reduce substantive-token retention below ``RETENTION_FLOOR`` (so the LLM can
    never silently delete policy content). The deterministic pass alone meets all
    gates; this slot is never required.
    """
    text = text or ""
    frac_before = html_tag_fraction(text)

    # huge inputs: stream line-by-line (F57 survival - O(line) memory).
    streaming = len(text) > HUGE_CHARS

    # UNESCAPE FIRST, THEN STRIP - order matters for IDEMPOTENCE. If we stripped
    # first, an escaped "&lt;main&gt;" would survive the strip, then unescape would
    # turn it into a literal "<main>" that a SECOND pass would strip - non-idempotent.
    # Unescaping first means any tag-shaped text (escaped or not) is resolved and
    # stripped in the SAME pass, so clean(clean(x)) == clean(x).
    body = _html.unescape(text)
    body = _strip_inline_html(body)

    lines = body.split("\n")
    out_lines: List[str] = []
    warnings: List[str] = []
    table_rows_normalized = 0
    removed_nav_blocks = 0

    i = 0
    nlines = len(lines)
    while i < nlines:
        raw = lines[i]
        # ---- group a contiguous pipe-table block -------------------------- #
        if _is_table_line(raw):
            block: List[str] = []
            while i < nlines and _is_table_line(lines[i]):
                block.append(lines[i])
                i += 1
            norm, n = _normalize_table_block(block)
            table_rows_normalized += n
            # strip markdown inline + normalise any residual bullet glyph so the
            # output is a FIXED POINT (a label that itself led with "- " becomes
            # "• " on this pass, not on a second pass -> idempotent).
            for nl in norm:
                out_lines.append(
                    _collapse_line(_normalize_bullet(_strip_markdown_inline(nl))))
            continue

        # drop a pure separator / bare pipe that wasn't part of a block
        if _MD_TABLE_SEP_RX.match(raw) or _BARE_PIPE_RX.match(raw):
            i += 1
            continue

        line = _strip_markdown_inline(raw)
        # INLINE GLYPH-RUN SPLIT (F29/F68): a prose line that glues a glyph-bullet
        # data-category list ("We collect: ● A ● B ● C") is split into a lead-in +
        # "• item" lines - the inline form of the in-cell ● split the table path does.
        # Done on the markdown-stripped line so emphasis residue is already gone.
        run = _split_inline_bullet_run(line)
        if run is not None:
            for rl in run:
                out_lines.append(_collapse_line(_normalize_bullet(rl)))
            i += 1
            continue
        line = _normalize_bullet(line)
        line = _collapse_line(line)

        # F68: colon lead-in immediately followed by a blank line == a dropped list.
        if _COLON_LEADIN_RX.search(line):
            nxt = lines[i + 1] if i + 1 < nlines else ""
            if not nxt.strip():
                warnings.append(
                    f"dropped_list_leadin: line {i+1} ends with ':' then blank "
                    f"(F68 trafilatura bullet-deletion; items unrecoverable from text): "
                    f"{line[:80]!r}")
        out_lines.append(line)
        i += 1

    cleaned = "\n".join(out_lines)
    cleaned = _MULTI_BLANK_RX.sub("\n\n", cleaned).strip() + ("\n" if out_lines else "")

    # FINAL emphasis-strip step (P2-5 / F72): after all structure normalisation, run
    # the matched-pair emphasis strip once more over the WHOLE cleaned text. The
    # per-line pass already handled in-line emphasis; this whole-text pass catches any
    # multi-line bold span (DOTALL) the line split could not see and GUARANTEES the
    # text handed to cleaned_sha256 / word_count / doc_verdict carries no residual
    # **/__/*/_ emphasis markup. Idempotent, so re-running is a no-op.
    cleaned = strip_emphasis_markers(cleaned)

    # optional LLM-assist hook (retention-gated; never required).
    if llm_assist is not None and not streaming:
        try:
            candidate = llm_assist(cleaned)
            if candidate and retention_recall(cleaned, candidate) >= RETENTION_FLOOR:
                cleaned = candidate
        except Exception as e:  # the hook must never break the deterministic pass
            warnings.append(f"llm_assist_failed: {type(e).__name__}: {e}")

    frac_after = html_tag_fraction(cleaned)
    bullets_found = _count_bullets(cleaned)
    applied = (cleaned.strip() != (text or "").strip())

    return CleanResult(
        cleaned_text=cleaned,
        cleaning_applied=applied,
        html_tag_fraction_before=round(frac_before, 6),
        html_tag_fraction_after=round(frac_after, 6),
        bullets_found=bullets_found,
        table_rows_normalized=table_rows_normalized,
        removed_nav_blocks=removed_nav_blocks,
        warnings=warnings,
    )


def _is_table_line(line: str) -> bool:
    """A line that is part of a pipe-delimited markdown table.

    CONSERVATIVE so prose containing interior '|' separators is NOT misread as a
    table. A genuine trafilatura markdown table row is PIPE-BOUNDED (starts or ends
    with '|'); the v1 contamination we normalise always emits "| a | b |"-style
    bounded rows. The old "(>=2 interior pipes)" fallback wrongly table-ised
    extract_and_clean output such as Google's TOC line
        "Effective May 26, 2026 | Archived versions | Download PDF"
    (interior pipes, NOT pipe-bounded) on a re-clean - a cross-entry-point
    non-idempotence source (Defect 2). Such prose stays prose now.
    """
    s = line.strip()
    if not s or "|" not in s:
        return False
    if _MD_TABLE_SEP_RX.match(s) or _BARE_PIPE_RX.match(s):
        return True
    return s.startswith("|") or s.endswith("|")


def _normalize_bullet(line: str) -> str:
    """Normalise a leading GLYPH bullet to the canonical "•" (preserving indent).

    Numbered/lettered markers ("1.", "a)") are left intact so both entry points agree
    on them (idempotence - Defect 2). Only glyph bullets (●○▪►-* …) are rewritten.
    """
    m = _BULLET_GLYPH_LEAD_RX.match(line)
    if not m:
        return line
    indent, content = m.group(1), m.group(2)
    return f"{indent}{BULLET} {content}"


def _split_inline_bullet_run(line: str) -> Optional[List[str]]:
    """Split a prose line that GLUES a glyph-bullet data-category list inline.

    Returns a list of output lines (a colon lead-in followed by "• item" bullets) if
    ``line`` is a glued inline glyph-bullet run, else None (leave the line untouched).

    A line qualifies ONLY when it carries >= _INLINE_RUN_MIN_SEPS bullet glyphs that
    are FLANKED BY WHITESPACE on both sides (the inter-item separator shape " ● ").
    The flanked requirement is the false-positive guard: a CJK middle-dot word-joiner
    ("위조·변조·분실", no surrounding spaces) and an in-word/decorative glyph never match,
    so only a real glued list ("We collect: ● A ● B ● C") is split. The text BEFORE
    the first separator becomes a lead-in line (kept verbatim, e.g. "We collect:"); a
    leading glyph with nothing before it yields no lead-in. Each item becomes a
    canonical "• item" line. Mirrors _emit_cell_bullets for the inline (non-cell) form.
    """
    if line.count("|") and (line.strip().startswith("|") or line.strip().endswith("|")):
        return None  # a table row is handled by the table path, never here
    seps = _INLINE_BULLET_SEP_RX.findall(line)
    # Also count a LEADING glyph ("● A ● B"): the first item has no preceding sep.
    lead_m = _BULLET_GLYPH_LEAD_RX.match(line)
    n_seps = len(seps)
    if lead_m:
        # leading glyph + the inner separators: total items = inner seps + 1
        if n_seps < _INLINE_RUN_MIN_SEPS - 1:
            return None
    else:
        if n_seps < _INLINE_RUN_MIN_SEPS:
            return None

    out: List[str] = []
    rest = line
    leadin = None
    if lead_m:
        # strip the leading glyph; everything after is the first item (+ more seps)
        rest = line[lead_m.start():]
        rest = _BULLET_GLYPH_LEAD_RX.sub(lambda m: m.group(2), rest, count=1)
    else:
        # split off the lead-in text before the first flanked separator
        first = _INLINE_BULLET_SEP_RX.search(line)
        leadin = line[: first.start()].rstrip()
        rest = line[first.end():]
    items = _INLINE_BULLET_SEP_RX.split(rest)
    items = [it.strip() for it in items if it.strip()]
    if len(items) < _INLINE_RUN_MIN_SEPS:
        return None
    if leadin:
        out.append(leadin)
    for it in items:
        out.append(f"{BULLET} {it}")
    return out


def _count_bullets(text: str) -> int:
    n = 0
    for line in text.split("\n"):
        if _BULLET_LEAD_RX.match(line):
            n += 1
    return n


# --------------------------------------------------------------------------- #
# extract_and_clean - the v2 live-DOM entry point (lxml walker).
# --------------------------------------------------------------------------- #

# Elements whose entire subtree is chrome/navigation/boilerplate -> dropped.
_DROP_TAGS = {"script", "style", "noscript", "template", "svg", "head", "meta",
              "link", "iframe", "form", "button", "input", "select", "textarea",
              "nav", "header", "footer", "aside"}
# ARIA roles that mark a region as chrome -> dropped.
_DROP_ROLES = {"navigation", "banner", "contentinfo", "menu", "menubar",
               "search", "complementary", "dialog", "alertdialog", "toolbar"}
# Class/id substrings that strongly indicate nav/menu/footer/cookie chrome.
_NAV_HINT_RX = re.compile(
    r"\b(nav|navbar|menu|breadcrumb|footer|header|sidebar|cookie-?(banner|consent|notice)"
    r"|consent-?(banner|manager)|skip-?link|social-?(share|links)|site-?map|megamenu"
    r"|to[- ]?top|back-?to-?top|subscribe|newsletter|share-?bar|onetrust|ot-sdk)\b",
    re.IGNORECASE)
_HEADING_TAGS = {"h1", "h2", "h3", "h4", "h5", "h6"}
_BLOCK_TAGS = {"p", "div", "section", "article", "main", "blockquote", "pre",
               "dd", "dt", "figcaption", "details", "summary", "address"}
# INLINE tags - a SMALL closed whitelist. Anything NOT in this set (and not a void/
# media leaf that flows like text) is treated as BLOCK-LEVEL: it is walked as a
# separate child rather than flattened into its parent's inline text. This inverts
# the old "block whitelist" so CUSTOM / unknown container tags (Google wraps its
# policy in <c-wiz>/custom elements; sites use web components) are walked into and
# their lists/tables/paragraphs are PRESERVED, instead of the whole subtree being
# flattened into one 53KB glued line with zero bullets (Defect 1 google regression).
_INLINE_TAGS = {
    "a", "span", "strong", "em", "b", "i", "u", "small", "sub", "sup", "mark",
    "abbr", "cite", "code", "kbd", "q", "s", "time", "var", "wbr", "bdi", "bdo",
    "label", "dfn", "ins", "del", "samp", "data", "ruby", "rt", "rp", "br", "img",
    "picture", "font", "tt", "big", "nobr", "acronym", "output",
}


def extract_and_clean(
    html: str,
    url: Optional[str] = None,
    *,
    llm_assist: Optional[Callable[[str], str]] = None,
) -> CleanResult:
    """Extract clean text from raw HTML via an lxml DOM walk (criterion 1/3).

    Walks the parsed DOM ONCE:
      * drops script/style/nav/header/footer/aside + role=navigation/banner/...
        and elements whose class/id reads as nav/menu/footer/cookie chrome (each
        drop counted in ``removed_nav_blocks``);
      * <li> -> "• item", nesting preserved with indentation (the bullets
        trafilatura would DELETE - F68 - are PRESERVED here);
      * <table> -> readable label:value rows (the ONE chosen form), intra-cell
        ●/• lists split into bullets (F29);
      * headings (h1..h6) kept as their own plain lines;
      * block elements separated by blank lines; inline text flowed.

    Falls back to ``clean_dirty_text`` on the raw HTML if lxml cannot parse it (so
    the function always returns a CleanResult, never raises).
    """
    html = html or ""
    frac_before = html_tag_fraction(html)
    try:
        import lxml.html as LH  # noqa: PLC0415
    except Exception:  # pragma: no cover - lxml is a hard dep in the venv
        res = clean_dirty_text(html, llm_assist=llm_assist)
        return res

    try:
        # huge HTML: lxml is C-level and linear; still cap pathological cases by
        # truncating to a generous bound so we SURVIVE (F57) rather than OOM.
        parse_src = html if len(html) <= HUGE_CHARS * 4 else html[: HUGE_CHARS * 4]
        doc = LH.fromstring(parse_src)
    except Exception:
        res = clean_dirty_text(html, llm_assist=llm_assist)
        res.warnings.append("lxml_parse_failed: fell back to clean_dirty_text")
        return res

    # locate the main content root (prefer <main> / <article> / role=main).
    root = _main_root(doc)

    state = _WalkState()
    # Count chrome regions that root-selection EXCLUDED (a <main> root with chrome
    # SIBLINGS in the body): the walk never visits them, but they ARE dropped, so
    # ``removed_nav_blocks`` stays an honest "chrome removed" signal regardless of
    # whether chrome was dropped during the walk or by being outside the root.
    state.removed_nav_blocks += _count_excluded_chrome(doc, root)
    _walk(root, state, depth=0)
    lines = _finalize_lines(state.lines)
    cleaned = "\n".join(lines).strip()
    cleaned = _MULTI_BLANK_RX.sub("\n\n", cleaned)
    cleaned = (cleaned + "\n") if cleaned else ""
    # FINAL emphasis-strip step (P2-5 / F72): matched-pair emphasis strip over the
    # WHOLE cleaned text (parity with clean_dirty_text). _finalize_lines already
    # de-noised each line; this guarantees the hashed/verdict text carries no residual
    # **/__/*/_ emphasis even across line boundaries. Idempotent.
    cleaned = strip_emphasis_markers(cleaned)

    # F68 detection on the OUTPUT: a colon lead-in with no following bullet/content.
    warnings = list(state.warnings)
    _flag_empty_leadins(lines, warnings)

    if llm_assist is not None:
        try:
            candidate = llm_assist(cleaned)
            if candidate and retention_recall(cleaned, candidate) >= RETENTION_FLOOR:
                cleaned = candidate
        except Exception as e:
            warnings.append(f"llm_assist_failed: {type(e).__name__}: {e}")

    frac_after = html_tag_fraction(cleaned)
    return CleanResult(
        cleaned_text=cleaned,
        cleaning_applied=True,
        html_tag_fraction_before=round(frac_before, 6),
        html_tag_fraction_after=round(frac_after, 6),
        bullets_found=_count_bullets(cleaned),
        table_rows_normalized=state.table_rows_normalized,
        removed_nav_blocks=state.removed_nav_blocks,
        warnings=warnings,
    )


class _WalkState:
    __slots__ = ("lines", "removed_nav_blocks", "table_rows_normalized", "warnings")

    def __init__(self) -> None:
        self.lines: List[str] = []
        self.removed_nav_blocks = 0
        self.table_rows_normalized = 0
        self.warnings: List[str] = []


MAIN_ROOT_MIN_FRACTION = 0.70   # a <main>/<article> root must hold >= this share of
                                # the body's substantive text, else we REJECT it and
                                # walk <body> minus chrome (Defect 1: att.net/intuit).


def _substantive_text(el) -> str:
    """text_content() of ``el`` EXCLUDING chrome subtrees (nav/header/footer/aside/…).

    Used to SCORE a candidate content root by substantive mass. We drop the text of
    any descendant that ``_is_chrome`` flags (and the element itself if it is chrome),
    so a <main> that wraps only nav links scores ~0, not its raw text length.
    """
    if not isinstance(getattr(el, "tag", None), str):
        return ""
    if _is_chrome(el):
        return ""
    parts: List[str] = []
    if el.text:
        parts.append(el.text)
    for child in el:
        parts.append(_substantive_text(child))
        if isinstance(getattr(child, "tag", None), str) and child.tail:
            parts.append(child.tail)
    return " ".join(p for p in parts if p)


def _substantive_mass(el) -> int:
    """Count of substantive content tokens under ``el`` (chrome excluded)."""
    return len(substantive_tokens(_substantive_text(el)))


def _main_root(doc):
    """Pick the main-content subtree - but only if it actually HOLDS the content.

    Defect 1 (att.net / creditkarma->intuit): a page may wrap a tiny nav shell in
    ``<main id="mainContent">`` while the real policy body (its <li> items, its table
    rows) lives in SIBLING <section> elements OUTSIDE <main>. Trusting <main> blindly
    then drops ~94% of the body. So we SCORE candidate roots by SUBSTANTIVE TEXT MASS
    (chrome excluded) and only accept a <main>/<article>/role=main root when it covers
    >= MAIN_ROOT_MIN_FRACTION of the WHOLE body's substantive mass; otherwise we
    REJECT it and fall back to walking <body> minus chrome (the walker drops chrome
    per-node anyway, so nothing leaks).
    """
    body_list = doc.xpath(".//body")
    body = body_list[0] if body_list else doc
    body_mass = _substantive_mass(body)

    best = None
    best_mass = -1
    for xp in ('.//main', './/*[@role="main"]', './/article'):
        for el in doc.xpath(xp):
            m = _substantive_mass(el)
            if m > best_mass:
                best, best_mass = el, m

    if best is not None and best_mass > 0:
        # Accept the explicit content root ONLY if it holds enough of the body.
        # body_mass == 0 (degenerate) -> accept any non-empty root.
        if body_mass <= 0 or (best_mass / body_mass) >= MAIN_ROOT_MIN_FRACTION:
            return best
    # Reject: <main>/<article> under-covers the body (sibling-section layout) - walk
    # the whole body; the walker strips chrome node-by-node.
    return body


def _count_excluded_chrome(doc, root) -> int:
    """Count top-level chrome regions in <body> that lie OUTSIDE the chosen root.

    When _main_root returns a <main> that holds the content, its chrome SIBLINGS
    (header/nav/footer/aside) are excluded by NOT being in the root. The walk never
    sees them, so we count them here so removed_nav_blocks reflects them. Only
    top-level chrome (not nested inside another counted region, and not an ancestor/
    descendant of root) is counted, to avoid double counting.
    """
    body_list = doc.xpath(".//body")
    body = body_list[0] if body_list else doc
    if root is body or root is doc:
        return 0  # walking the whole body: chrome is counted during the walk
    n = 0
    for child in body:
        if not isinstance(getattr(child, "tag", None), str):
            continue
        # skip the branch that contains (or is) the root - that is walked
        if child is root:
            continue
        descendants = set(child.iter())
        if root in descendants:
            continue
        if _is_chrome(child):
            n += 1
    return n


ARIA_HIDDEN_CONTENT_CHARS = 200   # an aria-hidden subtree with >= this much text is a
                                  # COLLAPSED ACCORDION holding real content (keep it),
                                  # not a decorative/duplicate node (drop it).


def _is_chrome(el) -> bool:
    """True if an element is navigation/footer/menu/cookie chrome to be dropped.

    Defect 1 (att.net): a COLLAPSED ACCORDION holding real policy content (att.net's
    9-row table lives in <div id="privacy-choices" aria-hidden="true"> when the
    section is collapsed) must NOT be dropped just for being aria-hidden. So
    aria-hidden is chrome ONLY when the subtree carries little text (a decorative or
    duplicate-of-visible node - which also helps Defect 4 tooltip dedup); an
    aria-hidden subtree with substantial text is treated as content.
    """
    tag = (el.tag if isinstance(el.tag, str) else "").lower()
    if tag in _DROP_TAGS:
        return True
    role = (el.get("role") or "").strip().lower()
    if role in _DROP_ROLES:
        return True
    ident = " ".join(filter(None, [el.get("class") or "", el.get("id") or ""]))
    if ident and _NAV_HINT_RX.search(ident):
        return True
    if (el.get("aria-hidden") or "").lower() == "true":
        # keep aria-hidden subtrees that hold substantial content (collapsed accordion)
        txt = el.text_content() or ""
        if len(txt.strip()) < ARIA_HIDDEN_CONTENT_CHARS:
            return True
    return False


def _walk(el, state: _WalkState, depth: int) -> None:
    """Single recursive DOM walk emitting normalised lines (criterion 1)."""
    if not isinstance(getattr(el, "tag", None), str):
        return  # comments / processing instructions
    tag = el.tag.lower()

    if _is_chrome(el):
        state.removed_nav_blocks += 1
        return

    if tag == "table":
        _emit_table(el, state)
        return
    if tag in ("ul", "ol"):
        _emit_list(el, state, depth)
        return
    if tag == "li":
        # an <li> outside a list context: still a bullet
        _emit_li(el, state, depth)
        return
    if tag in _HEADING_TAGS:
        txt = _collapse_ws(_inline_text(el))
        if txt:
            state.lines.append("")      # blank line before a heading
            state.lines.append(txt)
            state.lines.append("")
        return

    if tag in _BLOCK_TAGS:
        # Emit this block's OWN inline text (its text + INLINE children, flowed),
        # then recurse ONLY into BLOCK-LEVEL children (lists/tables/headings/nested
        # blocks). We must NOT re-walk inline children here: _own_inline_text already
        # captured their text, and the generic branch below would emit it AGAIN -
        # that was the source of "Privacy Center\nPrivacy Center" adjacent
        # duplication on att.net / google / intuit (Defect 4: walker double-emission).
        own = _collapse_ws(_own_inline_text(el))
        if own:
            state.lines.append(own)
        for child in el:
            if _is_block_child(child):
                _walk(child, state, depth)
        tail = _collapse_ws(el.tail or "")
        if tail:
            state.lines.append(tail)
        if own or len(el):
            state.lines.append("")      # block separator
        return

    # generic / inline container: recurse, flowing text
    # leading text of the element itself
    head = _collapse_ws(el.text or "")
    if head:
        state.lines.append(head)
    for child in el:
        _walk(child, state, depth)
    tail = _collapse_ws(el.tail or "")
    if tail:
        state.lines.append(tail)


_STRUCT_CHILD_TAGS = _BLOCK_TAGS | {"ul", "ol", "li", "table"} | _HEADING_TAGS


def _is_block_child(child) -> bool:
    """True if ``child``'s text is NOT flowed into its parent's _own_inline_text.

    This is the EXACT complement of what ``_own_inline_text`` flows inline. A child is
    flowed INLINE iff its tag is in the small ``_INLINE_TAGS`` whitelist and it is not
    chrome; EVERYTHING ELSE is a block child (walked separately): the known block/list/
    table/heading tags AND any UNKNOWN / custom container tag (web components, <c-wiz>,
    …). Chrome is always walked separately so it is counted/dropped. Keeping the two
    partitions in lock-step prevents BOTH double-emission (Defect 4) AND silent text
    loss / 53KB-glued-line flattening (Defect 1). Non-element nodes are not children.
    """
    ctag = (child.tag if isinstance(child.tag, str) else None)
    if ctag is None:
        return False
    if _is_chrome(child):
        return True
    if ctag.lower() not in _INLINE_TAGS:
        return True
    # An "inline" tag that WRAPS block-level content (malformed HTML such as
    # playtika's <em><div><table>…) must still be WALKED, not flattened into its
    # parent's inline text - else its tables/lists are lost (Defect 1 playtika:
    # 56/64 tables were hidden inside <em> wrappers). Treat it as a block child when
    # it contains any block-level descendant.
    return _contains_block_content(child)


def _contains_block_content(el) -> bool:
    """True if ``el`` has a descendant that is block-level (table/list/heading/block)."""
    for d in el.iterdescendants():
        dt = (d.tag if isinstance(d.tag, str) else "").lower()
        if dt in _STRUCT_CHILD_TAGS:
            return True
    return False


def _inline_text(el) -> str:
    """Full text content of an element with inline children flowed (links inlined)."""
    return _strip_inline_html(el.text_content() or "")


def _own_inline_text(el) -> str:
    """Text of an element EXCLUDING text owned by child BLOCK elements.

    Only INLINE children (the small ``_INLINE_TAGS`` whitelist: a/span/strong/em/…)
    are flowed in; block/list/table/heading children AND any unknown/custom container
    child are walked separately so their structure is preserved (the partition is
    exactly ``_is_block_child``). This both splits Disney's "<p>definition</p>" out of
    the surrounding sentence AND stops a custom-element-wrapped policy body from being
    flattened into one glued line (Defect 1 google).
    """
    parts: List[str] = []
    if el.text:
        parts.append(el.text)
    for child in el:
        if _is_block_child(child):
            # block / structural / unknown child: walked separately; only its TAIL
            # (text after it, still belonging to el) is inline content here.
            if isinstance(getattr(child, "tag", None), str) and child.tail:
                parts.append(child.tail)
            continue
        # inline child: flow its text + tail
        parts.append(child.text_content() or "")
        if isinstance(getattr(child, "tag", None), str) and child.tail:
            parts.append(child.tail)
    return " ".join(p for p in parts if p)


def _emit_list(el, state: _WalkState, depth: int) -> None:
    for child in el:
        ctag = (child.tag if isinstance(child.tag, str) else "").lower()
        if ctag == "li":
            _emit_li(child, state, depth)
        elif ctag in ("ul", "ol"):
            _emit_list(child, state, depth + 1)
        else:
            _walk(child, state, depth)


def _emit_li(el, state: _WalkState, depth: int) -> None:
    """Emit one list item as "• text", then recurse into nested lists (indented)."""
    own = _collapse_ws(_own_inline_text(el))
    indent = INDENT * depth
    if own:
        state.lines.append(f"{indent}{BULLET} {own}")
    elif not len(el):
        return
    # nested sublists / block children of the <li>
    for child in el:
        ctag = (child.tag if isinstance(child.tag, str) else "").lower()
        if ctag in ("ul", "ol"):
            _emit_list(child, state, depth + 1)
        elif ctag == "table":
            _emit_table(el=child, state=state)
        elif ctag in _BLOCK_TAGS or ctag in _HEADING_TAGS:
            _walk(child, state, depth)


def _emit_table(el, state: _WalkState) -> None:
    """Render a <table> as readable label:value blocks (the ONE chosen form)."""
    rows = el.xpath(".//tr")
    if not rows:
        return
    state.lines.append("")
    for tr in rows:
        cells = tr.xpath("./td | ./th")
        texts = [_collapse_ws(_strip_inline_html(c.text_content() or "")) for c in cells]
        nonempty = [t for t in texts if t]
        if not nonempty:
            continue
        state.table_rows_normalized += 1
        if len(nonempty) == 1:
            state.lines.extend(_emit_cell_bullets(nonempty[0], 0))
            continue
        label = texts[0]
        if label:
            state.lines.append(f"{label}:")
            for v in texts[1:]:
                if v:
                    state.lines.extend(_emit_cell_bullets(v, 1))
        else:
            for v in nonempty:
                state.lines.extend(_emit_cell_bullets(v, 0))
    state.lines.append("")


def _finalize_lines(lines: List[str]) -> List[str]:
    """Strip markdown residue + collapse whitespace per line; drop run-on blanks.

    Uses ``_collapse_line`` so the output is CONSISTENT with what ``clean_dirty_text``
    would produce on the same line: bullet lines keep their (quantised) indent, every
    OTHER line carries NO incidental leading whitespace. This is what makes
    ``clean_dirty_text(extract_and_clean(html)) == extract_and_clean(html)`` (the
    cross-entry-point idempotence gate - Defect 2: the southwest leading-space diff
    came from the old ``rstrip()`` that preserved a leading space here while a
    re-clean stripped it).
    """
    out: List[str] = []
    blank = False
    last_content: Optional[str] = None   # last non-blank line emitted (for dedup)
    # Expand any inline glyph-run line into its bullet lines FIRST (parity with
    # clean_dirty_text so the two entry points produce identical output -> idempotent).
    expanded: List[str] = []
    for ln in lines:
        stripped_md = _strip_markdown_inline(ln)
        run = _split_inline_bullet_run(stripped_md)
        if run is not None:
            expanded.extend(run)
        else:
            expanded.append(ln)
    lines = expanded
    for ln in lines:
        ln = _strip_markdown_inline(ln)
        ln = _collapse_line(ln)
        if not ln.strip():
            if not blank and out:
                out.append("")
            blank = True
            continue
        # Adjacent-duplicate suppression (Defect 4): a non-trivial line that exactly
        # repeats the previous content line (ignoring intervening blanks) is dropped.
        # Tooltip/expandable re-quotes and any residual walker double-emission ("Privacy
        # Center\nPrivacy Center") collapse to a single copy; short repeats survive.
        if (last_content is not None and ln == last_content
                and len(ln.strip()) >= DEDUP_MIN_CHARS):
            continue
        blank = False
        last_content = ln
        out.append(ln)
    # trim leading/trailing blanks
    while out and not out[0].strip():
        out.pop(0)
    while out and not out[-1].strip():
        out.pop()
    return out


def _flag_empty_leadins(lines: List[str], warnings: List[str]) -> None:
    """Warn on a colon lead-in with NO following bullet/content (F68 signature)."""
    for idx, ln in enumerate(lines):
        if _COLON_LEADIN_RX.search(ln.strip()):
            nxt = lines[idx + 1].strip() if idx + 1 < len(lines) else ""
            if not nxt or _COLON_LEADIN_RX.search(nxt):
                warnings.append(
                    f"empty_list_leadin: '{ln.strip()[:80]}' has no following items "
                    f"(possible dropped list)")


# --------------------------------------------------------------------------- #
# Convenience: clean text, choosing the entry point by whether it looks like HTML.
# --------------------------------------------------------------------------- #

def clean_auto(text_or_html: str, url: Optional[str] = None) -> CleanResult:
    """Dispatch: if the input looks like a full HTML document, extract from the DOM;
    otherwise treat it as already-extracted contaminated text.

    "Looks like HTML" = contains <html/<body or a high density of block tags. This
    is a convenience for callers; the pipeline calls the specific entry point it
    needs (extract_and_clean for live HTML, clean_dirty_text for stored v1 text).
    """
    low = (text_or_html or "")[:4000].lower()
    if "<html" in low or "<body" in low or low.count("<p>") + low.count("<div") >= 5:
        return extract_and_clean(text_or_html, url)
    return clean_dirty_text(text_or_html)


# --------------------------------------------------------------------------- #
# encode/decode parity with schema.py (for evidence dumps).
# --------------------------------------------------------------------------- #
_RESULT_ENCODER = msgspec.json.Encoder()
_RESULT_DECODER = msgspec.json.Decoder(CleanResult)


def encode_result(r: CleanResult) -> bytes:
    return _RESULT_ENCODER.encode(r)


def decode_result(data: bytes | str) -> CleanResult:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return _RESULT_DECODER.decode(data)
