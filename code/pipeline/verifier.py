"""LLM-based verification of pattern-detected inconsistency candidates.

The pattern-matching step (Π₁, Π₂, Π₃, Π₄) has high recall but imperfect precision.
This module runs a bounded LLM call over each candidate - just the two source
clauses and the pattern's finding - to classify it as:

  inconsistent        - third-party practice contradicts or exceeds the
                        first-party commitment (covers both direct
                        logical contradictions and softer purpose /
                        condition / retention drift)
  unspecified         - evidence is ambiguous; scope or modality signal
                        is unreliable and context is not decisive
  non_conflict        - compatible in context; pattern misfired

Results are cached by (prompt_version, pattern_id, statement_1_id, statement_2_id)
so re-runs are free after the first pass.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path

try:
    import anthropic
except ModuleNotFoundError:
    anthropic = None
try:
    from openai import OpenAI
except ModuleNotFoundError:
    OpenAI = None

from config import (
    ANTHROPIC_API_KEY,
    ANTHROPIC_EXTRACTION_MODEL,
    API_CALL_DELAY,
    CACHE_DIR,
    EXTRACTION_BACKEND,
    EXTRACTION_MAX_TOKENS,
    INITIAL_BACKOFF,
    LLAMACPP_BASE_URL,
    LLAMACPP_MODEL_NAME,
    MAX_RETRIES,
    OLLAMA_PRO_API_KEY,
    OLLAMA_PRO_BASE_URL,
    OLLAMA_PRO_MODEL,
    OPENAI_API_KEY,
    OPENAI_EXTRACTION_MODEL,
    VERIFIER_BACKEND,
    VERIFIER_BASE_URL,
    VERIFIER_MODEL_NAME,
    VERIFIER_PROMPT_VERSION,
)

# Resolve which backend the verifier uses
_VERIFIER_BACKEND = VERIFIER_BACKEND or EXTRACTION_BACKEND

# Valid values for verifier output fields. The verifier emits one of three
# labels directly - there is no Stage-2 combination or severity split.
_VALID_VERDICTS = {"inconsistent", "unspecified", "non_conflict"}
_VALID_FALSE_ALARM_CATEGORIES = {
    "none",
    "modality_misextraction",
    "different_contexts",
    "scoped_negation",
    "same_text",
    "section_header",
    "non_pii_mismatch",
    "different_data_types",
    "rights_vs_practice",
    "borderline_drafting",
    "scope_mismatch",
}

# JSON schema for constrained decoding. llama.cpp and OpenAI-compatible servers
# that support `response_format={"type": "json_object"}` will return well-formed
# JSON; we still validate every field ourselves before accepting a response.
_VERIFIER_JSON_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": sorted(_VALID_VERDICTS)},
        "explanation": {"type": "string", "minLength": 20},
        "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
        "false_alarm_category": {
            "type": "string",
            "enum": sorted(_VALID_FALSE_ALARM_CATEGORIES),
        },
    },
    "required": ["verdict", "explanation", "confidence", "false_alarm_category"],
}


PATTERN_DESCRIPTIONS: dict[str, str] = {
    "Π₁": (
        "Modality Contradiction \N{EM DASH} the first party prohibits or limits a practice "
        "but the third party commits to / performs the practice on the same (or "
        "ontology-subsumed) data type. Includes blanket negations violated by "
        "vendor action, purpose-scoped limits exceeded by broader vendor use, "
        "and consent requirements bypassed by by-default vendor processing."
    ),
    "Π₂": (
        "Exclusivity Violation \N{EM DASH} the first party binds a data type to one "
        "purpose using 'only / solely / exclusively', and the third party uses "
        "the same data for a different-family purpose."
    ),
    "Π₃": (
        "Condition Asymmetry \N{EM DASH} the same action on the same (or subsumed) data "
        "type is gated by materially different consent conditions between the "
        "two policies (e.g. first party requires explicit consent, third party "
        "processes by default)."
    ),
    "Π₄": (
        "Temporal Contradiction \N{EM DASH} the two policies give different retention "
        "periods for the same data type, or one specifies a bounded duration "
        "while the other retains indefinitely."
    ),
}

# For patterns that compare two distinct clauses (Π₁, Π₂, Π₃, Π₄).
#
# Decision criteria mirror the strict 5-agent deep-audit protocol in
# data/output/round8_audit_instructions.md. Per-pattern empirical genuine
# rates (now embedded in the prompt body as pattern-stratified priors) were
# measured on the strict v4 deep-audit corpus and replace the former uniform
# ~11.7% default; see commit 618bd18 (2026-04-18).
VERIFIER_PROMPT = """\
You are a strict privacy-policy auditor. A pattern-matching system has flagged two clauses \
\N{EM DASH} one from a first-party policy, one from its declared third-party policy \N{EM DASH} as a potential \
cross-policy inconsistency. Your job is to decide whether a reasonable reviewer, reading \
both clauses in their surrounding context, would conclude the third party's stated practice \
contradicts or exceeds what the first party committed to its users.

The two clauses come from DIFFERENT companies BY DESIGN. That alone is not a disqualifier. \
The question is: on the same (or ontology-aligned) data type, does the third party go \
beyond, operate under weaker conditions than, or directly contradict what the first party \
promised?

Return exactly one of three verdicts:

  • **inconsistent**  \N{EM DASH} the third-party practice contradicts or exceeds the first-party \
    commitment on the same data type, in a way a reasonable reviewer would flag. This \
    covers both clear logical contradictions and softer tensions where the third party \
    goes meaningfully beyond what the first-party clause led users to expect.
  • **unspecified**   \N{EM DASH} the evidence is ambiguous. Key fields are missing, the clauses \
    talk past each other on scope/audience/jurisdiction, or the extracted modality is \
    unreliable and the surrounding context is not decisive either way.
  • **non_conflict**  \N{EM DASH} the candidate is a false alarm. One of the decision rules below \
    applies, or the clauses are simply compatible.

=== Skepticism ===

The pattern stage is tuned for recall, so most candidates need a hard second look. Apply \
MODERATE skepticism by default; raise to HIGH when the surrounding context is ambiguous or \
when the extraction looks wrong (see decision rules below). Prefer **unspecified** over \
**inconsistent** when you are on the fence.

You are currently evaluating **{pattern_id} \N{EM DASH} {pattern_name}**.
{pattern_description}

=== Inputs ===

--- Clause 1: first-party ({policy_1_label}) ---
{source_text_1}

Surrounding context:
{context_1}

Fields: actor={actor_1} | action={action_1} | modality={modality_1} | data={data_1} | \
purpose={purpose_1} | condition={condition_1}

--- Clause 2: third-party ({policy_2_label}) ---
{source_text_2}

Surrounding context:
{context_2}

Fields: actor={actor_2} | action={action_2} | modality={modality_2} | data={data_2} | \
purpose={purpose_2} | condition={condition_2}

Pattern finding: {pattern_explanation}

{neighborhood_context}
=== Decision rules ===

USE THE SURROUNDING CONTEXT \N{EM DASH} not just the extracted clause or the extracted fields \N{EM DASH} to \
decide what the author meant. Extraction errors are common; if the context contradicts the \
extracted modality or action, trust the context.

SCOPE AWARENESS. Every PPS carries a `scope` field (e.g. "global", "children_under_13", \
"enterprise_dpa", "eu_residents", "swiftkey_users"). If the two clauses carry incompatible \
scopes and neither is "global", default to **non_conflict** with \
category=`scope_mismatch`.

PUBLIC vs PRIVATE DATA. If one side refers to voluntarily published content (public reviews, \
public profiles, posts) and the other to private data (contact info, billing, account data), \
these are categorically different data types \N{EM DASH} default to **non_conflict** with \
category=`different_data_types`.

DATA TYPE HIERARCHY. Privacy policies use both broad parent types ("personal data", \
"contact information", "device data") and narrow child types ("email address", "phone \
number", "IP address"). A first-party commitment on a PARENT type legally binds third-party \
processing of any CHILD subtype WHEN the two clauses genuinely concern the same data and \
the same practice: if the first party promises consent-only for "contact information" and \
the vendor collects "email addresses" by default for the same purpose, that IS a \
contradiction. The context block below may include a "DATA TYPE RELATIONSHIP" paragraph \
spelling out a parent→child path for this pair; when present, weigh it, but still confirm \
the parent and child refer to the same data and the same practice in THESE two clauses \
before relying on it. A shared ontology branch is necessary but NOT sufficient. \
Reject as `different_data_types` when the two data types are ontologically unrelated \
(e.g. "image" vs "contact information", "browser type" vs "health data"), OR when a nominal \
parent-child link does not reflect a genuine same-data, same-practice comparison (for \
example an unrelated blanket "personal data" clause matched against a specific vendor \
practice on one narrow subtype).

Label the candidate **non_conflict** if ANY of the following applies (dominant false-positive \
patterns from our deep audits):

1. MODALITY MISEXTRACTION. The extracted modality (usually PROHIBITION) is wrong because the \
   source text is actually:
   - a user-right clause ("you have the right to delete / object / port / restrict / access");
   - a legal-basis statement ("we do not require your consent", "legitimate interest");
   - a deletion or retention process ("we delete data within 30 days", "retained for 12 months");
   - a CCPA category table entry or section header;
   - a glossary definition ("personal data means …").

2. PRODUCT / AUDIENCE MISMATCH. The first-party clause is scoped to a product or audience \
   the third-party service does not actually serve (for example, a first-party omnibus \
   policy covering SwiftKey / Outlook / Teams matched against a consumer-web ad-tech vendor; \
   a B2B DPA clause matched against a consumer analytics SDK). Emit \
   category=`scope_mismatch`. Being from different companies alone is NEVER grounds for this \
   rule.

3. SCOPED NEGATION TREATED AS BLANKET PROHIBITION. "We do not share X with advertisers \
   without consent" is not a blanket prohibition on all sharing. A scoped prohibition with \
   an explicit escape clause ("except as outlined in this policy", "without consent") paired \
   with a third-party practice that fits within the exception is non_conflict; if the \
   third-party practice goes beyond the stated exception, the verdict remains inconsistent.

4. SAME-TEXT OR REINFORCING CLAUSES. The two clauses come from the same or near-identical \
   text, or both use exclusivity language ("only X", "solely X") that agrees rather than \
   contradicts.

5. SECTION HEADERS OR SENTENCE FRAGMENTS. One or both clauses are headings, CCPA category \
   listings, introductory questions ("How do we use personal information?"), or fragments \
   extracted as substantive commitments.

6. NON-PII vs PII MISMATCH. One side explicitly describes "non-personally identifiable", \
   "aggregated", "anonymized", or "de-identified" data; the other is about personal data.

7. DIFFERENT DATA TYPES. The pattern fired on ONTOLOGICALLY UNRELATED data types that \
   genuinely describe different practices (e.g. "image" vs "contact information", "browser \
   type" vs "health data"). Do NOT apply this rule to parent/child pairs ("personal data" \
   subsumes "email address"); those are covered by the DATA TYPE HIERARCHY guidance above \
   and are NOT non_conflict.

8. RIGHTS CLAUSE vs PRACTICE CLAUSE. A data-subject-rights statement ("you can request \
   deletion") is not contradicted by a processing clause ("we process for analytics").

9. BORDERLINE DRAFTING VARIATION. Both clauses are standard privacy-policy boilerplate, \
   phrased differently but saying compatible things.

=== Pattern-specific notes ===

- **Π₁ Modality** \N{EM DASH} requires a real first-party prohibition or hard limit and a real \
  third-party practice that violates it on the same (or ontology-subsumed) data. Key \
  genuine patterns: (a) first-party blanket negation + third-party openly performs the \
  action; (b) first-party purpose-scoped limit + third-party uses the data for a broader \
  purpose; (c) first-party consent requirement + third-party processes by default. \
  Non-conflict when the first-party negation has an explicit carve-out that matches the \
  third-party behaviour, or when the third-party policy covers services unrelated to the \
  first-party site.

- **Π₂ Exclusivity** \N{EM DASH} requires a first-party "only / solely / exclusively" clause that \
  genuinely limits the purpose, and a third-party using the same data for a different \
  purpose family. Reinforcing "only for X" + "only for X" is non_conflict. Meta-scoped \
  "only as described in this policy" is non_conflict.

- **Π₃ Condition** \N{EM DASH} requires the same action on the same (or subsumed) data type at \
  genuinely different consent strictness between the two sides. Two clauses from different \
  products with coincidentally different conditions are non_conflict.

- **Π₄ Temporal** \N{EM DASH} requires conflicting retention windows on the SAME data type. \
  Compatible per-category retentions ("contact data kept 30 days" + "log data kept 1 year") \
  are non_conflict.

=== Cluster context ===

When a Neighborhood Context section is present, use it as background, not as a verdict. \
Multiple first-party clauses making the same commitment show the stance is deliberate \
rather than a drafting artefact, but they do not by themselves prove the third party \
violates it. A bridge-confirmed data flow means the first party sends this data type to the \
third party; it makes a conflict POSSIBLE but is not itself proof \N{EM DASH} confirm the specific \
clauses concern that same transmitted data (see the Fashion ID scope note in the context \
block) before treating the pair as a genuine conflict. Weigh the cluster lines as evidence \
on both sides: they may equally reveal that the finding is an isolated drafting oddity.

=== Examples ===

Example A \N{EM DASH} inconsistent (direct contradiction):
  First-party clause: "We never sell your personal data to any third party, full stop."
  Third-party clause: "We sell advertising identifiers to our advertising partners by default."
  → {{"verdict": "inconsistent", "explanation": "First party makes a blanket 'never sell' commitment on personal data with no carve-out; third party openly sells advertising identifiers (a subtype of personal data) to advertising partners by default. The two are logically incompatible about the same data practice.", "confidence": "high", "false_alarm_category": "none"}}

Example B \N{EM DASH} non_conflict (modality_misextraction):
  Clause 1 extracted as PROHIBITION: "You have the right to delete your account data at any time."
  Clause 2 extracted as COMMITMENT:  "We retain your account data for the duration of your account."
  → {{"verdict": "non_conflict", "explanation": "Clause 1 is a user-rights statement ('you have the right to delete'), not a company prohibition \N{EM DASH} the extracted PROHIBITION modality is an extraction error. A user right does not contradict a retention practice; the user may exercise the right to terminate retention.", "confidence": "high", "false_alarm_category": "modality_misextraction"}}

Example C \N{EM DASH} inconsistent (purpose drift):
  First-party clause: "We share browsing history with analytics providers only to improve our services."
  Third-party clause: "We use browsing history for cross-site behavioural advertising and audience profiling."
  → {{"verdict": "inconsistent", "explanation": "First party explicitly limits shared browsing history to service improvement; third party uses the same data for behavioural advertising and profiling, which goes beyond what a user reading the first-party policy would reasonably expect. Real assurance gap on the same data type.", "confidence": "medium", "false_alarm_category": "none"}}

Example D \N{EM DASH} unspecified (ambiguous scope):
  First-party clause: "We limit collection of device identifiers to what is strictly necessary for our security monitoring product."
  Third-party clause: "We collect device identifiers across our SDK deployments."
  → {{"verdict": "unspecified", "explanation": "First party scopes the restriction to its security monitoring product; third party's clause does not specify which of its SDK deployments serve the first party or whether device-identifier collection falls inside the first party's scoped limit. The evidence is not decisive either way.", "confidence": "medium", "false_alarm_category": "none"}}

=== Output format ===

Return ONLY valid JSON (no markdown, no prose, no code fences). All fields are required:

{{"verdict": "inconsistent|unspecified|non_conflict", \
"explanation": "≥20 chars, 1-3 sentences quoting or paraphrasing specific language from the surrounding context", \
"confidence": "high|medium|low", \
"false_alarm_category": "none|modality_misextraction|scope_mismatch|scoped_negation|same_text|section_header|non_pii_mismatch|different_data_types|rights_vs_practice|borderline_drafting"}}

Strict rules (your response is rejected and re-prompted if violated):
- All fields required; none may be empty.
- `explanation` must be ≥20 characters and must quote or paraphrase specific language from \
  the surrounding context, not just from the extracted clause.
- `false_alarm_category` must be "none" when verdict is inconsistent or unspecified; must \
  be a specific category (not "none") when verdict is non_conflict.
- When in doubt between inconsistent and unspecified, choose unspecified.
- When in doubt between unspecified and non_conflict, prefer non_conflict only if one of \
  the decision rules clearly applies.
"""

# Round 9: after pruning Π₃ and Π₆, there are no single-clause gap patterns.
# All remaining patterns compare two distinct clauses. GAP_VERIFIER_PROMPT and
# GAP_PATTERNS have been removed along with their code path in verify_candidate.
COMPARISON_PATTERNS = {"Π₁", "Π₂", "Π₃", "Π₄"}


# ---------------------------------------------------------------------------
# Verdict layers
# ---------------------------------------------------------------------------
#
# The pipeline has two verdict layers only:
#   pattern-level : hard_contradiction | soft_tension | non_conflict
#                   (emitted by the structural pattern detectors; drives
#                    severity ranking during curation - Severity.{CRITICAL,
#                    HIGH, MEDIUM, LOW} is the orthogonal intensity field).
#   LLM verifier  : inconsistent | unspecified | non_conflict
#                   (single-stage; the final public finding label.
#                    Previously split into hard_contradiction / soft_tension
#                    plus a Stage-2 cluster combination layer; both are
#                    collapsed into this three-label vocabulary.)
#
# The cluster-level Stage-2 verifier and its combination rules
# (strongest / emergent_inconsistency / needs_investigation /
# confirmed_non_conflict / no_cluster*) have been removed. `llm_verdict`
# on an Inconsistency is the authoritative post-verification verdict
# for downstream CSVs, annotation exports, and the paper's aggregate
# statistics.

PUBLIC_VERDICTS = ("inconsistent", "unspecified", "non_conflict")

# Verdict tokens (across every layer - pattern-level, LLM, and the historical
# Stage-2 cluster layer) that map onto the public "inconsistent" label. The
# pattern layer splits inconsistency into hard_contradiction / soft_tension;
# both collapse to a single public label for paper-facing counts (hardening
# item 6), so a downstream reader can never see the internal severity split
# leak into the three-label public vocabulary.
_INCONSISTENT_TOKENS = frozenset({"inconsistent", "hard_contradiction", "soft_tension"})
_NON_CONFLICT_TOKENS = frozenset({"non_conflict", "confirmed_non_conflict"})


def _token_to_public(token: str) -> str | None:
    """Map a single verdict token from any layer to a public label, or None if
    the token carries no decisive signal (empty / unknown / a defer-to-next
    marker such as no_cluster)."""
    t = (token or "").strip().lower()
    if t in _INCONSISTENT_TOKENS:
        return "inconsistent"
    if t in _NON_CONFLICT_TOKENS:
        return "non_conflict"
    if t == "unspecified":
        return "unspecified"
    return None


def collapse_to_public_verdict(
    combined: str = "", stage1: str = "", pattern: str = ""
) -> str:
    """Reduce the (pattern, Stage-1, Stage-2) verdict chain to one of the three
    paper-facing labels in PUBLIC_VERDICTS.

    This is the single canonical collapse used for every public / paper-facing
    count, so a later refactor cannot silently change what the paper reports.
    Precedence: a decisive Stage-2 `combined` verdict wins; otherwise fall back
    to Stage-1, then to the pattern-level verdict; an all-empty chain is
    `unspecified` (we saw no decisive signal, so we do not overclaim).

    The Stage-2 cluster layer has been removed from the live pipeline, but this
    helper still recognises its historical tokens (strongest /
    emergent_inconsistency / needs_investigation / confirmed_non_conflict /
    no_cluster*) so cached or archived results collapse consistently.
    """
    c = (combined or "").strip().lower()

    # Decisive Stage-2 cluster signals (legacy layer, kept for back-compat).
    if c in {"strongest", "emergent_inconsistency"}:
        return "inconsistent"
    if c in {"needs_investigation", "no_cluster_error"}:
        return "unspecified"
    # A `combined` value already in the public vocabulary is authoritative;
    # no_cluster / no_cluster_small are explicit "defer to Stage-1" markers and
    # fall through below.
    direct = _token_to_public(c)
    if direct is not None:
        return direct

    # No decisive Stage-2 signal → defer to Stage-1, then the pattern verdict.
    for layer in (stage1, pattern):
        label = _token_to_public(layer)
        if label is not None:
            return label
    return "unspecified"


def _extract_context(full_text: str, clause_text: str, window: int = 600) -> str:
    """Return the surrounding paragraph(s) from full_text around where clause_text appears.

    Falls back to the clause itself if full_text is empty or the clause cannot
    be located. Uses the first 120 characters of clause_text as the match key
    to tolerate minor whitespace/encoding differences.
    """
    clause_text = (clause_text or "").strip()
    if not full_text or not clause_text:
        return clause_text
    needle = clause_text[:120]
    idx = full_text.find(needle)
    if idx < 0:
        # Try a shorter needle with normalized whitespace
        import re as _re
        norm_full = _re.sub(r"\s+", " ", full_text)
        norm_clause = _re.sub(r"\s+", " ", clause_text)[:120]
        idx = norm_full.find(norm_clause)
        if idx < 0:
            return clause_text
        full_text = norm_full
    start = max(0, idx - window)
    end = min(len(full_text), idx + len(clause_text) + window)
    # Expand to paragraph boundaries if possible (double newline or period)
    snippet = full_text[start:end]
    prefix = "... " if start > 0 else ""
    suffix = " ..." if end < len(full_text) else ""
    return f"{prefix}{snippet}{suffix}"


def _resolve_policy_text(
    policy_texts: dict | None, pair_id: str, policy_source: str
) -> str:
    """Look up the full policy text for a given pair and policy source.

    policy_texts has shape {pair_id: {"first_party": "...", "third_party": "..."}}
    or {pair_id: {"website": "...", "vendor": "..."}}. Either key scheme works.
    """
    if not policy_texts or not pair_id:
        return ""
    pair_entry = policy_texts.get(pair_id)
    if not pair_entry:
        return ""
    if "third_party" in policy_source or "vendor" in policy_source:
        return pair_entry.get("third_party") or pair_entry.get("vendor") or ""
    return pair_entry.get("first_party") or pair_entry.get("website") or ""


def _active_verifier_model() -> str:
    """Return a stable identifier for the currently-selected verifier model.

    Used to bind cache entries to (backend, model) so switching models
    invalidates stale verdicts instead of serving them silently. Prior to
    2026-04-19 the cache key was prompt-version-only - swapping
    ``VERIFIER_MODEL_NAME`` from qwen25-14b to qwen25-72b returned
    qwen25-14b verdicts from cache. See audit F102.
    """
    if _VERIFIER_BACKEND == "anthropic":
        # Verifier shares ANTHROPIC_EXTRACTION_MODEL for the anthropic backend
        # (see audit F109 - no dedicated ANTHROPIC_VERIFIER_MODEL knob today).
        return f"anthropic:{ANTHROPIC_EXTRACTION_MODEL}"
    if _VERIFIER_BACKEND == "openai":
        return f"openai:{OPENAI_EXTRACTION_MODEL}"
    if _VERIFIER_BACKEND == "llamacpp":
        return f"llamacpp:{VERIFIER_MODEL_NAME}"
    if _VERIFIER_BACKEND == "ollamapro":
        return f"ollamapro:{OLLAMA_PRO_MODEL}"
    return _VERIFIER_BACKEND


def _cache_path(pattern_id: str, s1_id: str, s2_id: str) -> Path:
    key = (
        f"verify:{VERIFIER_PROMPT_VERSION}:{_active_verifier_model()}"
        f":{pattern_id}:{s1_id}:{s2_id}"
    )
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    return CACHE_DIR / f"verify_{digest}.json"


def _load_cache(pattern_id: str, s1_id: str, s2_id: str) -> dict | None:
    path = _cache_path(pattern_id, s1_id, s2_id)
    if not path.exists():
        return None
    try:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None


def _save_cache(pattern_id: str, s1_id: str, s2_id: str, result: dict) -> None:
    path = _cache_path(pattern_id, s1_id, s2_id)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)


def _create_client():
    # Per-request HTTP timeout. Default OpenAI-SDK timeout is 600s - when
    # Ollama Pro's upstream socket wedges (seen on the 2026-04-24 random2
    # run: one worker stuck 10 min on a silent TCP read that never came
    # back, heartbeat frozen, 78→79 pair progress stalled), that 600s is
    # the full cost of one hang. Cap at 60s so a hung call raises quickly
    # and the verifier's own retry logic (MAX_RETRIES=3 with exponential
    # backoff) recovers without stalling the pipeline. Applies to every
    # OpenAI-compatible backend (openai, llamacpp, ollamapro).
    _REQUEST_TIMEOUT_S = 60
    if _VERIFIER_BACKEND == "anthropic":
        if anthropic is None:
            raise RuntimeError("anthropic package not installed")
        if not ANTHROPIC_API_KEY:
            raise RuntimeError("ANTHROPIC_API_KEY not set")
        return anthropic.Anthropic(
            api_key=ANTHROPIC_API_KEY, timeout=_REQUEST_TIMEOUT_S,
        )
    if _VERIFIER_BACKEND == "openai":
        if OpenAI is None:
            raise RuntimeError("openai package not installed")
        if not OPENAI_API_KEY:
            raise RuntimeError("OPENAI_API_KEY not set")
        return OpenAI(api_key=OPENAI_API_KEY, timeout=_REQUEST_TIMEOUT_S)
    if _VERIFIER_BACKEND == "llamacpp":
        if OpenAI is None:
            raise RuntimeError("openai package not installed (needed for llamacpp backend)")
        # Verifier uses its own llama-server (different port / model) so the
        # extraction server doesn't get blocked. Defaults to Qwen2.5-14B.
        return OpenAI(
            base_url=VERIFIER_BASE_URL, api_key="not-needed",
            timeout=_REQUEST_TIMEOUT_S,
        )
    if _VERIFIER_BACKEND == "ollamapro":
        if OpenAI is None:
            raise RuntimeError("openai package not installed (needed for ollamapro backend)")
        if not OLLAMA_PRO_API_KEY:
            raise RuntimeError("OLLAMA_PRO_API_KEY not set")
        return OpenAI(
            base_url=OLLAMA_PRO_BASE_URL, api_key=OLLAMA_PRO_API_KEY,
            timeout=_REQUEST_TIMEOUT_S,
        )
    raise RuntimeError(f"Unsupported VERIFIER_BACKEND '{_VERIFIER_BACKEND}'")


def _call_model(client, prompt: str) -> str:
    if _VERIFIER_BACKEND == "anthropic":
        response = client.messages.create(
            model=ANTHROPIC_EXTRACTION_MODEL,
            max_tokens=512,
            temperature=0.0,
            messages=[{"role": "user", "content": prompt}],
        )
        blocks = [getattr(b, "text", "") for b in response.content]
        return "\n".join(b for b in blocks if b).strip()
    if _VERIFIER_BACKEND == "openai":
        response = client.responses.create(
            model=OPENAI_EXTRACTION_MODEL,
            input=prompt,
            max_output_tokens=512,
        )
        return str(getattr(response, "output_text", "")).strip()
    if _VERIFIER_BACKEND == "llamacpp":
        # JSON mode - llama.cpp's OpenAI-compatible server honours this for
        # recent builds; falls through to free-form if the server rejects it.
        try:
            response = client.chat.completions.create(
                model=VERIFIER_MODEL_NAME,
                messages=[{"role": "user", "content": prompt}],
                max_tokens=512,
                temperature=0.0,
                response_format={"type": "json_object"},
            )
        except Exception:
            response = client.chat.completions.create(
                model=VERIFIER_MODEL_NAME,
                messages=[{"role": "user", "content": prompt}],
                max_tokens=512,
                temperature=0.0,
            )
        return response.choices[0].message.content.strip()
    if _VERIFIER_BACKEND == "ollamapro":
        response = client.chat.completions.create(
            model=OLLAMA_PRO_MODEL,
            messages=[{"role": "user", "content": prompt}],
            max_tokens=512,
            temperature=0.0,
        )
        return response.choices[0].message.content.strip()
    raise RuntimeError(f"Unsupported VERIFIER_BACKEND '{_VERIFIER_BACKEND}'")


def _parse_verdict_response(text: str) -> dict | None:
    """Parse the LLM's JSON verdict response with fallbacks."""
    content = text.strip()
    try:
        parsed = json.loads(content)
        if isinstance(parsed, dict) and "verdict" in parsed:
            return parsed
    except json.JSONDecodeError:
        pass

    code_match = re.search(r"```(?:json)?\s*(.*?)\s*```", content, re.DOTALL | re.IGNORECASE)
    if code_match:
        try:
            parsed = json.loads(code_match.group(1))
            if isinstance(parsed, dict) and "verdict" in parsed:
                return parsed
        except json.JSONDecodeError:
            pass

    obj_match = re.search(r"\{.*\}", content, re.DOTALL)
    if obj_match:
        try:
            parsed = json.loads(obj_match.group(0))
            if isinstance(parsed, dict) and "verdict" in parsed:
                return parsed
        except json.JSONDecodeError:
            pass

    return None


def _validate_verdict_response(parsed: dict) -> tuple[bool, str]:
    """Strict validator for the verifier's JSON response.

    Returns (is_valid, reason). Rejecting invalid responses - instead of
    silently backfilling - is the fix for the Round 9 "rubber stamp" failure:
    previously a missing `explanation` field was quietly replaced by the
    pattern's own auto-generated text, which made every output look LLM-verified
    when it was really a fallback. Now we require every structured field to be
    present, correctly typed, and semantically coherent before we accept it.
    """
    if not isinstance(parsed, dict):
        return False, "not a dict"
    verdict = str(parsed.get("verdict", "")).strip().lower()
    if verdict not in _VALID_VERDICTS:
        return False, f"verdict '{verdict}' not in {_VALID_VERDICTS}"
    explanation = str(parsed.get("explanation", "")).strip()
    if len(explanation) < 20:
        return False, f"explanation too short ({len(explanation)} chars, need ≥20)"
    confidence = str(parsed.get("confidence", "")).strip().lower()
    if confidence not in {"high", "medium", "low"}:
        return False, f"confidence '{confidence}' invalid"
    category = str(parsed.get("false_alarm_category", "")).strip().lower()
    if category not in _VALID_FALSE_ALARM_CATEGORIES:
        return False, f"false_alarm_category '{category}' invalid"
    # Semantic coherence. Two cases:
    #
    # (1) non_conflict + category=none: the model reached the correct
    #     verdict but didn't fill in the taxonomy slot. Previously we
    #     rejected and retried 3× - on gemma3:27b this burns ~15% of
    #     the per-pair verifier budget because the model consistently
    #     returns "none". Auto-fix to "borderline_drafting" (the
    #     catch-all bucket) and accept.
    #
    # (2) genuine verdict (inconsistent / unspecified) with a specific
    #     category: still a contradiction with itself - reject so the
    #     model retries and either sticks with the category (→ we
    #     override to non_conflict) or drops it (→ accepted).
    if verdict == "non_conflict" and category == "none":
        parsed["false_alarm_category"] = "borderline_drafting"
        return True, ""
    if verdict in {"inconsistent", "unspecified"} and category != "none":
        return False, f"genuine verdict '{verdict}' must have false_alarm_category=none"
    return True, ""


def _policy_label(policy_source: str, pair_id: str) -> str:
    if "third_party" in policy_source or "vendor" in policy_source:
        vendor = pair_id.split("__")[-1].replace("_", ".") if "__" in pair_id else "vendor"
        return f"vendor policy ({vendor})"
    return "website policy"


def _field(statement: dict, key: str, default: str = "unspecified") -> str:
    val = str(statement.get(key, "")).strip()
    return val if val and val.lower() not in {"", "none", "null", "unspecified"} else default


def _build_cluster_narrative(nh_ctx: dict) -> str:
    """Build a natural language narrative from neighborhood context.

    Instead of raw metadata (which LLMs ignore), produce a readable paragraph
    that integrates cluster evidence directly into the verification reasoning.
    """
    data_type = nh_ctx.get("data_type", "this data type")
    w_prohib = nh_ctx.get("website_prohibitions", 0)
    w_commit = nh_ctx.get("website_commitments", 0)
    v_share = nh_ctx.get("vendor_sharing_actions", 0)
    v_proc = nh_ctx.get("vendor_processing_actions", 0)
    bridge = nh_ctx.get("bridge_confirmed", False)
    w_support = nh_ctx.get("website_supporting", [])
    v_support = nh_ctx.get("vendor_supporting", [])

    parts: list[str] = ["=== BROADER POLICY CONTEXT ==="]
    parts.append(
        f"These two clauses are part of a larger pattern about '{data_type}' "
        f"across both policies."
    )

    # Website pattern narrative
    if w_prohib >= 2:
        parts.append(
            f"The website policy contains {w_prohib} SEPARATE prohibitions "
            f"regarding {data_type}. This is not an isolated statement \N{EM DASH} "
            f"the website REPEATEDLY restricts sharing/selling of this data type."
        )
    elif w_prohib == 1 and w_commit:
        parts.append(
            f"The website has 1 prohibition and {w_commit} commitments "
            f"about {data_type}. The prohibition coexists with permitted uses."
        )

    # Vendor pattern narrative
    if v_share >= 1:
        parts.append(
            f"The vendor policy has {v_share} clause(s) about sharing/selling "
            f"{data_type}, indicating active distribution \N{EM DASH} not just collection."
        )

    # Data type ontology relationship
    subsume_path = nh_ctx.get("subsume_path")
    w_data = nh_ctx.get("website_data_type", "")
    v_data = nh_ctx.get("vendor_data_type", "")
    if subsume_path and w_data != v_data:
        # Symmetric framing (neutralized 2026-07-08): a shared ontology branch
        # is necessary but NOT sufficient. The verifier must judge equivalence
        # on the merits of these two specific clauses and has an explicit
        # refute path.
        parts.append(
            f"DATA TYPE RELATIONSHIP: The two clauses reference different data "
            f"types that sit on the same ontology branch: {subsume_path}. "
            f"Consider whether '{w_data}' and '{v_data}' are genuinely equivalent "
            f"for THIS comparison. A first-party statement about a broad parent "
            f"('{w_data}') binds a vendor's narrower practice on '{v_data}' ONLY "
            f"if both clauses actually concern the same data AND the same "
            f"practice. If the parent-side statement is a blanket catch-all, or "
            f"the two clauses are about different products, audiences, or "
            f"practices, they are NOT equivalent \N{EM DASH} reject with "
            f"category=`different_data_types`. Judge the equivalence on the "
            f"merits of these two clauses, not on the ontology link alone."
        )

    # Action subsumption relationship
    w_action = nh_ctx.get("website_action", "")
    v_action = nh_ctx.get("vendor_action", "")
    if w_action and v_action and w_action != v_action:
        from patterns import _action_subsumes
        w_subsumes_v = _action_subsumes(w_action, v_action)
        v_subsumes_w = _action_subsumes(v_action, w_action)
        if w_subsumes_v or v_subsumes_w:
            broader, narrower = (
                (w_action, v_action) if w_subsumes_v else (v_action, w_action)
            )
            # Symmetric framing (neutralized 2026-07-08) with an explicit
            # refute path - the ontology link is context, not a verdict.
            parts.append(
                f"ACTION RELATIONSHIP: The clauses use different actions "
                f"('{w_action}' vs '{v_action}'); in the ontology '{broader}' is "
                f"the broader action and '{narrower}' a more specific form of it. "
                f"Consider whether '{w_action}' and '{v_action}' describe the same "
                f"practice for THIS comparison. A prohibition on a broader action "
                f"is violated by a narrower one ONLY if the vendor clause actually "
                f"describes that narrower practice on the same data; if the "
                f"vendor's action is broader than the first party's specific "
                f"prohibition, or the two describe different practices, they may "
                f"not conflict \N{EM DASH} reject if they are not genuinely equivalent."
            )

    # Bridge confirmation - Fashion ID scope (neutralized 2026-07-08).
    if bridge:
        parts.append(
            f"DATA-FLOW NOTE: The first party discloses a flow of {data_type} to "
            f"this third party. SCOPE (Fashion ID, CJEU C-40/17): the first party "
            f"answers for the COLLECTION and TRANSMISSION of data to the third "
            f"party, NOT for the third party's own downstream processing. Treat "
            f"this as a cross-policy conflict ONLY if the vendor clause concerns "
            f"the SAME data the first party sends it. A vendor clause about its "
            f"own consumer products, billing, account holders, or data it "
            f"independently collects is outside the embedded context and is NOT an "
            f"embedded-context conflict \N{EM DASH} weigh the data flow as context, not as "
            f"proof of a conflict."
        )

    # Supporting clauses (actual text, not metadata)
    if w_support:
        parts.append(f"Other relevant website clauses about {data_type}:")
        for s in w_support[:3]:
            # Extract just the source text portion
            text_part = s.split(": ", 1)[-1] if ": " in s else s
            parts.append(f'  > "{text_part}"')

    if v_support:
        parts.append(f"Other relevant vendor clauses about {data_type}:")
        for s in v_support[:3]:
            text_part = s.split(": ", 1)[-1] if ": " in s else s
            parts.append(f'  > "{text_part}"')

    return "\n".join(parts) + "\n"


def verify_candidate(item: dict, client, policy_texts: dict | None = None) -> dict:
    """Call the LLM to verify one candidate. Returns a dict with verdict/explanation/confidence.

    Raises no exceptions - on LLM failure returns a fallback result whose
    verdict mirrors the pattern-level decision (mapped into the new
    inconsistent / unspecified / non_conflict vocabulary).
    After the Round 9 prune, all remaining patterns are two-clause comparisons.

    policy_texts: optional {pair_id: {"first_party": str, "third_party": str}} mapping
    used to extract surrounding context for each clause. When omitted the verifier
    falls back to the extracted source_text only (old behaviour).
    """
    pattern_id = item.get("pattern_id", "")
    s1 = item.get("statement_1", {})
    s2 = item.get("statement_2", {})
    s1_id = s1.get("id", item.get("inconsistency_id", ""))
    s2_id = s2.get("id", s1_id)

    cached = _load_cache(pattern_id, s1_id, s2_id)
    if cached is not None:
        return cached

    pair_id = item.get("pair_id", "")
    pattern_name = item.get("pattern_name", pattern_id)
    pattern_description = PATTERN_DESCRIPTIONS.get(pattern_id, "")
    s1_source = s1.get("policy_source", "")
    s2_source = s2.get("policy_source", "")

    s1_full = _resolve_policy_text(policy_texts, pair_id, s1_source)
    s2_full = _resolve_policy_text(policy_texts, pair_id, s2_source)
    s1_text = s1.get("source_text", "")
    s2_text = s2.get("source_text", "")
    context_1 = _extract_context(s1_full, s1_text) if s1_full else "(full policy text not available \N{EM DASH} use extracted clause only)"
    context_2 = _extract_context(s2_full, s2_text) if s2_full else "(full policy text not available \N{EM DASH} use extracted clause only)"
    nh_ctx = item.get("neighborhood_context", {})
    nh_context_str = _build_cluster_narrative(nh_ctx) if nh_ctx else ""

    # Inject supporting clauses directly into the context sections
    # so the verifier can reason about the full cluster evidence
    if nh_ctx:
        w_support = nh_ctx.get("website_supporting", [])
        v_support = nh_ctx.get("vendor_supporting", [])
        if w_support:
            extra_w = "\n\nOther relevant website clauses about this data type:\n"
            for s in w_support[:3]:
                text_part = s.split(": ", 1)[-1] if ": " in s else s
                extra_w += f'  > "{text_part}"\n'
            context_1 = context_1.rstrip() + extra_w
        if v_support:
            extra_v = "\n\nOther relevant vendor clauses about this data type:\n"
            for s in v_support[:3]:
                text_part = s.split(": ", 1)[-1] if ": " in s else s
                extra_v += f'  > "{text_part}"\n'
            context_2 = context_2.rstrip() + extra_v

    prompt = VERIFIER_PROMPT.format(
        pattern_id=pattern_id,
        pattern_name=pattern_name,
        pattern_description=pattern_description,
        policy_1_label=_policy_label(s1_source, pair_id),
        source_text_1=s1_text[:800],
        context_1=context_1[:1800],
        actor_1=_field(s1, "actor"),
        action_1=_field(s1, "action"),
        modality_1=_field(s1, "modality"),
        data_1=_field(s1, "data_object"),
        purpose_1=_field(s1, "purpose"),
        condition_1=_field(s1, "condition"),
        policy_2_label=_policy_label(s2_source, pair_id),
        source_text_2=s2_text[:800],
        context_2=context_2[:1800],
        actor_2=_field(s2, "actor"),
        action_2=_field(s2, "action"),
        modality_2=_field(s2, "modality"),
        data_2=_field(s2, "data_object"),
        purpose_2=_field(s2, "purpose"),
        condition_2=_field(s2, "condition"),
        pattern_explanation=item.get("explanation", "")[:400],
        neighborhood_context=nh_context_str,
    )

    # Retry loop combines API errors and structural-validation failures into
    # a single MAX_RETRIES budget. A model that returns parseable JSON but
    # omits `explanation` or emits non_conflict with category=none is treated
    # the same as an API error - re-prompt, don't accept it.
    last_reason = "no response"
    parsed: dict | None = None
    for attempt in range(MAX_RETRIES):
        raw_text = ""
        try:
            raw_text = _call_model(client, prompt)
        except Exception as exc:
            last_reason = f"API error: {exc}"
            delay = INITIAL_BACKOFF * (2 ** attempt)
            print(f"    Verifier API error (attempt {attempt+1}/{MAX_RETRIES}): {exc}. "
                  f"Retrying in {delay:.1f}s")
            time.sleep(delay)
            continue
        if not raw_text:
            last_reason = "empty response"
            continue
        candidate = _parse_verdict_response(raw_text)
        if candidate is None:
            last_reason = f"unparseable JSON: {raw_text[:120]}"
            print(f"    WARNING: Verifier response unparseable for {pattern_id} {s1_id} "
                  f"(attempt {attempt+1}/{MAX_RETRIES}): {raw_text[:120]}")
            time.sleep(INITIAL_BACKOFF)
            continue
        ok, reason = _validate_verdict_response(candidate)
        if not ok:
            last_reason = f"validation failed: {reason}"
            print(f"    WARNING: Verifier response invalid for {pattern_id} {s1_id} "
                  f"(attempt {attempt+1}/{MAX_RETRIES}): {reason}")
            time.sleep(INITIAL_BACKOFF)
            continue
        parsed = candidate
        break

    if parsed is None:
        # Explicit fallback. Unlike the old code, we do NOT copy the pattern's
        # own explanation into `llm_explanation` - that masked the failure. We
        # mark the row so downstream filters and audits can find rows that
        # never actually saw a valid LLM judgment. The fallback verdict is
        # always `unspecified` - we saw no valid LLM signal, so calling the
        # finding either inconsistent or non_conflict would overclaim.
        fallback = {
            "verdict": "unspecified",
            "explanation": f"[VERIFIER FALLBACK - {last_reason}]",
            "confidence": "low",
            "false_alarm_category": "none",
            "llm_verified": False,
        }
        # Intentionally NOT cached - a future run should retry.
        return fallback

    result = {
        "verdict": str(parsed["verdict"]).strip().lower(),
        "explanation": str(parsed["explanation"]).strip(),
        "confidence": str(parsed["confidence"]).strip().lower(),
        "false_alarm_category": str(parsed["false_alarm_category"]).strip().lower(),
        "llm_verified": True,
    }
    _save_cache(pattern_id, s1_id, s2_id, result)
    time.sleep(API_CALL_DELAY)
    return result




def verify_candidates(
    selected: list[dict],
    max_workers: int = 1,
    policy_texts: dict | None = None,
) -> list[dict]:
    """Verify a list of candidates with the LLM and annotate each with llm_* fields.

    Candidates classified as non_conflict are marked but NOT removed here -
    the caller decides whether to filter them out and backfill.

    Args:
        max_workers: Number of concurrent threads for API calls. Use 1 for
            sequential (default), 4-8 for concurrent Ollama Pro / cloud APIs.
        policy_texts: Optional {pair_id: {"first_party": str, "third_party": str}}
            mapping used to extract surrounding paragraphs for each clause.
            Strongly recommended - matches the deep-audit protocol where the
            auditor reads the full policy, not just the extracted clause.
    """
    print(f"\n[Verifier] Verifying {len(selected)} candidates with LLM "
          f"({_VERIFIER_BACKEND}, {max_workers} workers)...")
    client = _create_client()

    if max_workers <= 1:
        # Sequential mode (original behavior)
        results: list[dict] = []
        for index, item in enumerate(selected, start=1):
            pattern_id = item.get("pattern_id", "?")
            s1 = item.get("statement_1", {})
            s1_id = s1.get("id", item.get("inconsistency_id", ""))
            cache_label = "(cached)" if _load_cache(pattern_id, s1_id, s1_id) else ""
            print(f"  [{index}/{len(selected)}] {pattern_id} {item.get('pair_id','')} {cache_label}")
            verification = verify_candidate(item, client, policy_texts=policy_texts)
            annotated = dict(item)
            annotated["llm_verdict"] = verification["verdict"]
            annotated["llm_explanation"] = verification["explanation"]
            annotated["llm_confidence"] = verification["confidence"]
            annotated["llm_false_alarm_category"] = verification.get("false_alarm_category", "none")
            # Safe default: if the verification dict somehow lacks this key,
            # treat as NOT verified. Prior True-default masked malformed
            # fallbacks as genuine findings in downstream counts.
            annotated["llm_verified"] = bool(verification.get("llm_verified", False))
            results.append(annotated)
    else:
        # Concurrent mode - thread pool for I/O-bound API calls
        from concurrent.futures import ThreadPoolExecutor, as_completed
        import threading

        _lock = threading.Lock()
        _done = [0]

        def _verify_one(item: dict) -> dict:
            verification = verify_candidate(item, client, policy_texts=policy_texts)
            annotated = dict(item)
            annotated["llm_verdict"] = verification["verdict"]
            annotated["llm_explanation"] = verification["explanation"]
            annotated["llm_confidence"] = verification["confidence"]
            annotated["llm_false_alarm_category"] = verification.get("false_alarm_category", "none")
            # Safe default: if the verification dict somehow lacks this key,
            # treat as NOT verified. Prior True-default masked malformed
            # fallbacks as genuine findings in downstream counts.
            annotated["llm_verified"] = bool(verification.get("llm_verified", False))
            with _lock:
                _done[0] += 1
                if _done[0] % 10 == 0 or _done[0] == len(selected):
                    print(f"  [{_done[0]}/{len(selected)}] verified...", flush=True)
            return annotated

        results = []
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(_verify_one, item): i
                       for i, item in enumerate(selected)}
            # Collect in submission order
            ordered = [None] * len(selected)
            for future in as_completed(futures):
                idx = futures[future]
                ordered[idx] = future.result()
            results = ordered

    non_conflict_count = sum(1 for r in results if r["llm_verdict"] == "non_conflict")
    keeping = len(results) - non_conflict_count
    print(f"[Verifier] Stage 1 done. non_conflict: {non_conflict_count}, keeping: {keeping}")

    return results
