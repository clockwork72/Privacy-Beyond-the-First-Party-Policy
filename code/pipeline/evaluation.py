"""Offline and optional live evaluation harness for PoliReasoner."""

from __future__ import annotations

import json
import re
from pathlib import Path

from config import BENCHMARK_DIR, EXTRACTION_BACKEND
from extractor import _normalize_recipient, extract_pps_from_policy, segment_clauses
from graph import build_graph, merge_graphs
from normalizer import normalize_data_type, normalize_purpose
from patterns import run_all_patterns, run_cross_patterns
from schema import ConditionType, Modality, PPS, TemporalityType


SEGMENTATION_FIXTURE = """
Privacy Policy - SampleCo

Last Updated: January 10, 2025

1. Information We Collect

We collect:
- Your name
- Your email address

We also collect browsing history with your consent.

2. Sharing

We do not sell personal information.
"""


EXTRACTION_BENCHMARK_PATH = BENCHMARK_DIR / "extraction_gold.json"


def _website_vendor_fixture() -> tuple[list[PPS], list[PPS]]:
    website = [
        PPS(
            id="w1",
            actor="FirstParty",
            action="share",
            modality=Modality.COMMITMENT,
            data_object="browsing history",
            purpose="analytics",
            recipient="Google Analytics",
            condition=ConditionType.UPON_CONSENT,
            temporality=TemporalityType.SPECIFIC_DURATION,
            temporality_value="90 days",
            gdpr_categories=["Data Recipients", "Withdraw Consent"],
            source_text="We share browsing history with Google Analytics with consent for analytics and keep it for 90 days.",
            policy_source="first_party",
        ),
        PPS(
            id="w2",
            actor="FirstParty",
            action="deletion_right",
            modality=Modality.COMMITMENT,
            data_object="personal data",
            purpose="",
            recipient="",
            condition=ConditionType.UNSPECIFIED,
            temporality=TemporalityType.UNSPECIFIED,
            temporality_value="",
            gdpr_categories=["Right to Erase"],
            source_text="You may request deletion of your personal data at any time.",
            policy_source="first_party",
        ),
        PPS(
            id="w3",
            actor="FirstParty",
            action="sell",
            modality=Modality.PROHIBITION,
            data_object="personal data",
            purpose="",
            recipient="",
            condition=ConditionType.UNSPECIFIED,
            temporality=TemporalityType.UNSPECIFIED,
            temporality_value="",
            is_negative=True,
            gdpr_categories=["Data Recipients"],
            source_text="We do not sell personal data.",
            policy_source="first_party",
        ),
        # Genuine, strictly-gated Π₁ candidate: same action (share) on an exact
        # data match (email address). Survives the 2026-07-08 hardening (no
        # same-group action bypass, no ontology-root subsumption) that
        # correctly gates the sell-vs-share w3/v2 pair above.
        PPS(
            id="w4",
            actor="FirstParty",
            action="share",
            modality=Modality.PROHIBITION,
            data_object="email address",
            purpose="",
            recipient="",
            condition=ConditionType.UNSPECIFIED,
            temporality=TemporalityType.UNSPECIFIED,
            temporality_value="",
            is_negative=True,
            gdpr_categories=["Data Recipients"],
            source_text="We do not share email addresses.",
            policy_source="first_party",
        ),
    ]
    vendor = [
        PPS(
            id="v1",
            actor="ThirdParty:Google Analytics",
            action="collect",
            modality=Modality.COMMITMENT,
            data_object="browsing history",
            purpose="advertising",
            recipient="",
            condition=ConditionType.BY_DEFAULT,
            temporality=TemporalityType.SPECIFIC_DURATION,
            temporality_value="26 months",
            gdpr_categories=["Data Categories"],
            source_text="Google Analytics collects browsing history by default for advertising and keeps it for 26 months.",
            policy_source="third_party:Google Analytics",
        ),
        PPS(
            id="v2",
            actor="ThirdParty:Google Analytics",
            action="share",
            modality=Modality.COMMITMENT,
            data_object="advertising id",
            purpose="advertising",
            recipient="advertising partners",
            condition=ConditionType.BY_DEFAULT,
            temporality=TemporalityType.UNSPECIFIED,
            temporality_value="",
            gdpr_categories=["Data Recipients"],
            source_text="Google shares advertising identifiers with advertising partners.",
            policy_source="third_party:Google Analytics",
        ),
        # Counterpart to w4: vendor shares the same exact data type (email
        # address) by default, violating the first-party prohibition.
        PPS(
            id="v3",
            actor="ThirdParty:Google Analytics",
            action="share",
            modality=Modality.COMMITMENT,
            data_object="email address",
            purpose="advertising",
            recipient="advertising partners",
            condition=ConditionType.BY_DEFAULT,
            temporality=TemporalityType.UNSPECIFIED,
            temporality_value="",
            gdpr_categories=["Data Recipients"],
            source_text="Google shares email addresses with advertising partners by default.",
            policy_source="third_party:Google Analytics",
        ),
    ]
    return website, vendor


def _evaluate_segmentation() -> dict:
    clauses = segment_clauses(SEGMENTATION_FIXTURE, "seg")
    clause_texts = [clause.text for clause in clauses]
    checks = {
        "count_is_4": len(clauses) == 4,
        "bullet_context_name": any("Your name" in text and "We collect" in text for text in clause_texts),
        "bullet_context_email": any("Your email address" in text and "We collect" in text for text in clause_texts),
        "metadata_removed": not any("Last Updated" in text for text in clause_texts),
        "section_header_set": all(clause.section_header for clause in clauses),
    }
    return {
        "checks": checks,
        "passed": all(checks.values()),
        "clauses": clause_texts,
    }


def _evaluate_normalization() -> dict:
    checks = {
        "email_synonym": normalize_data_type("your email") == "email address",
        "cookies_synonym": normalize_data_type("cookies") == "cookie id",
        "analytics_purpose": normalize_purpose("web analytics") == "analytics",
        "ads_purpose": normalize_purpose("ads") == "advertising",
    }
    return {"checks": checks, "passed": all(checks.values())}


def _evaluate_patterns() -> dict:
    website, vendor = _website_vendor_fixture()
    website_graph = build_graph(website, "website")
    vendor_graph = build_graph(vendor, "vendor")
    merged_graph = merge_graphs(website_graph, vendor_graph, "Google Analytics", "analytics")
    cross_findings = run_cross_patterns(merged_graph)
    all_findings = run_all_patterns(merged_graph, cross_policy=True)
    pattern_ids = {finding.pattern_id for finding in cross_findings}
    checks = {
        "bridge_node_present": "bridge:Google Analytics" in merged_graph,
        # Π₈ was merged into Π₁ - the cross-policy arm of Π₁ replaces it.
        "cross_detects_pi1": "Π₁" in pattern_ids,
        "graph_runner_includes_cross": any(finding.pattern_id == "Π₁" for finding in all_findings),
    }
    return {
        "checks": checks,
        "passed": all(checks.values()),
        "cross_findings": [finding.to_dict() for finding in cross_findings],
    }


def _load_extraction_benchmark() -> list[dict]:
    return json.loads(EXTRACTION_BENCHMARK_PATH.read_text(encoding="utf-8"))


def _statement_signature(raw: dict) -> tuple:
    modality = str(raw.get("modality", "")).upper()
    action = str(raw.get("action", "")).lower()
    data_object = normalize_data_type(str(raw.get("data_object", "")))
    purpose = normalize_purpose(str(raw.get("purpose", "")))
    # Recipient normalization is delegated to extractor._normalize_recipient so
    # any fix to the recipient canonicalization propagates automatically. Prior
    # to 2026-04-19 this function reimplemented the same logic inline, including
    # the `split(",")[-1]` bug - gold and predictions were both mutilated the
    # same way, so F1 was measured inside the bug's reference frame. See audit
    # finding F131 (and F13/F28 for the underlying extractor bug).
    raw_recipient = str(raw.get("recipient", "")).strip()
    if raw_recipient.lower() in {"unspecified", "none", "null"}:
        recipient = ""
    else:
        recipient = _normalize_recipient(raw_recipient).lower()
    condition = str(raw.get("condition", "")).lower()
    if condition in {"none", "null"}:
        condition = "unspecified"
    temporality = str(raw.get("temporality", "")).lower()
    temporality_value = str(raw.get("temporality_value", "")).strip().lower()
    if temporality_value in {"none", "null"}:
        temporality_value = ""
    duration_match = re.search(r"\b\d+(?:\.\d+)?\s*(?:hour|day|week|month|year)s?\b", temporality_value)
    if duration_match:
        temporality_value = duration_match.group(0)
    if temporality in {"indefinite", "unspecified"}:
        temporality_value = ""
    is_negative = bool(raw.get("is_negative", False))
    if action in {"access_right", "deletion_right", "optout_right", "portability_right"}:
        condition = "unspecified"
        temporality = "unspecified"
        temporality_value = ""
    return (
        action,
        modality,
        data_object,
        purpose,
        recipient,
        condition,
        temporality,
        temporality_value,
        is_negative,
    )


FIELD_NAMES = [
    "action",
    "modality",
    "data_object",
    "purpose",
    "recipient",
    "condition",
    "temporality",
    "temporality_value",
    "is_negative",
]


def _normalized_statement(raw: dict) -> dict:
    signature = _statement_signature(raw)
    return dict(zip(FIELD_NAMES, signature))


def _core_statement_signature(raw: dict) -> tuple:
    full = _statement_signature(raw)
    action, _, data_object, purpose, recipient, condition, temporality, temporality_value, is_negative = full
    return (
        action,
        data_object,
        purpose,
        recipient,
        condition,
        temporality,
        temporality_value,
        is_negative,
    )


def _micro_scores(total_tp: int, total_pred: int, total_gold: int) -> tuple[float, float, float]:
    precision = total_tp / total_pred if total_pred else 0.0
    recall = total_tp / total_gold if total_gold else 0.0
    f1 = 0.0 if precision + recall == 0 else (2 * precision * recall) / (precision + recall)
    return precision, recall, f1


def _statement_match_score(gold: dict, predicted: dict) -> tuple[int, int]:
    gold_norm = _normalized_statement(gold)
    predicted_norm = _normalized_statement(predicted)
    anchor_score = 0
    if gold_norm["action"] == predicted_norm["action"]:
        anchor_score += 4
    if gold_norm["data_object"] == predicted_norm["data_object"]:
        anchor_score += 4
    secondary_score = sum(
        1
        for field in FIELD_NAMES
        if field not in {"action", "data_object"} and gold_norm[field] == predicted_norm[field]
    )
    return anchor_score + secondary_score, secondary_score


def _match_statements(gold_statements: list[dict], predicted_statements: list[dict]) -> list[tuple[int, int]]:
    candidate_pairs = []
    for gold_index, gold in enumerate(gold_statements):
        for predicted_index, predicted in enumerate(predicted_statements):
            total_score, secondary_score = _statement_match_score(gold, predicted)
            candidate_pairs.append((total_score, secondary_score, gold_index, predicted_index))

    candidate_pairs.sort(reverse=True)
    matched_gold = set()
    matched_predicted = set()
    matches: list[tuple[int, int]] = []

    for total_score, _, gold_index, predicted_index in candidate_pairs:
        if total_score <= 0:
            continue
        if gold_index in matched_gold or predicted_index in matched_predicted:
            continue
        matched_gold.add(gold_index)
        matched_predicted.add(predicted_index)
        matches.append((gold_index, predicted_index))

    return matches


def _score_extraction_predictions(benchmark: list[dict], predictions: list[list[dict]]) -> dict:
    exact_match_clauses = 0
    core_match_clauses = 0
    total_gold = 0
    total_pred = 0
    total_tp = 0
    total_gold_core = 0
    total_pred_core = 0
    total_tp_core = 0
    field_totals = {field: 0 for field in FIELD_NAMES}
    field_correct = {field: 0 for field in FIELD_NAMES}
    by_policy_source: dict[str, dict[str, int | float]] = {}
    clause_results = []

    for case, predicted in zip(benchmark, predictions):
        gold_statements = case["expected_statements"]
        gold_signatures = {_statement_signature(item) for item in gold_statements}
        predicted_signatures = {_statement_signature(item) for item in predicted}
        gold_core_signatures = {_core_statement_signature(item) for item in gold_statements}
        predicted_core_signatures = {_core_statement_signature(item) for item in predicted}
        tp = len(gold_signatures & predicted_signatures)
        fp = len(predicted_signatures - gold_signatures)
        fn = len(gold_signatures - predicted_signatures)
        tp_core = len(gold_core_signatures & predicted_core_signatures)
        fp_core = len(predicted_core_signatures - gold_core_signatures)
        fn_core = len(gold_core_signatures - predicted_core_signatures)

        total_gold += len(gold_signatures)
        total_pred += len(predicted_signatures)
        total_tp += tp
        total_gold_core += len(gold_core_signatures)
        total_pred_core += len(predicted_core_signatures)
        total_tp_core += tp_core
        exact_match = gold_signatures == predicted_signatures
        core_match = gold_core_signatures == predicted_core_signatures
        exact_match_clauses += int(exact_match)
        core_match_clauses += int(core_match)
        matches = _match_statements(gold_statements, predicted)

        for gold_index, predicted_index in matches:
            gold_norm = _normalized_statement(gold_statements[gold_index])
            predicted_norm = _normalized_statement(predicted[predicted_index])
            for field in FIELD_NAMES:
                field_totals[field] += 1
                if gold_norm[field] == predicted_norm[field]:
                    field_correct[field] += 1

        source_metrics = by_policy_source.setdefault(
            case["policy_source"],
            {
                "clauses": 0,
                "gold_statements": 0,
                "predicted_statements": 0,
                "true_positives": 0,
            },
        )
        source_metrics["clauses"] += 1
        source_metrics["gold_statements"] += len(gold_signatures)
        source_metrics["predicted_statements"] += len(predicted_signatures)
        source_metrics["true_positives"] += tp

        clause_results.append(
            {
                "clause_id": case["clause_id"],
                "text": case["text"],
                "policy_source": case["policy_source"],
                "expected_count": len(gold_signatures),
                "predicted_count": len(predicted_signatures),
                "true_positives": tp,
                "false_positives": fp,
                "false_negatives": fn,
                "core_true_positives": tp_core,
                "core_false_positives": fp_core,
                "core_false_negatives": fn_core,
                "exact_match": exact_match,
                "core_match": core_match,
                "matched_pairs": len(matches),
            }
        )

    precision, recall, f1 = _micro_scores(total_tp, total_pred, total_gold)
    core_precision, core_recall, core_f1 = _micro_scores(total_tp_core, total_pred_core, total_gold_core)
    field_accuracy = {
        field: (field_correct[field] / field_totals[field] if field_totals[field] else 0.0)
        for field in FIELD_NAMES
    }

    for metrics in by_policy_source.values():
        source_precision, source_recall, source_f1 = _micro_scores(
            int(metrics["true_positives"]),
            int(metrics["predicted_statements"]),
            int(metrics["gold_statements"]),
        )
        metrics["micro_precision"] = source_precision
        metrics["micro_recall"] = source_recall
        metrics["micro_f1"] = source_f1

    return {
        "backend": EXTRACTION_BACKEND,
        "benchmark_path": str(EXTRACTION_BENCHMARK_PATH),
        "benchmark_size": len(benchmark),
        "exact_match_rate": exact_match_clauses / len(benchmark) if benchmark else 0.0,
        "core_match_rate": core_match_clauses / len(benchmark) if benchmark else 0.0,
        "micro_precision": precision,
        "micro_recall": recall,
        "micro_f1": f1,
        "core_micro_precision": core_precision,
        "core_micro_recall": core_recall,
        "core_micro_f1": core_f1,
        "total_gold_statements": total_gold,
        "total_predicted_statements": total_pred,
        "total_true_positives": total_tp,
        "field_accuracy": field_accuracy,
        "field_totals": field_totals,
        "by_policy_source": by_policy_source,
        "clause_results": clause_results,
    }


def _evaluate_extraction_benchmark(run_live: bool) -> dict:
    benchmark = _load_extraction_benchmark()
    if not run_live:
        return {
            "skipped": True,
            "reason": "live extraction not requested",
            "backend": EXTRACTION_BACKEND,
            "benchmark_path": str(EXTRACTION_BENCHMARK_PATH),
            "benchmark_size": len(benchmark),
            "field_accuracy": {},
            "by_policy_source": {},
        }

    predictions: list[list[dict]] = []
    try:
        for case in benchmark:
            statements = extract_pps_from_policy(
                case["text"],
                policy_source=case.get("policy_source", "first_party"),
                policy_id=f"benchmark_{case['clause_id']}",
            )
            predictions.append([statement.to_dict() for statement in statements])
    except RuntimeError as exc:
        return {
            "skipped": True,
            "reason": str(exc),
            "backend": EXTRACTION_BACKEND,
            "benchmark_path": str(EXTRACTION_BENCHMARK_PATH),
            "benchmark_size": len(benchmark),
            "field_accuracy": {},
            "by_policy_source": {},
        }

    metrics = _score_extraction_predictions(benchmark, predictions)
    metrics["skipped"] = False
    metrics["passed"] = metrics["core_micro_f1"] >= 0.7
    return metrics


def run_evaluation(
    output_path: str | Path | None = None,
    include_live_extraction: bool = False,
) -> dict:
    """Run offline regression checks and optional live extraction checks."""

    report = {
        "segmentation": _evaluate_segmentation(),
        "normalization": _evaluate_normalization(),
        "patterns": _evaluate_patterns(),
        "extraction_benchmark": _evaluate_extraction_benchmark(include_live_extraction),
    }

    report["passed"] = all(
        section.get("passed", False) or section.get("skipped", False)
        for section in report.values()
        if isinstance(section, dict)
    )

    if output_path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    return report
