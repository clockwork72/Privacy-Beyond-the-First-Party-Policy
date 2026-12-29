"""CLI entry point for PoliReasoner."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from evaluation import run_evaluation
from pipeline import (
    run_batch,
    run_demo,
    run_gdpr_batch,
    run_gdpr_pair_comparison,
    run_pair,
    run_single_policy_gdpr,
)


def _read_text_file(path: str | Path) -> str:
    return Path(path).read_text(encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="PoliReasoner privacy policy inconsistency detector")
    subparsers = parser.add_subparsers(dest="command", required=True)

    pair_parser = subparsers.add_parser("pair", help="Process a single website/vendor pair")
    pair_parser.add_argument("--website", required=True, help="Path to first-party policy text file")
    pair_parser.add_argument("--vendor", required=True, help="Path to third-party vendor policy text file")
    pair_parser.add_argument("--vendor-name", required=True, help="Vendor name to label outputs")
    pair_parser.add_argument("--service-type", default="analytics", help="Relationship type, e.g. analytics")
    pair_parser.add_argument("--output", default=None, help="Output directory")
    pair_parser.add_argument("--pair-id", default="pair", help="Output pair identifier")

    batch_parser = subparsers.add_parser("batch", help="Process a CSV manifest of policy pairs")
    batch_parser.add_argument("--manifest", required=True, help="CSV manifest path")
    batch_parser.add_argument("--output", default=None, help="Output directory")

    demo_parser = subparsers.add_parser("demo", help="Run the built-in demo pair")
    demo_parser.add_argument("--output", default=None, help="Output directory")

    eval_parser = subparsers.add_parser("eval", help="Run offline evaluation and regression checks")
    eval_parser.add_argument("--output", default=None, help="Optional JSON report output path")
    eval_parser.add_argument(
        "--live-extraction",
        action="store_true",
        help="Also run live extraction checks when Anthropic SDK and API key are available",
    )

    gdpr_parser = subparsers.add_parser(
        "gdpr",
        help="GDPR-completeness on a single policy (no pair, no patterns, no verifier)",
    )
    gdpr_parser.add_argument("--policy", required=True, help="Path to policy text file")
    gdpr_parser.add_argument("--policy-id", default="policy", help="Label for output file name")
    gdpr_parser.add_argument(
        "--policy-source", default="first_party",
        choices=["first_party", "third_party"],
        help="Actor context for extraction (first_party or third_party)",
    )
    gdpr_parser.add_argument("--output", default=None, help="Output directory")

    gdpr_batch_parser = subparsers.add_parser(
        "gdpr-batch",
        help="GDPR-completeness on a manifest of standalone policies (csv: policy_id,policy_file[,policy_source])",
    )
    gdpr_batch_parser.add_argument("--manifest", required=True, help="CSV manifest path")
    gdpr_batch_parser.add_argument("--output", default=None, help="Output directory")

    gdpr_pair_parser = subparsers.add_parser(
        "gdpr-pair",
        help="GDPR-completeness DIFF on two policies (no patterns, no verifier) - "
             "exposes cross-policy asymmetries like dsr_gap",
    )
    gdpr_pair_parser.add_argument("--website", required=True, help="Path to first-party policy text file")
    gdpr_pair_parser.add_argument("--vendor", required=True, help="Path to second policy text file (third-party by default)")
    gdpr_pair_parser.add_argument("--pair-id", default="pair", help="Label for the pair output JSON")
    gdpr_pair_parser.add_argument("--website-id", default="website", help="Label for the first policy")
    gdpr_pair_parser.add_argument("--vendor-id", default="vendor", help="Label for the second policy")
    gdpr_pair_parser.add_argument(
        "--second-role", default="third_party",
        choices=["third_party", "first_party", "second_party"],
        help="Actor context used when extracting PPS from the second policy. "
             "Default 'third_party' preserves website/vendor semantics; set to "
             "'first_party' or 'second_party' for arbitrary two-policy comparisons.",
    )
    gdpr_pair_parser.add_argument("--output", default=None, help="Output directory")

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "pair":
        run_pair(
            website_text=_read_text_file(args.website),
            vendor_text=_read_text_file(args.vendor),
            vendor_name=args.vendor_name,
            service_type=args.service_type,
            output_dir=args.output,
            pair_id=args.pair_id,
        )
        return 0

    if args.command == "batch":
        run_batch(args.manifest, output_dir=args.output)
        return 0

    if args.command == "demo":
        run_demo(output_dir=args.output)
        return 0

    if args.command == "eval":
        report = run_evaluation(
            output_path=args.output,
            include_live_extraction=args.live_extraction,
        )
        print(json.dumps(report, indent=2))
        return 0 if report["passed"] else 1

    if args.command == "gdpr":
        run_single_policy_gdpr(
            policy_text=_read_text_file(args.policy),
            policy_id=args.policy_id,
            policy_source=args.policy_source,
            output_dir=args.output,
        )
        return 0

    if args.command == "gdpr-batch":
        run_gdpr_batch(args.manifest, output_dir=args.output)
        return 0

    if args.command == "gdpr-pair":
        run_gdpr_pair_comparison(
            website_text=_read_text_file(args.website),
            vendor_text=_read_text_file(args.vendor),
            pair_id=args.pair_id,
            website_id=args.website_id,
            vendor_id=args.vendor_id,
            output_dir=args.output,
            second_role=args.second_role,
        )
        return 0

    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
