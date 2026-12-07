"""Command-line entrypoint for ceramic_tile_query."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from ceramic_tile_query.pipeline import CeramicQueryPipeline


def build_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser with demo, degraded, query, rollout, audit-verify, and serve."""
    parser = argparse.ArgumentParser(
        prog="ceramic-tile-query",
        description="Ceramic glaze dialect normalization, slip calibration, wet-zone ban guard, and canary rollout CLI.",
    )
    parser.add_argument("--runtime-dir", default=None, help="Writable directory for SQLite WAL and JSON exports.")
    parser.add_argument("--config", default=None, help="Path to ceramic lexicon defaults JSON config.")

    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("demo", help="Run full sample_data foreman query batch and emit manifest.")
    sub.add_parser("degraded", help="Run adversarial/degraded TRAP benchmark suite.")

    q_cmd = sub.add_parser("query", help="Resolve a single foreman ceramic query.")
    q_cmd.add_argument("--text", required=True, help="Raw foreman query text.")
    q_cmd.add_argument("--query-id", default="Q-CLI-01", help="Query identifier.")
    q_cmd.add_argument("--foreman-id", default="FM-CLI-01", help="Foreman routing key.")
    q_cmd.add_argument("--zone", default=None, help="Optional installation zone hint.")
    q_cmd.add_argument("--date", default="2026-12-05", help="Evaluation date YYYY-MM-DD.")

    r_cmd = sub.add_parser("rollout", help="Inspect or update canary lexicon edition rollout.")
    r_cmd.add_argument("--edition-id", default="ed-2026-12-canary", help="Target edition ID.")
    r_cmd.add_argument("--canary-pct", type=int, default=None, help="New canary traffic percentage [0..100].")
    r_cmd.add_argument("--expected-version", type=int, default=None, help="Optimistic lock expected version.")
    r_cmd.add_argument("--rollback-to", default=None, help="Baseline edition ID to roll back to.")

    sub.add_parser("audit-verify", help="Verify hash-chain integrity and count conservation of audit vault.")

    trace_cmd = sub.add_parser("audit-ban-trace", help="Trace the rule version behind a 禁代单 and recognizability.")
    trace_cmd.add_argument("--ban-order-id", default=None, help="Ban order id, e.g. BAN-XXXXXXXXXX.")
    trace_cmd.add_argument("--query-id", default=None, help="Query identifier.")
    trace_cmd.add_argument("--entry-id", default=None, help="Audit entry id.")
    trace_cmd.add_argument("--as-of", default=None, help="Optional YYYY-MM-DD recognition reference date.")

    replay_cmd = sub.add_parser("audit-ban-reproduce", help="Reproduce a historical ban verdict from its pinned snapshot.")
    replay_cmd.add_argument("--ban-order-id", default=None)
    replay_cmd.add_argument("--query-id", default=None)
    replay_cmd.add_argument("--entry-id", default=None)

    adjudicate_cmd = sub.add_parser("audit-adjudicate-receipts", help="Adjudicate computed-pending receipts vs rollback fences.")
    adjudicate_cmd.add_argument("--fence-id", default=None)
    adjudicate_cmd.add_argument("--receipt-id", action="append", default=None, help="Restrict to a receipt id (repeatable).")
    adjudicate_cmd.add_argument("--commit", action="store_true", help="Journal adjudicated-valid receipts.")
    adjudicate_cmd.add_argument("--record-misuse", action="store_true", help="Record RULE_MISUSE_DETECTED events for invalid receipts.")

    misuse_cmd = sub.add_parser("audit-rollback-misuse", help="Name post-rollback documents using withdrawn rules.")
    misuse_cmd.add_argument("--fence-id", default=None)

    sub.add_parser("audit-governance", help="Aggregate chain, fences, receipts, and misuse overview.")

    s_cmd = sub.add_parser("serve", help="Start pure-stdlib ThreadingHTTPServer JSON API.")
    s_cmd.add_argument("--host", default="0.0.0.0", help="Bind host address.")
    s_cmd.add_argument("--port", type=int, default=8000, help="Listen port.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Execute CLI subcommand and emit structured JSON output."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "serve":
        from ceramic_tile_query.server import run_server

        run_server(host=args.host, port=args.port, runtime_dir=args.runtime_dir, config_path=args.config)
        return 0

    pipeline = CeramicQueryPipeline(runtime_dir=args.runtime_dir, config_path=args.config)

    if args.command == "demo":
        output = pipeline.run_sample_batch()
    elif args.command == "degraded":
        output = pipeline.run_degraded_suite()
    elif args.command == "query":
        output = pipeline.resolve_query(
            raw_query=args.text,
            query_id=args.query_id,
            foreman_id=args.foreman_id,
            zone_hint=args.zone,
            eval_date=args.date,
        )
    elif args.command == "rollout":
        if args.rollback_to:
            receipt = pipeline.rollout_service.rollback(target_baseline_id=args.rollback_to)
            output = receipt.to_dict()
        elif args.canary_pct is not None and args.expected_version is not None:
            receipt = pipeline.rollout_service.adjust_canary_or_patch(
                edition_id=args.edition_id,
                expected_version=args.expected_version,
                canary_pct=args.canary_pct,
            )
            output = receipt.to_dict()
        else:
            output = pipeline.rollout_service.get_rollout_status()
    elif args.command == "audit-verify":
        output = pipeline.audit_service.verify_chain().to_dict()
    elif args.command == "audit-ban-trace":
        output = pipeline.governance_service.trace_ban_order(
            ban_order_id=args.ban_order_id,
            query_id=args.query_id,
            entry_id=args.entry_id,
            as_of=args.as_of,
        ).to_dict()
    elif args.command == "audit-ban-reproduce":
        output = pipeline.governance_service.reproduce_ban_order(
            ban_order_id=args.ban_order_id,
            query_id=args.query_id,
            entry_id=args.entry_id,
        ).to_dict()
    elif args.command == "audit-adjudicate-receipts":
        output = pipeline.governance_service.adjudicate_pending_receipts(
            fence_id=args.fence_id,
            receipt_ids=args.receipt_id,
            commit_valid=args.commit,
            record_misuse=args.record_misuse,
        ).to_dict()
    elif args.command == "audit-rollback-misuse":
        output = pipeline.governance_service.find_rollback_misuse(fence_id=args.fence_id).to_dict()
    elif args.command == "audit-governance":
        output = pipeline.governance_overview()
    else:
        parser.error(f"Unsupported command: {args.command}")
        return 2

    print(json.dumps(output, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
