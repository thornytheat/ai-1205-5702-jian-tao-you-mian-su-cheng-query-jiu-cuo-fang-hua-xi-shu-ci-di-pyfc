"""Acceptance tests for the audit-governance verification interface.

Covers the six business requirements from the rollout/audit scenario:

1. A 禁代单 records which rule edition/version/policy it used and whether the rule
   version is still recognizable / effective (rule lineage + recognition).
2. Rollback is an immediate barrier that purges old-rule caches and records a fence.
3. Under inquiry/rollback concurrency the system adjudicates computed-but-unjournaled
   receipts and gives ordering evidence.
4. A pure canary-percentage change keeps reusing the retrieval-correction lattice and
   wet-zone policy results (stable rule-content fingerprint).
5. After the dictionary moves through several editions, an original ban verdict is still
   reproducible from its immutable pinned snapshot/archive.
6. After rollback, newly received inquiries misusing a withdrawn rule are named by the
   verification report (concrete query/ban documents).
"""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from ceramic_tile_query.ceramic_audit_governance import AuditGovernanceService
from ceramic_tile_query.ceramic_audit_vault import CeramicAuditVaultService
from ceramic_tile_query.core import CeramicWalStore, read_json_file, resolve_project_root
from ceramic_tile_query.pipeline import CeramicQueryPipeline
from ceramic_tile_query.server import create_http_server
from ceramic_tile_query.tile_lexicon_rollout import TileLexiconRolloutService
from ceramic_tile_query.tile_alias_lattice import TileAliasLatticeService
from ceramic_tile_query.wetzone_ban_guard import WetZoneBanGuardService, WetZoneCandidateSpec
from ceramic_tile_query.porosity_fit_ranker import PorosityFitRankerService


SHOWER_BAN_QUERY = "亮面抛釉砖 吸水率3.5% R9 铺淋浴房地面防滑代用"


def find_canary_routing_key(pipeline: CeramicQueryPipeline, query_id: str = "Q-CANARY",
                           prefix: str = "FM-GOV") -> tuple[str, int]:
    """Return a pipeline routing key (foreman:query) that deterministically hits canary at 25%."""
    for i in range(500):
        foreman = f"{prefix}-{i}"
        key = f"{foreman}:{query_id}"
        decision = pipeline.rollout_service.route_query(key)
        if decision.is_canary:
            return foreman, decision.bucket
    raise AssertionError("no canary routing key found within 500 probes")


class TestBanRuleLineageAndRecognition(unittest.TestCase):
    """Requirement 1: audit interface must reveal the exact rule version and recognizability."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.pipeline = CeramicQueryPipeline(runtime_dir=self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_trace_ban_order_reveals_edition_version_policy_and_hash(self) -> None:
        result = self.pipeline.resolve_query(
            SHOWER_BAN_QUERY, query_id="Q-LINEAGE-1", foreman_id="FM-LINEAGE-1", zone_hint="SHOWER_FLOOR"
        )
        self.assertEqual(result["verdict"], "WETZONE_BANNED")
        ban_id = result["wetzone_ban_order"]["ban_order_id"]
        self.assertTrue(ban_id.startswith("BAN-"))

        trace = self.pipeline.governance_service.trace_ban_order(ban_order_id=ban_id)
        self.assertTrue(trace.found)
        self.assertEqual(trace.ledger_entry["query_id"], "Q-LINEAGE-1")
        rv = trace.rule_version
        self.assertEqual(rv["edition_id"], result["routing"]["selected_edition_id"])
        self.assertEqual(rv["config_hash"], result["routing"]["config_hash"])
        self.assertTrue(rv["rule_fingerprint"])
        self.assertEqual(rv["applied_policy_id"], result["wetzone_ban_order"]["applied_policy_id"])
        self.assertIsNotNone(rv["policy_snapshot"])
        self.assertEqual(rv["policy_snapshot"]["policy_id"], rv["applied_policy_id"])
        self.assertEqual(rv["candidate_spec"]["din_grade"], "R9")
        self.assertTrue(trace.chain_valid)
        # The seeded baseline/canary windows cover the 2026-12-05 evaluation date.
        self.assertEqual(trace.policy_window["state_at_eval_date"], "ACTIVE")
        self.assertIn(trace.recognition_status, {
            "RECOGNIZED_CURRENT_RULE",
            "RECOGNIZED_SUPERSEDED_VERSION",
            "RECOGNIZED_FROM_EDITION_ARCHIVE",
            "RECOGNIZED_WITHDRAWN_BY_ROLLBACK",
        })
        self.assertTrue(trace.order_recognizable)
        self.assertTrue(any("LEDGER_ENTRY" in b for b in trace.basis))
        self.assertTrue(any("POLICY_SNAPSHOT" in b for b in trace.basis))

        # The audit-vault facade exposes the same verification interface.
        via_audit = self.pipeline.audit_service.verify_ban_order(ban_order_id=ban_id)
        self.assertEqual(via_audit.recognition_status, trace.recognition_status)

    def test_trace_unknown_ban_returns_not_found_report(self) -> None:
        trace = self.pipeline.governance_service.trace_ban_order(ban_order_id="BAN-DOES-NOT-EXIST")
        self.assertFalse(trace.found)
        self.assertEqual(trace.recognition_status, "UNRECOGNIZABLE_MISSING_RULE_SNAPSHOT")
        with self.assertRaises(KeyError):
            self.pipeline.governance_service.reproduce_ban_order(ban_order_id="BAN-DOES-NOT-EXIST")

    def test_trace_after_rollback_marks_rule_withdrawn_but_order_still_recognizable(self) -> None:
        foreman, _bucket = find_canary_routing_key(self.pipeline, query_id="Q-WITHDRAWN-OLD", prefix="FM-LINE")
        result = self.pipeline.resolve_query(
            SHOWER_BAN_QUERY, query_id="Q-WITHDRAWN-OLD", foreman_id=foreman, zone_hint="SHOWER_FLOOR"
        )
        self.assertTrue(result["routing"]["is_canary"])
        ban_id = result["wetzone_ban_order"]["ban_order_id"]
        canary_id = result["routing"]["selected_edition_id"]

        receipt = self.pipeline.rollout_service.rollback("ed-2026-11-stable", reason="lineage_rollback")
        self.assertEqual(receipt.action, "ROLLBACK")
        self.assertIsNotNone(receipt.fence_id)

        trace = self.pipeline.governance_service.trace_ban_order(ban_order_id=ban_id)
        self.assertEqual(trace.recognition_status, "RECOGNIZED_WITHDRAWN_BY_ROLLBACK")
        self.assertTrue(trace.order_recognizable)
        self.assertFalse(trace.rule_currently_effective)
        self.assertEqual(
            trace.rule_version["edition_id"], canary_id
        )
        self.assertTrue(any("ROLLBACK_WITHDRAWAL" in b for b in trace.basis))
        # New routing after the barrier always lands on the baseline (pct=0).
        routed = self.pipeline.rollout_service.route_query(f"{foreman}:Q-WITHDRAWN-OLD")
        self.assertFalse(routed.is_canary)
        self.assertEqual(routed.selected_edition_id, "ed-2026-11-stable")


class TestVerdictReproducibilityAcrossDictionaryEditions(unittest.TestCase):
    """Requirement 5: several dictionary editions later, the original verdict replays identically."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.pipeline = CeramicQueryPipeline(runtime_dir=self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_original_ban_reproduces_after_multiple_dictionary_editions(self) -> None:
        foreman, _ = find_canary_routing_key(self.pipeline, query_id="Q-REPRO-1", prefix="FM-REPRO")
        result = self.pipeline.resolve_query(
            SHOWER_BAN_QUERY, query_id="Q-REPRO-1", foreman_id=foreman, zone_hint="SHOWER_FLOOR"
        )
        self.assertTrue(result["routing"]["is_canary"])
        ban_id = result["wetzone_ban_order"]["ban_order_id"]
        original_order = result["wetzone_ban_order"]

        # Dictionary evolves through two more editions: add an alias rule and touch policies.
        canary = self.pipeline.rollout_service.get_edition("ed-2026-12-canary")
        v2 = canary.version
        self.pipeline.rollout_service.adjust_canary_or_patch(
            edition_id=canary.edition_id,
            expected_version=v2,
            payload_patch={
                "alias_rules": canary.payload["alias_rules"]
                + [{"src": "金丝玉", "dst": "GOLD_JADE_POLISHED", "weight": 0.9, "slot": "FINISH"}]
            },
            reason="dictionary_edition_add_alias",
        )
        ed_v3 = self.pipeline.rollout_service.get_edition("ed-2026-12-canary")
        self.pipeline.rollout_service.adjust_canary_or_patch(
            edition_id=ed_v3.edition_id,
            expected_version=ed_v3.version,
            payload_patch={"wetzone_policies": ed_v3.payload["wetzone_policies"]},
            reason="dictionary_edition_policy_republish",
        )
        versions = self.pipeline.rollout_service.list_edition_versions("ed-2026-12-canary")
        self.assertGreaterEqual(len(versions), 3)
        self.assertEqual([v["version"] for v in versions], sorted(v["version"] for v in versions))

        report = self.pipeline.governance_service.reproduce_ban_order(ban_order_id=ban_id)
        self.assertTrue(report.matches, msg=f"differences={report.differences}")
        self.assertEqual(report.differences, ())
        self.assertTrue(report.replay_used_pinned_snapshot)
        reproduced = report.reproduced_ban_order
        self.assertEqual(reproduced["ban_order_id"], original_order["ban_order_id"])
        self.assertEqual(reproduced["allowed"], original_order["allowed"])
        self.assertEqual(reproduced["applied_policy_id"], original_order["applied_policy_id"])
        self.assertEqual(tuple(reproduced["violated_clauses"]), tuple(original_order["violated_clauses"]))
        self.assertEqual(reproduced["edition_id"], original_order["edition_id"])
        self.assertEqual(reproduced["config_hash"], original_order["config_hash"])

        # Batch replay of every ban document stays consistent.
        reports = self.pipeline.governance_service.reproduce_all_ban_orders()
        self.assertTrue(any(r.trace.ledger_entry["query_id"] == "Q-REPRO-1" and r.matches for r in reports))


class TestTrafficPercentageOnlyReuse(unittest.TestCase):
    """Requirement 4: pct-only adjustments must reuse lattice and wet-zone rule results."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store = CeramicWalStore(Path(self.tmp.name) / "rollout.sqlite3")
        self.lattice = TileAliasLatticeService()
        self.wetzone = WetZoneBanGuardService()
        self.ranker = PorosityFitRankerService()
        self.audit = CeramicAuditVaultService(self.store)
        self.gov = AuditGovernanceService(self.store)
        self.svc = TileLexiconRolloutService(
            store=self.store,
            lattice_service=self.lattice,
            wetzone_service=self.wetzone,
            ranker_service=self.ranker,
            audit_service=self.audit,
            governance_service=self.gov,
        )
        seed = read_json_file(resolve_project_root() / "sample_data" / "lexicon_editions_seed.json")
        catalog = read_json_file(resolve_project_root() / "sample_data" / "ceramic_sku_catalog.json")
        self.seed = seed
        self.catalog = catalog
        self.svc.seed_from_dict(seed)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_pct_only_change_evicts_no_rule_caches_and_content_reuses(self) -> None:
        ed = self.svc.get_edition("ed-2026-12-canary")
        self.lattice.load_edition_lattice(ed.edition_id, ed.config_hash, ed.payload["alias_rules"])
        self.wetzone.load_policies(ed.edition_id, ed.config_hash, ed.payload["wetzone_policies"])
        self.ranker.load_catalog(ed.edition_id, ed.config_hash, self.catalog)

        receipt = self.svc.adjust_canary_or_patch(
            edition_id=ed.edition_id,
            expected_version=ed.version,
            canary_pct=40,
            reason="only_adjust_rollout_ratio",
        )
        self.assertEqual(receipt.evicted_caches["tile_alias_lattice"], 0)
        self.assertEqual(receipt.evicted_caches["wetzone_ban_guard"], 0)
        # The ranking catalog cache still follows the config-hash invalidation contract.
        self.assertEqual(receipt.evicted_caches["porosity_fit_ranker"], 1)
        self.assertIn("RULE_CACHE_REUSED_ON_TRAFFIC_ONLY_CHANGE", receipt.diagnostics)
        self.assertEqual(receipt.cache_reuse["tile_alias_lattice"], "RULE_CONTENT_CACHE_RETAINED")
        self.assertEqual(receipt.canary_pct, 40)
        refreshed = self.svc.get_edition(ed.edition_id)
        self.assertEqual(refreshed.version, ed.version + 1)
        # Full config hash moves because it embeds traffic parameters...
        self.assertNotEqual(refreshed.config_hash, ed.config_hash)
        # ...but the rule-content fingerprint is stable.
        self.assertEqual(refreshed.rule_fingerprint, ed.rule_fingerprint)

        terms = [
            ("抛釉砖", "FINISH", "POLISHED_GLAZE"),
            ("R9", "SLIP", "R9(BAREFOOT_NONE)"),
            ("BIIa", "ABSORPTION", "BIIa(3.0%<E<=6.0%)"),
            ("SHOWER_FLOOR", "ZONE", "SHOWER_FLOOR"),
        ]
        old_res = self.lattice.decode(ed.edition_id, ed.config_hash, terms)
        new_res = self.lattice.decode(refreshed.edition_id, refreshed.config_hash, terms,
                                      rules=refreshed.payload["alias_rules"])
        self.assertTrue(old_res.cache_hit)
        self.assertTrue(new_res.cache_hit)
        self.assertIn("RULE_CONTENT_REUSED", new_res.diagnostics)
        self.assertEqual(
            new_res.best_hypothesis.equivalence_expression,
            old_res.best_hypothesis.equivalence_expression,
        )

        spec = WetZoneCandidateSpec(
            query_id="Q-REUSE", zone="SHOWER_FLOOR", din_grade="R9", barefoot_grade="NONE",
            absorption_pct=3.5, iso_absorption_band="BIIa", eval_date="2026-12-05",
        )
        old_order = self.wetzone.evaluate(spec, ed.edition_id, ed.config_hash,
                                          policies=ed.payload["wetzone_policies"])
        new_order = self.wetzone.evaluate(spec, refreshed.edition_id, refreshed.config_hash,
                                           policies=refreshed.payload["wetzone_policies"])
        self.assertTrue(old_order.cache_hit)
        self.assertTrue(new_order.cache_hit)
        self.assertFalse(new_order.allowed)
        self.assertEqual(new_order.applied_policy_id, old_order.applied_policy_id)
        self.assertEqual(tuple(new_order.violated_clauses), tuple(old_order.violated_clauses))

    def test_rule_content_patch_still_invalidates_rule_caches(self) -> None:
        ed = self.svc.get_edition("ed-2026-12-canary")
        self.lattice.load_edition_lattice(ed.edition_id, ed.config_hash, ed.payload["alias_rules"])
        self.wetzone.load_policies(ed.edition_id, ed.config_hash, ed.payload["wetzone_policies"])
        receipt = self.svc.adjust_canary_or_patch(
            edition_id=ed.edition_id,
            expected_version=ed.version,
            payload_patch={"temperature": 1.62},
            reason="tune_temperature",
        )
        self.assertEqual(receipt.evicted_caches["tile_alias_lattice"], 1)
        self.assertEqual(receipt.evicted_caches["wetzone_ban_guard"], 1)


class TestConcurrentReceiptAdjudication(unittest.TestCase):
    """Requirement 3: system adjudicates computed-but-unjournaled receipts with basis."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.pipeline = CeramicQueryPipeline(runtime_dir=self.tmp.name)
        self.gov = self.pipeline.governance_service

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _register(self, receipt_id_prefix: str, *, edition: str, pinned_pv: int | None,
                   verdict: str = "WETZONE_BANNED", ban_id: str | None = None) -> str:
        receipt = self.gov.register_receipt(
            query_id=f"Q-{receipt_id_prefix}",
            edition_id=edition,
            config_hash=self.pipeline.rollout_service.get_edition(edition).config_hash,
            rule_fingerprint=self.pipeline.rollout_service.get_edition(edition).rule_fingerprint,
            applied_policy_id="WZ-SHOWER-2026-C" if edition == "ed-2026-12-canary" else "WZ-SHOWER-2026",
            ban_order_id=ban_id or f"BAN-{receipt_id_prefix}",
            verdict=verdict,
            pinned_pointer_version=pinned_pv,
            pin_bucket=12,
            raw_query=SHOWER_BAN_QUERY,
            candidate_spec={
                "query_id": f"Q-{receipt_id_prefix}", "zone": "SHOWER_FLOOR", "din_grade": "R9",
                "barefoot_grade": "NONE", "absorption_pct": 3.5, "iso_absorption_band": "BIIa",
                "eval_date": "2026-12-05",
            },
            result_payload={"ban_order_id": ban_id or f"BAN-{receipt_id_prefix}", "verdict": verdict},
        )
        return receipt.receipt_id

    def test_adjudication_distinguishes_pre_barrier_valid_post_barrier_invalid_and_baseline(self) -> None:
        ptr_before = self.pipeline.rollout_service.get_rollout_status()["pointer"]
        self.assertEqual(ptr_before["pointer_version"], 1)

        pre_canary = self._register("PRE-CANARY", edition="ed-2026-12-canary", pinned_pv=1)
        post_canary = self._register("POST-CANARY", edition="ed-2026-12-canary", pinned_pv=2)
        baseline = self._register("BASELINE", edition="ed-2026-11-stable", pinned_pv=1,
                                 verdict="ALLOWED", ban_id=None)

        fence_receipt = self.pipeline.rollout_service.rollback("ed-2026-11-stable", reason="race_rollback")
        self.assertIsNotNone(fence_receipt.fence_id)

        report = self.gov.adjudicate_pending_receipts()
        self.assertEqual(report.total, 3)
        self.assertEqual(report.valid_count, 2)
        self.assertEqual(report.invalid_count, 1)
        by_query = {d.query_id: d for d in report.decisions}
        self.assertTrue(by_query["Q-PRE-CANARY"].valid)
        self.assertEqual(by_query["Q-PRE-CANARY"].reason_code, "PINNED_BEFORE_ROLLBACK_BARRIER")
        self.assertTrue(any(
            "ORDERING_EVIDENCE" in b and "pointer_version=1" in b and "pointer_version=2" in b
            for b in by_query["Q-PRE-CANARY"].basis
        ))
        self.assertFalse(by_query["Q-POST-CANARY"].valid)
        self.assertEqual(by_query["Q-POST-CANARY"].reason_code, "POST_ROLLBACK_WITHDRAWN_RULE")
        self.assertTrue(by_query["Q-BASELINE"].valid)
        self.assertEqual(by_query["Q-BASELINE"].reason_code, "RULE_CONTENT_STILL_EFFECTIVE")
        for decision in report.decisions:
            self.assertEqual(decision.fence_id, fence_receipt.fence_id)
            self.assertTrue(decision.basis)

        # Committing the valid baseline receipt journals it into the hash chain.
        commit_report = self.gov.adjudicate_pending_receipts(
            receipt_ids=[baseline], commit_valid=True
        )
        # It was already adjudicated above (status ADJUDICATED_VALID); commit path handles it.
        self.assertEqual(len(commit_report.committed_audit_entry_ids), 1)
        settled = self.gov.get_receipt(baseline)
        self.assertEqual(settled.status, "SETTLED")
        self.assertIsNotNone(settled.audit_entry_id)

        # Recording misuse for the invalid receipt writes a tamper-evident misuse event.
        misuse_report = self.gov.adjudicate_pending_receipts(
            receipt_ids=[post_canary], record_misuse=True
        )
        self.assertEqual(len(misuse_report.misuse_event_entry_ids), 1)
        rejected = self.gov.get_receipt(post_canary)
        self.assertEqual(rejected.status, "REJECTED")

        verification = self.pipeline.audit_service.verify_chain()
        self.assertTrue(verification.chain_valid)
        self.assertTrue(verification.conservation_ok)

    def test_real_thread_race_blocks_before_journal_then_adjudicates_pre_barrier_receipt_valid(self) -> None:
        """Deterministic race: worker finishes compute and blocks inside audit append while rollback lands."""
        foreman, _ = find_canary_routing_key(self.pipeline, query_id="Q-THREAD-RACE", prefix="FM-RACE")
        entered = threading.Event()
        release_journal = threading.Event()
        original_record = self.pipeline.audit_service.record_query_evaluation

        def blocked_record(*args, **kwargs):
            entered.set()
            self.assertTrue(release_journal.wait(timeout=10))
            return original_record(*args, **kwargs)

        self.pipeline.audit_service.record_query_evaluation = blocked_record  # type: ignore[assignment]
        outcome: dict[str, object] = {}

        def worker() -> None:
            try:
                outcome["result"] = self.pipeline.resolve_query(
                    SHOWER_BAN_QUERY, query_id="Q-THREAD-RACE", foreman_id=foreman, zone_hint="SHOWER_FLOOR"
                )
            except Exception as exc:  # pragma: no cover - failure path
                outcome["error"] = exc

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        try:
            self.assertTrue(entered.wait(timeout=10), "worker never reached journaling")
            # The computed receipt is registered and the ledger append is blocked:
            # exactly the "computed but not yet journaled" window.
            pending = self.gov.list_receipts(status="COMPUTED_PENDING_LEDGER")
            self.assertEqual(len(pending), 1)
            self.assertEqual(pending[0].pinned_pointer_version, 1)
            self.assertEqual(pending[0].edition_id, "ed-2026-12-canary")

            rollback_receipt = self.pipeline.rollout_service.rollback(
                "ed-2026-11-stable", reason="thread_race_rollback"
            )
            report = self.gov.adjudicate_pending_receipts()
            self.assertEqual(report.valid_count, 1)
            decision = report.decisions[0]
            self.assertEqual(decision.query_id, "Q-THREAD-RACE")
            self.assertTrue(decision.valid)
            self.assertEqual(decision.reason_code, "PINNED_BEFORE_ROLLBACK_BARRIER")
            self.assertEqual(decision.fence_id, rollback_receipt.fence_id)
        finally:
            release_journal.set()
            thread.join(timeout=10)

        self.assertNotIn("error", outcome, msg=str(outcome.get("error")))
        result = outcome["result"]
        self.assertEqual(result["verdict"], "WETZONE_BANNED")  # type: ignore[index]

        chain = self.pipeline.audit_service.verify_chain()
        self.assertTrue(chain.chain_valid)
        misuse = self.gov.find_rollback_misuse()
        # The race document was pinned before the barrier even though its ledger row
        # landed after the rollback event; it must not be named as post-rollback misuse.
        flagged_queries = {d.query_id for d in misuse.misused_documents}
        self.assertNotIn("Q-THREAD-RACE", flagged_queries)
        self.assertIn("Q-THREAD-RACE", {d["query_id"] for d in misuse.pre_fence_documents})


class TestPostRollbackMisuseVerification(unittest.TestCase):
    """Requirement 6: after rollback, verification names new inquiries misusing withdrawn rules."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.pipeline = CeramicQueryPipeline(runtime_dir=self.tmp.name)
        self.gov = self.pipeline.governance_service

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_misuse_report_names_post_fence_documents_and_separates_pre_fence_orders(self) -> None:
        foreman, _ = find_canary_routing_key(self.pipeline, query_id="Q-OLD-CANARY-BAN", prefix="FM-MISUSE")
        old = self.pipeline.resolve_query(
            SHOWER_BAN_QUERY, query_id="Q-OLD-CANARY-BAN", foreman_id=foreman, zone_hint="SHOWER_FLOOR"
        )
        self.assertTrue(old["routing"]["is_canary"])

        rollback = self.pipeline.rollout_service.rollback("ed-2026-11-stable", reason="stop_canary_rules")
        fence_id = rollback.fence_id

        # A newly received inquiry after the barrier is recorded as still using the
        # withdrawn canary rule (e.g. stale caller pin / direct evaluation path).
        canary = self.pipeline.rollout_service.get_edition("ed-2026-12-canary")
        self.pipeline.audit_service.record_query_evaluation(
            edition_id="ed-2026-12-canary",
            config_hash=canary.config_hash,
            query_id="Q-NEW-MISUSE-1",
            verdict="WETZONE_BANNED",
            payload={
                "ban_order_id": "BAN-NEW-MISUSE-1",
                "rule_provenance": {
                    "edition_id": "ed-2026-12-canary",
                    "edition_version": canary.version,
                    "config_hash": canary.config_hash,
                    "rule_fingerprint": canary.rule_fingerprint,
                    "applied_policy_id": "WZ-SHOWER-2026-C",
                    "routing": {"pointer_version": 2},
                    "policy_snapshot": {
                        "policy_id": "WZ-SHOWER-2026-C", "zone": "SHOWER_FLOOR",
                        "min_din_grade": "R11", "min_barefoot": "B",
                        "max_absorption_pct": 0.5,
                        "effective_from": "2026-01-01", "effective_to": "2027-01-01", "priority": 100,
                    },
                    "candidate_spec": {
                        "query_id": "Q-NEW-MISUSE-1", "zone": "SHOWER_FLOOR", "din_grade": "R9",
                        "barefoot_grade": "NONE", "absorption_pct": 3.5,
                        "iso_absorption_band": "BIIa", "eval_date": "2026-12-05",
                    },
                },
            },
        )

        report = self.gov.find_rollback_misuse(fence_id=fence_id)
        self.assertEqual(report.withdrawn_edition_id, "ed-2026-12-canary")
        self.assertEqual(report.rollback_entry_id, rollback.audit_entry_id)
        self.assertGreaterEqual(report.misuse_count, 1)
        queries = {d.query_id: d for d in report.misused_documents}
        self.assertIn("Q-NEW-MISUSE-1", queries)
        doc = queries["Q-NEW-MISUSE-1"]
        self.assertEqual(doc.ban_order_id, "BAN-NEW-MISUSE-1")
        self.assertEqual(doc.edition_id, "ed-2026-12-canary")
        self.assertIn("POST_ROLLBACK", doc.reason_code)
        self.assertTrue(doc.evidence)
        self.assertTrue(any("fence=" + fence_id in e for e in doc.evidence))
        # The pre-rollback canary ban is preserved as a legitimate historical document.
        pre_queries = {d["query_id"] for d in report.pre_fence_documents}
        self.assertIn("Q-OLD-CANARY-BAN", pre_queries)

        # The trace interface also flags the misused document as withdrawn-rule usage.
        trace = self.gov.trace_ban_order(ban_order_id="BAN-NEW-MISUSE-1")
        self.assertEqual(trace.recognition_status, "RECOGNIZED_WITHDRAWN_BY_ROLLBACK")
        self.assertTrue(any("POST_ROLLBACK_MISUSE_CANDIDATE" in b for b in trace.basis))

        # Governance overview aggregates everything for the verification endpoint.
        overview = self.pipeline.governance_overview()
        self.assertTrue(overview["chain_verification"]["chain_valid"])
        self.assertEqual(overview["fence_count"], 1)
        self.assertIsNotNone(overview["latest_rollback_misuse"])
        self.assertGreaterEqual(overview["latest_rollback_misuse"]["misuse_count"], 1)


class TestAuditGovernanceHttpAndCli(unittest.TestCase):
    """HTTP/CLI surface of the audit verification interface."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.runtime_dir = self.tmp.name
        self.server = create_http_server(host="127.0.0.1", port=0, runtime_dir=self.runtime_dir)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)
        self.tmp.cleanup()

    def _get(self, path: str):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def _post(self, path: str, payload: dict):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_routes_catalog_contains_governance_endpoints(self) -> None:
        _status, data = self._get("/routes")
        paths = {r["path"] for r in data["routes"]}
        for path in (
            "/api/v1/ceramic/audit/ban-trace",
            "/api/v1/ceramic/audit/ban-reproduce",
            "/api/v1/ceramic/audit/receipts",
            "/api/v1/ceramic/audit/receipts/adjudicate",
            "/api/v1/ceramic/audit/rollback-misuse",
            "/api/v1/ceramic/audit/governance",
        ):
            self.assertIn(path, paths)

    def test_http_trace_reproduce_adjudicate_misuse_flow(self) -> None:
        status, resolved = self._post("/api/v1/ceramic/pipeline/resolve", {
            "query_id": "Q-HTTP-GOV",
            "foreman_id": "FM-HTTP-GOV",
            "raw_query": SHOWER_BAN_QUERY,
            "zone_hint": "SHOWER_FLOOR",
        })
        self.assertEqual(status, 200, resolved)
        self.assertEqual(resolved["verdict"], "WETZONE_BANNED")
        ban_id = resolved["wetzone_ban_order"]["ban_order_id"]

        status, trace = self._get(f"/api/v1/ceramic/audit/ban-trace?ban_order_id={ban_id}")
        self.assertEqual(status, 200, trace)
        self.assertTrue(trace["found"])
        self.assertEqual(trace["rule_version"]["applied_policy_id"],
                         resolved["wetzone_ban_order"]["applied_policy_id"])

        status, replay = self._post("/api/v1/ceramic/audit/ban-reproduce", {"ban_order_id": ban_id})
        self.assertEqual(status, 200, replay)
        self.assertTrue(replay["matches"], replay.get("differences"))

        # Unknown ban -> 404 through the verification interface.
        status, missing = self._get("/api/v1/ceramic/audit/ban-trace?ban_order_id=BAN-NOPE")
        self.assertEqual(status, 404, missing)

        # Register a computed receipt and adjudicate (no fence yet -> valid/unaffected).
        bound_pipeline = self.server.RequestHandlerClass.pipeline
        baseline_ed = bound_pipeline.rollout_service.get_edition("ed-2026-11-stable")
        status, receipt = self._post("/api/v1/ceramic/audit/receipts/register", {
            "query_id": "Q-HTTP-RCPT",
            "edition_id": "ed-2026-11-stable",
            "config_hash": baseline_ed.config_hash,
            "rule_fingerprint": baseline_ed.rule_fingerprint,
            "verdict": "ALLOWED",
            "pinned_pointer_version": 1,
        })
        self.assertEqual(status, 200, receipt)
        self.assertTrue(receipt["receipt_id"].startswith("RCPT-"))
        status, report = self._post("/api/v1/ceramic/audit/receipts/adjudicate", {})
        self.assertEqual(status, 200, report)
        self.assertEqual(report["total"], 1)
        self.assertEqual(report["valid_count"], 1)

        # Rollback via the API, then register a post-barrier misuse receipt and adjudicate.
        status, rb = self._post("/api/v1/ceramic/rollout/transition", {
            "action": "rollback",
            "target_baseline_id": "ed-2026-11-stable",
            "reason": "http_governance_rollback",
        })
        self.assertEqual(status, 200, rb)
        self.assertIsNotNone(rb["fence_id"])

        canary = bound_pipeline.rollout_service.get_edition("ed-2026-12-canary")
        status, bad = self._post("/api/v1/ceramic/audit/receipts/register", {
            "query_id": "Q-HTTP-BAD-RCPT",
            "edition_id": "ed-2026-12-canary",
            "config_hash": canary.config_hash,
            "rule_fingerprint": canary.rule_fingerprint,
            "ban_order_id": "BAN-HTTP-BAD",
            "verdict": "WETZONE_BANNED",
            "pinned_pointer_version": 99,
        })
        self.assertEqual(status, 200, bad)

        # A newly received inquiry after the barrier is also journaled with the withdrawn rule.
        bound_pipeline.audit_service.record_query_evaluation(
            edition_id="ed-2026-12-canary",
            config_hash=canary.config_hash,
            query_id="Q-HTTP-MISUSE-DOC",
            verdict="WETZONE_BANNED",
            payload={
                "ban_order_id": "BAN-HTTP-MISUSE-DOC",
                "rule_provenance": {
                    "edition_id": "ed-2026-12-canary",
                    "config_hash": canary.config_hash,
                    "rule_fingerprint": canary.rule_fingerprint,
                    "applied_policy_id": "WZ-SHOWER-2026-C",
                    "routing": {"pointer_version": 2},
                },
            },
        )

        status, report = self._post("/api/v1/ceramic/audit/receipts/adjudicate", {
            "record_misuse": True,
        })
        self.assertEqual(status, 200, report)
        self.assertEqual(report["invalid_count"], 1)
        self.assertEqual(report["decisions"][0]["reason_code"], "POST_ROLLBACK_WITHDRAWN_RULE")
        self.assertEqual(len(report["misuse_event_entry_ids"]), 1)

        status, misuse = self._get("/api/v1/ceramic/audit/rollback-misuse")
        self.assertEqual(status, 200, misuse)
        doc_queries = {d["query_id"] for d in misuse["misused_documents"]}
        receipt_queries = {r["query_id"] for r in misuse["misused_receipts"]}
        self.assertIn("Q-HTTP-MISUSE-DOC", doc_queries)
        self.assertIn("Q-HTTP-BAD-RCPT", receipt_queries)

        status, overview = self._get("/api/v1/ceramic/audit/governance")
        self.assertEqual(status, 200, overview)
        self.assertTrue(overview["chain_verification"]["chain_valid"])
        self.assertEqual(overview["fence_count"], 1)

    def test_cli_governance_overview_exits_zero(self) -> None:
        import contextlib
        import io

        from ceramic_tile_query.cli import main as cli_main

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["--runtime-dir", self.runtime_dir, "audit-governance"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertIn("chain_verification", data)
        self.assertEqual(data["fence_count"], 0)


if __name__ == "__main__":
    unittest.main()
