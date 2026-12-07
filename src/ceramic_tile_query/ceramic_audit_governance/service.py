"""Audit governance service: rule-version lineage, receipt adjudication, replay, misuse.

This service is the system-side adjudicator for the rollout/audit lifecycle:

* ``trace_ban_order`` answers which rule edition/version a 禁代单 used and whether
  that rule version is still recognizable or currently effective.
* ``adjudicate_pending_receipts`` decides which computed-but-unjournaled receipts
  remain valid when a rollback barrier lands concurrently, with ordering evidence.
* ``reproduce_ban_order`` replays a historical verdict from the immutable rule
  snapshot pinned inside the hash-chained ledger (dictionary may have moved on).
* ``find_rollback_misuse`` names the concrete post-rollback documents that used a
  withdrawn rule.
"""

from __future__ import annotations

import dataclasses
from datetime import date, datetime, timezone
from typing import Any, Sequence

from ceramic_tile_query.ceramic_audit_governance.contracts import (
    DECISION_INVALID,
    DECISION_VALID,
    REASON_EDITION_NOT_WITHDRAWN,
    REASON_PINNED_BEFORE_ROLLBACK_BARRIER,
    REASON_PIN_ORDER_UNKNOWN_TIMING,
    REASON_POST_FENCE_LEDGER_SEQ,
    REASON_POST_ROLLBACK_WITHDRAWN_RULE,
    REASON_PRE_FENCE_LEDGER_SEQ,
    REASON_RULE_CONTENT_STILL_EFFECTIVE,
    RECOGNITION_ARCHIVED,
    RECOGNITION_CHAIN_BROKEN,
    RECOGNITION_CURRENT,
    RECOGNITION_SUPERSEDED,
    RECOGNITION_UNRECOGNIZABLE,
    RECOGNITION_WITHDRAWN,
    RECEIPT_ADJUDICATED_INVALID,
    RECEIPT_ADJUDICATED_VALID,
    RECEIPT_COMPUTED_PENDING,
    RECEIPT_REJECTED,
    RECEIPT_SETTLED,
    AdjudicationReport,
    BanReproductionReport,
    ComputedReceipt,
    MisuseDocument,
    ReceiptAdjudication,
    RollbackFence,
    RollbackMisuseReport,
    RuleVersionTrace,
)
from ceramic_tile_query.ceramic_audit_governance.governance_store import GovernanceStore
from ceramic_tile_query.core import CeramicWalStore, compute_edition_rule_fingerprint
from ceramic_tile_query.wetzone_ban_guard.contracts import WetZoneCandidateSpec, WetZonePolicy
from ceramic_tile_query.wetzone_ban_guard.wet_compliance import evaluate_wet_compliance

_BAN_ID_PAYLOAD_KEYS = (
    "ban_order_id",
    ("rule_provenance", "ban_order", "ban_order_id"),
    ("wetzone_ban_order", "ban_order_id"),
    ("wetzone", "ban_order_id"),
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _dig_key(payload: dict[str, Any], path: str | tuple[str, ...]) -> Any:
    keys = (path,) if isinstance(path, str) else tuple(path)
    cur: Any = payload
    for key in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


def extract_ban_order_id(payload: dict[str, Any] | None) -> str | None:
    """Find a ban order id anywhere in a ledger payload shape."""
    if not isinstance(payload, dict):
        return None
    for key in _BAN_ID_PAYLOAD_KEYS:
        value = _dig_key(payload, key)
        if value:
            return str(value)
    return None


def _parse_date(raw: str | None) -> date | None:
    if not raw:
        return None
    try:
        return date.fromisoformat(str(raw).strip())
    except ValueError:
        return None


class AuditGovernanceService:
    """System adjudicator and verification facade for audit-governance scenarios."""

    def __init__(self, store: CeramicWalStore, audit_service: Any | None = None) -> None:
        # Lazy sibling imports keep the governance package importable in any order
        # without an import cycle with ceramic_audit_vault / tile_lexicon_rollout.
        from ceramic_tile_query.ceramic_audit_vault.vault_journal import CeramicVaultJournal
        from ceramic_tile_query.tile_lexicon_rollout.canary_store import CanaryEditionStore

        self._store = store
        self._gov = GovernanceStore(store)
        self._journal = CeramicVaultJournal(store)
        self._editions = CanaryEditionStore(store)
        self._audit_service = audit_service

    # ------------------------------------------------------------- fences

    def record_rollback_fence(
        self,
        *,
        target_edition_id: str,
        withdrawn_edition_id: str | None,
        target_config_hash: str,
        withdrawn_config_hash: str | None = None,
        pointer_version_before: int | None = None,
        pointer_version_after: int | None = None,
        reason: str = "manual_rollback",
        action: str = "ROLLBACK",
    ) -> RollbackFence:
        """Persist the rollback ordering barrier used by receipt adjudication."""
        return self._gov.insert_fence(
            action=action,
            target_edition_id=target_edition_id,
            withdrawn_edition_id=withdrawn_edition_id,
            target_config_hash=target_config_hash,
            withdrawn_config_hash=withdrawn_config_hash,
            pointer_version_before=pointer_version_before,
            pointer_version_after=pointer_version_after,
            reason=reason,
        )

    def attach_fence_audit(self, fence_id: str, audit_entry_id: str, audit_seq_id: int) -> None:
        self._gov.attach_fence_audit(fence_id, audit_entry_id, audit_seq_id)

    def list_rollback_fences(self) -> list[RollbackFence]:
        return self._gov.list_fences()

    # ----------------------------------------------------------- receipts

    def register_receipt(
        self,
        *,
        query_id: str,
        edition_id: str,
        config_hash: str,
        routing_key: str = "",
        foreman_id: str = "",
        edition_version: int | None = None,
        rule_fingerprint: str = "",
        applied_policy_id: str | None = None,
        ban_order_id: str | None = None,
        verdict: str = "",
        pinned_pointer_version: int | None = None,
        pin_bucket: int | None = None,
        raw_query: str = "",
        candidate_spec: dict[str, Any] | None = None,
        result_payload: dict[str, Any] | None = None,
        status: str = RECEIPT_COMPUTED_PENDING,
    ) -> ComputedReceipt:
        """Register a computed receipt that has not yet been journaled."""
        return self._gov.insert_receipt(
            query_id=query_id,
            routing_key=routing_key or f"{foreman_id}:{query_id}",
            foreman_id=foreman_id,
            edition_id=edition_id,
            edition_version=edition_version,
            config_hash=config_hash,
            rule_fingerprint=rule_fingerprint,
            applied_policy_id=applied_policy_id,
            ban_order_id=ban_order_id,
            verdict=verdict,
            pinned_pointer_version=pinned_pointer_version,
            pin_bucket=pin_bucket,
            raw_query=raw_query,
            candidate_spec=candidate_spec or {},
            result_payload=result_payload or {},
            status=status,
        )

    def register_receipt_dict(self, data: dict[str, Any]) -> ComputedReceipt:
        """Register a receipt from an HTTP/JSON request body with tolerant keys."""
        return self.register_receipt(
            query_id=str(data.get("query_id") or "Q-RECEIPT"),
            edition_id=str(data["edition_id"]),
            config_hash=str(data["config_hash"]),
            routing_key=str(data.get("routing_key") or ""),
            foreman_id=str(data.get("foreman_id") or ""),
            edition_version=data.get("edition_version"),
            rule_fingerprint=str(data.get("rule_fingerprint") or ""),
            applied_policy_id=data.get("applied_policy_id"),
            ban_order_id=data.get("ban_order_id"),
            verdict=str(data.get("verdict") or ""),
            pinned_pointer_version=data.get("pinned_pointer_version"),
            pin_bucket=data.get("pin_bucket"),
            raw_query=str(data.get("raw_query") or ""),
            candidate_spec=data.get("candidate_spec") or {},
            result_payload=data.get("result_payload") or data.get("audit_payload") or {},
            status=str(data.get("status") or RECEIPT_COMPUTED_PENDING),
        )

    def list_receipts(self, status: str | None = None, limit: int = 500) -> list[ComputedReceipt]:
        return self._gov.list_receipts(status=status, limit=limit)

    def get_receipt(self, receipt_id: str) -> ComputedReceipt:
        receipt = self._gov.get_receipt(receipt_id)
        if receipt is None:
            raise KeyError(f"RECEIPT_NOT_FOUND: {receipt_id}")
        return receipt

    def settle_receipt(self, receipt_id: str, audit_entry_id: str, audit_seq_id: int) -> None:
        self._gov.settle_receipt(receipt_id, audit_entry_id=audit_entry_id, audit_seq_id=audit_seq_id)

    # ------------------------------------------------------ adjudication

    def _select_fence(self, receipt: ComputedReceipt, fence_id: str | None) -> RollbackFence | None:
        if fence_id is not None:
            fence = self._gov.get_fence(fence_id)
            if fence is None:
                raise KeyError(f"ROLLBACK_FENCE_NOT_FOUND: {fence_id}")
            return fence
        fences = self._gov.list_fences()
        withdrawals = [f for f in fences if f.withdrawn_edition_id == receipt.edition_id]
        if withdrawals:
            return withdrawals[-1]
        return fences[-1] if fences else None

    def _decide(
        self, receipt: ComputedReceipt, fence: RollbackFence | None
    ) -> tuple[str, bool, str, str, list[str]]:
        """Return (decision, valid, reason_code, message, basis)."""
        rule_version = {
            "edition_id": receipt.edition_id,
            "edition_version": receipt.edition_version,
            "config_hash": receipt.config_hash,
            "rule_fingerprint": receipt.rule_fingerprint,
            "applied_policy_id": receipt.applied_policy_id,
            "ban_order_id": receipt.ban_order_id,
        }
        basis: list[str] = [
            (
                f"RECEIPT_PIN: receipt_id={receipt.receipt_id} seq={receipt.receipt_seq} "
                f"query_id={receipt.query_id} edition={receipt.edition_id} "
                f"version={receipt.edition_version} config_hash={receipt.config_hash[:12]} "
                f"rule_fp={receipt.rule_fingerprint[:12] or 'NA'} "
                f"pinned_pointer_version={receipt.pinned_pointer_version} bucket={receipt.pin_bucket} "
                f"computed_at={receipt.computed_at}"
            ),
            f"RULE_VERSION_SNAPSHOT_PINNED: {rule_version}",
        ]
        if receipt.audit_entry_id is not None:
            basis.append(
                f"RECEIPT_ALREADY_JOURNALED: audit_entry_id={receipt.audit_entry_id} seq={receipt.audit_seq_id}"
            )

        if fence is None:
            basis.append("NO_ROLLBACK_FENCE: 不存在回滚屏障，回执所用规则未被任何回滚撤下")
            return (
                DECISION_VALID,
                True,
                REASON_EDITION_NOT_WITHDRAWN,
                "无回滚屏障；回执固定的规则版本仍然是系统认可的规则。",
                basis,
            )

        basis.append(
            f"ROLLBACK_FENCE: fence_id={fence.fence_id} seq={fence.fence_seq} action={fence.action} "
            f"target={fence.target_edition_id} withdrawn={fence.withdrawn_edition_id} "
            f"pointer_version=[{fence.pointer_version_before}->{fence.pointer_version_after}] "
            f"audit_seq={fence.audit_seq_id} committed_at={fence.created_at} reason={fence.reason}"
        )

        if receipt.edition_id != fence.withdrawn_edition_id:
            if receipt.edition_id == fence.target_edition_id:
                basis.append(
                    f"RULE_CONTENT_STILL_EFFECTIVE: 回执使用回滚目标基线 {fence.target_edition_id}，"
                    "回滚后仍是生效规则"
                )
                return (
                    DECISION_VALID,
                    True,
                    REASON_RULE_CONTENT_STILL_EFFECTIVE,
                    "回执使用的是回滚后继续生效的目标基线规则，结果有效可落账。",
                    basis,
                )
            basis.append(
                f"EDITION_NOT_WITHDRAWN: 回执版本 {receipt.edition_id} 不在屏障撤下范围 "
                f"({fence.withdrawn_edition_id}) 内"
            )
            return (
                DECISION_VALID,
                True,
                REASON_EDITION_NOT_WITHDRAWN,
                "回执所用规则版本未被本次回滚撤下，结果有效。",
                basis,
            )

        # The receipt pinned the withdrawn edition: linearize via pointer generation.
        pin_pv = receipt.pinned_pointer_version
        after_pv = fence.pointer_version_after
        if pin_pv is not None and after_pv is not None:
            if pin_pv < after_pv:
                basis.append(
                    f"ORDERING_EVIDENCE: routing pin pointer_version={pin_pv} < rollback barrier "
                    f"pointer_version={after_pv}；询单路由(规则选择)线性化点早于回滚提交，"
                    "计算所依据的是询单接入时仍有效的旧规快照"
                )
                if receipt.audit_seq_id is not None and fence.audit_seq_id is not None:
                    basis.append(
                        f"LEDGER_ORDER_CORROBORATION: receipt audit seq={receipt.audit_seq_id} "
                        f"vs rollback ledger seq={fence.audit_seq_id}"
                    )
                return (
                    DECISION_VALID,
                    True,
                    REASON_PINNED_BEFORE_ROLLBACK_BARRIER,
                    "回执在回滚屏障之前已固定撤下版本的规则快照，属于并发窗口期内按当时有效规则"
                    "算出的回执，仍有效，可带裁决依据落账。",
                    basis,
                )
            basis.append(
                f"ORDERING_EVIDENCE: routing pin pointer_version={pin_pv} >= rollback barrier "
                f"pointer_version={after_pv}；回滚生效后路由/固定仍指向已撤下版本 "
                f"{fence.withdrawn_edition_id}"
            )
            return (
                DECISION_INVALID,
                False,
                REASON_POST_ROLLBACK_WITHDRAWN_RULE,
                "回滚生效后该回执仍使用已撤下的规则版本，不应作为有效回执落账，需核验并点单。",
                basis,
            )

        # No logical pointer generation on the receipt: fall back to commit timestamps.
        if receipt.computed_at <= fence.created_at:
            basis.append(
                f"TIMESTAMP_FALLBACK: computed_at={receipt.computed_at} <= fence_committed_at={fence.created_at}"
            )
            return (
                DECISION_VALID,
                True,
                REASON_PINNED_BEFORE_ROLLBACK_BARRIER,
                "按计算完成时间，回执完成于回滚提交之前，认定为屏障前有效回执。",
                basis,
            )
        basis.append(
            f"TIMESTAMP_FALLBACK: computed_at={receipt.computed_at} > fence_committed_at={fence.created_at}；"
            "且回执缺少 pointer_version 排序证据"
        )
        return (
            DECISION_INVALID,
            False,
            REASON_PIN_ORDER_UNKNOWN_TIMING,
            "回执完成时间晚于回滚屏障且无法证明其规则固定早于回滚，判定为回滚后误用撤下规则。",
            basis,
        )

    def adjudicate_receipt(self, receipt_id: str, fence_id: str | None = None) -> ReceiptAdjudication:
        """Adjudicate a single receipt against the relevant rollback fence."""
        receipt = self.get_receipt(receipt_id)
        fence = self._select_fence(receipt, fence_id)
        decision, valid, reason_code, message, basis = self._decide(receipt, fence)
        adj = ReceiptAdjudication(
            receipt_id=receipt.receipt_id,
            query_id=receipt.query_id,
            decision=decision,
            valid=valid,
            reason_code=reason_code,
            reason_message=message,
            basis=tuple(basis),
            adjudicated_at=_now_iso(),
            fence_id=fence.fence_id if fence is not None else None,
            rule_version={
                "edition_id": receipt.edition_id,
                "edition_version": receipt.edition_version,
                "config_hash": receipt.config_hash,
                "rule_fingerprint": receipt.rule_fingerprint,
                "applied_policy_id": receipt.applied_policy_id,
            },
        )
        self._gov.save_adjudication(
            receipt.receipt_id,
            status=RECEIPT_ADJUDICATED_VALID if valid else RECEIPT_ADJUDICATED_INVALID,
            adjudication=adj.to_dict(),
            fence_id=adj.fence_id,
        )
        return adj

    def adjudicate_pending_receipts(
        self,
        fence_id: str | None = None,
        receipt_ids: Sequence[str] | None = None,
        commit_valid: bool = False,
        record_misuse: bool = False,
    ) -> AdjudicationReport:
        """Adjudicate all computed-pending receipts (or the given ids) and optionally settle them."""
        if receipt_ids:
            receipts = [self.get_receipt(rid) for rid in receipt_ids]
        else:
            receipts = self._gov.list_receipts(status=RECEIPT_COMPUTED_PENDING)

        decisions: list[ReceiptAdjudication] = []
        committed_ids: list[str] = []
        misuse_event_ids: list[str] = []
        for receipt in receipts:
            adj = self.adjudicate_receipt(receipt.receipt_id, fence_id=fence_id)
            decisions.append(adj)
            refreshed = self.get_receipt(receipt.receipt_id)
            if adj.valid and commit_valid and refreshed.status in {
                RECEIPT_COMPUTED_PENDING,
                RECEIPT_ADJUDICATED_VALID,
            }:
                entry = self.commit_receipt(receipt.receipt_id)
                committed_ids.append(entry.entry_id)
            elif (not adj.valid) and record_misuse:
                event = self._record_misuse_event(refreshed, adj)
                misuse_event_ids.append(event.entry_id)

        return AdjudicationReport(
            adjudicated_at=_now_iso(),
            total=len(decisions),
            valid_count=sum(1 for d in decisions if d.valid),
            invalid_count=sum(1 for d in decisions if not d.valid),
            decisions=tuple(decisions),
            fence_id=fence_id or (decisions[0].fence_id if decisions else None),
            committed_audit_entry_ids=tuple(committed_ids),
            misuse_event_entry_ids=tuple(misuse_event_ids),
        )

    def commit_receipt(self, receipt_id: str) -> Any:
        """Journal an adjudicated-valid receipt as a QUERY_EVALUATED ledger record."""
        receipt = self.get_receipt(receipt_id)
        adjudication = receipt.adjudication
        if receipt.status == RECEIPT_COMPUTED_PENDING or adjudication is None:
            adj = self.adjudicate_receipt(receipt_id)
            if not adj.valid:
                raise ValueError(
                    f"RECEIPT_NOT_VALID: {receipt_id} reason={adj.reason_code}"
                )
            adjudication = adj.to_dict()
        elif not adjudication.get("valid", False):
            raise ValueError(
                f"RECEIPT_NOT_VALID: {receipt_id} reason={adjudication.get('reason_code')}"
            )

        payload = dict(receipt.result_payload or {})
        payload["receipt_id"] = receipt.receipt_id
        payload["receipt_adjudication"] = adjudication
        if "rule_provenance" not in payload:
            payload["rule_provenance"] = {
                "edition_id": receipt.edition_id,
                "edition_version": receipt.edition_version,
                "config_hash": receipt.config_hash,
                "rule_fingerprint": receipt.rule_fingerprint,
                "applied_policy_id": receipt.applied_policy_id,
                "ban_order_id": receipt.ban_order_id,
                "candidate_spec": receipt.candidate_spec,
            }
        entry = self._journal.append_record(
            event_type="QUERY_EVALUATED",
            edition_id=receipt.edition_id,
            config_hash=receipt.config_hash,
            query_id=receipt.query_id,
            verdict=receipt.verdict or "ALLOWED",
            payload=payload,
        )
        self._gov.settle_receipt(
            receipt.receipt_id,
            audit_entry_id=entry.entry_id,
            audit_seq_id=entry.seq_id,
            status=RECEIPT_SETTLED,
        )
        return entry

    def _record_misuse_event(self, receipt: ComputedReceipt, adj: ReceiptAdjudication) -> Any:
        payload = {
            "receipt_id": receipt.receipt_id,
            "query_id": receipt.query_id,
            "ban_order_id": receipt.ban_order_id,
            "edition_id": receipt.edition_id,
            "config_hash": receipt.config_hash,
            "rule_fingerprint": receipt.rule_fingerprint,
            "applied_policy_id": receipt.applied_policy_id,
            "verdict": receipt.verdict,
            "fence_id": adj.fence_id,
            "reason_code": adj.reason_code,
            "basis": list(adj.basis),
        }
        entry = self._journal.append_record(
            event_type="RULE_MISUSE_DETECTED",
            edition_id=receipt.edition_id,
            config_hash=receipt.config_hash,
            query_id=receipt.query_id,
            verdict="WITHDRAWN_RULE_MISUSE",
            payload=payload,
        )
        self._gov.save_adjudication(
            receipt.receipt_id,
            status=RECEIPT_REJECTED,
            adjudication={**adj.to_dict(), "misuse_event_entry_id": entry.entry_id},
            fence_id=adj.fence_id,
        )
        return entry

    # ------------------------------------------------------------- tracing

    def _find_query_entry(
        self,
        entries: Sequence[Any],
        *,
        ban_order_id: str | None,
        query_id: str | None,
        entry_id: str | None,
    ) -> Any | None:
        if entry_id:
            for entry in entries:
                if entry.entry_id == entry_id:
                    return entry
        ban_match: Any | None = None
        query_match: Any | None = None
        for entry in entries:  # ascending seq
            if ban_order_id and extract_ban_order_id(entry.payload) == ban_order_id:
                if ban_match is None:
                    ban_match = entry
            if query_id and entry.query_id == query_id:
                query_match = entry
        if ban_order_id:
            return ban_match or query_match
        if query_id:
            return query_match
        return None

    def _resolve_pinned_rule(
        self, entry: Any, provenance: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str]:
        policy = provenance.get("policy_snapshot") if isinstance(provenance, dict) else None
        spec = provenance.get("candidate_spec") if isinstance(provenance, dict) else None
        applied_policy_id = (
            provenance.get("applied_policy_id")
            if isinstance(provenance, dict)
            else None
        ) or entry.payload.get("applied_policy_id")

        source = "ledger_rule_provenance_snapshot"
        if not policy:
            try:
                versions = self._editions.list_edition_versions(entry.edition_id)
            except Exception:
                versions = []
            for version_row in versions:
                if version_row.get("config_hash") == entry.config_hash:
                    policies = (version_row.get("payload") or {}).get("wetzone_policies", [])
                    policy = self._pick_policy(policies, applied_policy_id)
                    if policy:
                        source = "lexicon_edition_version_archive"
                        break
        if not policy:
            try:
                edition = self._editions.get_edition(entry.edition_id)
            except KeyError:
                edition = None
            if edition is not None:
                policy = self._pick_policy(edition.payload.get("wetzone_policies", []), applied_policy_id)
                if policy:
                    source = "current_edition_payload"
        if not spec:
            spec = entry.payload.get("candidate_spec") or entry.payload.get("wetzone_candidate_spec")
        return policy, spec, source

    @staticmethod
    def _pick_policy(policies: Sequence[Any], policy_id: str | None) -> dict[str, Any] | None:
        items = [p.to_dict() if hasattr(p, "to_dict") else p for p in policies]
        items = [p for p in items if isinstance(p, dict)]
        if policy_id:
            for pol in items:
                if pol.get("policy_id") == policy_id:
                    return pol
        return items[0] if items else None

    @staticmethod
    def _window_state(policy: dict[str, Any] | None, eval_date: str | None, as_of: str | None) -> dict[str, Any]:
        if not policy:
            return {"state": "NO_POLICY_SNAPSHOT"}
        start = _parse_date(policy.get("effective_from"))
        end = _parse_date(policy.get("effective_to"))

        def state_on(raw: str | None) -> str:
            day = _parse_date(raw) if raw else None
            if day is None or start is None or end is None:
                return "WINDOW_UNPARSEABLE"
            if day < start:
                return "NOT_YET_EFFECTIVE"
            if day >= end:
                return "WINDOW_EXPIRED"
            return "ACTIVE"

        eval_day = eval_date or policy.get("eval_date")
        today = as_of or datetime.now(timezone.utc).date().isoformat()
        return {
            "policy_id": policy.get("policy_id"),
            "effective_from": policy.get("effective_from"),
            "effective_to": policy.get("effective_to"),
            "eval_date": eval_day,
            "state_at_eval_date": state_on(eval_day),
            "as_of": today,
            "state_as_of": state_on(today),
        }

    def trace_ban_order(
        self,
        ban_order_id: str | None = None,
        query_id: str | None = None,
        entry_id: str | None = None,
        as_of: str | None = None,
    ) -> RuleVersionTrace:
        """Trace the exact rule version behind a ban order and its recognizability."""
        if not any((ban_order_id, query_id, entry_id)):
            raise ValueError("trace_ban_order requires one of ban_order_id, query_id, entry_id")

        entries = self._journal.list_records(limit=100000, event_type="QUERY_EVALUATED")
        entry = self._find_query_entry(
            entries, ban_order_id=ban_order_id, query_id=query_id, entry_id=entry_id
        )
        if entry is None:
            return RuleVersionTrace(
                found=False,
                identifier={
                    "ban_order_id": ban_order_id or "",
                    "query_id": query_id or "",
                    "entry_id": entry_id or "",
                },
                ledger_entry=None,
                rule_version={},
                recognition_status=RECOGNITION_UNRECOGNIZABLE,
                order_recognizable=False,
                rule_currently_effective=False,
                chain_valid=self._journal.verify_integrity().chain_valid,
                policy_window={},
                current_edition=None,
                edition_versions=[],
                fences=[f.to_dict() for f in self._gov.list_fences()],
                basis=("LEDGER_LOOKUP_MISS: 未在 QUERY_EVALUATED 台账中找到对应禁代单/询单",),
            )

        payload = entry.payload or {}
        provenance = payload.get("rule_provenance") if isinstance(payload.get("rule_provenance"), dict) else {}
        policy, spec, rule_source = self._resolve_pinned_rule(entry, provenance)
        fingerprint = provenance.get("rule_fingerprint") or ""
        if not fingerprint:
            fingerprint = self._compute_fp_for_entry(entry, policy)

        verification = self._journal.verify_integrity()
        chain_valid = verification.chain_valid and entry.seq_id not in verification.broken_seq_ids

        try:
            current_edition = self._editions.get_edition(entry.edition_id).to_dict()
        except KeyError:
            current_edition = None
        try:
            edition_versions = self._editions.list_edition_versions(entry.edition_id)
        except Exception:
            edition_versions = []
        fences = self._gov.list_fences()
        fence_dicts = [f.to_dict() for f in fences]
        try:
            pointer = self._editions.get_pointer()
        except KeyError:
            pointer = None

        window = self._window_state(policy, (spec or {}).get("eval_date") if spec else None, as_of)

        basis: list[str] = [
            f"LEDGER_ENTRY: seq_id={entry.seq_id} entry_id={entry.entry_id} event={entry.event_type} "
            f"query_id={entry.query_id} verdict={entry.verdict} created_at={entry.created_at}",
            f"RULE_COLUMNS: edition_id={entry.edition_id} config_hash={entry.config_hash}",
            f"RULE_PROVENANCE: edition_version={provenance.get('edition_version')} "
            f"rule_fingerprint={fingerprint[:16] or 'NA'} applied_policy_id="
            f"{provenance.get('applied_policy_id') or payload.get('applied_policy_id')} "
            f"policy_source={rule_source}",
        ]
        if policy:
            basis.append(
                f"POLICY_SNAPSHOT: policy_id={policy.get('policy_id')} zone={policy.get('zone')} "
                f"min_din={policy.get('min_din_grade')} min_barefoot={policy.get('min_barefoot')} "
                f"max_absorption={policy.get('max_absorption_pct')} window="
                f"[{policy.get('effective_from')},{policy.get('effective_to')})"
            )
        basis.append(f"HASH_CHAIN: {'VERIFIED' if chain_valid else 'BROKEN'} at seq={entry.seq_id}")
        basis.append(f"POLICY_WINDOW_STATE: {window.get('state_at_eval_date')} at eval_date={window.get('eval_date')}")

        # Pointer-role aware "currently effective" check: the pinned hash is live when
        # the exact edition/hash is the pointer's baseline or its traffic-bearing canary.
        pointer_role_active = False
        pointer_role = None
        if pointer is not None:
            try:
                ptr_baseline = self._editions.get_edition(pointer["baseline_edition"])
                if entry.edition_id == ptr_baseline.edition_id and entry.config_hash == ptr_baseline.config_hash:
                    pointer_role_active = True
                    pointer_role = "BASELINE"
            except KeyError:
                pass
            try:
                ptr_canary = self._editions.get_edition(pointer["canary_edition"])
                if (
                    entry.edition_id == ptr_canary.edition_id
                    and int(pointer.get("canary_pct", 0)) > 0
                    and entry.config_hash == ptr_canary.config_hash
                ):
                    pointer_role_active = True
                    pointer_role = "CANARY"
            except KeyError:
                pass
        pinned_hash_active = bool(
            pointer and pointer.get("active_config_hash") == entry.config_hash
        ) or pointer_role_active
        content_still_matches = bool(
            fingerprint
            and current_edition
            and current_edition.get("rule_fingerprint") == fingerprint
        )
        archived_exact = any(v.get("config_hash") == entry.config_hash for v in edition_versions)
        replayable = policy is not None and spec is not None

        # Any rollback fence that withdrew this edition (before or after the document).
        withdrawal_fence = next(
            (f for f in reversed(fences) if f.withdrawn_edition_id == entry.edition_id),
            None,
        )
        issued_before_fence = bool(
            withdrawal_fence is not None
            and withdrawal_fence.audit_seq_id is not None
            and entry.seq_id < withdrawal_fence.audit_seq_id
        )
        post_fence_usage = bool(
            withdrawal_fence is not None
            and withdrawal_fence.audit_seq_id is not None
            and entry.seq_id > withdrawal_fence.audit_seq_id
        )

        if not chain_valid:
            status = RECOGNITION_CHAIN_BROKEN
            recognizable = False
            currently_effective = False
            basis.append(f"CHAIN_FAILURE: broken_seq_ids={list(verification.broken_seq_ids)}")
        elif withdrawal_fence is not None:
            # The rule version was removed from traffic by a rollback barrier; the
            # historical order stays recognizable via its pinned snapshot/replay.
            status = RECOGNITION_WITHDRAWN
            recognizable = replayable
            currently_effective = False
            if issued_before_fence:
                basis.append(
                    f"ROLLBACK_WITHDRAWAL: fence_id={withdrawal_fence.fence_id} 于台账 seq="
                    f"{withdrawal_fence.audit_seq_id} 撤下 edition={entry.edition_id}；"
                    f"本单据签发于 seq={entry.seq_id}（屏障前），原判快照保全且可复现"
                )
            elif post_fence_usage:
                basis.append(
                    f"POST_ROLLBACK_MISUSE_CANDIDATE: 本单据 seq={entry.seq_id} 晚于回滚台账 seq="
                    f"{withdrawal_fence.audit_seq_id}（fence={withdrawal_fence.fence_id}）且仍使用撤下版本 "
                    f"{entry.edition_id}，核验接口应点名为误用单据"
                )
            else:
                basis.append(
                    f"ROLLBACK_WITHDRAWAL: fence_id={withdrawal_fence.fence_id} 撤下 "
                    f"edition={entry.edition_id}"
                )
        elif pinned_hash_active:
            status = RECOGNITION_CURRENT
            recognizable = True
            currently_effective = window.get("state_at_eval_date") == "ACTIVE"
            basis.append(
                f"POINTER_ACTIVE_HASH_MATCH: 签发所用 (edition_id, config_hash) 是灰度指针当前生效指纹"
                f"（role={pointer_role or 'active_config_hash'}）"
            )
        elif content_still_matches:
            status = RECOGNITION_CURRENT
            recognizable = True
            currently_effective = window.get("state_at_eval_date") in {"ACTIVE", "NOT_YET_EFFECTIVE"}
            basis.append(
                "RULE_FINGERPRINT_MATCHES_CURRENT: 仅放量比例/版本号漂移，规则正文指纹未变，"
                "检索纠错与湿区判规结果仍适用、可继续复用"
            )
        elif archived_exact or policy is not None:
            status = RECOGNITION_ARCHIVED if archived_exact else RECOGNITION_SUPERSEDED
            recognizable = replayable or policy is not None
            currently_effective = False
            basis.append(
                f"EDITION_EVOLUTION: 当前版本={(current_edition or {}).get('version')} "
                f"hash={(current_edition or {}).get('config_hash', '')[:12]}；"
                f"签发版本 config_hash={entry.config_hash[:12]} 已由版本归档/台账快照保全，原判可复现"
            )
        elif current_edition is not None:
            status = RECOGNITION_SUPERSEDED
            recognizable = False
            currently_effective = False
            basis.append("EDITION_SUPERSEDED: 词典已改版且找不到签发时规则快照")
        else:
            status = RECOGNITION_UNRECOGNIZABLE
            recognizable = False
            currently_effective = False
            basis.append("EDITION_MISSING_AND_NO_SNAPSHOT: 版本行与台账快照均不存在")

        rule_version = {
            "edition_id": entry.edition_id,
            "edition_version": provenance.get("edition_version"),
            "config_hash": entry.config_hash,
            "rule_fingerprint": fingerprint,
            "applied_policy_id": provenance.get("applied_policy_id") or payload.get("applied_policy_id"),
            "policy_snapshot": policy,
            "candidate_spec": spec,
            "policy_source": rule_source,
            "routing": provenance.get("routing"),
        }
        ledger_dict = {
            "seq_id": entry.seq_id,
            "entry_id": entry.entry_id,
            "event_type": entry.event_type,
            "edition_id": entry.edition_id,
            "config_hash": entry.config_hash,
            "query_id": entry.query_id,
            "verdict": entry.verdict,
            "created_at": entry.created_at,
            "ban_order_id": extract_ban_order_id(payload),
        }
        return RuleVersionTrace(
            found=True,
            identifier={
                "ban_order_id": ban_order_id or extract_ban_order_id(payload) or "",
                "query_id": query_id or entry.query_id,
                "entry_id": entry_id or entry.entry_id,
            },
            ledger_entry=ledger_dict,
            rule_version=rule_version,
            recognition_status=status,
            order_recognizable=recognizable,
            rule_currently_effective=currently_effective,
            chain_valid=chain_valid,
            policy_window=window,
            current_edition=current_edition,
            edition_versions=edition_versions,
            fences=fence_dicts,
            basis=tuple(basis),
        )

    def _compute_fp_for_entry(self, entry: Any, policy: dict[str, Any] | None) -> str:
        try:
            edition = self._editions.get_edition(entry.edition_id)
        except KeyError:
            return ""
        return compute_edition_rule_fingerprint(edition.payload)

    # ---------------------------------------------------------- reproduction

    def reproduce_ban_order(
        self,
        ban_order_id: str | None = None,
        query_id: str | None = None,
        entry_id: str | None = None,
        as_of: str | None = None,
    ) -> BanReproductionReport:
        """Re-run the pinned wet-zone rule evaluation and compare with the original order."""
        trace = self.trace_ban_order(
            ban_order_id=ban_order_id, query_id=query_id, entry_id=entry_id, as_of=as_of
        )
        if not trace.found or trace.ledger_entry is None:
            raise KeyError(
                f"BAN_ORDER_NOT_FOUND: ban_order_id={ban_order_id} query_id={query_id} entry_id={entry_id}"
            )

        rv = trace.rule_version
        policy = rv.get("policy_snapshot")
        spec_data = rv.get("candidate_spec")
        original = None
        entries = self._journal.list_records(limit=100000, event_type="QUERY_EVALUATED")
        original_entry = next((e for e in entries if e.entry_id == trace.ledger_entry["entry_id"]), None)
        if original_entry is not None:
            prov = original_entry.payload.get("rule_provenance") or {}
            original = prov.get("ban_order") or original_entry.payload.get("wetzone_ban_order")
            if original is None and original_entry.payload.get("ban_order_id"):
                original = {
                    "allowed": original_entry.verdict != "WETZONE_BANNED",
                    "ban_order_id": original_entry.payload.get("ban_order_id"),
                    "verdict": original_entry.verdict,
                }

        differences: list[str] = []
        reproduced_dict: dict[str, Any] | None = None
        used_snapshot = bool(policy and spec_data)

        if not policy or not spec_data:
            differences.append(
                f"{REASON_MISSING_PINNED_SNAPSHOT}: 台账/归档中缺少可重放的政策快照或候选规格"
            )
        else:
            policy_fields = WetZonePolicy.__dataclass_fields__
            spec_fields = WetZoneCandidateSpec.__dataclass_fields__
            policy_obj = WetZonePolicy(**{k: v for k, v in policy.items() if k in policy_fields})
            spec_obj = WetZoneCandidateSpec(**{k: v for k, v in spec_data.items() if k in spec_fields})
            reproduced = evaluate_wet_compliance(
                spec=spec_obj,
                policy_index={policy_obj.zone: [policy_obj]},
                overlap_warnings=(),
                edition_id=trace.ledger_entry["edition_id"],
                config_hash=trace.ledger_entry["config_hash"],
            )
            reproduced_dict = reproduced.to_dict()
            compare_keys = (
                "allowed",
                "ban_order_id",
                "ban_title",
                "zone",
                "applied_policy_id",
                "violated_clauses",
                "required_min_din",
                "required_min_barefoot",
                "required_max_absorption_pct",
                "edition_id",
                "config_hash",
            )
            for key in compare_keys:
                old_val = (original or {}).get(key)
                new_val = reproduced_dict.get(key)
                if isinstance(old_val, (list, tuple)):
                    old_val = tuple(old_val)
                if isinstance(new_val, (list, tuple)):
                    new_val = tuple(new_val)
                if old_val is not None and old_val != new_val:
                    differences.append(f"REPLAY_MISMATCH:{key}: original={old_val!r} reproduced={new_val!r}")

        matches = not differences
        trace_basis = list(trace.basis)
        trace_basis.append(
            f"REPLAY: {'MATCH' if matches else 'MISMATCH'} using "
            f"{rv.get('policy_source')} at {_now_iso()}"
        )
        # RuleVersionTrace is frozen; extend its evidence basis via dataclasses.replace.
        trace = dataclasses.replace(trace, basis=tuple(trace_basis))

        return BanReproductionReport(
            trace=trace,
            matches=matches,
            differences=tuple(differences),
            original_ban_order=original if isinstance(original, dict) else None,
            reproduced_ban_order=reproduced_dict,
            replay_used_pinned_snapshot=used_snapshot,
            reproduced_at=_now_iso(),
        )

    def reproduce_all_ban_orders(self) -> list[BanReproductionReport]:
        """Replay every ledger document carrying a 禁代单 id and report match status."""
        reports: list[BanReproductionReport] = []
        seen: set[str] = set()
        for entry in self._journal.list_records(limit=100000, event_type="QUERY_EVALUATED"):
            ban_id = extract_ban_order_id(entry.payload)
            if not ban_id or ban_id in seen:
                continue
            seen.add(ban_id)
            reports.append(self.reproduce_ban_order(ban_order_id=ban_id))
        return reports

    # ------------------------------------------------------------- misuse

    def find_rollback_misuse(self, fence_id: str | None = None) -> RollbackMisuseReport:
        """Name documents that used a withdrawn rule after a rollback barrier."""
        fences = self._gov.list_fences()
        if fence_id is not None:
            fence = self._gov.get_fence(fence_id)
            if fence is None:
                raise KeyError(f"ROLLBACK_FENCE_NOT_FOUND: {fence_id}")
        elif fences:
            fence = fences[-1]
        else:
            raise KeyError("NO_ROLLBACK_FENCE_RECORDED")

        assert fence.withdrawn_edition_id is not None
        withdrawn = fence.withdrawn_edition_id
        entries = self._journal.list_records(limit=100000, event_type="QUERY_EVALUATED")

        misused: list[MisuseDocument] = []
        pre_fence: list[dict[str, Any]] = []

        for entry in entries:
            if entry.edition_id != withdrawn:
                continue
            payload = entry.payload or {}
            prov = payload.get("rule_provenance") if isinstance(payload.get("rule_provenance"), dict) else {}
            receipt = self._gov.find_receipt_by_audit_entry(entry.entry_id)
            if receipt is None:
                receipt = self._gov.find_latest_receipt_by_query(entry.query_id)
            pin_pv = prov.get("routing", {}).get("pointer_version") if isinstance(prov.get("routing"), dict) else None
            if pin_pv is None and receipt is not None:
                pin_pv = receipt.pinned_pointer_version
            fp = prov.get("rule_fingerprint") or (receipt.rule_fingerprint if receipt else "")
            ban_id = extract_ban_order_id(payload) or (receipt.ban_order_id if receipt else None)

            evidence = [
                f"LEDGER_DOCUMENT: seq={entry.seq_id} entry_id={entry.entry_id} query_id={entry.query_id} "
                f"verdict={entry.verdict} created_at={entry.created_at}",
                f"WITHDRAWN_RULE: edition={withdrawn} config_hash={entry.config_hash[:12]} "
                f"fence={fence.fence_id} rollback_ledger_seq={fence.audit_seq_id}",
            ]

            decision = None
            reason_code = None
            if receipt is not None and receipt.adjudication:
                decision = receipt.adjudication.get("decision")
                reason_code = receipt.adjudication.get("reason_code")
                evidence.extend(f"RECEIPT_ADJUDICATION: {line}" for line in receipt.adjudication.get("basis", [])[:4])

            is_misuse = False
            if decision == DECISION_INVALID or (
                receipt is not None and receipt.status in {RECEIPT_ADJUDICATED_INVALID, RECEIPT_REJECTED}
            ):
                is_misuse = True
                reason_code = reason_code or REASON_POST_ROLLBACK_WITHDRAWN_RULE
            elif pin_pv is not None and fence.pointer_version_after is not None:
                if int(pin_pv) >= int(fence.pointer_version_after):
                    is_misuse = True
                    reason_code = REASON_POST_ROLLBACK_WITHDRAWN_RULE
                    evidence.append(
                        f"PIN_ORDER: pinned_pointer_version={pin_pv} >= fence_after="
                        f"{fence.pointer_version_after}（回滚生效后新接询单仍固定撤下规则）"
                    )
                else:
                    reason_code = REASON_PINNED_BEFORE_ROLLBACK_BARRIER
                    evidence.append(
                        f"PIN_ORDER: pinned_pointer_version={pin_pv} < fence_after="
                        f"{fence.pointer_version_after}（并发窗口内屏障前固定，回执有效）"
                    )
            elif fence.audit_seq_id is not None:
                if entry.seq_id > fence.audit_seq_id:
                    is_misuse = True
                    reason_code = REASON_POST_FENCE_LEDGER_SEQ
                    evidence.append(
                        f"LEDGER_ORDER: QUERY_EVALUATED seq={entry.seq_id} > ROLLBACK_CHANGE seq="
                        f"{fence.audit_seq_id}，回滚生效后落账且使用撤下版本"
                    )
                else:
                    reason_code = REASON_PRE_FENCE_LEDGER_SEQ
                    evidence.append(
                        f"LEDGER_ORDER: seq={entry.seq_id} <= rollback seq={fence.audit_seq_id}，"
                        "回滚前已签发的历史单据"
                    )

            if is_misuse:
                misused.append(
                    MisuseDocument(
                        query_id=entry.query_id,
                        entry_id=entry.entry_id,
                        seq_id=entry.seq_id,
                        ban_order_id=ban_id,
                        verdict=entry.verdict,
                        edition_id=entry.edition_id,
                        config_hash=entry.config_hash,
                        rule_fingerprint=fp or "",
                        reason_code=reason_code or REASON_POST_FENCE_LEDGER_SEQ,
                        evidence=tuple(evidence),
                    )
                )
            else:
                pre_fence.append(
                    {
                        "query_id": entry.query_id,
                        "entry_id": entry.entry_id,
                        "seq_id": entry.seq_id,
                        "ban_order_id": ban_id,
                        "verdict": entry.verdict,
                        "reason_code": reason_code,
                        "evidence": evidence,
                    }
                )

        misused_receipts: list[dict[str, Any]] = []
        for receipt in self._gov.list_receipts(limit=100000):
            if receipt.edition_id != withdrawn:
                continue
            if receipt.status in {RECEIPT_ADJUDICATED_INVALID, RECEIPT_REJECTED} or (
                receipt.adjudication and receipt.adjudication.get("decision") == DECISION_INVALID
            ):
                if not any(d.query_id == receipt.query_id for d in misused):
                    misused_receipts.append(receipt.to_dict())

        basis = [
            f"FENCE_BOUNDARY: fence_id={fence.fence_id} committed_at={fence.created_at} "
            f"withdrawn_edition={withdrawn} rollback_audit_seq={fence.audit_seq_id}",
            f"SCAN_RESULT: misused_documents={len(misused)} pre_fence_documents={len(pre_fence)} "
            f"misused_receipts={len(misused_receipts)}",
            "判据：回执固定的 pointer_version/哈希顺序早于屏障→屏障前有效；"
            "晚于屏障或台账 seq 晚于回滚事件且使用撤下版本→点名为误用单据。",
        ]
        return RollbackMisuseReport(
            fence=fence.to_dict(),
            withdrawn_edition_id=withdrawn,
            rollback_entry_id=fence.audit_entry_id,
            rollback_seq_id=fence.audit_seq_id,
            misuse_count=len(misused),
            misused_documents=tuple(misused),
            pre_fence_documents=tuple(pre_fence),
            misused_receipts=tuple(misused_receipts),
            basis=tuple(basis),
        )

    # ------------------------------------------------------------- overview

    def governance_overview(self) -> dict[str, Any]:
        """Aggregate chain integrity, fences, pending receipts, and latest misuse scan."""
        chain = self._journal.verify_integrity().to_dict()
        fences = self._gov.list_fences()
        receipts = self._gov.list_receipts(limit=100000)
        status_counts: dict[str, int] = {}
        for receipt in receipts:
            status_counts[receipt.status] = status_counts.get(receipt.status, 0) + 1
        misuse = None
        if fences:
            try:
                misuse = self.find_rollback_misuse().to_dict()
            except KeyError:
                misuse = None
        return {
            "chain_verification": chain,
            "fence_count": len(fences),
            "fences": [f.to_dict() for f in fences],
            "receipt_counts_by_status": status_counts,
            "pending_receipt_count": status_counts.get(RECEIPT_COMPUTED_PENDING, 0),
            "latest_rollback_misuse": misuse,
        }

    # ------------------------------------------------- naming aliases / facade

    verify_ban_order = trace_ban_order
    trace_rule_version = trace_ban_order
    get_rule_lineage = trace_ban_order
    inspect_ban_order = trace_ban_order
    get_ban_order_trace = trace_ban_order
    replay_ban_order = reproduce_ban_order
    reproduce_verdict = reproduce_ban_order
    adjudicate_receipts = adjudicate_pending_receipts
    validate_receipts = adjudicate_pending_receipts
    detect_rollback_misuse = find_rollback_misuse
    get_rollback_misuse_report = find_rollback_misuse
    list_misused_documents = find_rollback_misuse
    register_computed_receipt = register_receipt
    list_computed_receipts = list_receipts

    def list_pending_receipts(self) -> list[ComputedReceipt]:
        """Convenience alias for receipts still awaiting ledger settlement."""
        return self._gov.list_receipts(status=RECEIPT_COMPUTED_PENDING)


__all__ = ["AuditGovernanceService"]
