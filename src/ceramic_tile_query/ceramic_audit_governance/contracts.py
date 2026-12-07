"""Contracts for audit rule-lineage tracing, receipt adjudication, and verdict reproduction.

The governance layer answers the four audit questions raised by the rollout
lifecycle:

1. Which exact rule edition/version/policy did a 湿区低防滑禁代单 use, and is it
   still recognizable / effective?
2. When inquiries and rollback race, which computed-but-unjournaled receipts stay
   valid, and what is the ordering evidence?
3. Can an original ban verdict be reproduced after the dictionary has moved through
   several editions (the verdict carries an immutable pinned rule snapshot)?
4. After a rollback barrier, which newly received inquiries misused a withdrawn rule
   (the verification report names the concrete documents)?
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# --- Receipt lifecycle -------------------------------------------------------

RECEIPT_COMPUTED_PENDING = "COMPUTED_PENDING_LEDGER"
RECEIPT_ADJUDICATED_VALID = "ADJUDICATED_VALID"
RECEIPT_ADJUDICATED_INVALID = "ADJUDICATED_INVALID"
RECEIPT_SETTLED = "SETTLED"
RECEIPT_REJECTED = "REJECTED"

DECISION_VALID = "VALID"
DECISION_INVALID = "INVALID"

# --- Adjudication reason codes ------------------------------------------------

REASON_RULE_CONTENT_STILL_EFFECTIVE = "RULE_CONTENT_STILL_EFFECTIVE"
REASON_EDITION_NOT_WITHDRAWN = "EDITION_NOT_WITHDRAWN"
REASON_PINNED_BEFORE_ROLLBACK_BARRIER = "PINNED_BEFORE_ROLLBACK_BARRIER"
REASON_POST_ROLLBACK_WITHDRAWN_RULE = "POST_ROLLBACK_WITHDRAWN_RULE"
REASON_POST_FENCE_LEDGER_SEQ = "POST_FENCE_LEDGER_SEQ_WITHDRAWN_EDITION"
REASON_PRE_FENCE_LEDGER_SEQ = "ISSUED_BEFORE_ROLLBACK_FENCE"
REASON_PIN_ORDER_UNKNOWN_TIMING = "PIN_ORDER_UNKNOWN_TIMING"
REASON_MISSING_PINNED_SNAPSHOT = "MISSING_PINNED_RULE_SNAPSHOT"

# --- Rule recognition status --------------------------------------------------

RECOGNITION_CURRENT = "RECOGNIZED_CURRENT_RULE"
RECOGNITION_SUPERSEDED = "RECOGNIZED_SUPERSEDED_VERSION"
RECOGNITION_WITHDRAWN = "RECOGNIZED_WITHDRAWN_BY_ROLLBACK"
RECOGNITION_ARCHIVED = "RECOGNIZED_FROM_EDITION_ARCHIVE"
RECOGNITION_UNRECOGNIZABLE = "UNRECOGNIZABLE_MISSING_RULE_SNAPSHOT"
RECOGNITION_CHAIN_BROKEN = "AUDIT_CHAIN_BROKEN"


@dataclass(frozen=True)
class RollbackFence:
    """Logical ordering barrier committed by a rollback between old and new rules."""

    fence_seq: int
    fence_id: str
    action: str
    target_edition_id: str
    withdrawn_edition_id: str | None
    target_config_hash: str
    withdrawn_config_hash: str | None
    pointer_version_before: int | None
    pointer_version_after: int | None
    reason: str
    created_at: str
    kind: str = "ROLLBACK_BARRIER"
    audit_entry_id: str | None = None
    audit_seq_id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "fence_seq": self.fence_seq,
            "fence_id": self.fence_id,
            "kind": self.kind,
            "action": self.action,
            "target_edition_id": self.target_edition_id,
            "withdrawn_edition_id": self.withdrawn_edition_id,
            "target_config_hash": self.target_config_hash,
            "withdrawn_config_hash": self.withdrawn_config_hash,
            "pointer_version_before": self.pointer_version_before,
            "pointer_version_after": self.pointer_version_after,
            "audit_entry_id": self.audit_entry_id,
            "audit_seq_id": self.audit_seq_id,
            "reason": self.reason,
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class ComputedReceipt:
    """A fully computed inquiry result awaiting (or undergoing) ledger settlement.

    The receipt pins the exact rule edition/config-hash/content-fingerprint and the
    rollout pointer generation observed at routing time, which is the linearization
    point used by the concurrent rollback adjudicator.
    """

    receipt_seq: int
    receipt_id: str
    query_id: str
    routing_key: str
    foreman_id: str
    edition_id: str
    edition_version: int | None
    config_hash: str
    rule_fingerprint: str
    applied_policy_id: str | None
    ban_order_id: str | None
    verdict: str
    pinned_pointer_version: int | None
    pin_bucket: int | None
    raw_query: str
    candidate_spec: dict[str, Any]
    result_payload: dict[str, Any]
    status: str
    computed_at: str
    adjudication: dict[str, Any] | None = None
    fence_id: str | None = None
    audit_entry_id: str | None = None
    audit_seq_id: int | None = None
    adjudicated_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_seq": self.receipt_seq,
            "receipt_id": self.receipt_id,
            "query_id": self.query_id,
            "routing_key": self.routing_key,
            "foreman_id": self.foreman_id,
            "edition_id": self.edition_id,
            "edition_version": self.edition_version,
            "config_hash": self.config_hash,
            "rule_fingerprint": self.rule_fingerprint,
            "applied_policy_id": self.applied_policy_id,
            "ban_order_id": self.ban_order_id,
            "verdict": self.verdict,
            "pinned_pointer_version": self.pinned_pointer_version,
            "pin_bucket": self.pin_bucket,
            "raw_query": self.raw_query,
            "candidate_spec": dict(self.candidate_spec),
            "result_payload": dict(self.result_payload),
            "status": self.status,
            "adjudication": dict(self.adjudication) if self.adjudication else None,
            "fence_id": self.fence_id,
            "audit_entry_id": self.audit_entry_id,
            "audit_seq_id": self.audit_seq_id,
            "computed_at": self.computed_at,
            "adjudicated_at": self.adjudicated_at,
        }


@dataclass(frozen=True)
class ReceiptAdjudication:
    """System decision for one computed receipt against a rollback fence."""

    receipt_id: str
    query_id: str
    decision: str  # VALID | INVALID
    valid: bool
    reason_code: str
    reason_message: str
    basis: tuple[str, ...]
    adjudicated_at: str
    fence_id: str | None = None
    rule_version: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "query_id": self.query_id,
            "decision": self.decision,
            "valid": self.valid,
            "reason_code": self.reason_code,
            "reason_message": self.reason_message,
            "basis": list(self.basis),
            "fence_id": self.fence_id,
            "rule_version": dict(self.rule_version),
            "adjudicated_at": self.adjudicated_at,
        }


@dataclass(frozen=True)
class AdjudicationReport:
    """Batch adjudication outcome for computed-but-unjournaled receipts."""

    adjudicated_at: str
    total: int
    valid_count: int
    invalid_count: int
    decisions: tuple[ReceiptAdjudication, ...]
    fence_id: str | None = None
    committed_audit_entry_ids: tuple[str, ...] = ()
    misuse_event_entry_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "adjudicated_at": self.adjudicated_at,
            "fence_id": self.fence_id,
            "total": self.total,
            "valid_count": self.valid_count,
            "invalid_count": self.invalid_count,
            "decisions": [d.to_dict() for d in self.decisions],
            "committed_audit_entry_ids": list(self.committed_audit_entry_ids),
            "misuse_event_entry_ids": list(self.misuse_event_entry_ids),
        }


@dataclass(frozen=True)
class RuleVersionTrace:
    """Lineage and recognizability result for a 禁代单 / query audit document."""

    found: bool
    identifier: dict[str, str]
    ledger_entry: dict[str, Any] | None
    rule_version: dict[str, Any]
    recognition_status: str
    order_recognizable: bool
    rule_currently_effective: bool
    chain_valid: bool
    policy_window: dict[str, Any]
    current_edition: dict[str, Any] | None
    edition_versions: list[dict[str, Any]]
    fences: list[dict[str, Any]]
    basis: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "found": self.found,
            "identifier": dict(self.identifier),
            "ledger_entry": dict(self.ledger_entry) if self.ledger_entry else None,
            "rule_version": dict(self.rule_version),
            "recognition_status": self.recognition_status,
            "order_recognizable": self.order_recognizable,
            "rule_currently_effective": self.rule_currently_effective,
            "chain_valid": self.chain_valid,
            "policy_window": dict(self.policy_window),
            "current_edition": dict(self.current_edition) if self.current_edition else None,
            "edition_versions": list(self.edition_versions),
            "fences": list(self.fences),
            "basis": list(self.basis),
        }


@dataclass(frozen=True)
class BanReproductionReport:
    """Deterministic replay of a historical ban order from its pinned rule snapshot."""

    trace: RuleVersionTrace
    matches: bool
    differences: tuple[str, ...]
    original_ban_order: dict[str, Any] | None
    reproduced_ban_order: dict[str, Any] | None
    replay_used_pinned_snapshot: bool
    reproduced_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "matches": self.matches,
            "differences": list(self.differences),
            "replay_used_pinned_snapshot": self.replay_used_pinned_snapshot,
            "reproduced_at": self.reproduced_at,
            "original_ban_order": dict(self.original_ban_order) if self.original_ban_order else None,
            "reproduced_ban_order": dict(self.reproduced_ban_order) if self.reproduced_ban_order else None,
            "trace": self.trace.to_dict(),
        }


@dataclass(frozen=True)
class MisuseDocument:
    """A concrete inquiry/ban document that used a rule withdrawn by a rollback."""

    query_id: str
    entry_id: str | None
    seq_id: int | None
    ban_order_id: str | None
    verdict: str
    edition_id: str
    config_hash: str
    rule_fingerprint: str
    reason_code: str
    evidence: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "query_id": self.query_id,
            "entry_id": self.entry_id,
            "seq_id": self.seq_id,
            "ban_order_id": self.ban_order_id,
            "verdict": self.verdict,
            "edition_id": self.edition_id,
            "config_hash": self.config_hash,
            "rule_fingerprint": self.rule_fingerprint,
            "reason_code": self.reason_code,
            "evidence": list(self.evidence),
        }


@dataclass(frozen=True)
class RollbackMisuseReport:
    """Verification report naming post-rollback documents that misused withdrawn rules."""

    fence: dict[str, Any]
    withdrawn_edition_id: str
    rollback_entry_id: str | None
    rollback_seq_id: int | None
    misuse_count: int
    misused_documents: tuple[MisuseDocument, ...]
    pre_fence_documents: tuple[dict[str, Any], ...]
    misused_receipts: tuple[dict[str, Any], ...]
    basis: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "fence": dict(self.fence),
            "fence_id": self.fence.get("fence_id"),
            "withdrawn_edition_id": self.withdrawn_edition_id,
            "rollback_entry_id": self.rollback_entry_id,
            "rollback_seq_id": self.rollback_seq_id,
            "misuse_count": self.misuse_count,
            "misused_documents": [d.to_dict() for d in self.misused_documents],
            "pre_fence_documents": [dict(d) for d in self.pre_fence_documents],
            "misused_receipts": [dict(r) for r in self.misused_receipts],
            "basis": list(self.basis),
        }
