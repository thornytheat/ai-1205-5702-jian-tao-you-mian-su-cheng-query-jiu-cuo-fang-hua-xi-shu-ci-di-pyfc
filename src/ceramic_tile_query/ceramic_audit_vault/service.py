"""Public service facade for ceramic audit vault recording, verification, and atomic JSON export."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ceramic_tile_query.ceramic_audit_vault.contracts import VaultAuditEntry, VaultVerificationReport
from ceramic_tile_query.ceramic_audit_vault.vault_journal import CeramicVaultJournal
from ceramic_tile_query.core import CeramicWalStore


class CeramicAuditVaultService:
    """Public service for tamper-evident ceramic query, ban-order, and rollout auditing."""

    def __init__(self, store: CeramicWalStore) -> None:
        self._journal = CeramicVaultJournal(store)

    def record_rollout_event(
        self,
        edition_id: str,
        config_hash: str,
        action: str,
        payload: dict[str, Any],
    ) -> VaultAuditEntry:
        """Record a rollout promotion, canary percentage change, or rollback event."""
        return self._journal.append_record(
            event_type="ROLLOUT_CHANGE",
            edition_id=edition_id,
            config_hash=config_hash,
            query_id="ROLLOUT",
            verdict=action,
            payload=payload,
        )

    def record_query_evaluation(
        self,
        edition_id: str,
        config_hash: str,
        query_id: str,
        verdict: str,
        payload: dict[str, Any],
    ) -> VaultAuditEntry:
        """Record an evaluated foreman query, equivalence expression, and ban verdict."""
        return self._journal.append_record(
            event_type="QUERY_EVALUATED",
            edition_id=edition_id,
            config_hash=config_hash,
            query_id=query_id,
            verdict=verdict,
            payload=payload,
        )

    def list_entries(self, limit: int = 200, event_type: str | None = None) -> list[VaultAuditEntry]:
        """List recorded audit entries in sequence order."""
        return self._journal.list_records(limit=limit, event_type=event_type)

    def verify_chain(self) -> VaultVerificationReport:
        """Verify SHA-256 hash chain and query verdict conservation."""
        return self._journal.verify_integrity()

    def export_snapshot(self, output_path: str | Path) -> Path:
        """Atomically export verification summary and ledger entries to JSON."""
        return self._journal.export_report_json(output_path)

    # ------------------------------------------------- audit governance facade
    # The governance adjudicator is composed lazily to keep the module DAG acyclic.

    def governance(self):
        """Return the :class:`AuditGovernanceService` bound to this vault store."""
        from ceramic_tile_query.ceramic_audit_governance import AuditGovernanceService

        return AuditGovernanceService(self._journal.store, audit_service=self)

    def trace_ban_order(
        self,
        ban_order_id: str | None = None,
        query_id: str | None = None,
        entry_id: str | None = None,
        as_of: str | None = None,
    ):
        """Trace the exact rule version behind a 禁代单 and its recognizability."""
        return self.governance().trace_ban_order(
            ban_order_id=ban_order_id, query_id=query_id, entry_id=entry_id, as_of=as_of
        )

    def reproduce_ban_order(
        self,
        ban_order_id: str | None = None,
        query_id: str | None = None,
        entry_id: str | None = None,
        as_of: str | None = None,
    ):
        """Reproduce a historical ban verdict from its pinned rule snapshot."""
        return self.governance().reproduce_ban_order(
            ban_order_id=ban_order_id, query_id=query_id, entry_id=entry_id, as_of=as_of
        )

    def register_computed_receipt(self, **kwargs: Any):
        """Register a computed-but-unjournaled receipt for concurrent adjudication."""
        return self.governance().register_receipt(**kwargs)

    def list_computed_receipts(self, status: str | None = None, limit: int = 500):
        """List computed receipts and their adjudication state."""
        return self.governance().list_receipts(status=status, limit=limit)

    def adjudicate_pending_receipts(
        self,
        fence_id: str | None = None,
        receipt_ids: list[str] | tuple[str, ...] | None = None,
        commit_valid: bool = False,
        record_misuse: bool = False,
    ):
        """Adjudicate computed-but-unjournaled receipts against rollback fences."""
        return self.governance().adjudicate_pending_receipts(
            fence_id=fence_id,
            receipt_ids=receipt_ids,
            commit_valid=commit_valid,
            record_misuse=record_misuse,
        )

    def find_rollback_misuse(self, fence_id: str | None = None):
        """Name post-rollback documents that used a withdrawn rule."""
        return self.governance().find_rollback_misuse(fence_id=fence_id)

    def record_rollback_fence(self, **kwargs: Any):
        """Persist a rollback ordering barrier."""
        return self.governance().record_rollback_fence(**kwargs)

    def governance_overview(self) -> dict[str, Any]:
        """Aggregate chain, fences, receipts, and misuse scan for the audit interface."""
        return self.governance().governance_overview()

    def verify_ban_order(
        self,
        ban_order_id: str | None = None,
        query_id: str | None = None,
        entry_id: str | None = None,
        as_of: str | None = None,
    ):
        """Alias of :meth:`trace_ban_order` for the audit verification interface."""
        return self.trace_ban_order(
            ban_order_id=ban_order_id, query_id=query_id, entry_id=entry_id, as_of=as_of
        )

    def adjudicate_receipts(
        self,
        fence_id: str | None = None,
        receipt_ids: list[str] | tuple[str, ...] | None = None,
        commit_valid: bool = False,
        record_misuse: bool = False,
    ):
        """Alias of :meth:`adjudicate_pending_receipts`."""
        return self.adjudicate_pending_receipts(
            fence_id=fence_id,
            receipt_ids=receipt_ids,
            commit_valid=commit_valid,
            record_misuse=record_misuse,
        )

    def detect_rollback_misuse(self, fence_id: str | None = None):
        """Alias of :meth:`find_rollback_misuse`."""
        return self.find_rollback_misuse(fence_id=fence_id)


__all__ = ["CeramicAuditVaultService", "VaultAuditEntry", "VaultVerificationReport"]
