"""SQLite persistence for rollback fences and computed-but-unjournaled receipts."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from ceramic_tile_query.ceramic_audit_governance.contracts import (
    ComputedReceipt,
    RollbackFence,
)
from ceramic_tile_query.core import CeramicWalStore


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _loads(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return default


class GovernanceStore:
    """Transactional CRUD over ``rule_fences`` and ``computed_receipts``."""

    def __init__(self, store: CeramicWalStore) -> None:
        self.store = store

    # ---------------------------------------------------------------- fences

    def insert_fence(
        self,
        *,
        action: str,
        target_edition_id: str,
        withdrawn_edition_id: str | None,
        target_config_hash: str,
        withdrawn_config_hash: str | None,
        pointer_version_before: int | None,
        pointer_version_after: int | None,
        reason: str,
        kind: str = "ROLLBACK_BARRIER",
    ) -> RollbackFence:
        now_iso = _now_iso()
        fence_id = f"FENCE-{uuid.uuid4().hex[:12].upper()}"
        conn = self.store.connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            cur = conn.execute(
                """
                INSERT INTO rule_fences (
                    fence_id, kind, action, target_edition_id, withdrawn_edition_id,
                    target_config_hash, withdrawn_config_hash, pointer_version_before,
                    pointer_version_after, reason, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    fence_id,
                    kind,
                    action,
                    target_edition_id,
                    withdrawn_edition_id,
                    target_config_hash,
                    withdrawn_config_hash,
                    pointer_version_before,
                    pointer_version_after,
                    reason,
                    now_iso,
                ),
            )
            fence_seq = int(cur.lastrowid)
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()
        return self.get_fence(fence_id)  # type: ignore[return-value]

    def attach_fence_audit(self, fence_id: str, audit_entry_id: str, audit_seq_id: int) -> None:
        conn = self.store.connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                "UPDATE rule_fences SET audit_entry_id = ?, audit_seq_id = ? WHERE fence_id = ?;",
                (audit_entry_id, int(audit_seq_id), fence_id),
            )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def _row_to_fence(self, row: Any) -> RollbackFence:
        return RollbackFence(
            fence_seq=int(row["fence_seq"]),
            fence_id=row["fence_id"],
            kind=row["kind"],
            action=row["action"],
            target_edition_id=row["target_edition_id"],
            withdrawn_edition_id=row["withdrawn_edition_id"],
            target_config_hash=row["target_config_hash"],
            withdrawn_config_hash=row["withdrawn_config_hash"],
            pointer_version_before=int(row["pointer_version_before"]) if row["pointer_version_before"] is not None else None,
            pointer_version_after=int(row["pointer_version_after"]) if row["pointer_version_after"] is not None else None,
            audit_entry_id=row["audit_entry_id"],
            audit_seq_id=int(row["audit_seq_id"]) if row["audit_seq_id"] is not None else None,
            reason=row["reason"],
            created_at=row["created_at"],
        )

    def get_fence(self, fence_id: str) -> RollbackFence | None:
        conn = self.store.connect()
        try:
            row = conn.execute("SELECT * FROM rule_fences WHERE fence_id = ?;", (fence_id,)).fetchone()
        finally:
            conn.close()
        return self._row_to_fence(row) if row is not None else None

    def list_fences(self) -> list[RollbackFence]:
        conn = self.store.connect()
        try:
            rows = conn.execute("SELECT * FROM rule_fences ORDER BY fence_seq ASC;").fetchall()
        finally:
            conn.close()
        return [self._row_to_fence(row) for row in rows]

    def latest_fence(self) -> RollbackFence | None:
        fences = self.list_fences()
        return fences[-1] if fences else None

    # -------------------------------------------------------------- receipts

    def insert_receipt(
        self,
        *,
        query_id: str,
        routing_key: str,
        foreman_id: str,
        edition_id: str,
        edition_version: int | None,
        config_hash: str,
        rule_fingerprint: str,
        applied_policy_id: str | None,
        ban_order_id: str | None,
        verdict: str,
        pinned_pointer_version: int | None,
        pin_bucket: int | None,
        raw_query: str,
        candidate_spec: dict[str, Any],
        result_payload: dict[str, Any],
        status: str,
    ) -> ComputedReceipt:
        now_iso = _now_iso()
        receipt_id = f"RCPT-{uuid.uuid4().hex[:12].upper()}"
        conn = self.store.connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            cur = conn.execute(
                """
                INSERT INTO computed_receipts (
                    receipt_id, query_id, routing_key, foreman_id, edition_id, edition_version,
                    config_hash, rule_fingerprint, applied_policy_id, ban_order_id, verdict,
                    pinned_pointer_version, pin_bucket, raw_query, candidate_spec_json,
                    result_payload_json, status, computed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    receipt_id,
                    query_id,
                    routing_key,
                    foreman_id,
                    edition_id,
                    edition_version,
                    config_hash,
                    rule_fingerprint,
                    applied_policy_id,
                    ban_order_id,
                    verdict,
                    pinned_pointer_version,
                    pin_bucket,
                    raw_query,
                    json.dumps(candidate_spec, sort_keys=True, ensure_ascii=False),
                    json.dumps(result_payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")),
                    status,
                    now_iso,
                ),
            )
            receipt_seq = int(cur.lastrowid)
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()
        return self.get_receipt(receipt_id)  # type: ignore[return-value]

    def _row_to_receipt(self, row: Any) -> ComputedReceipt:
        return ComputedReceipt(
            receipt_seq=int(row["receipt_seq"]),
            receipt_id=row["receipt_id"],
            query_id=row["query_id"],
            routing_key=row["routing_key"],
            foreman_id=row["foreman_id"],
            edition_id=row["edition_id"],
            edition_version=int(row["edition_version"]) if row["edition_version"] is not None else None,
            config_hash=row["config_hash"],
            rule_fingerprint=row["rule_fingerprint"] or "",
            applied_policy_id=row["applied_policy_id"],
            ban_order_id=row["ban_order_id"],
            verdict=row["verdict"],
            pinned_pointer_version=(
                int(row["pinned_pointer_version"]) if row["pinned_pointer_version"] is not None else None
            ),
            pin_bucket=int(row["pin_bucket"]) if row["pin_bucket"] is not None else None,
            raw_query=row["raw_query"] or "",
            candidate_spec=_loads(row["candidate_spec_json"], {}),
            result_payload=_loads(row["result_payload_json"], {}),
            status=row["status"],
            adjudication=_loads(row["adjudication_json"], None),
            fence_id=row["fence_id"],
            audit_entry_id=row["audit_entry_id"],
            audit_seq_id=int(row["audit_seq_id"]) if row["audit_seq_id"] is not None else None,
            computed_at=row["computed_at"],
            adjudicated_at=row["adjudicated_at"],
        )

    def get_receipt(self, receipt_id: str) -> ComputedReceipt | None:
        conn = self.store.connect()
        try:
            row = conn.execute("SELECT * FROM computed_receipts WHERE receipt_id = ?;", (receipt_id,)).fetchone()
        finally:
            conn.close()
        return self._row_to_receipt(row) if row is not None else None

    def list_receipts(self, status: str | None = None, limit: int = 500) -> list[ComputedReceipt]:
        conn = self.store.connect()
        try:
            if status:
                rows = conn.execute(
                    "SELECT * FROM computed_receipts WHERE status = ? ORDER BY receipt_seq ASC LIMIT ?;",
                    (status, int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM computed_receipts ORDER BY receipt_seq ASC LIMIT ?;",
                    (int(limit),),
                ).fetchall()
        finally:
            conn.close()
        return [self._row_to_receipt(row) for row in rows]

    def find_receipt_by_audit_entry(self, audit_entry_id: str) -> ComputedReceipt | None:
        conn = self.store.connect()
        try:
            row = conn.execute(
                "SELECT * FROM computed_receipts WHERE audit_entry_id = ? ORDER BY receipt_seq DESC LIMIT 1;",
                (audit_entry_id,),
            ).fetchone()
        finally:
            conn.close()
        return self._row_to_receipt(row) if row is not None else None

    def find_latest_receipt_by_query(self, query_id: str) -> ComputedReceipt | None:
        conn = self.store.connect()
        try:
            row = conn.execute(
                "SELECT * FROM computed_receipts WHERE query_id = ? ORDER BY receipt_seq DESC LIMIT 1;",
                (query_id,),
            ).fetchone()
        finally:
            conn.close()
        return self._row_to_receipt(row) if row is not None else None

    def save_adjudication(
        self,
        receipt_id: str,
        *,
        status: str,
        adjudication: dict[str, Any],
        fence_id: str | None,
    ) -> None:
        now_iso = _now_iso()
        conn = self.store.connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                UPDATE computed_receipts
                SET status = ?, adjudication_json = ?, fence_id = ?, adjudicated_at = ?
                WHERE receipt_id = ?;
                """,
                (
                    status,
                    json.dumps(adjudication, sort_keys=True, ensure_ascii=False, separators=(",", ":")),
                    fence_id,
                    now_iso,
                    receipt_id,
                ),
            )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def settle_receipt(
        self,
        receipt_id: str,
        *,
        audit_entry_id: str,
        audit_seq_id: int,
        status: str = "SETTLED",
    ) -> None:
        conn = self.store.connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                UPDATE computed_receipts
                SET status = ?, audit_entry_id = ?, audit_seq_id = ?
                WHERE receipt_id = ?;
                """,
                (status, audit_entry_id, int(audit_seq_id), receipt_id),
            )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()
