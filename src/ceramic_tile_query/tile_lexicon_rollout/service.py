"""Public service facade for canary lexicon rollout and cross-module state propagation."""

from __future__ import annotations

from typing import Any

from ceramic_tile_query.ceramic_audit_vault.service import CeramicAuditVaultService
from ceramic_tile_query.core import CeramicWalStore, compute_edition_rule_fingerprint
from ceramic_tile_query.porosity_fit_ranker.service import PorosityFitRankerService
from ceramic_tile_query.tile_alias_lattice.service import TileAliasLatticeService
from ceramic_tile_query.tile_lexicon_rollout.canary_store import CanaryEditionStore
from ceramic_tile_query.tile_lexicon_rollout.contracts import (
    CanaryRouteDecision,
    LexiconEditionRecord,
    RolloutPropagationReceipt,
    StaleEditionError,
)
from ceramic_tile_query.wetzone_ban_guard.service import WetZoneBanGuardService


class TileLexiconRolloutService:
    """Coordinates versioned canary rollout, optimistic locking, and cache invalidation."""

    def __init__(
        self,
        store: CeramicWalStore,
        lattice_service: TileAliasLatticeService | None = None,
        wetzone_service: WetZoneBanGuardService | None = None,
        ranker_service: PorosityFitRankerService | None = None,
        audit_service: CeramicAuditVaultService | None = None,
        governance_service: Any | None = None,
    ) -> None:
        self._canary_store = CanaryEditionStore(store)
        self._lattice_service = lattice_service
        self._wetzone_service = wetzone_service
        self._ranker_service = ranker_service
        self._audit_service = audit_service
        self._governance_service = governance_service

    def seed_from_dict(self, seed_payload: dict[str, Any]) -> None:
        """Seed baseline and canary editions idempotently."""
        self._canary_store.seed_editions(seed_payload)

    def get_edition(self, edition_id: str) -> LexiconEditionRecord:
        return self._canary_store.get_edition(edition_id)

    def list_edition_versions(self, edition_id: str) -> list[dict[str, Any]]:
        """Return the immutable dictionary edition history (rule versions over time)."""
        return self._canary_store.list_edition_versions(edition_id)

    def get_rollout_status(self) -> dict[str, Any]:
        """Return rollout pointer plus baseline and canary edition summaries."""
        ptr = self._canary_store.get_pointer()
        baseline = self._canary_store.get_edition(ptr["baseline_edition"]).to_dict()
        canary = self._canary_store.get_edition(ptr["canary_edition"]).to_dict()
        return {"pointer": ptr, "baseline": baseline, "canary": canary}

    def route_query(self, routing_key: str) -> CanaryRouteDecision:
        """Select baseline or canary lexicon edition for a routing key."""
        return self._canary_store.route_for_key(routing_key)

    @staticmethod
    def _is_traffic_percentage_only(
        canary_pct: int | None,
        status: str | None,
        payload_patch: dict[str, Any] | None,
    ) -> bool:
        """A pure 放量比例 adjustment touches no rule content and no lifecycle status."""
        return (
            canary_pct is not None
            and status is None
            and (payload_patch is None or len(payload_patch) == 0)
        )

    def _propagate_state_change(
        self,
        action: str,
        edition: LexiconEditionRecord,
        reason: str,
        *,
        preserve_rule_caches: bool = False,
        rule_fingerprint: str = "",
    ) -> RolloutPropagationReceipt:
        """Invalidate caches in sibling services and record immutable vault entry.

        When ``preserve_rule_caches`` is set (a percentage-only traffic tweak whose
        rule-content fingerprint is unchanged), the retrieval-correction lattice and
        wet-zone policy caches are deliberately retained so still-applicable rule
        results are reused. The ranker catalog/calibration cache still follows the
        config-hash invalidation contract.
        """
        evicted: dict[str, int] = {}
        cache_reuse: dict[str, Any] = {}
        diagnostics: list[str] = ["CROSS_MODULE_CACHE_INVALIDATED"]

        if preserve_rule_caches:
            evicted["tile_alias_lattice"] = 0
            evicted["wetzone_ban_guard"] = 0
            cache_reuse = {
                "tile_alias_lattice": "RULE_CONTENT_CACHE_RETAINED",
                "wetzone_ban_guard": "RULE_CONTENT_CACHE_RETAINED",
                "rule_fingerprint": rule_fingerprint,
            }
            diagnostics.append("RULE_CACHE_REUSED_ON_TRAFFIC_ONLY_CHANGE")
        else:
            if self._lattice_service is not None:
                evicted["tile_alias_lattice"] = self._lattice_service.invalidate_cache(
                    edition_id=edition.edition_id,
                    config_hash=edition.config_hash,
                    reason=reason,
                )
            if self._wetzone_service is not None:
                evicted["wetzone_ban_guard"] = self._wetzone_service.invalidate_cache(
                    edition_id=edition.edition_id,
                    config_hash=edition.config_hash,
                    reason=reason,
                )

        if self._ranker_service is not None:
            evicted["porosity_fit_ranker"] = self._ranker_service.invalidate_cache(
                edition_id=edition.edition_id,
                config_hash=edition.config_hash,
                reason=reason,
            )

        audit_id: str | None = None
        fence_id: str | None = None
        if self._audit_service is not None:
            entry = self._audit_service.record_rollout_event(
                edition_id=edition.edition_id,
                config_hash=edition.config_hash,
                action=action,
                payload={
                    "version": edition.version,
                    "canary_pct": edition.canary_pct,
                    "status": edition.status,
                    "rule_fingerprint": rule_fingerprint
                    or compute_edition_rule_fingerprint(edition.payload),
                    "evicted_caches": evicted,
                    "cache_reuse": cache_reuse,
                    "reason": reason,
                },
            )
            audit_id = entry.entry_id

        return RolloutPropagationReceipt(
            action=action,
            edition_id=edition.edition_id,
            version=edition.version,
            config_hash=edition.config_hash,
            canary_pct=edition.canary_pct,
            evicted_caches=evicted,
            audit_entry_id=audit_id,
            diagnostics=tuple(diagnostics),
            fence_id=fence_id,
            cache_reuse=cache_reuse,
            rule_fingerprint=rule_fingerprint or compute_edition_rule_fingerprint(edition.payload),
        )

    def adjust_canary_or_patch(
        self,
        edition_id: str,
        expected_version: int,
        canary_pct: int | None = None,
        status: str | None = None,
        payload_patch: dict[str, Any] | None = None,
        reason: str = "canary_rollout_update",
    ) -> RolloutPropagationReceipt:
        """Apply optimistic-locked update and propagate (edition_id, config_hash) to sibling caches."""
        old_edition = self._canary_store.get_edition(edition_id)
        traffic_only = self._is_traffic_percentage_only(canary_pct, status, payload_patch)
        old_rule_fp = compute_edition_rule_fingerprint(old_edition.payload) if traffic_only else ""

        updated = self._canary_store.update_edition_optimistic(
            edition_id=edition_id,
            expected_version=expected_version,
            new_canary_pct=canary_pct,
            new_status=status,
            payload_patch=payload_patch,
        )
        new_rule_fp = compute_edition_rule_fingerprint(updated.payload)
        preserve_rule_caches = traffic_only and old_rule_fp == new_rule_fp

        action = "FULL_PROMOTE" if (updated.status == "ACTIVE_BASELINE" and updated.canary_pct == 100) else "CANARY_UPDATE"
        receipt = self._propagate_state_change(
            action=action,
            edition=updated,
            reason=reason,
            preserve_rule_caches=preserve_rule_caches,
            rule_fingerprint=new_rule_fp,
        )
        if traffic_only and not preserve_rule_caches:
            # Defensive: a percentage-only request must never alter rule content.
            # If fingerprints differ (e.g. caller smuggled rule edits via payload),
            # fall back to full invalidation which _propagate already skipped.
            if self._lattice_service is not None:
                receipt.evicted_caches["tile_alias_lattice"] = self._lattice_service.invalidate_cache(
                    edition_id=edition_id, config_hash=updated.config_hash, reason=reason
                )
            if self._wetzone_service is not None:
                receipt.evicted_caches["wetzone_ban_guard"] = self._wetzone_service.invalidate_cache(
                    edition_id=edition_id, config_hash=updated.config_hash, reason=reason
                )
        return receipt

    def rollback(
        self,
        target_baseline_id: str,
        expected_pointer_version: int | None = None,
        reason: str = "manual_rollback",
    ) -> RolloutPropagationReceipt:
        """Roll back canary traffic to 0% on target baseline and invalidate downstream caches.

        A rollback is an authoritative barrier: the pointer transaction closes the old
        traffic generation, a ``rule_fences`` record captures the boundary for
        concurrent receipt adjudication, and every downstream rule cache is purged
        so new inquiries immediately stop serving the withdrawn rules.
        """
        baseline, boundary = self._canary_store.rollback_to_baseline_detailed(
            target_baseline_id=target_baseline_id,
            expected_pointer_version=expected_pointer_version,
        )

        fence_id: str | None = None
        if self._governance_service is not None:
            fence = self._governance_service.record_rollback_fence(
                target_edition_id=baseline.edition_id,
                withdrawn_edition_id=boundary["withdrawn_edition_id"],
                target_config_hash=baseline.config_hash,
                withdrawn_config_hash=boundary["withdrawn_config_hash"],
                pointer_version_before=boundary["pointer_version_before"],
                pointer_version_after=boundary["pointer_version_after"],
                reason=reason,
            )
            fence_id = fence.fence_id

        # Evict all cached editions across downstream modules so the withdrawn rules
        # cannot be served from stale in-memory caches after the barrier.
        evicted: dict[str, int] = {}
        if self._lattice_service is not None:
            evicted["tile_alias_lattice"] = self._lattice_service.invalidate_cache(reason=reason)
        if self._wetzone_service is not None:
            evicted["wetzone_ban_guard"] = self._wetzone_service.invalidate_cache(reason=reason)
        if self._ranker_service is not None:
            evicted["porosity_fit_ranker"] = self._ranker_service.invalidate_cache(reason=reason)

        audit_id: str | None = None
        audit_seq: int | None = None
        if self._audit_service is not None:
            entry = self._audit_service.record_rollout_event(
                edition_id=baseline.edition_id,
                config_hash=baseline.config_hash,
                action="ROLLBACK",
                payload={
                    "baseline_edition": baseline.edition_id,
                    "canary_pct": 0,
                    "fence_id": fence_id,
                    "boundary": boundary,
                    "withdrawn_edition": boundary["withdrawn_edition_id"],
                    "evicted_caches": evicted,
                    "reason": reason,
                },
            )
            audit_id = entry.entry_id
            audit_seq = entry.seq_id

        if fence_id is not None and self._governance_service is not None and audit_id is not None:
            self._governance_service.attach_fence_audit(fence_id, audit_id, int(audit_seq or 0))

        return RolloutPropagationReceipt(
            action="ROLLBACK",
            edition_id=baseline.edition_id,
            version=baseline.version,
            config_hash=baseline.config_hash,
            canary_pct=0,
            evicted_caches=evicted,
            audit_entry_id=audit_id,
            diagnostics=("ROLLBACK_DOWNSTREAM_CACHES_PURGED", "ROLLBACK_BARRIER_RECORDED"),
            fence_id=fence_id,
            cache_reuse={},
            rule_fingerprint=compute_edition_rule_fingerprint(baseline.payload),
        )


__all__ = [
    "CanaryRouteDecision",
    "LexiconEditionRecord",
    "RolloutPropagationReceipt",
    "StaleEditionError",
    "TileLexiconRolloutService",
]
