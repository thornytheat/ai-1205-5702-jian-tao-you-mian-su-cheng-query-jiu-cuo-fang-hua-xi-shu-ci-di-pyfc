"""Ceramic audit vault subpackage.

The hash-chain journal and its service facade are imported eagerly. The governance
facade is re-exported lazily (PEP 562 ``__getattr__``) so importing the vault never
pulls the rollout/wetzone dependency chain at module load and the two packages stay
free of an import cycle.
"""

from ceramic_tile_query.ceramic_audit_vault.contracts import VaultAuditEntry, VaultVerificationReport
from ceramic_tile_query.ceramic_audit_vault.service import CeramicAuditVaultService

_GOVERNANCE_EXPORTS = {
    "AuditGovernanceService": ("ceramic_tile_query.ceramic_audit_governance", "AuditGovernanceService"),
    "AdjudicationReport": ("ceramic_tile_query.ceramic_audit_governance", "AdjudicationReport"),
    "BanReproductionReport": ("ceramic_tile_query.ceramic_audit_governance", "BanReproductionReport"),
    "ComputedReceipt": ("ceramic_tile_query.ceramic_audit_governance", "ComputedReceipt"),
    "ReceiptAdjudication": ("ceramic_tile_query.ceramic_audit_governance", "ReceiptAdjudication"),
    "RollbackFence": ("ceramic_tile_query.ceramic_audit_governance", "RollbackFence"),
    "RollbackMisuseReport": ("ceramic_tile_query.ceramic_audit_governance", "RollbackMisuseReport"),
    "RuleVersionTrace": ("ceramic_tile_query.ceramic_audit_governance", "RuleVersionTrace"),
}

__all__ = [
    "CeramicAuditVaultService",
    "VaultAuditEntry",
    "VaultVerificationReport",
    *_GOVERNANCE_EXPORTS.keys(),
]


def __getattr__(name: str):
    if name in _GOVERNANCE_EXPORTS:
        module_name, attr_name = _GOVERNANCE_EXPORTS[name]
        module = __import__(module_name, fromlist=[attr_name])
        value = getattr(module, attr_name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
