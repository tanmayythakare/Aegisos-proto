"""
aegis/governance package initialization.
Exports CapabilityGatedHILBarrier, StaticBoto3Executor, CanonicalAuditLedger, and models.
"""

from aegis.governance.hil_barrier import (
    AuthorizationRecord,
    BarrierState,
    CapabilityGatedHILBarrier,
    HILBarrierBlockedError,
)
from aegis.governance.executor import (
    RemediationExecutionOutcome,
    StaticBoto3Executor,
)
from aegis.governance.audit_ledger import (
    CANONICAL_PREIMAGE_FIELDS,
    CanonicalAuditLedger,
    LedgerBlock,
    TamperDetectedError,
    get_audit_ledger,
)

__all__ = [
    "AuthorizationRecord",
    "BarrierState",
    "CapabilityGatedHILBarrier",
    "HILBarrierBlockedError",
    "RemediationExecutionOutcome",
    "StaticBoto3Executor",
    "CANONICAL_PREIMAGE_FIELDS",
    "CanonicalAuditLedger",
    "LedgerBlock",
    "TamperDetectedError",
    "get_audit_ledger",
]
