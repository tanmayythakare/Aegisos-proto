"""
aegis/governance/audit_ledger.py
Cryptographic 10-Field Canonical SHA-256 Chained Audit Ledger (AC9).
Provides immutable, tamper-evident forensic provenance for all human authorizations
and automated cloud remediation actions.
"""

from datetime import datetime, timezone
import hashlib
import json
import logging
import threading
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from aegis.governance.executor import RemediationExecutionOutcome
from aegis.governance.hil_barrier import AuthorizationRecord

logger = logging.getLogger("aegis.governance.ledger")

CANONICAL_PREIMAGE_FIELDS = [
    "action_template",
    "blast_radius_index",
    "execution_status",
    "incident_id",
    "index",
    "operator_id",
    "pre_state_hash",
    "previous_hash",
    "target_resource_arn",
    "timestamp",
]


class LedgerBlock(BaseModel):
    """Immutable block in the SHA-256 cryptographic audit ledger."""

    index: int
    timestamp: str  # RFC 3339 format
    incident_id: str
    action_template: str
    target_resource_arn: str
    operator_id: str
    blast_radius_index: str  # Formatted to 2 decimal places, e.g. "72.00"
    execution_status: str  # "SUCCESS" | "FAILED"
    pre_state_hash: str
    previous_hash: str
    block_hash: str = ""

    def compute_hash(self) -> str:
        """
        Computes the canonical SHA-256 digest over exactly the 10 canonical preimage fields.
        Keys are sorted alphabetically and serialized with strict separators (',', ':').
        """
        payload = {
            "action_template": self.action_template,
            "blast_radius_index": self.blast_radius_index,
            "execution_status": self.execution_status,
            "incident_id": self.incident_id,
            "index": self.index,
            "operator_id": self.operator_id,
            "pre_state_hash": self.pre_state_hash,
            "previous_hash": self.previous_hash,
            "target_resource_arn": self.target_resource_arn,
            "timestamp": self.timestamp,
        }

        if len(payload) != 10:
            raise ValueError(f"Ledger preimage must contain exactly 10 fields, found {len(payload)}")

        sorted_payload = {k: payload[k] for k in sorted(CANONICAL_PREIMAGE_FIELDS)}
        serialized = json.dumps(sorted_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(serialized).hexdigest()


class TamperDetectedError(Exception):
    """Raised when ledger chain validation detects a hash mismatch or broken chain pointer."""
    pass


class CanonicalAuditLedger:
    """
    Thread-safe, append-only cryptographic ledger maintaining an unbroken SHA-256 hash chain.
    """

    def __init__(self):
        self._lock = threading.RLock()
        self._blocks: List[LedgerBlock] = []
        self._initialize_genesis_block()

    def _initialize_genesis_block(self) -> None:
        """Seeds block 0 (Genesis block) with null parent hash."""
        genesis = LedgerBlock(
            index=0,
            timestamp="2026-10-21T15:00:00Z",
            incident_id="inc-genesis-000",
            action_template="INITIALIZE_AUDIT_LEDGER",
            target_resource_arn="arn:aws:iam::123456789012:root",
            operator_id="system@aegis.cloud",
            blast_radius_index="0.00",
            execution_status="SUCCESS",
            pre_state_hash=hashlib.sha256(b"INIT").hexdigest(),
            previous_hash="0" * 64,
        )
        genesis.block_hash = genesis.compute_hash()
        self._blocks.append(genesis)
        logger.info("[LEDGER INITIALIZED] Genesis block hash: %s", genesis.block_hash[:16])

    @property
    def latest_block(self) -> LedgerBlock:
        """Returns the most recently appended block in the ledger."""
        with self._lock:
            return self._blocks[-1]

    @property
    def chain_length(self) -> int:
        """Returns the total number of blocks in the chain."""
        with self._lock:
            return len(self._blocks)

    def append_remediation_entry(
        self,
        outcome: RemediationExecutionOutcome,
        auth: AuthorizationRecord,
        blast_radius_index: float,
        timestamp: Optional[str] = None,
    ) -> LedgerBlock:
        """
        Mints and appends a new verified ledger block recording a cloud remediation action.
        Chains cryptographically to the latest block hash.
        """
        with self._lock:
            prev = self.latest_block
            new_index = len(self._blocks)
            ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            bri_str = f"{blast_radius_index:.2f}"

            block = LedgerBlock(
                index=new_index,
                timestamp=ts,
                incident_id=outcome.incident_id,
                action_template=outcome.action_template,
                target_resource_arn=outcome.target_resource_arn,
                operator_id=auth.operator_id,
                blast_radius_index=bri_str,
                execution_status=outcome.execution_status,
                pre_state_hash=outcome.pre_state_hash,
                previous_hash=prev.block_hash,
            )
            block.block_hash = block.compute_hash()
            self._blocks.append(block)

            logger.info(
                "[LEDGER BLOCK MINTED] Block %d minted [hash: %s, prev: %s]",
                block.index,
                block.block_hash[:16],
                block.previous_hash[:16],
            )
            return block

    def verify_chain_integrity(self) -> bool:
        """
        Audits every block in the ledger:
        1. Validates that computed hash matches recorded block_hash.
        2. Validates that previous_hash matches the block_hash of the preceding block.
        Raises TamperDetectedError if any discrepancy is found.
        """
        with self._lock:
            for idx, block in enumerate(self._blocks):
                # 1. Verify internal block hash
                expected_hash = block.compute_hash()
                if block.block_hash != expected_hash:
                    msg = (
                        f"Ledger Tamper Detected at block {idx}: "
                        f"Recorded hash '{block.block_hash}' != Computed hash '{expected_hash}'"
                    )
                    logger.critical("[TAMPER DETECTED] %s", msg)
                    raise TamperDetectedError(msg)

                # 2. Verify chain linkage
                if idx == 0:
                    if block.previous_hash != "0" * 64:
                        msg = f"Genesis block parent pointer corrupted: '{block.previous_hash}'"
                        raise TamperDetectedError(msg)
                else:
                    prev_block = self._blocks[idx - 1]
                    if block.previous_hash != prev_block.block_hash:
                        msg = (
                            f"Broken Chain Link at block {idx}: "
                            f"previous_hash '{block.previous_hash}' != Block {idx-1} hash '{prev_block.block_hash}'"
                        )
                        logger.critical("[BROKEN CHAIN] %s", msg)
                        raise TamperDetectedError(msg)

            logger.info("[LEDGER VERIFIED] Chain integrity verified across %d blocks.", len(self._blocks))
            return True

    def get_all_blocks(self) -> List[Dict[str, Any]]:
        """Returns all blocks formatted for REST serialization."""
        with self._lock:
            return [b.model_dump() for b in self._blocks]


# Global process-wide singleton
_GLOBAL_LEDGER: Optional[CanonicalAuditLedger] = None
_LEDGER_LOCK = threading.Lock()


def get_audit_ledger() -> CanonicalAuditLedger:
    """Returns the singleton CanonicalAuditLedger instance."""
    global _GLOBAL_LEDGER
    with _LEDGER_LOCK:
        if _GLOBAL_LEDGER is None:
            _GLOBAL_LEDGER = CanonicalAuditLedger()
        return _GLOBAL_LEDGER
