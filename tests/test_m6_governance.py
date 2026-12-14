"""
tests/test_m6_governance.py
Comprehensive test suite for AegisOS Milestone M6:
HIL Governance Barrier, Static Boto3 Remediation & 10-Field SHA-256 Ledger (Features 24-27, R6, AC7-AC9).

Covers:
- Feature 24: CapabilityGatedHILBarrier (Halting on unapproved actions, operator role gating, token authorization)
- Feature 25 & 26: StaticBoto3Executor (Deterministic SDK mutation, pre/post state hash capture, Active -> Inactive verification)
- Feature 27: CanonicalAuditLedger (10 canonical preimage fields, SHA-256 hash chaining, Genesis block, tamper detection)
"""

import hashlib
import os
import sys
import pytest

# Ensure project root is in path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from aegis.aws.harness import AegisAWSHarness
from aegis.aws.state_machine import LocalAWSStateMachine
from aegis.governance.hil_barrier import (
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
)
from aegis.risk.declarative_remediation import RemediationProposal


@pytest.fixture
def sample_proposal():
    return RemediationProposal(
        incident_id="inc-20261021-001",
        template_id="DISABLE_IAM_ACCESS_KEY",
        target_resource_arn="arn:aws:iam::123456789012:user/compromised-dev",
        target_user="compromised-dev",
        parameters={
            "user_name": "compromised-dev",
            "access_key_id": "AKIACOMPROMISED123",
            "desired_status": "Inactive",
        },
        rationale="Account manipulation detected (MITRE T1098.001).",
        blast_radius_index=72.00,
        risk_level="CRITICAL",
        requires_human_approval=True,
        suggested_action_summary="Deactivate IAM key AKIACOMPROMISED123",
    )


# ==============================================================================
# FEATURE 24: CAPABILITY-GATED HIL BARRIER TESTS (AC7)
# ==============================================================================

class TestCapabilityGatedHILBarrierAC7:
    def test_barrier_blocks_unauthorized_execution(self, sample_proposal):
        barrier = CapabilityGatedHILBarrier(proposal=sample_proposal)
        assert barrier.state == BarrierState.PENDING_APPROVAL

        with pytest.raises(HILBarrierBlockedError) as exc_info:
            barrier.attempt_execution()
        assert "Execution halted" in str(exc_info.value)

    def test_barrier_rejection_token(self, sample_proposal):
        barrier = CapabilityGatedHILBarrier(proposal=sample_proposal)
        result = barrier.authorize(operator_id="operator@enterprise.cloud", token="REJECTED")
        assert result is False
        assert barrier.state == BarrierState.REJECTED

        with pytest.raises(HILBarrierBlockedError):
            barrier.attempt_execution()

    def test_barrier_invalid_operator_rejected(self, sample_proposal):
        barrier = CapabilityGatedHILBarrier(proposal=sample_proposal)
        result = barrier.authorize(operator_id="invalid-id-without-at", token="APPROVED")
        assert result is False
        assert barrier.state == BarrierState.REJECTED

    def test_barrier_unauthorized_role_rejected(self, sample_proposal):
        barrier = CapabilityGatedHILBarrier(proposal=sample_proposal)
        result = barrier.authorize(
            operator_id="intern@enterprise.cloud",
            token="APPROVED",
            operator_role="Intern",
        )
        assert result is False
        assert barrier.state == BarrierState.REJECTED

    def test_barrier_approval_token_unlocks_execution(self, sample_proposal):
        barrier = CapabilityGatedHILBarrier(proposal=sample_proposal)
        result = barrier.authorize(
            operator_id="secops-lead@enterprise.cloud",
            token="APPROVED",
            operator_role="SecOps Lead",
        )
        assert result is True
        assert barrier.state == BarrierState.APPROVED
        assert barrier.attempt_execution() == "EXECUTING_REMEDIATION"


# ==============================================================================
# FEATURE 25 & 26: STATIC BOTO3 EXECUTOR & STATE VERIFICATION (AC8)
# ==============================================================================

class TestStaticBoto3ExecutorAC8:
    def test_executor_deactivates_key_and_verifies_transition(self, sample_proposal):
        sm = LocalAWSStateMachine()
        # Seed compromised key
        sm.create_user("compromised-dev")
        key_res = sm.create_access_key("compromised-dev")
        target_key_id = key_res["AccessKey"]["AccessKeyId"]
        sample_proposal.parameters["access_key_id"] = target_key_id

        harness = AegisAWSHarness(state_machine=sm)
        executor = StaticBoto3Executor(harness=harness)

        outcome = executor.execute_disable_iam_access_key(sample_proposal)

        assert outcome.execution_status == "SUCCESS"
        assert outcome.pre_state_status == "Active"
        assert outcome.post_state_status == "Inactive"
        assert len(outcome.pre_state_hash) == 64
        assert len(outcome.post_state_hash) == 64
        assert outcome.target_access_key_id == target_key_id

        # Verify through direct state query that key is now Inactive
        keys_after = sm.list_access_keys("compromised-dev")
        match = [k for k in keys_after["AccessKeyMetadata"] if k["AccessKeyId"] == target_key_id][0]
        assert match["Status"] == "Inactive"


# ==============================================================================
# FEATURE 27: 10-FIELD CANONICAL SHA-256 AUDIT LEDGER TESTS (AC9)
# ==============================================================================

class TestCanonicalAuditLedgerAC9:
    def test_genesis_block_initialization(self):
        ledger = CanonicalAuditLedger()
        assert ledger.chain_length == 1
        genesis = ledger.latest_block

        assert genesis.index == 0
        assert genesis.previous_hash == "0" * 64
        assert len(genesis.block_hash) == 64
        assert genesis.compute_hash() == genesis.block_hash

    def test_append_and_chain_blocks(self, sample_proposal):
        ledger = CanonicalAuditLedger()
        genesis_hash = ledger.latest_block.block_hash

        outcome = RemediationExecutionOutcome(
            execution_id="exec-001",
            incident_id=sample_proposal.incident_id,
            action_template="DISABLE_IAM_ACCESS_KEY",
            target_resource_arn=sample_proposal.target_resource_arn,
            target_user=sample_proposal.target_user,
            target_access_key_id="AKIACOMPROMISED123",
            pre_state_status="Active",
            pre_state_hash=hashlib.sha256(b"Active").hexdigest(),
            post_state_status="Inactive",
            post_state_hash=hashlib.sha256(b"Inactive").hexdigest(),
            execution_status="SUCCESS",
            duration_ms=45.2,
        )

        barrier = CapabilityGatedHILBarrier(sample_proposal)
        barrier.authorize("secops-lead@enterprise.cloud", "APPROVED")

        block_1 = ledger.append_remediation_entry(
            outcome=outcome,
            auth=barrier.authorization_record,
            blast_radius_index=sample_proposal.blast_radius_index,
        )

        assert block_1.index == 1
        assert block_1.previous_hash == genesis_hash
        assert len(block_1.block_hash) == 64
        assert ledger.chain_length == 2
        assert ledger.verify_chain_integrity() is True

    def test_tamper_detection_on_field_modification(self, sample_proposal):
        ledger = CanonicalAuditLedger()

        outcome = RemediationExecutionOutcome(
            execution_id="exec-001",
            incident_id=sample_proposal.incident_id,
            action_template="DISABLE_IAM_ACCESS_KEY",
            target_resource_arn=sample_proposal.target_resource_arn,
            target_user=sample_proposal.target_user,
            target_access_key_id="AKIACOMPROMISED123",
            pre_state_status="Active",
            pre_state_hash=hashlib.sha256(b"Active").hexdigest(),
            post_state_status="Inactive",
            post_state_hash=hashlib.sha256(b"Inactive").hexdigest(),
            execution_status="SUCCESS",
            duration_ms=45.2,
        )

        barrier = CapabilityGatedHILBarrier(sample_proposal)
        barrier.authorize("secops-lead@enterprise.cloud", "APPROVED")

        block_1 = ledger.append_remediation_entry(
            outcome=outcome,
            auth=barrier.authorization_record,
            blast_radius_index=sample_proposal.blast_radius_index,
        )

        # Confirm valid chain before tampering
        assert ledger.verify_chain_integrity() is True

        # Maliciously tamper with blast_radius_index in block 1
        block_1.blast_radius_index = "20.00"

        with pytest.raises(TamperDetectedError) as exc_info:
            ledger.verify_chain_integrity()
        assert "Ledger Tamper Detected at block 1" in str(exc_info.value)
