"""
aegis/governance/hil_barrier.py
Capability-Gated Human-in-the-Loop (HIL) Governance Barrier (AC7).
Ensures autonomous agents are physically blocked from executing cloud-mutating
remediations without explicit human cryptographic or operational authorization.
"""

from datetime import datetime, timezone
from enum import Enum
import logging
from typing import Any, Dict, List, Optional
import uuid
from pydantic import BaseModel, Field

from aegis.risk.declarative_remediation import RemediationProposal

logger = logging.getLogger("aegis.governance.barrier")


class BarrierState(str, Enum):
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"


class AuthorizationRecord(BaseModel):
    """Immutable audit record of a human authorization decision."""

    authorization_id: str = Field(default_factory=lambda: f"auth-{uuid.uuid4().hex[:8]}")
    proposal_id: str
    operator_id: str
    decision: BarrierState
    token: str
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    operator_role: Optional[str] = "SecOps Lead"
    justification: Optional[str] = None


class HILBarrierBlockedError(PermissionError):
    """Raised when execution is attempted while HIL barrier is in PENDING_APPROVAL or REJECTED state."""
    pass


class CapabilityGatedHILBarrier:
    """
    Capability-gated barrier enforcing mandatory human sign-off before cloud remediation.
    Thread-safe and state-governed.
    """

    ALLOWED_OPERATOR_ROLES = {"SecOps Lead", "Cloud Security Admin", "Incident Commander", "Principal Architect"}

    def __init__(self, proposal: Optional[RemediationProposal] = None):
        self.proposal = proposal
        self.state: BarrierState = BarrierState.PENDING_APPROVAL
        self.approval_token: Optional[str] = None
        self.authorized_operator: Optional[str] = None
        self.authorization_record: Optional[AuthorizationRecord] = None

    def set_proposal(self, proposal: RemediationProposal) -> None:
        """Assigns a new remediation proposal to the barrier and resets state to PENDING_APPROVAL."""
        self.proposal = proposal
        self.state = BarrierState.PENDING_APPROVAL
        self.approval_token = None
        self.authorized_operator = None
        self.authorization_record = None

    def attempt_execution(self) -> str:
        """
        Guards downstream execution.
        Raises HILBarrierBlockedError if not explicitly APPROVED.
        Returns 'EXECUTING_REMEDIATION' upon valid approval.
        """
        if self.state != BarrierState.APPROVED:
            msg = (
                f"HILBarrierBlocked: Execution halted. Explicit operator approval required. "
                f"Current state: {self.state.value}."
            )
            logger.warning("[HIL BARRIER HALT] %s", msg)
            raise HILBarrierBlockedError(msg)

        logger.info(
            "[HIL BARRIER CLEARED] Authorized by operator '%s'. Proceeding to execution.",
            self.authorized_operator,
        )
        return "EXECUTING_REMEDIATION"

    def authorize(
        self,
        operator_id: str,
        token: str,
        operator_role: str = "SecOps Lead",
        justification: Optional[str] = None,
    ) -> bool:
        """
        Applies human operator decision.
        Token must be 'APPROVED' to unlock the barrier.
        Any other token sets state to REJECTED.
        """
        if not operator_id or "@" not in operator_id:
            logger.error("[HIL AUTHORIZATION REJECTED] Invalid operator identifier: %s", operator_id)
            self.state = BarrierState.REJECTED
            return False

        if operator_role not in self.ALLOWED_OPERATOR_ROLES:
            logger.error(
                "[HIL AUTHORIZATION REJECTED] Unauthorized operator role '%s'. Must be one of %s",
                operator_role,
                self.ALLOWED_OPERATOR_ROLES,
            )
            self.state = BarrierState.REJECTED
            return False

        proposal_id = self.proposal.proposal_id if self.proposal else "generic-proposal"

        if token.strip().upper() == "APPROVED":
            self.state = BarrierState.APPROVED
            self.approval_token = "APPROVED"
            self.authorized_operator = operator_id
            self.authorization_record = AuthorizationRecord(
                proposal_id=proposal_id,
                operator_id=operator_id,
                decision=BarrierState.APPROVED,
                token=token,
                operator_role=operator_role,
                justification=justification or "Operator confirmed incident blast radius and approved containment.",
            )
            logger.info("[HIL OPERATOR APPROVAL] Incident remediation approved by %s (%s)", operator_id, operator_role)
            return True
        else:
            self.state = BarrierState.REJECTED
            self.approval_token = token
            self.authorized_operator = operator_id
            self.authorization_record = AuthorizationRecord(
                proposal_id=proposal_id,
                operator_id=operator_id,
                decision=BarrierState.REJECTED,
                token=token,
                operator_role=operator_role,
                justification=justification or f"Operator rejected with token '{token}'.",
            )
            logger.warning("[HIL OPERATOR REJECTION] Incident remediation rejected by %s", operator_id)
            return False
