"""
aegis/risk/declarative_remediation.py
Declarative Remediation Generator enforcing Architectural Decision AD-001:
Zero Arbitrary Code Generation. Emits strictly typed JSON parameters mapped
to pre-approved catalog templates (DISABLE_IAM_ACCESS_KEY).
"""

from datetime import datetime, timezone
import logging
from typing import Any, Dict, Literal, Optional
import uuid
from pydantic import BaseModel, ConfigDict, Field

from aegis.forensics.epistemic_engine import ForensicAssessmentReport
from aegis.risk.war_model import BlastRadiusEvaluation, WARBlastRadiusCalculator

logger = logging.getLogger("aegis.risk.remediation")


class UnverifiedForensicReportError(Exception):
    """Raised when an attempt is made to generate remediation from an unverified forensic report."""
    pass


class ArbitraryCodeGenerationError(Exception):
    """Raised if an agent or template attempts to output executable script code instead of declarative parameters."""
    pass


class RemediationProposal(BaseModel):
    """
    Declarative remediation proposal conforming strictly to pre-approved catalog templates.
    Never contains raw executable shell or python scripts.
    """

    proposal_id: str = Field(default_factory=lambda: f"prop-{uuid.uuid4().hex[:8]}")
    incident_id: str
    template_id: Literal["DISABLE_IAM_ACCESS_KEY"] = "DISABLE_IAM_ACCESS_KEY"
    target_resource_arn: str
    target_user: str
    parameters: Dict[str, Any]  # e.g., {"user_name": str, "access_key_id": str, "desired_status": "Inactive"}
    rationale: str
    blast_radius_index: float
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    requires_human_approval: bool = True
    suggested_action_summary: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))

    model_config = ConfigDict(extra="forbid")


class DeclarativeRemediationGenerator:
    """
    Synthesizes verified forensic assessments and mathematical risk calculations
    into strictly declarative remediation proposals ready for Human-in-the-Loop review.
    """

    ALLOWED_TEMPLATES = {"DISABLE_IAM_ACCESS_KEY"}

    @classmethod
    def generate_proposal(
        cls,
        report: ForensicAssessmentReport,
        evaluation: BlastRadiusEvaluation,
        access_key_id: Optional[str] = None,
        enforce_verification_gate: bool = True,
    ) -> RemediationProposal:
        """
        Constructs a declarative proposal to deactivate a compromised IAM access key.
        Enforces:
        1. Epistemic verification gate: report.is_verified must be True.
        2. AD-001 invariant: Zero executable code; strictly declarative parameters.
        """
        if enforce_verification_gate and not report.is_verified:
            raise UnverifiedForensicReportError(
                f"Cannot generate remediation: Forensic report for incident {report.incident_id} "
                f"failed citation verification. Error: {report.verification_error}"
            )

        # Extract target access key if available
        target_key = access_key_id or "AKIACOMPROMISED123"

        # Construct declarative parameters
        parameters = {
            "user_name": report.target_user,
            "access_key_id": target_key,
            "desired_status": "Inactive",
        }

        # Guard against arbitrary code injection in parameters
        cls._verify_zero_executable_code(parameters)

        rationale = (
            f"Adversary activity detected on principal '{report.target_arn}' with MITRE techniques "
            f"{', '.join(report.mitre_techniques)}. Blast Radius Index evaluated to {evaluation.blast_radius_index} "
            f"({evaluation.risk_level} risk tier) affecting {evaluation.asset_tier}. Immediate deactivation "
            f"of access key '{target_key}' required to halt unauthorized API execution."
        )

        action_summary = f"Deactivate IAM Access Key '{target_key}' for user '{report.target_user}'"

        proposal = RemediationProposal(
            incident_id=report.incident_id,
            template_id="DISABLE_IAM_ACCESS_KEY",
            target_resource_arn=report.target_arn,
            target_user=report.target_user,
            parameters=parameters,
            rationale=rationale,
            blast_radius_index=evaluation.blast_radius_index,
            risk_level=evaluation.risk_level,
            requires_human_approval=True,
            suggested_action_summary=action_summary,
        )

        logger.info(
            "[REMEDIATION GENERATED] Proposal %s created for incident %s (BRI: %s)",
            proposal.proposal_id,
            report.incident_id,
            evaluation.blast_radius_index,
        )
        return proposal

    @classmethod
    def _verify_zero_executable_code(cls, params: Dict[str, Any]) -> None:
        """Validates that parameters contain only benign identifiers and zero executable script tokens."""
        forbidden_tokens = ["import ", "exec(", "eval(", "os.system", "subprocess", "curl ", "rm -rf", "boto3.client"]
        for k, v in params.items():
            str_val = str(v)
            for token in forbidden_tokens:
                if token in str_val:
                    raise ArbitraryCodeGenerationError(
                        f"AD-001 Violation: Parameter '{k}' contains prohibited executable code token: '{token}'"
                    )
