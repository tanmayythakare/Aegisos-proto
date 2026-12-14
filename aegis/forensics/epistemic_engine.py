"""
aegis/forensics/epistemic_engine.py
Forensic Investigator Agent & Epistemic Reasoning Engine.
Reconstructs attack paths, maps MITRE ATT&CK techniques, and enforces strict
epistemic status tagging (OBSERVED vs INFERRED) on all forensic claims.
"""

from datetime import datetime, timezone
import logging
from typing import Any, Dict, List, Literal, Optional, Tuple
import uuid
from pydantic import BaseModel, Field

from aegis.ingestion.schemas import TelemetryEvent
from aegis.forensics.provenance_store import ProvenanceEvidenceStore, get_provenance_store

logger = logging.getLogger("aegis.forensics.epistemic")


class MITRETechnique(BaseModel):
    """Structured representation of a MITRE ATT&CK Cloud Technique."""

    technique_id: str
    technique_name: str
    tactic: str
    subtechnique_id: Optional[str] = None
    description: str


class MITREMapper:
    """Deterministic mapper linking AWS cloud telemetry actions to MITRE ATT&CK matrices."""

    MAPPINGS: Dict[str, MITRETechnique] = {
        "CreateAccessKey": MITRETechnique(
            technique_id="T1098",
            subtechnique_id="T1098.001",
            technique_name="Account Manipulation: Additional Cloud Credentials",
            tactic="Persistence",
            description="Adversaries generate secondary access keys to maintain persistent access after initial compromise.",
        ),
        "AttachUserPolicy": MITRETechnique(
            technique_id="T1098",
            technique_name="Account Manipulation",
            tactic="Privilege Escalation",
            description="Adversaries attach administrative policies to escalate privileges within the AWS account.",
        ),
        "PutUserPolicy": MITRETechnique(
            technique_id="T1098",
            technique_name="Account Manipulation",
            tactic="Privilege Escalation",
            description="Inline policies added to cloud user accounts to grant elevated API execution permissions.",
        ),
        "ConsoleLogin": MITRETechnique(
            technique_id="T1078",
            subtechnique_id="T1078.004",
            technique_name="Valid Accounts: Cloud Accounts",
            tactic="Initial Access",
            description="Adversaries leverage stolen credentials to access cloud management consoles from anomalous IPs.",
        ),
        "GetObject": MITRETechnique(
            technique_id="T1530",
            technique_name="Data from Cloud Storage Object",
            tactic="Collection",
            description="Adversaries access or download sensitive objects stored within cloud buckets.",
        ),
        "PutBucketPolicy": MITRETechnique(
            technique_id="T1530",
            technique_name="Data from Cloud Storage Object",
            tactic="Defense Evasion",
            description="Adversaries alter bucket access policies to allow public reads or exfiltration.",
        ),
        "RunInstances": MITRETechnique(
            technique_id="T1496",
            technique_name="Resource Hijacking",
            tactic="Impact",
            description="Adversaries provision high-compute GPU instances for unauthorized cryptomining.",
        ),
    }

    @classmethod
    def map_action(cls, event_name: str) -> Optional[MITRETechnique]:
        """Resolves an AWS API event name to its primary MITRE technique."""
        # Direct exact match
        if event_name in cls.MAPPINGS:
            return cls.MAPPINGS[event_name]

        # Case-insensitive / prefix matching
        for k, tech in cls.MAPPINGS.items():
            if k.lower() in event_name.lower():
                return tech

        return None


class Claim(BaseModel):
    """
    Epistemically tagged investigative assertion.
    Every claim is tagged as OBSERVED (direct log citation) or INFERRED (deductive reasoning).
    """

    claim_id: str = Field(default_factory=lambda: f"claim-{uuid.uuid4().hex[:8]}")
    statement: str
    epistemic_status: Literal["OBSERVED", "INFERRED"]
    cited_event_ids: List[str] = Field(default_factory=list)
    cited_arns: List[str] = Field(default_factory=list)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)


class AttackHop(BaseModel):
    """Visual directed edge in the Directed Temporal Provenance Graph (DTPG)."""

    hop_id: str = Field(default_factory=lambda: f"hop-{uuid.uuid4().hex[:8]}")
    step_number: int
    source_arn: str
    action: str
    target_arn: str
    technique_id: str
    technique_name: str
    event_id: Optional[str] = None
    status: str = "COMPLETED"


class ForensicAssessmentReport(BaseModel):
    """
    Structured investigative assessment report emitted by the Forensic Investigator Agent.
    Contains verified attack hops, epistemic claims, and MITRE correlations.
    """

    incident_id: str = Field(default_factory=lambda: f"inc-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6]}")
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    target_user: str
    target_arn: str
    mitre_techniques: List[str] = Field(default_factory=list)
    claims: List[Claim] = Field(default_factory=list)
    attack_hops: List[AttackHop] = Field(default_factory=list)
    is_verified: bool = False
    verification_error: Optional[str] = None
    summary: str = ""


class ForensicInvestigatorAgent:
    """
    Forensic analysis engine synthesizing raw telemetry streams into structured,
    epistemically rigorous investigation reports.
    """

    def __init__(self, provenance_store: Optional[ProvenanceEvidenceStore] = None):
        self.provenance_store = provenance_store or get_provenance_store()

    def investigate(self, events: List[TelemetryEvent]) -> ForensicAssessmentReport:
        """
        Processes a sequence of ingested telemetry events, correlates MITRE techniques,
        assigns epistemic tags to observed actions, and synthesizes an assessment report.
        """
        if not events:
            raise ValueError("Cannot investigate empty telemetry event list.")

        # Identify primary subject
        first_event = events[0]
        user_name = "unknown"
        if first_event.request_parameters and "userName" in first_event.request_parameters:
            user_name = first_event.request_parameters["userName"]
        elif "user/" in first_event.principal_arn:
            user_name = first_event.principal_arn.split("user/")[-1]

        target_arn = first_event.principal_arn

        mitre_set: Set[str] = set()
        claims: List[Claim] = []
        attack_hops: List[AttackHop] = []

        step_idx = 1
        for evt in events:
            # Register in provenance store
            self.provenance_store.record_event(evt)

            tech = MITREMapper.map_action(evt.event_name)
            tech_id = tech.technique_id if tech else "T1078"
            tech_name = tech.technique_name if tech else "Valid Accounts"
            mitre_set.add(tech_id)
            if tech and tech.subtechnique_id:
                mitre_set.add(tech.subtechnique_id)

            # Build direct empirical claim (OBSERVED)
            claim_text = (
                f"Principal '{evt.principal_arn}' executed '{evt.event_name}' from source IP '{evt.source_ip}' "
                f"targeting resource '{evt.resource_arn}'."
            )
            claims.append(
                Claim(
                    claim_id=f"claim-obs-{step_idx}",
                    statement=claim_text,
                    epistemic_status="OBSERVED",
                    cited_event_ids=[evt.event_id],
                    cited_arns=[evt.principal_arn, evt.resource_arn],
                    confidence=1.0,
                )
            )

            # Build attack hop
            attack_hops.append(
                AttackHop(
                    hop_id=f"hop-{step_idx}",
                    step_number=step_idx,
                    source_arn=evt.principal_arn,
                    action=evt.event_name,
                    target_arn=evt.resource_arn,
                    technique_id=tech_id,
                    technique_name=tech_name,
                    event_id=evt.event_id,
                    status="COMPLETED",
                )
            )
            step_idx += 1

        # Synthesize analytical inference (INFERRED)
        if any("CreateAccessKey" in e.event_name for e in events):
            inf_claim = Claim(
                claim_id=f"claim-inf-{step_idx}",
                statement=(
                    f"Adversary compromised credentials for '{user_name}' and established secondary "
                    f"access key persistence (MITRE T1098.001) to bypass session expiration."
                ),
                epistemic_status="INFERRED",
                cited_event_ids=[e.event_id for e in events if "CreateAccessKey" in e.event_name],
                cited_arns=[target_arn],
                confidence=0.92,
            )
            claims.append(inf_claim)

        summary = (
            f"Adversarial persistence detected on IAM identity '{user_name}'. "
            f"Correlated {len(events)} telemetry events mapped to MITRE {', '.join(sorted(mitre_set))}."
        )

        return ForensicAssessmentReport(
            target_user=user_name,
            target_arn=target_arn,
            mitre_techniques=sorted(list(mitre_set)),
            claims=claims,
            attack_hops=attack_hops,
            is_verified=False,  # Gated until CitationValidator audits it
            summary=summary,
        )
