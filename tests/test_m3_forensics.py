"""
tests/test_m3_forensics.py
Comprehensive test suite for AegisOS Milestone M3:
Epistemic Forensics & Non-LLM Citation Gating (Features 11-15, R3, AC4).

Covers:
- Feature 11: ProvenanceEvidenceStore (Append-only storage, SHA-256 event hashing, resource tracking)
- Feature 12: ForensicInvestigatorAgent (Timeline synthesis, incident reporting)
- Feature 13: MITREMapper (Deterministic mapping to T1078, T1098.001, T1530, T1496)
- Feature 14: Epistemic Status Tagger (OBSERVED vs INFERRED separation)
- Feature 15: CitationValidator (AC4 Deterministic Gating, HallucinatedEventError, HallucinatedResourceError)
"""

import os
import sys
import pytest

# Ensure project root is in path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from aegis.ingestion.schemas import TelemetryEvent
from aegis.forensics.provenance_store import (
    ProvenanceEvidenceStore,
    ProvenanceEventRecord,
    get_provenance_store,
)
from aegis.forensics.epistemic_engine import (
    AttackHop,
    Claim,
    ForensicAssessmentReport,
    ForensicInvestigatorAgent,
    MITREMapper,
    MITRETechnique,
)
from aegis.forensics.citation_validator import (
    CitationValidator,
    HallucinatedCitationError,
    HallucinatedEventError,
    HallucinatedResourceError,
)


@pytest.fixture
def clean_store():
    store = ProvenanceEvidenceStore()
    store.clear()
    return store


@pytest.fixture
def sample_telemetry_event():
    return TelemetryEvent(
        event_id="evt-test-create-key-001",
        timestamp="2026-10-21T14:45:00Z",
        event_source="iam.amazonaws.com",
        event_name="CreateAccessKey",
        principal_arn="arn:aws:iam::123456789012:user/compromised-dev",
        resource_arn="arn:aws:iam::123456789012:user/compromised-dev",
        source_ip="198.51.100.42",
        user_agent="aws-cli/2.15.0 Python/3.11 Windows/10",
        request_parameters={"userName": "compromised-dev"},
        is_adversarial=False,
        sanitized_payload="<<<DATA: benign payload >>>",
    )


# ==============================================================================
# FEATURE 11: PROVENANCE EVIDENCE STORE TESTS
# ==============================================================================

class TestProvenanceEvidenceStore:
    def test_store_initialization_seeds_baseline(self, clean_store):
        assert clean_store.has_resource("arn:aws:iam::123456789012:user/compromised-dev")
        assert clean_store.has_resource("arn:aws:s3:::aegis-confidential-customer-vault")
        assert clean_store.count_events() == 0

    def test_record_event_computes_sha256_hash(self, clean_store, sample_telemetry_event):
        event_hash = clean_store.record_event(sample_telemetry_event)
        assert len(event_hash) == 64
        assert clean_store.has_event("evt-test-create-key-001")
        assert clean_store.get_event_hash("evt-test-create-key-001") == event_hash

        record = clean_store.get_event("evt-test-create-key-001")
        assert record is not None
        assert record.event_name == "CreateAccessKey"
        assert record.principal_arn == "arn:aws:iam::123456789012:user/compromised-dev"

    def test_record_resource_manually(self, clean_store):
        new_arn = "arn:aws:ec2:us-east-1:123456789012:instance/i-0abcdef1234567890"
        assert not clean_store.has_resource(new_arn)
        clean_store.record_resource(new_arn, metadata={"tier": "database"})
        assert clean_store.has_resource(new_arn)


# ==============================================================================
# FEATURE 12, 13 & 14: FORENSIC INVESTIGATOR & MITRE MAPPER TESTS
# ==============================================================================

class TestForensicInvestigatorAndMITRE:
    def test_mitre_mapping_known_actions(self):
        t1 = MITREMapper.map_action("CreateAccessKey")
        assert t1 is not None
        assert t1.technique_id == "T1098"
        assert t1.subtechnique_id == "T1098.001"
        assert "Persistence" in t1.tactic

        t2 = MITREMapper.map_action("ConsoleLogin")
        assert t2 is not None
        assert t2.technique_id == "T1078"

        t3 = MITREMapper.map_action("GetObject")
        assert t3 is not None
        assert t3.technique_id == "T1530"

        t4 = MITREMapper.map_action("UnknownCustomAction")
        assert t4 is None

    def test_investigator_generates_epistemic_report(self, clean_store, sample_telemetry_event):
        agent = ForensicInvestigatorAgent(provenance_store=clean_store)
        report = agent.investigate([sample_telemetry_event])

        assert isinstance(report, ForensicAssessmentReport)
        assert report.target_user == "compromised-dev"
        assert "T1098" in report.mitre_techniques
        assert "T1098.001" in report.mitre_techniques
        assert len(report.attack_hops) == 1
        assert report.attack_hops[0].action == "CreateAccessKey"

        # Check epistemic status separation
        observed_claims = [c for c in report.claims if c.epistemic_status == "OBSERVED"]
        inferred_claims = [c for c in report.claims if c.epistemic_status == "INFERRED"]

        assert len(observed_claims) >= 1
        assert len(inferred_claims) >= 1
        assert "evt-test-create-key-001" in observed_claims[0].cited_event_ids
        assert report.is_verified is False  # Awaiting non-LLM validator gating


# ==============================================================================
# FEATURE 15: NON-LLM CITATION & CLAIM VALIDATOR (AC4)
# ==============================================================================

class TestCitationValidatorAC4:
    def test_valid_report_passes_gating(self, clean_store, sample_telemetry_event):
        agent = ForensicInvestigatorAgent(provenance_store=clean_store)
        report = agent.investigate([sample_telemetry_event])

        validator = CitationValidator(provenance_store=clean_store)
        is_valid, errors = validator.validate_report(report)

        assert is_valid is True
        assert len(errors) == 0
        assert report.is_verified is True
        assert report.verification_error is None

    def test_rejects_hallucinated_event_id(self, clean_store, sample_telemetry_event):
        agent = ForensicInvestigatorAgent(provenance_store=clean_store)
        report = agent.investigate([sample_telemetry_event])

        # Inject fabricated event citation
        fabricated_claim = Claim(
            claim_id="claim-fake-01",
            statement="Attacker exfiltrated entire customer database.",
            epistemic_status="OBSERVED",
            cited_event_ids=["evt-fake-hallucinated-999"],
            cited_arns=["arn:aws:iam::123456789012:user/compromised-dev"],
        )
        report.claims.append(fabricated_claim)

        validator = CitationValidator(provenance_store=clean_store)
        is_valid, errors = validator.validate_report(report)

        assert is_valid is False
        assert report.is_verified is False
        assert len(errors) == 1
        assert "HallucinatedEventError" in errors[0]
        assert "evt-fake-hallucinated-999" in errors[0]

        # Test raise_on_error
        with pytest.raises(HallucinatedEventError):
            validator.validate_report(report, raise_on_error=True)

    def test_rejects_hallucinated_resource_arn(self, clean_store, sample_telemetry_event):
        agent = ForensicInvestigatorAgent(provenance_store=clean_store)
        report = agent.investigate([sample_telemetry_event])

        # Inject fabricated resource ARN citation
        fabricated_claim = Claim(
            claim_id="claim-fake-02",
            statement="Attacker assumed ghost administrative role.",
            epistemic_status="OBSERVED",
            cited_event_ids=["evt-test-create-key-001"],
            cited_arns=["arn:aws:iam::123456789012:role/ghost-super-admin-hallucination"],
        )
        report.claims.append(fabricated_claim)

        validator = CitationValidator(provenance_store=clean_store)
        is_valid, errors = validator.validate_report(report)

        assert is_valid is False
        assert report.is_verified is False
        assert len(errors) == 1
        assert "HallucinatedResourceError" in errors[0]
        assert "ghost-super-admin" in errors[0]

        # Test raise_on_error
        with pytest.raises(HallucinatedResourceError):
            validator.validate_report(report, raise_on_error=True)
