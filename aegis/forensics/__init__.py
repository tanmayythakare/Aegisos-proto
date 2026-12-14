"""
aegis/forensics package initialization.
Exports ProvenanceEvidenceStore, EpistemicEngine, MITREMapper, CitationValidator, and core models.
"""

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

__all__ = [
    "ProvenanceEvidenceStore",
    "ProvenanceEventRecord",
    "get_provenance_store",
    "AttackHop",
    "Claim",
    "ForensicAssessmentReport",
    "ForensicInvestigatorAgent",
    "MITREMapper",
    "MITRETechnique",
    "CitationValidator",
    "HallucinatedCitationError",
    "HallucinatedEventError",
    "HallucinatedResourceError",
]
