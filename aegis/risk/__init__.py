"""
aegis/risk package initialization.
Exports WAR model components, Blast Radius Calculator, Asset Profile Calibrator,
and Declarative Remediation Generator.
"""

from aegis.risk.war_model import (
    AssetProfileCalibrator,
    BlastRadiusEvaluation,
    WARBlastRadiusCalculator,
    WARComponents,
)
from aegis.risk.declarative_remediation import (
    ArbitraryCodeGenerationError,
    DeclarativeRemediationGenerator,
    RemediationProposal,
    UnverifiedForensicReportError,
)

__all__ = [
    "AssetProfileCalibrator",
    "BlastRadiusEvaluation",
    "WARBlastRadiusCalculator",
    "WARComponents",
    "ArbitraryCodeGenerationError",
    "DeclarativeRemediationGenerator",
    "RemediationProposal",
    "UnverifiedForensicReportError",
]
