"""
aegis/forensics/citation_validator.py
Deterministic Non-LLM Claim & Citation Gating Engine (AC4).
Ensures zero hallucinated citations by deterministically cross-referencing
every cited event_id and resource_arn against the ground-truth Provenance Store.
"""

import logging
from typing import List, Optional, Tuple

from aegis.forensics.epistemic_engine import Claim, ForensicAssessmentReport
from aegis.forensics.provenance_store import ProvenanceEvidenceStore, get_provenance_store

logger = logging.getLogger("aegis.forensics.validator")


class HallucinatedCitationError(Exception):
    """Base exception raised when an investigative report cites fabricated artifacts."""
    pass


class HallucinatedEventError(HallucinatedCitationError):
    """Raised when an agent report cites an event_id that does not exist in the provenance store."""
    pass


class HallucinatedResourceError(HallucinatedCitationError):
    """Raised when an agent report cites a cloud resource ARN not present in verified inventory."""
    pass


class CitationValidator:
    """
    Deterministic gatekeeper verifying epistemic integrity of forensic assessment reports.
    Rejects any report containing hallucinated or ungrounded event IDs / resource ARNs.
    """

    def __init__(self, provenance_store: Optional[ProvenanceEvidenceStore] = None):
        self.provenance_store = provenance_store or get_provenance_store()

    def validate_claim(self, claim: Claim, store: Optional[ProvenanceEvidenceStore] = None) -> List[str]:
        """
        Validates citations within an individual claim.
        Returns a list of validation error messages (empty if valid).
        """
        active_store = store or self.provenance_store
        errors: List[str] = []

        # Validate cited event IDs
        for event_id in claim.cited_event_ids:
            if not active_store.has_event(event_id):
                msg = f"HallucinatedEventError: Cited event ID '{event_id}' does not exist in provenance store."
                logger.warning("[GATE REJECTION] Claim %s: %s", claim.claim_id, msg)
                errors.append(msg)

        # Validate cited ARNs
        for arn in claim.cited_arns:
            if not active_store.has_resource(arn):
                msg = f"HallucinatedResourceError: Cited ARN '{arn}' does not exist in cloud inventory."
                logger.warning("[GATE REJECTION] Claim %s: %s", claim.claim_id, msg)
                errors.append(msg)

        return errors

    def validate_report(
        self,
        report: ForensicAssessmentReport,
        store: Optional[ProvenanceEvidenceStore] = None,
        raise_on_error: bool = False,
    ) -> Tuple[bool, List[str]]:
        """
        Audits an entire ForensicAssessmentReport across all claims and attack hops.
        Sets report.is_verified = True if 100% of citations pass.
        Returns (is_valid, list_of_errors).
        """
        active_store = store or self.provenance_store
        all_errors: List[str] = []

        # Validate every claim
        for claim in report.claims:
            if claim.epistemic_status == "OBSERVED" and not claim.cited_event_ids:
                all_errors.append(f"UngroundedClaimError: OBSERVED claim '{claim.claim_id}' must cite at least one verified event ID.")
            claim_errors = self.validate_claim(claim, store=active_store)
            all_errors.extend(claim_errors)

        # Validate attack hop event IDs and ARNs if present
        for hop in report.attack_hops:
            if hop.event_id and not active_store.has_event(hop.event_id):
                msg = f"HallucinatedEventError: Attack hop '{hop.hop_id}' references non-existent event ID '{hop.event_id}'."
                all_errors.append(msg)
            if hop.source_arn and not active_store.has_resource(hop.source_arn):
                msg = f"HallucinatedResourceError: Attack hop '{hop.hop_id}' source ARN '{hop.source_arn}' unknown."
                all_errors.append(msg)
            if hop.target_arn and not active_store.has_resource(hop.target_arn):
                msg = f"HallucinatedResourceError: Attack hop '{hop.hop_id}' target ARN '{hop.target_arn}' unknown."
                all_errors.append(msg)

        if all_errors:
            report.is_verified = False
            report.verification_error = "; ".join(all_errors)
            logger.error(
                "[CITATION GATING BLOCKED] Report for incident %s failed verification with %d errors.",
                report.incident_id,
                len(all_errors),
            )
            if raise_on_error:
                first_err = all_errors[0]
                if "HallucinatedEventError" in first_err:
                    raise HallucinatedEventError(first_err)
                elif "HallucinatedResourceError" in first_err:
                    raise HallucinatedResourceError(first_err)
                else:
                    raise HallucinatedCitationError(first_err)
            return False, all_errors

        # Passed gating verification
        report.is_verified = True
        report.verification_error = None
        logger.info(
            "[CITATION GATING APPROVED] Report for incident %s verified successfully (100%% grounded).",
            report.incident_id,
        )
        return True, []
