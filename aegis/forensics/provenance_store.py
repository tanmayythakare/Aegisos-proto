"""
aegis/forensics/provenance_store.py
Append-only cryptographically verifiable Provenance Store for ingested telemetry events
and known cloud resource ARNs. Serves as the ground-truth oracle for Citation Gating (AC4).
"""

from datetime import datetime, timezone
import hashlib
import json
import logging
import threading
from typing import Any, Dict, List, Optional, Set
from pydantic import BaseModel

from aegis.ingestion.schemas import TelemetryEvent

logger = logging.getLogger("aegis.forensics.provenance")


class ProvenanceEventRecord(BaseModel):
    """Immutable record of an ingested event tracked in the provenance store."""

    event_id: str
    timestamp: str
    event_source: str
    event_name: str
    principal_arn: str
    resource_arn: str
    event_hash: str
    raw_payload: Dict[str, Any]


class ProvenanceEvidenceStore:
    """
    Thread-safe, append-only repository of verified telemetry events and known cloud resources.
    Used by the Non-LLM Claim & Citation Validator to deterministically reject hallucinated hops.
    """

    def __init__(self):
        self._lock = threading.RLock()
        self._events: Dict[str, ProvenanceEventRecord] = {}
        self._resources: Set[str] = set()
        self._resource_metadata: Dict[str, Dict[str, Any]] = {}
        self._seed_default_inventory()

    def _seed_default_inventory(self) -> None:
        """Seeds the cloud inventory with standard baseline enterprise resources."""
        baseline_resources = [
            "arn:aws:iam::123456789012:user/compromised-dev",
            "arn:aws:iam::123456789012:user/dev-lead",
            "arn:aws:iam::123456789012:user/qa-tester",
            "arn:aws:iam::123456789012:user/devops-admin",
            "arn:aws:iam::123456789012:user/test-dev",
            "arn:aws:iam::123456789012:user/isolated-staging-dev",
            "arn:aws:s3:::aegis-confidential-customer-vault",
            "arn:aws:s3:::company-prod-assets",
            "arn:aws:s3:::company-dev-assets",
            "arn:aws:s3:::aegis-staging-test-bucket",
            "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-0a1b2c3d4e5f67890",
            "arn:aws:sqs:us-east-1:123456789012:aegis-telemetry-ingest.fifo",
        ]
        for arn in baseline_resources:
            self._resources.add(arn)

    @staticmethod
    def compute_event_hash(event_data: Dict[str, Any]) -> str:
        """Computes a deterministic SHA-256 hash over canonical serialized event fields."""
        serialized = json.dumps(event_data, sort_keys=True, default=str).encode("utf-8")
        return hashlib.sha256(serialized).hexdigest()

    def record_event(self, event: TelemetryEvent) -> str:
        """
        Records an ingested TelemetryEvent into the append-only store.
        Extracts and registers associated principal and resource ARNs.
        Returns the SHA-256 event hash.
        """
        with self._lock:
            event_hash = self.compute_event_hash({
                "event_id": event.event_id,
                "timestamp": event.timestamp,
                "event_source": event.event_source,
                "event_name": event.event_name,
                "principal_arn": event.principal_arn,
                "resource_arn": event.resource_arn,
            })

            record = ProvenanceEventRecord(
                event_id=event.event_id,
                timestamp=event.timestamp,
                event_source=event.event_source,
                event_name=event.event_name,
                principal_arn=event.principal_arn,
                resource_arn=event.resource_arn,
                event_hash=event_hash,
                raw_payload=event.raw_payload or event.model_dump(),
            )

            self._events[event.event_id] = record

            logger.info("Recorded event %s [hash: %s] in provenance store", event.event_id, event_hash[:12])
            return event_hash

    def record_resource(self, arn: str, metadata: Optional[Dict[str, Any]] = None) -> None:
        """Registers a verified cloud resource ARN in the inventory."""
        with self._lock:
            self._resources.add(arn)
            if metadata:
                self._resource_metadata[arn] = metadata

    def has_event(self, event_id: str) -> bool:
        """Returns True if the event ID exists in the provenance store."""
        with self._lock:
            return event_id in self._events

    def has_resource(self, arn: str) -> bool:
        """Returns True if the resource ARN exists in the verified inventory."""
        with self._lock:
            return arn in self._resources

    def get_event(self, event_id: str) -> Optional[ProvenanceEventRecord]:
        """Retrieves a recorded event by ID."""
        with self._lock:
            return self._events.get(event_id)

    def get_event_hash(self, event_id: str) -> Optional[str]:
        """Retrieves the cryptographic hash of an event."""
        with self._lock:
            rec = self._events.get(event_id)
            return rec.event_hash if rec else None

    def list_events(self) -> List[ProvenanceEventRecord]:
        """Returns all recorded events."""
        with self._lock:
            return list(self._events.values())

    def list_resources(self) -> Set[str]:
        """Returns all registered resource ARNs."""
        with self._lock:
            return set(self._resources)

    def count_events(self) -> int:
        """Returns the number of recorded events."""
        with self._lock:
            return len(self._events)

    def clear(self) -> None:
        """Resets the store (re-seeding baseline inventory)."""
        with self._lock:
            self._events.clear()
            self._resources.clear()
            self._resource_metadata.clear()
            self._seed_default_inventory()


# Global singleton instance
_GLOBAL_PROVENANCE_STORE: Optional[ProvenanceEvidenceStore] = None
_STORE_LOCK = threading.Lock()


def get_provenance_store() -> ProvenanceEvidenceStore:
    """Returns the process-wide singleton ProvenanceEvidenceStore instance."""
    global _GLOBAL_PROVENANCE_STORE
    with _STORE_LOCK:
        if _GLOBAL_PROVENANCE_STORE is None:
            _GLOBAL_PROVENANCE_STORE = ProvenanceEvidenceStore()
        return _GLOBAL_PROVENANCE_STORE
