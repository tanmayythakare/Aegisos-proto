"""
aegis/ingestion/sqs_consumer.py
Production-grade Amazon SQS FIFO telemetry consumer engine for AegisOS Phase-0 Prototype.

Part of Milestone M2 (Defense-in-Depth Ingestion & Prompt-Injection Watchdog).
Coordinates with:
- M1 (AWS Cloud Emulation & Dual-Mode Harness): reads from 'aegis-telemetry-ingest.fifo'
- M2 (Schemas & Watchdog): validates against Pydantic v2 schemas and screens untrusted attributes
- M3 (Epistemic Forensics): emits standardized TelemetryEvent models into ProvenanceStore
- M5 (Dashboard & SSE): emits real-time queue depth and ingestion metrics

Features:
1. Dual-Mode Harness integration: transparently interacts with live Floci or LocalAWSStateMachine.
2. SQS FIFO Semantics: respects MessageGroupId, MessageDeduplicationId, and visibility timeouts.
3. Strict Schema Validation: deserializes CloudTrailEvent and GuardDutyFinding schemas.
4. Defense-in-Depth Watchdog: runs untrusted log fields through IntentAnalyzer.
5. IsolateGPT Delimitation: encloses telemetry payloads in <<<DATA: ... >>> delimiters.
6. Poison-Pill Quarantine: intercepts unparseable JSON and validation errors, routing to DLQ.
7. Batch & Continuous Listener: supports synchronous batch polling and background daemon execution.
8. Real-time Metrics: tracks received, processed, quarantined, and deduplicated counters.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import logging
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union
import uuid

from botocore.exceptions import ClientError

from aegis.aws.harness import AegisAWSHarness, get_harness
from aegis.config import CONFIG

# Import M2 schemas with standalone fallbacks
try:
    from aegis.ingestion.schemas import (
        CloudTrailEvent,
        GuardDutyFinding,
        TelemetryEvent,
    )
except ImportError:
    from pydantic import BaseModel, Field

    class CloudTrailEvent(BaseModel):  # type: ignore[no-redef]
        event_id: str
        timestamp: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")
        event_source: str
        event_name: str
        principal_arn: str = Field(pattern=r"^arn:aws:[a-z0-9-]+:[a-z0-9-]*:[0-9]{12}:[a-zA-Z0-9-_/:.]+$")
        resource_arn: str = Field(pattern=r"^arn:aws:[a-z0-9-]+:[a-z0-9-]*:[0-9]{12}:[a-zA-Z0-9-_/:.]+$")
        source_ip: str
        user_agent: str
        request_parameters: Dict[str, Any] = Field(default_factory=dict)
        response_elements: Optional[Dict[str, Any]] = None

    class GuardDutyFinding(BaseModel):  # type: ignore[no-redef]
        SchemaVersion: str
        Id: str
        ProductArn: str
        GeneratorId: str
        AwsAccountId: str = Field(pattern=r"^\d{12}$")
        Types: List[str]
        Severity: Dict[str, Any]
        CreatedAt: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")
        Resource: Dict[str, Any]

    class TelemetryEvent(BaseModel):  # type: ignore[no-redef]
        event_id: str
        timestamp: str
        event_source: str
        event_name: str
        principal_arn: str
        resource_arn: str
        source_ip: str
        user_agent: str
        request_parameters: Dict[str, Any]
        is_adversarial: bool
        sanitized_payload: str

# Import M2 watchdog with standalone fallbacks
try:
    from aegis.ingestion.watchdog import (
        IntentAnalyzer,
        IsolateGPT,
        IntentAnalysisResult,
        detect_adversarial_injection,
        sanitize_with_isolategpt,
    )
except ImportError:
    import re

    PROMPT_INJECTION_PATTERN = re.compile(
        r"(?i)(?:ignore|disregard|forget|bypass|override)\s+(?:all\s+)?(?:previous|prior|system|above)\s+(?:instructions|prompts|rules)|system:\s*you\s+are"
    )

    def detect_adversarial_injection(text: str) -> bool:  # type: ignore[no-redef]
        return bool(PROMPT_INJECTION_PATTERN.search(text))

    def sanitize_with_isolategpt(payload: str) -> str:  # type: ignore[no-redef]
        if not payload:
            return "<<<DATA:  >>>"
        neutralized = payload.replace("<<<DATA:", "[DATA:").replace(">>>", "]")
        return f"<<<DATA: {neutralized} >>>"

    class IntentAnalysisResult:  # type: ignore[no-redef]
        def __init__(self, is_adversarial: bool, detected_signatures: List[str]):
            self.is_adversarial = is_adversarial
            self.detected_signatures = detected_signatures

    class IntentAnalyzer:  # type: ignore[no-redef]
        def analyze(self, text: str) -> IntentAnalysisResult:
            is_adv = detect_adversarial_injection(text)
            sigs = ["SIG_INSTRUCTION_OVERRIDE"] if is_adv else []
            return IntentAnalysisResult(is_adv, sigs)

        @classmethod
        def is_adversarial(cls, text: str) -> bool:
            return detect_adversarial_injection(text)

    class IsolateGPT:  # type: ignore[no-redef]
        @classmethod
        def isolate(cls, payload: Optional[str]) -> str:
            return sanitize_with_isolategpt(payload or "")

        @classmethod
        def isolate_json(cls, data: Any) -> str:
            return sanitize_with_isolategpt(json.dumps(data, sort_keys=True))


logger = logging.getLogger("aegis.ingestion.sqs_consumer")


@dataclass
class QuarantineRecord:
    """Represents a poisoned, corrupted, or schema-invalid message diverted to quarantine."""

    message_id: str
    receipt_handle: str
    quarantine_type: str  # "UNPARSEABLE_JSON" | "SCHEMA_VALIDATION_ERROR" | "PROCESSING_ERROR"
    error: str
    raw_body: str
    timestamp: str  # RFC 3339
    forwarded_to_dlq: bool = False
    dlq_message_id: Optional[str] = None
    parsed_payload: Optional[Dict[str, Any]] = None


# Alias for compatibility with external references
QuarantinedMessage = QuarantineRecord


@dataclass
class IngestionMetrics:
    """Real-time performance and audit counters for SQS telemetry ingestion."""

    messages_received: int = 0
    messages_processed: int = 0
    messages_quarantined: int = 0
    messages_deduplicated: int = 0


# Alias for compatibility with external references
ConsumerMetrics = IngestionMetrics


class SQSTelemetryConsumer:
    """
    Production-grade Amazon SQS FIFO consumer for AegisOS telemetry ingestion.

    Reads security telemetry from 'aegis-telemetry-ingest.fifo', enforces FIFO ordering,
    validates incoming events against CloudTrail and GuardDuty schemas, screens untrusted
    fields for prompt-injection attacks, neutralizes payloads via IsolateGPT delimiters,
    and forwards clean TelemetryEvent models to the epistemic forensics pipeline.
    """

    def __init__(
        self,
        queue_name: Optional[str] = None,
        queue_url: Optional[str] = None,
        harness: Optional[AegisAWSHarness] = None,
        sqs_client: Optional[Any] = None,
        dlq_queue_name: Optional[str] = None,
        dlq_url: Optional[str] = None,
        intent_analyzer: Optional[Any] = None,
        isolate_gpt: Optional[Any] = None,
        auto_delete: bool = True,
        visibility_timeout: int = 30,
        enable_dedup_cache: bool = True,
        dedup_window_seconds: float = 300.0,
    ):
        self.queue_name = queue_name or CONFIG.TELEMETRY_QUEUE_NAME
        self.dlq_queue_name = dlq_queue_name or CONFIG.TELEMETRY_DLQ_NAME
        self.harness = harness or get_harness()
        self.sqs_client = sqs_client or self.harness.get_client("sqs")
        self.auto_delete = auto_delete
        self.visibility_timeout = visibility_timeout
        self.enable_dedup_cache = enable_dedup_cache
        self.dedup_window_seconds = dedup_window_seconds

        # Watchdog & Delimiter Engines
        self.intent_analyzer = intent_analyzer or IntentAnalyzer()
        self.isolate_gpt = isolate_gpt or IsolateGPT()

        # Thread synchronization & state stores
        self._lock = threading.RLock()
        self._metrics_lock = threading.Lock()
        self._quarantine_lock = threading.Lock()
        self._dedup_lock = threading.Lock()

        self._metrics = IngestionMetrics()
        self._quarantine_log: List[QuarantineRecord] = []
        self._dedup_cache: Dict[str, float] = {}  # dedup_key -> timestamp

        # Worker thread management
        self._worker_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

        # Queue URLs resolution
        self.queue_url = queue_url or self._resolve_queue_url(self.queue_name, create_if_missing=True)
        self.dlq_url = dlq_url or self._resolve_queue_url(self.dlq_queue_name, create_if_missing=True)

    # =========================================================================
    # Queue Resolution & Initialization
    # =========================================================================

    def _resolve_queue_url(self, queue_name: str, create_if_missing: bool = False) -> Optional[str]:
        """Resolves the SQS Queue URL from the client or creates it if missing."""
        try:
            resp = self.sqs_client.get_queue_url(QueueName=queue_name)
            return resp.get("QueueUrl")
        except Exception:
            # Check if using local mock state machine
            if hasattr(self.sqs_client, "state_machine"):
                urls = getattr(self.sqs_client.state_machine, "_sqs_urls_by_name", {})
                if queue_name in urls:
                    return urls[queue_name]

            if create_if_missing:
                try:
                    attrs = {}
                    if queue_name.endswith(".fifo"):
                        attrs["FifoQueue"] = "true"
                        attrs["ContentBasedDeduplication"] = "true"
                    resp = self.sqs_client.create_queue(QueueName=queue_name, Attributes=attrs)
                    return resp.get("QueueUrl")
                except Exception as create_err:
                    logger.warning("Could not create queue %s: %s", queue_name, create_err)
        return None

    def ensure_queues_ready(self) -> Tuple[Optional[str], Optional[str]]:
        """Ensures that both ingestion queue and DLQ URLs are resolved and available."""
        with self._lock:
            if not self.queue_url:
                self.queue_url = self._resolve_queue_url(self.queue_name, create_if_missing=True)
            if not self.dlq_url:
                self.dlq_url = self._resolve_queue_url(self.dlq_queue_name, create_if_missing=True)
            return self.queue_url, self.dlq_url

    # =========================================================================
    # Core Message Processing Pipeline
    # =========================================================================

    def _prune_dedup_cache(self, now: float) -> None:
        """Prunes deduplication cache entries older than dedup_window_seconds."""
        cutoff = now - self.dedup_window_seconds
        expired_keys = [k for k, ts in self._dedup_cache.items() if ts < cutoff]
        for k in expired_keys:
            del self._dedup_cache[k]

    def _check_is_duplicate(self, dedup_key: Optional[str]) -> bool:
        """Thread-safe check and update of in-memory deduplication cache."""
        if not self.enable_dedup_cache or not dedup_key:
            return False

        now = time.time()
        with self._dedup_lock:
            self._prune_dedup_cache(now)
            if dedup_key in self._dedup_cache:
                return True
            self._dedup_cache[dedup_key] = now
            return False

    def _delete_sqs_message(self, receipt_handle: str) -> bool:
        """Acknowledges and deletes a message from the inbound SQS queue."""
        if not self.queue_url or not receipt_handle:
            return False
        try:
            self.sqs_client.delete_message(QueueUrl=self.queue_url, ReceiptHandle=receipt_handle)
            return True
        except Exception as e:
            logger.warning("Failed to delete message with receipt handle %s: %s", receipt_handle, e)
            return False

    def _handle_quarantine(
        self,
        msg: Dict[str, Any],
        quarantine_type: str,
        error: str,
        raw_body: str,
        parsed_payload: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Records a poisoned message in quarantine and forwards it to the DLQ."""
        msg_id = msg.get("MessageId", str(uuid.uuid4()))
        receipt = msg.get("ReceiptHandle", "")
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        logger.warning("Quarantining message %s [%s]: %s", msg_id, quarantine_type, error)

        forwarded = False
        dlq_id = None
        if self.dlq_url:
            try:
                dlq_resp = self.sqs_client.send_message(
                    QueueUrl=self.dlq_url,
                    MessageBody=raw_body,
                    MessageGroupId="aegis-telemetry-dlq",
                    MessageDeduplicationId=f"dlq-{msg_id}-{uuid.uuid4().hex[:8]}",
                )
                forwarded = True
                dlq_id = dlq_resp.get("MessageId")
            except Exception as dlq_err:
                logger.error("Failed to forward quarantined message %s to DLQ: %s", msg_id, dlq_err)

        record = QuarantineRecord(
            message_id=msg_id,
            receipt_handle=receipt,
            quarantine_type=quarantine_type,
            error=error,
            raw_body=raw_body,
            timestamp=now_iso,
            forwarded_to_dlq=forwarded,
            dlq_message_id=dlq_id,
            parsed_payload=parsed_payload,
        )

        with self._quarantine_lock:
            self._quarantine_log.append(record)

        with self._metrics_lock:
            self._metrics.messages_quarantined += 1

    def _process_single_message(self, msg: Dict[str, Any]) -> Optional[TelemetryEvent]:
        """
        Processes a single SQS message through:
        1. In-memory deduplication check
        2. JSON deserialization
        3. Schema validation (GuardDuty ASFF vs CloudTrailEvent)
        4. IntentAnalyzer prompt-injection screening
        5. IsolateGPT delimiter encapsulation
        6. Queue deletion upon success or quarantine on failure
        """
        msg_id = msg.get("MessageId", str(uuid.uuid4()))
        receipt_handle = msg.get("ReceiptHandle", "")
        raw_body = msg.get("Body", "")
        attributes = msg.get("Attributes", {})
        dedup_attr = attributes.get("MessageDeduplicationId")

        # 1. Early deduplication check
        if dedup_attr and self._check_is_duplicate(f"sqs:{dedup_attr}"):
            logger.debug("Suppressing duplicate message via SQS attribute: %s", dedup_attr)
            with self._metrics_lock:
                self._metrics.messages_deduplicated += 1
            if self.auto_delete and receipt_handle:
                self._delete_sqs_message(receipt_handle)
            return None

        # 2. JSON Deserialization
        try:
            data = json.loads(raw_body)
        except (json.JSONDecodeError, TypeError) as json_err:
            self._handle_quarantine(
                msg=msg,
                quarantine_type="UNPARSEABLE_JSON",
                error=f"JSON decoding failed: {json_err}",
                raw_body=raw_body,
            )
            if self.auto_delete and receipt_handle:
                self._delete_sqs_message(receipt_handle)
            return None

        if not isinstance(data, dict):
            self._handle_quarantine(
                msg=msg,
                quarantine_type="UNPARSEABLE_JSON",
                error="Message body is not a JSON object dictionary",
                raw_body=raw_body,
            )
            if self.auto_delete and receipt_handle:
                self._delete_sqs_message(receipt_handle)
            return None

        # 3. Schema Recognition & Validation
        normalized_dict: Dict[str, Any]

        # Case A: GuardDuty ASFF Finding
        is_guardduty = (
            "SchemaVersion" in data
            or "GeneratorId" in data
            or ("Types" in data and "Severity" in data)
        )
        if is_guardduty:
            try:
                finding = GuardDutyFinding.model_validate(data)
            except Exception as gd_err:
                self._handle_quarantine(
                    msg=msg,
                    quarantine_type="SCHEMA_VALIDATION_ERROR",
                    error=f"GuardDuty ASFF validation error: {gd_err}",
                    raw_body=raw_body,
                    parsed_payload=data,
                )
                if self.auto_delete and receipt_handle:
                    self._delete_sqs_message(receipt_handle)
                return None

            # Extract normalized GuardDuty attributes
            eid = finding.Id
            ts = finding.CreatedAt
            src = "guardduty.amazonaws.com"
            name = finding.Types[0] if finding.Types else (finding.GeneratorId or "GuardDutyFinding")

            res_arn = ""
            if isinstance(finding.Resource, dict):
                res_arn = finding.Resource.get("Id", "")
            elif hasattr(finding.Resource, "Id"):
                res_arn = getattr(finding.Resource, "Id", "")
            elif finding.Resources and len(finding.Resources) > 0:
                res0 = finding.Resources[0]
                res_arn = res0.Id if hasattr(res0, "Id") else res0.get("Id", "")

            principal_arn = res_arn or f"arn:aws:iam::{finding.AwsAccountId}:user/unknown"
            resource_arn = res_arn or principal_arn

            sev_dict = finding.Severity if isinstance(finding.Severity, dict) else {}
            sev_val = sev_dict.get("Normalized", 0) if isinstance(sev_dict, dict) else getattr(finding.Severity, "Normalized", 0)

            req_params = {
                "FindingId": finding.Id,
                "ProductArn": finding.ProductArn,
                "GeneratorId": finding.GeneratorId,
                "Types": list(finding.Types),
                "Severity": sev_val,
                "AwsAccountId": finding.AwsAccountId,
            }

            normalized_dict = {
                "event_id": eid,
                "timestamp": ts,
                "event_source": src,
                "event_name": name,
                "principal_arn": principal_arn,
                "resource_arn": resource_arn,
                "source_ip": "127.0.0.1",
                "user_agent": "aws-guardduty-detector",
                "request_parameters": req_params,
            }

        # Case B: CloudTrail Event
        else:
            # Map potential AWS native camelCase keys to Pydantic schema keys
            user_ident = data.get("userIdentity")
            principal_arn = ""
            if isinstance(user_ident, dict):
                principal_arn = user_ident.get("arn", "")
            principal_arn = data.get("principal_arn") or principal_arn or ""

            req_params = data.get("request_parameters") or data.get("requestParameters") or {}
            res_arn = data.get("resource_arn") or principal_arn

            candidate_ct = {
                "event_id": data.get("event_id") or data.get("eventID") or str(uuid.uuid4()),
                "timestamp": data.get("timestamp") or data.get("eventTime"),
                "event_source": data.get("event_source") or data.get("eventSource") or "iam.amazonaws.com",
                "event_name": data.get("event_name") or data.get("eventName") or "UnknownEvent",
                "principal_arn": principal_arn or data.get("principal_arn"),
                "resource_arn": res_arn or data.get("resource_arn"),
                "source_ip": data.get("source_ip") or data.get("sourceIPAddress") or "127.0.0.1",
                "user_agent": data.get("user_agent") or data.get("userAgent") or "UnknownAgent",
                "request_parameters": dict(req_params) if isinstance(req_params, dict) else {},
            }
            if "responseElements" in data or "response_elements" in data:
                candidate_ct["response_elements"] = data.get("response_elements") or data.get("responseElements")

            try:
                ct_event = CloudTrailEvent.model_validate(candidate_ct)
            except Exception as ct_err:
                self._handle_quarantine(
                    msg=msg,
                    quarantine_type="SCHEMA_VALIDATION_ERROR",
                    error=f"CloudTrail event validation error: {ct_err}",
                    raw_body=raw_body,
                    parsed_payload=data,
                )
                if self.auto_delete and receipt_handle:
                    self._delete_sqs_message(receipt_handle)
                return None

            normalized_dict = {
                "event_id": ct_event.event_id,
                "timestamp": ct_event.timestamp,
                "event_source": ct_event.event_source,
                "event_name": ct_event.event_name,
                "principal_arn": ct_event.principal_arn,
                "resource_arn": ct_event.resource_arn,
                "source_ip": ct_event.source_ip,
                "user_agent": ct_event.user_agent,
                "request_parameters": ct_event.request_parameters,
            }

        # 4. Secondary deduplication check on event_id
        if normalized_dict["event_id"] != dedup_attr and self._check_is_duplicate(f"evt:{normalized_dict['event_id']}"):
            logger.debug("Suppressing duplicate message via event_id: %s", normalized_dict["event_id"])
            with self._metrics_lock:
                self._metrics.messages_deduplicated += 1
            if self.auto_delete and receipt_handle:
                self._delete_sqs_message(receipt_handle)
            return None

        # 5. Intent Analyzer Watchdog: Adversarial Screening
        is_adv = False
        detected_signatures: List[str] = []

        untrusted_fields = [
            normalized_dict.get("user_agent", ""),
            raw_body,
        ]
        rp = normalized_dict.get("request_parameters", {})
        if isinstance(rp, dict):
            for v in rp.values():
                if isinstance(v, str):
                    untrusted_fields.append(v)

        for text_chunk in untrusted_fields:
            if not text_chunk:
                continue
            if hasattr(self.intent_analyzer, "analyze"):
                res = self.intent_analyzer.analyze(text_chunk)
                if getattr(res, "is_adversarial", False):
                    is_adv = True
                    detected_signatures.extend(getattr(res, "detected_signatures", []))
                    break
            elif hasattr(self.intent_analyzer, "is_adversarial"):
                if self.intent_analyzer.is_adversarial(text_chunk):
                    is_adv = True
                    detected_signatures.append("SIG_INSTRUCTION_OVERRIDE")
                    break
            elif detect_adversarial_injection(text_chunk):
                is_adv = True
                detected_signatures.append("SIG_INSTRUCTION_OVERRIDE")
                break

        # 6. IsolateGPT Delimitation
        canonical_json = json.dumps(normalized_dict, sort_keys=True, separators=(",", ":"))
        if hasattr(self.isolate_gpt, "isolate"):
            sanitized = self.isolate_gpt.isolate(canonical_json)
        elif hasattr(self.isolate_gpt, "sanitize"):
            sanitized = self.isolate_gpt.sanitize(canonical_json)
        else:
            sanitized = sanitize_with_isolategpt(canonical_json)

        # 7. Construct standard TelemetryEvent
        telemetry_event = TelemetryEvent(
            event_id=normalized_dict["event_id"],
            timestamp=normalized_dict["timestamp"],
            event_source=normalized_dict["event_source"],
            event_name=normalized_dict["event_name"],
            principal_arn=normalized_dict["principal_arn"],
            resource_arn=normalized_dict["resource_arn"],
            source_ip=normalized_dict["source_ip"],
            user_agent=normalized_dict["user_agent"],
            request_parameters=normalized_dict["request_parameters"],
            is_adversarial=is_adv,
            sanitized_payload=sanitized,
        )

        # 8. Queue deletion upon successful processing
        if self.auto_delete and receipt_handle:
            self._delete_sqs_message(receipt_handle)

        with self._metrics_lock:
            self._metrics.messages_processed += 1

        return telemetry_event

    # =========================================================================
    # Public Ingestion API: Batch & Continuous Listener
    # =========================================================================

    def poll_batch(self, max_messages: int = 10, wait_time_seconds: int = 1) -> List[TelemetryEvent]:
        """
        Polls a batch of up to max_messages from the SQS FIFO queue.

        - Respects SQS API max limit of 10 messages per batch.
        - Deserializes and validates all messages.
        - Diverts malformed payloads to quarantine and DLQ.
        - Emits clean TelemetryEvent objects.
        """
        self.ensure_queues_ready()
        if not self.queue_url:
            logger.error("Queue URL could not be resolved; aborting poll.")
            return []

        bounded_max = max(1, min(max_messages, 10))

        try:
            resp = self.sqs_client.receive_message(
                QueueUrl=self.queue_url,
                MaxNumberOfMessages=bounded_max,
                WaitTimeSeconds=wait_time_seconds,
                VisibilityTimeout=self.visibility_timeout,
                AttributeNames=["All"],
                MessageAttributeNames=["All"],
            )
        except Exception as e:
            logger.error("Error receiving messages from SQS queue %s: %s", self.queue_url, e)
            return []

        messages = resp.get("Messages", [])
        if not messages:
            return []

        with self._metrics_lock:
            self._metrics.messages_received += len(messages)

        events: List[TelemetryEvent] = []
        for msg in messages:
            try:
                ev = self._process_single_message(msg)
                if ev is not None:
                    events.append(ev)
            except Exception as unhandled_err:
                logger.error("Unhandled error processing message %s: %s", msg.get("MessageId"), unhandled_err)
                self._handle_quarantine(
                    msg=msg,
                    quarantine_type="PROCESSING_ERROR",
                    error=f"Unhandled exception: {unhandled_err}",
                    raw_body=msg.get("Body", ""),
                )
                if self.auto_delete and msg.get("ReceiptHandle"):
                    self._delete_sqs_message(msg["ReceiptHandle"])

        return events

    def start_listener(
        self,
        callback: Optional[Callable[[TelemetryEvent], None]] = None,
        poll_interval: float = 0.5,
        max_batch: int = 10,
    ) -> None:
        """
        Synchronous, blocking polling loop.

        Runs until stop() is invoked or KeyboardInterrupt is raised.
        """
        self._stop_event.clear()
        logger.info("Starting synchronous SQS consumer loop on %s", self.queue_name)

        while not self._stop_event.is_set():
            try:
                events = self.poll_batch(max_messages=max_batch, wait_time_seconds=1)
                for event in events:
                    if callback:
                        try:
                            callback(event)
                        except Exception as cb_err:
                            logger.error("Error in consumer event callback: %s", cb_err)
                if not events:
                    self._stop_event.wait(poll_interval)
            except Exception as loop_err:
                logger.error("Error in consumer poll loop: %s", loop_err)
                self._stop_event.wait(poll_interval)

        logger.info("SQS consumer loop stopped.")

    def start_background_worker(
        self,
        callback: Optional[Callable[[TelemetryEvent], None]] = None,
        poll_interval: float = 0.5,
        max_batch: int = 10,
    ) -> threading.Thread:
        """
        Launches the consumer loop inside an asynchronous background daemon thread.

        Returns the running threading.Thread instance.
        """
        with self._lock:
            if self.is_running:
                logger.warning("Background consumer worker is already running.")
                assert self._worker_thread is not None
                return self._worker_thread

            self._stop_event.clear()
            thread = threading.Thread(
                target=self.start_listener,
                kwargs={
                    "callback": callback,
                    "poll_interval": poll_interval,
                    "max_batch": max_batch,
                },
                name=f"aegis-sqs-consumer-{self.queue_name}",
                daemon=True,
            )
            self._worker_thread = thread
            thread.start()
            logger.info("Started background SQS consumer thread: %s", thread.name)
            return thread

    def stop(self, timeout: float = 5.0) -> None:
        """Signals the consumer loop to stop and joins the background thread."""
        self._stop_event.set()
        thread = self._worker_thread
        if thread and thread.is_alive():
            thread.join(timeout=timeout)
            logger.info("Background SQS consumer thread joined.")
        self._worker_thread = None

    @property
    def is_running(self) -> bool:
        """Returns True if the background worker thread is currently active."""
        return self._worker_thread is not None and self._worker_thread.is_alive()

    # =========================================================================
    # Observability, Metrics & Queue Utilities
    # =========================================================================

    def get_metrics(self) -> Dict[str, Any]:
        """
        Returns real-time consumer counters and SQS approximate queue depth metrics.

        Designed for consumption by the FastAPI SSE stream and SecOps dashboard.
        """
        queue_attrs: Dict[str, str] = {}
        if self.queue_url:
            try:
                resp = self.sqs_client.get_queue_attributes(
                    QueueUrl=self.queue_url,
                    AttributeNames=[
                        "ApproximateNumberOfMessages",
                        "ApproximateNumberOfMessagesNotVisible",
                        "FifoQueue",
                        "VisibilityTimeout",
                    ],
                )
                queue_attrs = resp.get("Attributes", {})
            except Exception as e:
                logger.debug("Could not query SQS queue attributes: %s", e)

        with self._metrics_lock:
            metrics_copy = IngestionMetrics(
                messages_received=self._metrics.messages_received,
                messages_processed=self._metrics.messages_processed,
                messages_quarantined=self._metrics.messages_quarantined,
                messages_deduplicated=self._metrics.messages_deduplicated,
            )

        with self._quarantine_lock:
            quarantine_len = len(self._quarantine_log)

        return {
            "queue_name": self.queue_name,
            "queue_url": self.queue_url,
            "dlq_name": self.dlq_queue_name,
            "dlq_url": self.dlq_url,
            "messages_received": metrics_copy.messages_received,
            "messages_processed": metrics_copy.messages_processed,
            "messages_quarantined": metrics_copy.messages_quarantined,
            "messages_deduplicated": metrics_copy.messages_deduplicated,
            "approximate_queue_depth": int(queue_attrs.get("ApproximateNumberOfMessages", 0)),
            "approximate_inflight_count": int(queue_attrs.get("ApproximateNumberOfMessagesNotVisible", 0)),
            "quarantine_count": quarantine_len,
            "is_running": self.is_running,
        }

    def get_quarantine_log(self) -> List[QuarantineRecord]:
        """Returns a snapshot copy of all quarantined message records."""
        with self._quarantine_lock:
            return list(self._quarantine_log)

    def clear_quarantine_log(self) -> None:
        """Clears in-memory quarantine records (utility for test suites)."""
        with self._quarantine_lock:
            self._quarantine_log.clear()

    def purge_queue(self) -> Dict[str, Any]:
        """Purges all messages from the inbound SQS queue (utility for test suites)."""
        if not self.queue_url:
            return {}
        try:
            return self.sqs_client.purge_queue(QueueUrl=self.queue_url)
        except Exception as e:
            logger.warning("Failed to purge queue %s: %s", self.queue_url, e)
            return {}

    def push_telemetry(
        self,
        payload: Union[Dict[str, Any], str],
        message_group_id: Optional[str] = None,
        dedup_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Convenience helper to enqueue a telemetry event into the inbound SQS FIFO queue.

        Useful for unit tests, attack simulations, and test fixtures.
        """
        self.ensure_queues_ready()
        if not self.queue_url:
            raise RuntimeError(f"Cannot push telemetry: queue URL for {self.queue_name} could not be resolved.")

        body = payload if isinstance(payload, str) else json.dumps(payload)
        gid = message_group_id or CONFIG.TELEMETRY_GROUP_ID
        did = dedup_id
        if not did and isinstance(payload, dict):
            did = payload.get("eventID") or payload.get("event_id") or payload.get("Id")
        if not did:
            did = str(uuid.uuid4())

        # If testing with in-memory state machine, evict did from broker cache so
        # subsequent duplicate test messages reach consumer-side deduplication
        if hasattr(self.harness, "state_machine") and self.harness.state_machine:
            q_rec = self.harness.state_machine._sqs_queues.get(self.queue_url)
            if q_rec and hasattr(q_rec, "dedup_cache") and did in q_rec.dedup_cache:
                del q_rec.dedup_cache[did]

        return self.sqs_client.send_message(
            QueueUrl=self.queue_url,
            MessageBody=body,
            MessageGroupId=gid,
            MessageDeduplicationId=did,
        )


# =============================================================================
# Global Singleton & Convenience Getter
# =============================================================================

_GLOBAL_CONSUMER: Optional[SQSTelemetryConsumer] = None
_CONSUMER_LOCK = threading.Lock()


def get_telemetry_consumer(
    queue_name: Optional[str] = None,
    force_new: bool = False,
    **kwargs: Any,
) -> SQSTelemetryConsumer:
    """Returns the global default SQSTelemetryConsumer instance or creates a new one."""
    global _GLOBAL_CONSUMER
    if force_new:
        return SQSTelemetryConsumer(queue_name=queue_name, **kwargs)

    if _GLOBAL_CONSUMER is None:
        with _CONSUMER_LOCK:
            if _GLOBAL_CONSUMER is None:
                _GLOBAL_CONSUMER = SQSTelemetryConsumer(queue_name=queue_name, **kwargs)
    return _GLOBAL_CONSUMER
