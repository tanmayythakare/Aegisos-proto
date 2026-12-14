"""
aegis/ingestion/__init__.py
Milestone M2: Defense-in-Depth Ingestion & Prompt-Injection Watchdog.

Exports:
- Schemas: CloudTrailEvent, GuardDutyFinding, TelemetryEvent, ASFFSeverity, ASFFResource, parse_telemetry_event, RFC3339_REGEX, AWS_ARN_REGEX
- Watchdog: IntentAnalyzer, IsolateGPT, IntentAnalysisResult, detect_adversarial_injection, sanitize_with_isolategpt, analyze_intent, PROMPT_INJECTION_PATTERN
- SQS Consumer: SQSTelemetryConsumer, ConsumerMetrics, IngestionMetrics, QuarantinedMessage, QuarantineRecord, get_telemetry_consumer
"""

from aegis.ingestion.schemas import (
    ASFFResource,
    ASFFSeverity,
    AWS_ACCOUNT_ID_REGEX,
    AWS_ARN_REGEX,
    CloudTrailEvent,
    GuardDutyFinding,
    RFC3339_REGEX,
    TelemetryEvent,
    parse_telemetry_event,
)
from aegis.ingestion.watchdog import (
    ISOLATEGPT_EMPTY,
    ISOLATEGPT_PREFIX,
    ISOLATEGPT_SUFFIX,
    PROMPT_INJECTION_PATTERN,
    SIGNATURE_CATALOG,
    IntentAnalysisResult,
    IntentAnalyzer,
    IsolateGPT,
    SignatureDefinition,
    ThreatLevel,
    analyze_intent,
    detect_adversarial_injection,
    sanitize_with_isolategpt,
)
from aegis.ingestion.sqs_consumer import (
    ConsumerMetrics,
    IngestionMetrics,
    QuarantineRecord,
    QuarantinedMessage,
    SQSTelemetryConsumer,
    get_telemetry_consumer,
)

__all__ = [
    # Schemas
    "ASFFResource",
    "ASFFSeverity",
    "AWS_ACCOUNT_ID_REGEX",
    "AWS_ARN_REGEX",
    "CloudTrailEvent",
    "GuardDutyFinding",
    "RFC3339_REGEX",
    "TelemetryEvent",
    "parse_telemetry_event",
    # Watchdog
    "ISOLATEGPT_EMPTY",
    "ISOLATEGPT_PREFIX",
    "ISOLATEGPT_SUFFIX",
    "PROMPT_INJECTION_PATTERN",
    "SIGNATURE_CATALOG",
    "IntentAnalysisResult",
    "IntentAnalyzer",
    "IsolateGPT",
    "SignatureDefinition",
    "ThreatLevel",
    "analyze_intent",
    "detect_adversarial_injection",
    "sanitize_with_isolategpt",
    # SQS Consumer
    "ConsumerMetrics",
    "IngestionMetrics",
    "QuarantineRecord",
    "QuarantinedMessage",
    "SQSTelemetryConsumer",
    "get_telemetry_consumer",
]
