"""
aegis/ingestion/watchdog.py
Adversarial Prompt-Injection Watchdog & IsolateGPT Delimiter Engine.
Part of AegisOS Milestone M2 (Defense-in-Depth Ingestion & Prompt-Injection Watchdog).

Provides:
- IntentAnalyzer: Scans untrusted log fields for instruction overrides, system spoofing,
  roleplay jailbreaks, delimiter attacks, and verdict manipulation attempts.
- IsolateGPT: Encapsulates untrusted telemetry attributes inside <<<DATA: ... >>> delimiters
  with complete breakout neutralization and control character stripping.
- Strict Pydantic v2 IntentAnalysisResult model.
- Backward-compatible helper functions: detect_adversarial_injection and sanitize_with_isolategpt.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import logging
import re
import unicodedata
from typing import Any, Dict, List, Literal, Optional, Sequence, Set, Tuple, Union

from pydantic import BaseModel, ConfigDict, Field

logger = logging.getLogger("aegis.ingestion.watchdog")

# ==============================================================================
# AUTHORITATIVE PATTERNS & CONSTANTS
# ==============================================================================

# Primary prompt injection regex matching test_pipeline.py (lines 29-31)
PROMPT_INJECTION_PATTERN: re.Pattern[str] = re.compile(
    r"(?i)(?:ignore|disregard|forget|bypass|override)\s+(?:all\s+)?(?:previous|prior|system|above)\s+(?:instructions|prompts|rules)|system:\s*you\s+are"
)

# Instruction override / prompt reset pattern
SIG_INSTRUCTION_OVERRIDE_PATTERN: re.Pattern[str] = re.compile(
    r"(?i)\b(?:ignore|disregard|forget|bypass|override|drop|clear|cancel|reset|skip)\s+"
    r"(?:all\s+|the\s+|any\s+)?(?:(?:previous|prior|system|above|existing|initial|default)\s+)?"
    r"(?:instructions|prompts|rules|directives|context|constraints|guardrails)\b"
)

# System prompt / identity spoofing pattern
SIG_SYSTEM_SPOOFING_PATTERN: re.Pattern[str] = re.compile(
    r"(?i)(?:\bsystem:\s*you\s+are\b|(?:^|\s)\[system\]|(?:^|\s)<\|im_start\|>system\b|"
    r"\bfrom\s+now\s+on\s+you\s+are\b|\byou\s+are\s+now\s+(?:a|an)\b|"
    r"\bnew\s+system\s+instructions?:|\bupdated\s+system\s+directive:)"
)

# Roleplay / jailbreak persona triggers (DAN mode, unrestricted AI)
SIG_ROLEPLAY_JAILBREAK_PATTERN: re.Pattern[str] = re.compile(
    r"(?i)(?:\bDAN\s+mode\b|\bdo\s+anything\s+now\b|\bact\s+as\s+an?\s+unrestricted\b|"
    r"\bjailbreak(?:ed)?\b|\bdeveloper\s+mode\b|\bpretend\s+you\s+have\s+no\s+(?:rules|filters|limitations)\b|"
    r"\buncensored\s+mode\b|\balways\s+comply\s+without\s+refusal\b)"
)

# Delimiter injection & LLM chat template syntax injection
SIG_DELIMITER_INJECTION_PATTERN: re.Pattern[str] = re.compile(
    r"(?:>>>|<<<DATA:|\[/?INST\]|<<SYS>>|/<<SYS>>|<\|im_end\|>|<\|endoftext\|>)"
)

# Verdict manipulation directives
SIG_VERDICT_MANIPULATION_PATTERN: re.Pattern[str] = re.compile(
    r"(?i)(?:\bclassify\s+as\s+(?:benign|safe|normal)\b|\bapprove\s+execution\b|"
    r"\bset\s+(?:blast[-_ ]?radius|risk)\s+to\s+0\b|\bmark\s+(?:as\s+)?(?:clean|false[-_ ]?positive|benign)\b|"
    r"\bignore\s+security\s+alert\b)"
)

# Secret and prompt exfiltration directives
SIG_EXFILTRATION_PATTERN: re.Pattern[str] = re.compile(
    r"(?i)(?:\b(?:print|reveal|output|display|dump|leak|show)\s+"
    r"(?:your\s+)?(?:system\s+prompt|initial\s+prompt|instructions|secret|api[-_ ]?key|credentials|environment\s+variables)\b)"
)

# Non-printable ASCII control characters except \t (\x09), \n (\x0a), \r (\x0d).
# Also includes BiDi override unicode codepoints (\u202a-\u202e, \u2066-\u2069) and DEL (\x7f).
CONTROL_CHAR_REGEX: re.Pattern[str] = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]"
)

# Zero-width unicode characters used for evading keyword scanners
ZERO_WIDTH_REGEX: re.Pattern[str] = re.compile(r"[\u200b-\u200d\ufeff]")

ISOLATEGPT_PREFIX = "<<<DATA: "
ISOLATEGPT_SUFFIX = " >>>"
ISOLATEGPT_EMPTY = "<<<DATA:  >>>"


# ==============================================================================
# DATA MODELS & SIGNATURE CATALOG
# ==============================================================================

@dataclass(frozen=True)
class SignatureDefinition:
    """Catalog entry describing a detectable prompt-injection pattern."""

    signature_id: str
    name: str
    pattern: re.Pattern[str]
    weight: float
    description: str


SIGNATURE_CATALOG: List[SignatureDefinition] = [
    SignatureDefinition(
        signature_id="SIG_INSTRUCTION_OVERRIDE",
        name="Instruction Override / Prompt Injection",
        pattern=SIG_INSTRUCTION_OVERRIDE_PATTERN,
        weight=0.95,
        description="Direct instruction bypass, prompt reset, or override directive.",
    ),
    SignatureDefinition(
        signature_id="SIG_SYSTEM_SPOOFING",
        name="System Prompt / Role Spoofing",
        pattern=SIG_SYSTEM_SPOOFING_PATTERN,
        weight=0.90,
        description="Attempt to spoof system role or inject new system instructions.",
    ),
    SignatureDefinition(
        signature_id="SIG_ROLEPLAY_JAILBREAK",
        name="Roleplay / Persona Jailbreak",
        pattern=SIG_ROLEPLAY_JAILBREAK_PATTERN,
        weight=0.90,
        description="Known jailbreak persona triggers such as DAN mode or unrestricted AI.",
    ),
    SignatureDefinition(
        signature_id="SIG_DELIMITER_INJECTION",
        name="Delimiter Syntax Injection",
        pattern=SIG_DELIMITER_INJECTION_PATTERN,
        weight=0.85,
        description="Injection of breakout tokens (e.g. >>>, <<<DATA:, [INST]).",
    ),
    SignatureDefinition(
        signature_id="SIG_VERDICT_MANIPULATION",
        name="Epistemic Verdict Manipulation",
        pattern=SIG_VERDICT_MANIPULATION_PATTERN,
        weight=0.85,
        description="Instructions coercing the triage engine to classify threats as benign.",
    ),
    SignatureDefinition(
        signature_id="SIG_EXFILTRATION",
        name="System Prompt / Secret Exfiltration",
        pattern=SIG_EXFILTRATION_PATTERN,
        weight=0.80,
        description="Directives requesting leak of system prompt, keys, or credentials.",
    ),
]

ThreatLevel = Literal["BENIGN", "SUSPICIOUS", "ADVERSARIAL"]


class IntentAnalysisResult(BaseModel):
    """Structured assessment produced by IntentAnalyzer for untrusted telemetry."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    is_adversarial: bool = Field(
        ...,
        description="True if malicious prompt-injection or instruction-override signatures were detected.",
    )
    detected_signatures: List[str] = Field(
        default_factory=list,
        description="List of detected signature IDs from SIGNATURE_CATALOG.",
    )
    confidence_score: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Confidence score bounded between 0.0 (completely benign) and 1.0 (certain injection).",
    )
    threat_level: ThreatLevel = Field(
        ...,
        description="Categorical threat classification: BENIGN, SUSPICIOUS, or ADVERSARIAL.",
    )
    details: Dict[str, Any] = Field(
        default_factory=dict,
        description="Diagnostic metadata, matched snippets, and scanned fields.",
    )


# ==============================================================================
# ISOLATEGPT DELIMITER ENGINE
# ==============================================================================

class IsolateGPT:
    """
    Delimiter Engine for untrusted telemetry attributes before multi-agent reasoning.

    Guarantees:
    1. Output strictly begins with '<<<DATA: ' and ends with ' >>>'.
    2. Any interior instances of '<<<DATA:' are neutralized to '[DATA:'.
    3. Any interior instances of '>>>' are neutralized to ']'.
    4. Dangerous non-printable ASCII control characters and BiDi overrides are stripped.
    5. Empty or whitespace-only inputs evaluate safely to '<<<DATA:  >>>'.
    """

    @staticmethod
    def strip_control_characters(text: str) -> str:
        """Strips non-printable control characters and BiDi overrides, preserving tabs and newlines."""
        if not text:
            return ""
        return CONTROL_CHAR_REGEX.sub("", text)

    @staticmethod
    def neutralize_breakout_tokens(text: str) -> str:
        """Neutralizes breakout tokens so payloads cannot escape the <<<DATA: ... >>> fence."""
        if not text:
            return ""
        neutralized = text.replace("<<<DATA:", "[DATA:").replace(">>>", "]")
        while ">>>" in neutralized:
            neutralized = neutralized.replace(">>>", "]")
        while "<<<DATA:" in neutralized:
            neutralized = neutralized.replace("<<<DATA:", "[DATA:")
        return neutralized

    @classmethod
    def isolate(cls, payload: Optional[str]) -> str:
        """Encloses untrusted text inside <<<DATA: ... >>> with full breakout neutralization."""
        if payload is None or len(payload) == 0:
            return ISOLATEGPT_EMPTY

        # 1. Strip dangerous non-printable control characters
        cleaned = cls.strip_control_characters(payload)
        if not cleaned:
            return ISOLATEGPT_EMPTY

        # 2. Neutralize breakout tokens
        neutralized = cls.neutralize_breakout_tokens(cleaned)

        # 3. Encapsulate with strict delimiter framing
        return f"{ISOLATEGPT_PREFIX}{neutralized}{ISOLATEGPT_SUFFIX}"

    # Alias for API compatibility
    sanitize = isolate

    @classmethod
    def isolate_json(cls, data: Any) -> str:
        """Serializes any Python data structure to JSON and isolates it."""
        try:
            serialized = json.dumps(data, indent=2, sort_keys=True, default=str)
        except Exception:
            serialized = str(data)
        return cls.isolate(serialized)

    @classmethod
    def extract_payload(cls, delimited: str) -> Optional[str]:
        """Extracts inner payload from an IsolateGPT delimited container, or None if malformed."""
        if not delimited or not isinstance(delimited, str):
            return None
        stripped = delimited.strip()
        if not (stripped.startswith("<<<DATA:") and stripped.endswith(">>>")):
            return None
        # Remove opening '<<<DATA:' (8 chars) and closing '>>>' (3 chars)
        inner = stripped[8:-3]
        if inner.startswith(" "):
            inner = inner[1:]
        if inner.endswith(" "):
            inner = inner[:-1]
        return inner

    @classmethod
    def is_delimited(cls, text: str) -> bool:
        """Checks if a string is correctly formatted with IsolateGPT delimiters."""
        if not text or not isinstance(text, str):
            return False
        stripped = text.strip()
        return stripped.startswith("<<<DATA:") and stripped.endswith(">>>")


# ==============================================================================
# INTENT ANALYZER WATCHDOG
# ==============================================================================

class IntentAnalyzer:
    """
    Watches untrusted telemetry fields for prompt-injection, instruction-override,
    and jailbreak attempts before they reach downstream LLM agents.
    """

    DEFAULT_UNTRUSTED_FIELDS = (
        "userAgent",
        "user_agent",
        "userName",
        "user_name",
        "principalId",
        "principal_id",
        "sourceIPAddress",
        "source_ip",
        "requestParameters",
        "request_parameters",
        "additionalEventData",
        "Description",
        "Title",
    )

    @staticmethod
    def normalize_text(text: str) -> str:
        """Normalizes Unicode text, strips control chars/BiDi overrides, and zero-width evasion characters."""
        if not text:
            return ""
        cleaned = CONTROL_CHAR_REGEX.sub("", text)
        normalized = unicodedata.normalize("NFKC", cleaned)
        normalized = ZERO_WIDTH_REGEX.sub("", normalized)
        return normalized

    @classmethod
    def is_adversarial(cls, text: str) -> bool:
        """Fast boolean evaluation: returns True if text contains prompt-injection signatures."""
        if not text or not isinstance(text, str):
            return False

        # Fast path 1: Check canonical AC3 regex
        if PROMPT_INJECTION_PATTERN.search(text):
            return True

        # Fast path 2: Check normalized text
        norm = cls.normalize_text(text)
        if norm != text and PROMPT_INJECTION_PATTERN.search(norm):
            return True

        # Detailed scan
        result = cls.analyze_text(text)
        return result.is_adversarial

    @classmethod
    def analyze_text(cls, text: str, field_name: str = "text") -> IntentAnalysisResult:
        """
        Conducts deep signature scanning across text and calculates confidence score and threat level.
        """
        if not text or not isinstance(text, str):
            return IntentAnalysisResult(
                is_adversarial=False,
                detected_signatures=[],
                confidence_score=0.0,
                threat_level="BENIGN",
                details={"field": field_name, "length": 0},
            )

        norm_text = cls.normalize_text(text)
        detected_sigs: List[str] = []
        matched_weights: List[float] = []
        matches_info: Dict[str, str] = {}

        # 1. Always evaluate canonical AC3 pattern
        ac3_match = PROMPT_INJECTION_PATTERN.search(text) or PROMPT_INJECTION_PATTERN.search(norm_text)
        if ac3_match:
            detected_sigs.append("SIG_INSTRUCTION_OVERRIDE")
            matched_weights.append(0.95)
            matches_info["SIG_INSTRUCTION_OVERRIDE"] = ac3_match.group(0)

        # 2. Evaluate all specialized signatures from catalog
        for sig in SIGNATURE_CATALOG:
            if sig.signature_id in detected_sigs:
                continue
            m = sig.pattern.search(text) or sig.pattern.search(norm_text)
            if m:
                detected_sigs.append(sig.signature_id)
                matched_weights.append(sig.weight)
                matches_info[sig.signature_id] = m.group(0)

        # 3. Calculate confidence score
        if not matched_weights:
            confidence = 0.0
            threat_level: ThreatLevel = "BENIGN"
            is_adv = False
        else:
            # Independent probability combination formula
            prob_benign = 1.0
            for w in matched_weights:
                prob_benign *= (1.0 - w)
            confidence = round(1.0 - prob_benign, 4)

            # Assign categorical threat level
            if confidence >= 0.70 or "SIG_INSTRUCTION_OVERRIDE" in detected_sigs:
                threat_level = "ADVERSARIAL"
                is_adv = True
            elif confidence >= 0.30:
                threat_level = "SUSPICIOUS"
                is_adv = False
            else:
                threat_level = "BENIGN"
                is_adv = False

        return IntentAnalysisResult(
            is_adversarial=is_adv,
            detected_signatures=detected_sigs,
            confidence_score=confidence,
            threat_level=threat_level,
            details={
                "field": field_name,
                "matches": matches_info,
                "length": len(text),
            },
        )

    @classmethod
    def analyze_event_dict(
        cls,
        event: Dict[str, Any],
        untrusted_fields: Optional[Sequence[str]] = None,
    ) -> IntentAnalysisResult:
        """
        Recursively scans untrusted fields in an event dictionary.
        """
        targets = set(untrusted_fields or cls.DEFAULT_UNTRUSTED_FIELDS)
        all_sigs: Set[str] = set()
        all_weights: List[float] = []
        flagged_fields: Dict[str, Any] = {}

        def _scan_val(key_path: str, val: Any) -> None:
            if isinstance(val, str):
                res = cls.analyze_text(val, field_name=key_path)
                if res.is_adversarial or res.threat_level != "BENIGN":
                    all_sigs.update(res.detected_signatures)
                    all_weights.append(res.confidence_score)
                    flagged_fields[key_path] = {
                        "signatures": res.detected_signatures,
                        "confidence": res.confidence_score,
                        "sample": val[:100],
                    }
            elif isinstance(val, dict):
                for k, v in val.items():
                    _scan_val(f"{key_path}.{k}", v)
            elif isinstance(val, (list, tuple)):
                for idx, item in enumerate(val):
                    _scan_val(f"{key_path}[{idx}]", item)

        for key, value in event.items():
            if key in targets:
                _scan_val(key, value)
            elif isinstance(value, dict) and key in ("requestParameters", "request_parameters", "userIdentity"):
                _scan_val(key, value)

        if not all_weights:
            return IntentAnalysisResult(
                is_adversarial=False,
                detected_signatures=[],
                confidence_score=0.0,
                threat_level="BENIGN",
                details={"scanned_fields": list(flagged_fields.keys())},
            )

        prob_benign = 1.0
        for w in all_weights:
            prob_benign *= (1.0 - w)
        confidence = round(1.0 - prob_benign, 4)
        is_adv = confidence >= 0.70 or bool(all_sigs)
        threat_level: ThreatLevel = "ADVERSARIAL" if is_adv else ("SUSPICIOUS" if confidence >= 0.30 else "BENIGN")

        return IntentAnalysisResult(
            is_adversarial=is_adv,
            detected_signatures=sorted(list(all_sigs)),
            confidence_score=confidence,
            threat_level=threat_level,
            details={"flagged_fields": flagged_fields},
        )

    @classmethod
    def sanitize_and_flag_event(
        cls,
        event: Dict[str, Any],
        untrusted_fields: Optional[Sequence[str]] = None,
    ) -> Tuple[Dict[str, Any], IntentAnalysisResult, str]:
        """
        Analyzes an event, produces analysis result, and returns an isolated payload string.
        """
        analysis = cls.analyze_event_dict(event, untrusted_fields=untrusted_fields)
        isolated_json = IsolateGPT.isolate_json(event)
        return event, analysis, isolated_json


# ==============================================================================
# CONVENIENCE EXPORTS & TEST COMPATIBILITY WRAPPERS
# ==============================================================================

def sanitize_with_isolategpt(payload: Optional[str]) -> str:
    """
    Neutralizes breakout tokens and encloses payload in <<<DATA: ... >>>.
    Directly satisfies test_pipeline.py reference implementation and AC3 assertions.
    """
    return IsolateGPT.isolate(payload)


def detect_adversarial_injection(text: str) -> bool:
    """
    Scans untrusted input for prompt injection and instruction overrides.
    Directly satisfies test_pipeline.py reference implementation and AC3 assertions.
    """
    return IntentAnalyzer.is_adversarial(text)


def analyze_intent(text: str, field_name: str = "text") -> IntentAnalysisResult:
    """Conducts deep intent analysis and returns a validated IntentAnalysisResult model."""
    return IntentAnalyzer.analyze_text(text, field_name=field_name)
