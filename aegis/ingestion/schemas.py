"""
aegis/ingestion/schemas.py
Pydantic v2 models for telemetry ingestion: AWS CloudTrail events, GuardDuty ASFF findings,
and unified normalized TelemetryEvent models with strict RFC 3339 and AWS ARN validation.
"""

from datetime import datetime
import re
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# Authoritative regex definitions matching AWS specifications & RFC 3339
RFC3339_REGEX = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)


def validate_rfc3339_string(v: Optional[str]) -> Optional[str]:
    """Validates that a string adheres strictly to RFC 3339 format and calendar date boundaries."""
    if v is None:
        return None
    if not RFC3339_REGEX.match(v):
        raise ValueError(f"Timestamp '{v}' failed RFC 3339 validation")
    try:
        datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError as e:
        raise ValueError(f"Timestamp '{v}' failed RFC 3339 calendar date validation: {e}") from e
    return v

AWS_ARN_REGEX = re.compile(
    r"^arn:aws:[a-z0-9-]+:(?:[a-z0-9-]*):(?:[0-9]{12})?:[a-zA-Z0-9-_/:.]+$"
)

AWS_ACCOUNT_ID_REGEX = re.compile(r"^[0-9]{12}$")


class ASFFSeverity(BaseModel):
    """Normalized severity score matching Amazon Security Finding Format (ASFF)."""

    Normalized: int = Field(
        ...,
        ge=0,
        le=100,
        description="Normalized severity rating between 0 (informational) and 100 (critical)",
    )
    Label: Optional[str] = Field(
        default=None,
        description="Informational severity label: INFORMATIONAL, LOW, MEDIUM, HIGH, CRITICAL",
    )
    Product: Optional[float] = Field(
        default=None,
        description="Native product severity rating",
    )

    model_config = ConfigDict(extra="allow")


class ASFFResource(BaseModel):
    """Resource component in Amazon Security Finding Format."""

    Id: str = Field(..., description="AWS ARN identifying the affected resource")
    Type: str = Field(..., description="Resource type in ASFF format (e.g. AwsIamUser, AwsS3Bucket)")
    Partition: Optional[str] = Field(default="aws", description="AWS partition (default 'aws')")
    Region: Optional[str] = Field(default=None, description="AWS region")
    Details: Optional[Dict[str, Any]] = Field(default=None, description="Resource-specific detailed attributes")

    model_config = ConfigDict(extra="allow")

    @field_validator("Id")
    @classmethod
    def validate_resource_arn(cls, v: str) -> str:
        if not AWS_ARN_REGEX.match(v):
            raise ValueError(f"Resource Id '{v}' does not match standard AWS ARN pattern")
        return v


class GuardDutyFinding(BaseModel):
    """
    Amazon GuardDuty finding in Amazon Security Finding Format (ASFF).
    Supports both singular 'Resource' (AC2) and plural 'Resources' list (AWS ASFF spec).
    """

    SchemaVersion: str = Field(
        default="2018-10-08",
        description="ASFF schema version, e.g. 2018-10-08 or 2018-10-25",
    )
    Id: str = Field(..., description="Finding identifier ARN")
    ProductArn: str = Field(..., description="ARN of the product generating the finding")
    GeneratorId: str = Field(..., description="Detector or rule generator ID")
    AwsAccountId: str = Field(
        ...,
        pattern=r"^[0-9]{12}$",
        description="12-digit AWS Account ID",
    )
    Types: List[str] = Field(
        ...,
        min_length=1,
        description="List of finding types (e.g. PrivilegeEscalation:IAMUser/AdministrativePermissions)",
    )
    Severity: ASFFSeverity = Field(..., description="Severity structure with Normalized 0-100 score")
    CreatedAt: str = Field(..., description="RFC 3339 creation timestamp")
    Resource: ASFFResource = Field(..., description="Primary affected resource dictionary")
    Resources: Optional[List[ASFFResource]] = Field(
        default=None,
        description="List of affected resources per ASFF specification",
    )
    Title: Optional[str] = Field(default=None, description="Short finding title")
    Description: Optional[str] = Field(default=None, description="Detailed description of detected activity")
    SourceUrl: Optional[str] = Field(default=None, description="Link to finding in AWS console")
    FirstObservedAt: Optional[str] = Field(default=None, description="RFC 3339 first observation timestamp")
    LastObservedAt: Optional[str] = Field(default=None, description="RFC 3339 last observation timestamp")
    UpdatedAt: Optional[str] = Field(default=None, description="RFC 3339 updated timestamp")
    FindingProviderFields: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Vendor/provider fields containing severity and types",
    )

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    @field_validator("CreatedAt", "FirstObservedAt", "LastObservedAt", "UpdatedAt")
    @classmethod
    def validate_rfc3339_timestamp(cls, v: Optional[str]) -> Optional[str]:
        return validate_rfc3339_string(v)

    @model_validator(mode="before")
    @classmethod
    def harmonize_resources(cls, data: Any) -> Any:
        if isinstance(data, dict):
            d = dict(data)
            res = d.get("Resource")
            res_list = d.get("Resources")
            if res and not res_list:
                d["Resources"] = [res]
            elif res_list and not res:
                if isinstance(res_list, list) and len(res_list) > 0:
                    d["Resource"] = res_list[0]
            return d
        return data


class CloudTrailEvent(BaseModel):
    """
    AWS CloudTrail management event schema.
    Validates RFC 3339 timestamps and AWS ARNs, and transparently normalizes raw AWS API call dicts.
    """

    event_id: str = Field(..., min_length=1, description="Unique event identifier (UUID string)")
    timestamp: str = Field(..., description="RFC 3339 formatted event timestamp")
    event_source: str = Field(..., min_length=1, description="AWS event source service (e.g. iam.amazonaws.com)")
    event_name: str = Field(..., min_length=1, description="AWS API action name (e.g. CreateAccessKey)")
    principal_arn: str = Field(..., description="AWS ARN of the calling principal identity")
    resource_arn: str = Field(..., description="AWS ARN of the targeted resource")
    source_ip: str = Field(..., min_length=1, description="Source IPv4/IPv6 address or AWS internal service identifier")
    user_agent: str = Field(..., description="User agent string of the caller")
    request_parameters: Dict[str, Any] = Field(
        default_factory=dict,
        description="Dictionary of arbitrary API request parameters",
    )
    response_elements: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Dictionary of API response elements",
    )

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    @field_validator("timestamp")
    @classmethod
    def validate_timestamp(cls, v: str) -> str:
        res = validate_rfc3339_string(v)
        if res is None:
            raise ValueError("Timestamp cannot be None")
        return res

    @field_validator("principal_arn", "resource_arn")
    @classmethod
    def validate_arn(cls, v: str) -> str:
        if not AWS_ARN_REGEX.match(v):
            raise ValueError(f"ARN '{v}' failed regex validation")
        return v

    @model_validator(mode="before")
    @classmethod
    def map_raw_aws_keys(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        d = dict(data)
        # Event ID
        if "event_id" not in d:
            if "eventID" in d:
                d["event_id"] = str(d["eventID"])
            elif "eventId" in d:
                d["event_id"] = str(d["eventId"])
        # Timestamp
        if "timestamp" not in d:
            if "eventTime" in d:
                d["timestamp"] = str(d["eventTime"])
        # Event Source
        if "event_source" not in d and "eventSource" in d:
            d["event_source"] = str(d["eventSource"])
        # Event Name
        if "event_name" not in d and "eventName" in d:
            d["event_name"] = str(d["eventName"])
        # Principal ARN
        if "principal_arn" not in d:
            user_id = d.get("userIdentity", {})
            if isinstance(user_id, dict) and "arn" in user_id:
                d["principal_arn"] = str(user_id["arn"])
        # Resource ARN fallback
        if "resource_arn" not in d:
            if "resources" in d and isinstance(d["resources"], list) and len(d["resources"]) > 0:
                res0 = d["resources"][0]
                if isinstance(res0, dict) and "ARN" in res0:
                    d["resource_arn"] = str(res0["ARN"])
            if "resource_arn" not in d and "principal_arn" in d:
                d["resource_arn"] = d["principal_arn"]
        # Source IP
        if "source_ip" not in d:
            if "sourceIPAddress" in d:
                d["source_ip"] = str(d["sourceIPAddress"])
            elif "sourceIp" in d:
                d["source_ip"] = str(d["sourceIp"])
        # User Agent
        if "user_agent" not in d:
            if "userAgent" in d:
                d["user_agent"] = str(d["userAgent"])
        # Request Parameters
        if "request_parameters" not in d:
            if "requestParameters" in d:
                d["request_parameters"] = d["requestParameters"] or {}
        # Response Elements
        if "response_elements" not in d:
            if "responseElements" in d:
                d["response_elements"] = d["responseElements"]
        return d


class TelemetryEvent(BaseModel):
    """
    Unified Normalized Ingestion Model.
    Bridges raw CloudTrail events and GuardDuty ASFF findings into a single contract for M3 Forensics.
    """

    event_id: str = Field(..., description="Unique event identifier (UUID or finding ARN)")
    timestamp: str = Field(..., description="RFC 3339 event occurrence timestamp")
    event_source: str = Field(..., description="Telemetry source service (e.g. iam.amazonaws.com, guardduty.amazonaws.com)")
    event_name: str = Field(..., description="Action or finding type classification")
    principal_arn: str = Field(..., description="ARN of actor or affected identity")
    resource_arn: str = Field(..., description="ARN of affected AWS resource")
    source_ip: str = Field(..., description="Originating IP address")
    user_agent: str = Field(..., description="Originating user agent")
    request_parameters: Dict[str, Any] = Field(
        default_factory=dict,
        description="Arbitrary request parameters or finding metadata attributes",
    )
    is_adversarial: bool = Field(
        default=False,
        description="Security watchdog flag: True if prompt-injection or instruction override detected",
    )
    sanitized_payload: str = Field(
        default="",
        description="IsolateGPT delimited and neutralized string representation: <<<DATA: ... >>>",
    )
    raw_payload: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Original inbound raw telemetry dictionary",
    )

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    @field_validator("timestamp")
    @classmethod
    def validate_timestamp(cls, v: str) -> str:
        res = validate_rfc3339_string(v)
        if res is None:
            raise ValueError("Timestamp cannot be None")
        return res

    @field_validator("principal_arn", "resource_arn")
    @classmethod
    def validate_arn(cls, v: str) -> str:
        if not AWS_ARN_REGEX.match(v):
            raise ValueError(f"ARN '{v}' failed regex validation")
        return v

    @classmethod
    def from_cloudtrail(cls, event: Union[CloudTrailEvent, Dict[str, Any]]) -> "TelemetryEvent":
        """Normalizes a CloudTrailEvent model or raw dictionary into a unified TelemetryEvent."""
        if isinstance(event, dict):
            ct = CloudTrailEvent.model_validate(event)
        else:
            ct = event

        return cls(
            event_id=ct.event_id,
            timestamp=ct.timestamp,
            event_source=ct.event_source,
            event_name=ct.event_name,
            principal_arn=ct.principal_arn,
            resource_arn=ct.resource_arn,
            source_ip=ct.source_ip,
            user_agent=ct.user_agent,
            request_parameters=ct.request_parameters,
            is_adversarial=False,
            sanitized_payload="",
            raw_payload=ct.model_dump(),
        )

    @classmethod
    def from_guardduty(cls, finding: Union[GuardDutyFinding, Dict[str, Any]]) -> "TelemetryEvent":
        """Normalizes an ASFF GuardDutyFinding model or raw dictionary into a unified TelemetryEvent."""
        if isinstance(finding, dict):
            gd = GuardDutyFinding.model_validate(finding)
        else:
            gd = finding

        target_arn = gd.Resource.Id if gd.Resource else (gd.Resources[0].Id if gd.Resources else gd.Id)
        event_name = gd.Types[0] if gd.Types else gd.GeneratorId

        return cls(
            event_id=gd.Id,
            timestamp=gd.CreatedAt,
            event_source="guardduty.amazonaws.com",
            event_name=event_name,
            principal_arn=target_arn,
            resource_arn=target_arn,
            source_ip="127.0.0.1",
            user_agent="aws-guardduty-detector",
            request_parameters={
                "FindingId": gd.Id,
                "ProductArn": gd.ProductArn,
                "GeneratorId": gd.GeneratorId,
                "AwsAccountId": gd.AwsAccountId,
                "Types": gd.Types,
                "Severity": gd.Severity.model_dump(),
                "Title": gd.Title,
                "Description": gd.Description,
            },
            is_adversarial=False,
            sanitized_payload="",
            raw_payload=gd.model_dump(),
        )


def parse_telemetry_event(payload: Union[str, Dict[str, Any]]) -> TelemetryEvent:
    """
    Polymorphic factory parsing any inbound JSON or dictionary (CloudTrail or ASFF)
    into a standardized TelemetryEvent.
    """
    import json

    if isinstance(payload, str):
        payload = json.loads(payload)

    if not isinstance(payload, dict):
        raise TypeError(f"Expected dict or JSON string, got {type(payload)}")

    # Detect GuardDuty ASFF finding signature
    if "SchemaVersion" in payload or "GeneratorId" in payload or "ProductArn" in payload:
        return TelemetryEvent.from_guardduty(payload)
    else:
        return TelemetryEvent.from_cloudtrail(payload)
