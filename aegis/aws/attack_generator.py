"""
aegis/aws/attack_generator.py
Red-team attack injection engine simulating credential persistence via AWS CLI or programmatic fallback.
Synthesizes high-fidelity CloudTrail CreateAccessKey and GuardDuty ASFF telemetry payloads.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
import shutil
import subprocess
from typing import Any, Dict, Optional, Tuple
import urllib.request
import uuid

from aegis.aws.state_machine import LocalAWSStateMachine, get_state_machine
from aegis.config import CONFIG

logger = logging.getLogger("aegis.attack")


def _format_rfc3339(dt: Optional[datetime] = None) -> str:
    if dt is None:
        dt = datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class AttackSimulationResult:
    """Outcome of an attack injection run, containing telemetry payloads."""

    success: bool
    execution_mode: str  # "cli" | "programmatic_fallback"
    user_name: str
    access_key_id: str
    secret_access_key: str
    status: str
    create_date: str  # RFC 3339
    cloudtrail_event: Dict[str, Any]
    guardduty_finding: Dict[str, Any]
    pushed_to_sqs: bool = False
    sqs_message_id: Optional[str] = None
    raw_cli_output: Optional[str] = None
    error: Optional[str] = None


class AttackGenerator:
    """Simulates adversarial credential creation against local AWS environment."""

    def __init__(
        self,
        endpoint_url: Optional[str] = None,
        state_machine: Optional[LocalAWSStateMachine] = None,
        account_id: Optional[str] = None,
        region: Optional[str] = None,
        source_ip: str = "198.51.100.42",
        sqs_queue_url: Optional[str] = None,
    ):
        self.endpoint_url = endpoint_url or CONFIG.FLOCI_ENDPOINT_URL
        self.state_machine = state_machine or get_state_machine()
        self.account_id = account_id or CONFIG.AWS_ACCOUNT_ID
        self.region = region or CONFIG.AWS_REGION
        self.source_ip = source_ip
        self.sqs_queue_url = sqs_queue_url

    def find_aws_cli(self) -> Optional[str]:
        """Locates the official AWS CLI binary on the host system."""
        # 1. Search PATH
        path_binary = shutil.which("aws") or shutil.which("aws.exe")
        if path_binary and os.path.isfile(path_binary):
            return path_binary

        # 2. Search standard Windows installation locations
        standard_windows_paths = [
            r"C:\Program Files\Amazon\AWSCLIV2\aws.exe",
            r"C:\Program Files (x86)\Amazon\AWSCLIV2\aws.exe",
            os.path.expandvars(r"%LOCALAPPDATA%\Programs\Amazon\AWSCLIV2\aws.exe"),
        ]
        for p in standard_windows_paths:
            if os.path.isfile(p):
                return p

        return None

    def is_endpoint_alive(self, timeout: float = 1.0) -> bool:
        """Checks if the local AWS endpoint health endpoint responds."""
        health_url = f"{self.endpoint_url.rstrip('/')}/health"
        try:
            req = urllib.request.Request(health_url, headers={"User-Agent": "Aegis-Probe"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status == 200
        except Exception:
            return False

    def build_cloudtrail_event(
        self, user_name: str, access_key_id: str, create_date: str
    ) -> Dict[str, Any]:
        """Synthesizes high-fidelity CloudTrail CreateAccessKey event conforming to M2 Pydantic schemas."""
        event_id = str(uuid.uuid4())
        principal_id = f"AIDA{hashlib.sha256(user_name.encode('utf-8')).hexdigest()[:16].upper()}"
        user_arn = f"arn:aws:iam::{self.account_id}:user/{user_name}"

        return {
            "eventVersion": "1.08",
            "userIdentity": {
                "type": "IAMUser",
                "principalId": principal_id,
                "arn": user_arn,
                "accountId": self.account_id,
                "accessKeyId": "AKIAORIGINALKEYID001",
                "userName": user_name,
            },
            "eventTime": create_date,
            "eventSource": "iam.amazonaws.com",
            "eventName": "CreateAccessKey",
            "awsRegion": self.region,
            "sourceIPAddress": self.source_ip,
            "userAgent": "aws-cli/2.34.42 Python/3.14.4 Windows/11 exe/AMD64",
            "requestParameters": {
                "userName": user_name,
            },
            "responseElements": {
                "accessKey": {
                    "accessKeyId": access_key_id,
                    "status": "Active",
                    "userName": user_name,
                    "createDate": create_date,
                }
            },
            "requestID": str(uuid.uuid4()),
            "eventID": event_id,
            "readOnly": False,
            "eventType": "AwsApiCall",
            "managementEvent": True,
            "recipientAccountId": self.account_id,
            "eventCategory": "Management",
        }

    def build_guardduty_finding(
        self, user_name: str, access_key_id: str, timestamp: str
    ) -> Dict[str, Any]:
        """Synthesizes Amazon Security Finding Format (ASFF) GuardDuty finding conforming to M2 Pydantic schemas."""
        finding_id = str(uuid.uuid4())
        detector_id = "1234567890abcdef"
        user_arn = f"arn:aws:iam::{self.account_id}:user/{user_name}"
        principal_id = f"AIDA{hashlib.sha256(user_name.encode('utf-8')).hexdigest()[:16].upper()}"

        return {
            "SchemaVersion": "2018-10-25",
            "Id": f"arn:aws:guardduty:{self.region}:{self.account_id}:detector/{detector_id}/finding/{finding_id}",
            "ProductArn": f"arn:aws:securityhub:{self.region}::product/aws/guardduty",
            "GeneratorId": f"arn:aws:guardduty:{self.region}:{self.account_id}:detector/{detector_id}",
            "AwsAccountId": self.account_id,
            "Types": [
                "PrivilegeEscalation:IAMUser/AdministrativePermissions",
                "Stealth:IAMUser/PasswordPolicyChange",
            ],
            "FirstObservedAt": timestamp,
            "LastObservedAt": timestamp,
            "CreatedAt": timestamp,
            "UpdatedAt": timestamp,
            "Severity": {
                "Label": "HIGH",
                "Normalized": 70,
            },
            "Title": f"Unusual access key creation by IAM user {user_name}",
            "Description": (
                f"IAM User {user_name} created a secondary access key from anomalous "
                f"external IP address {self.source_ip}."
            ),
            "SourceUrl": f"https://console.aws.amazon.com/guardduty/home?region={self.region}#/findings",
            "Resources": [
                {
                    "Type": "AwsIamUser",
                    "Id": user_arn,
                    "Partition": "aws",
                    "Region": self.region,
                    "Details": {
                        "AwsIamUser": {
                            "UserName": user_name,
                            "UserId": principal_id,
                        }
                    },
                }
            ],
            "FindingProviderFields": {
                "Severity": {
                    "Label": "HIGH",
                    "Normalized": 70,
                },
                "Types": [
                    "PrivilegeEscalation:IAMUser/AdministrativePermissions"
                ],
            },
        }

    def _push_to_sqs_if_configured(self, payload: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        """Pushes telemetry payload to SQS FIFO queue if configured."""
        queue_url = self.sqs_queue_url
        if not queue_url and hasattr(self.state_machine, "_sqs_urls_by_name"):
            queue_url = self.state_machine._sqs_urls_by_name.get(CONFIG.TELEMETRY_QUEUE_NAME)

        if not queue_url:
            return False, None

        try:
            body = json.dumps(payload)
            dedup_id = payload.get("eventID") or payload.get("Id") or str(uuid.uuid4())
            res = self.state_machine.send_message(
                QueueUrl=queue_url,
                MessageBody=body,
                MessageGroupId=CONFIG.TELEMETRY_GROUP_ID,
                MessageDeduplicationId=dedup_id,
            )
            return True, res.get("MessageId")
        except Exception as e:
            logger.warning("Failed pushing attack telemetry to SQS: %s", e)
            return False, None

    def run_cli_attack(
        self, user_name: str = "compromised-dev", timeout: float = 10.0
    ) -> AttackSimulationResult:
        """Executes official AWS CLI command against local endpoint."""
        cli_bin = self.find_aws_cli()
        if not cli_bin:
            raise FileNotFoundError("AWS CLI binary (aws or aws.exe) was not found on system PATH.")

        cmd = [
            cli_bin,
            f"--endpoint-url={self.endpoint_url}",
            "iam",
            "create-access-key",
            "--user-name",
            user_name,
            "--cli-connect-timeout",
            "2",
            "--cli-read-timeout",
            "3",
            "--output",
            "json",
        ]

        # Prepare environment with default test credentials and preserved system environment
        env = dict(os.environ)
        env["AWS_ACCESS_KEY_ID"] = "test"
        env["AWS_SECRET_ACCESS_KEY"] = "test"
        env["AWS_DEFAULT_REGION"] = self.region

        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

        if proc.returncode != 0:
            raise RuntimeError(
                f"AWS CLI command failed with code {proc.returncode}:\nStdout: {proc.stdout}\nStderr: {proc.stderr}"
            )

        data = json.loads(proc.stdout)
        ak = data["AccessKey"]
        key_id = ak["AccessKeyId"]
        secret_key = ak.get("SecretAccessKey", "")
        status = ak.get("Status", "Active")
        create_date = ak.get("CreateDate", _format_rfc3339())

        # Synthesize telemetry
        ct_event = self.build_cloudtrail_event(user_name, key_id, create_date)
        gd_finding = self.build_guardduty_finding(user_name, key_id, create_date)

        pushed, sqs_msg_id = self._push_to_sqs_if_configured(ct_event)

        return AttackSimulationResult(
            success=True,
            execution_mode="cli",
            user_name=user_name,
            access_key_id=key_id,
            secret_access_key=secret_key,
            status=status,
            create_date=create_date,
            cloudtrail_event=ct_event,
            guardduty_finding=gd_finding,
            pushed_to_sqs=pushed,
            sqs_message_id=sqs_msg_id,
            raw_cli_output=proc.stdout,
        )

    def run_programmatic_attack(
        self, user_name: str = "compromised-dev"
    ) -> AttackSimulationResult:
        """Direct programmatic fallback against in-memory LocalAWSStateMachine."""
        # Ensure user exists
        try:
            self.state_machine.get_user(user_name)
        except Exception:
            self.state_machine.create_user(user_name)

        res = self.state_machine.create_access_key(user_name)
        ak = res["AccessKey"]
        key_id = ak["AccessKeyId"]
        secret_key = ak["SecretAccessKey"]
        status = ak["Status"]
        create_date = _format_rfc3339(ak.get("CreateDate"))

        ct_event = self.build_cloudtrail_event(user_name, key_id, create_date)
        gd_finding = self.build_guardduty_finding(user_name, key_id, create_date)

        pushed, sqs_msg_id = self._push_to_sqs_if_configured(ct_event)

        return AttackSimulationResult(
            success=True,
            execution_mode="programmatic_fallback",
            user_name=user_name,
            access_key_id=key_id,
            secret_access_key=secret_key,
            status=status,
            create_date=create_date,
            cloudtrail_event=ct_event,
            guardduty_finding=gd_finding,
            pushed_to_sqs=pushed,
            sqs_message_id=sqs_msg_id,
        )

    def inject_attack(
        self, user_name: str = "compromised-dev", prefer_cli: bool = True
    ) -> AttackSimulationResult:
        """Executes attack injection with transparent zero-failure fallback.

        If prefer_cli is True, tests if CLI binary exists and endpoint is responding.
        If CLI execution succeeds, returns CLI result. Otherwise, executes programmatic fallback.
        """
        if prefer_cli:
            cli_bin = self.find_aws_cli()
            if cli_bin and self.is_endpoint_alive(timeout=0.5):
                try:
                    return self.run_cli_attack(user_name=user_name)
                except Exception as e:
                    logger.warning("AWS CLI attack execution failed; falling back to programmatic mock: %s", e)

        # Fallback to in-process execution
        return self.run_programmatic_attack(user_name=user_name)
