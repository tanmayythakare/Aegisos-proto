"""
aegis/aws/harness.py
Dual-mode AWS client harness with transparent fallback to in-memory LocalAWSClientProxy.
Automatically detects whether port 4566 is available, providing zero-failure execution.
"""

from datetime import datetime, timezone
import re
import socket
import threading
import time
from typing import Any, Dict, Optional
import urllib.parse

import boto3
from botocore.exceptions import ClientError

from aegis.aws.state_machine import LocalAWSStateMachine, get_state_machine
from aegis.config import CONFIG


class _MockExceptions:
    """Mock container providing standard Boto3 exception classes for a service."""

    def __init__(self, service_name: str):
        self.service_name = service_name
        self.ClientError = ClientError
        # Standard service-specific aliases matching AWS SDK conventions
        self.NoSuchEntityException = ClientError
        self.EntityAlreadyExistsException = ClientError
        self.NoSuchBucket = ClientError
        self.NoSuchKey = ClientError
        self.QueueDoesNotExist = ClientError
        self.LimitExceededException = ClientError
        self.InvalidParameterValue = ClientError


class LocalAWSClientProxy:
    """Transparent duck-typed Boto3 client proxy routing directly to LocalAWSStateMachine."""

    def __init__(
        self,
        service_name: str,
        state_machine: Optional[LocalAWSStateMachine] = None,
        region_name: str = "us-east-1",
    ):
        self.service_name = service_name
        self.state_machine = state_machine or get_state_machine()
        self.region_name = region_name
        self.exceptions = _MockExceptions(service_name)
        self.meta = type(
            "Meta",
            (),
            {"region_name": region_name, "service_name": service_name, "endpoint_url": "in-process://state-machine"},
        )()

    def __getattr__(self, name: str) -> Any:
        # Route directly to state machine methods
        if hasattr(self.state_machine, name):
            attr = getattr(self.state_machine, name)
            if callable(attr):
                return attr
        raise AttributeError(
            f"'{self.__class__.__name__}' for service '{self.service_name}' has no attribute '{name}'"
        )


class AegisAWSHarness:
    """Dual-mode AWS client factory with zero-failure fallback.

    Automatically connects to live Floci / LocalStack on http://localhost:4566 if running,
    or transparently falls back to in-memory LocalAWSClientProxy backed by LocalAWSStateMachine.
    """

    def __init__(
        self,
        endpoint_url: Optional[str] = None,
        region_name: Optional[str] = None,
        force_mock: bool = False,
        state_machine: Optional[LocalAWSStateMachine] = None,
    ):
        self.endpoint_url = endpoint_url or CONFIG.FLOCI_ENDPOINT_URL
        self.region_name = region_name or CONFIG.AWS_REGION
        self.force_mock = force_mock
        self.state_machine = state_machine or get_state_machine()

        # Cache probe results for 2 seconds to avoid high-frequency socket connection overhead
        self._probe_cached_status: Optional[bool] = None
        self._probe_timestamp: float = 0.0
        self._probe_ttl: float = 2.0

    def is_live_floci_available(self, timeout: float = 0.05, force_refresh: bool = False) -> bool:
        """Fast TCP socket probe detecting if endpoint port is actively accepting connections.

        Safely handles malformed URLs, non-integer ports, out-of-range ports (> 65535),
        and network timeouts with zero unhandled exceptions, guaranteeing fallback to mock proxy.
        """
        if self.force_mock:
            return False

        now = time.time()
        if not force_refresh and self._probe_cached_status is not None and (now - self._probe_timestamp < self._probe_ttl):
            return self._probe_cached_status

        status = False
        try:
            if not self.endpoint_url or not isinstance(self.endpoint_url, str):
                status = False
            else:
                parsed = urllib.parse.urlparse(self.endpoint_url)
                host = parsed.hostname or "127.0.0.1"
                raw_port = parsed.port
                port = raw_port if raw_port is not None else 4566
                if not (1 <= port <= 65535):
                    status = False
                else:
                    with socket.create_connection((host, port), timeout=timeout):
                        status = True
        except (socket.timeout, ConnectionRefusedError, OSError, ValueError, TypeError, Exception):
            status = False

        self._probe_cached_status = status
        self._probe_timestamp = now
        return status

    def get_client(self, service_name: str, **kwargs) -> Any:
        """Returns wire-compatible real Boto3 client or transparent LocalAWSClientProxy."""
        if not self.force_mock and self.is_live_floci_available():
            client_kwargs = {
                "endpoint_url": self.endpoint_url,
                "aws_access_key_id": "test",
                "aws_secret_access_key": "test",
                "region_name": self.region_name,
            }
            client_kwargs.update(kwargs)
            return boto3.client(service_name, **client_kwargs)
        else:
            return LocalAWSClientProxy(
                service_name=service_name,
                state_machine=self.state_machine,
                region_name=self.region_name,
            )

    def provision_baseline(self) -> Dict[str, Any]:
        """Provisions complete enterprise baseline cloud architecture (R1, AC1, AC8).

        Creates:
        1. VPC `aegis-prod-vpc` (10.0.0.0/16)
        2. Subnet `aegis-prod-subnet-private` (10.0.1.0/24)
        3. Security Group `aegis-prod-sg`
        4. S3 Bucket `aegis-confidential-customer-vault` with confidential customer objects
        5. IAM User `compromised-dev` with initial Active access key (`AKIAIOSFODNN7EXAMPLE`)
        6. IAM User `isolated-staging-dev` with initial Active access key (`AKIAI44QH8DHBEXAMPLE`)
        7. SQS FIFO Queue `aegis-telemetry-ingest.fifo` with deduplication enabled
        """
        ec2 = self.get_client("ec2")
        s3 = self.get_client("s3")
        iam = self.get_client("iam")
        sqs = self.get_client("sqs")

        # 1. Provision VPC (Idempotent)
        vpc_id: str
        vpcs = ec2.describe_vpcs()
        found_vpc = None
        for v in vpcs.get("Vpcs", []):
            for t in v.get("Tags", []):
                if t.get("Key") == "Name" and t.get("Value") == CONFIG.VPC_NAME:
                    found_vpc = v
                    break
            if found_vpc:
                break

        if found_vpc:
            vpc_id = found_vpc["VpcId"]
        else:
            vpc_resp = ec2.create_vpc(
                CidrBlock=CONFIG.VPC_CIDR,
                TagSpecifications=[{
                    "ResourceType": "vpc",
                    "Tags": [{"Key": "Name", "Value": CONFIG.VPC_NAME}],
                }],
            )
            vpc_id = vpc_resp["Vpc"]["VpcId"]

        # 2. Provision Subnet (Idempotent)
        subnet_id: str
        subnets = ec2.describe_subnets()
        found_subnet = None
        for s in subnets.get("Subnets", []):
            for t in s.get("Tags", []):
                if t.get("Key") == "Name" and t.get("Value") == CONFIG.SUBNET_NAME:
                    found_subnet = s
                    break
            if found_subnet:
                break

        if found_subnet:
            subnet_id = found_subnet["SubnetId"]
        else:
            subnet_resp = ec2.create_subnet(
                VpcId=vpc_id,
                CidrBlock=CONFIG.SUBNET_CIDR,
                AvailabilityZone=f"{self.region_name}a",
                TagSpecifications=[{
                    "ResourceType": "subnet",
                    "Tags": [{"Key": "Name", "Value": CONFIG.SUBNET_NAME}],
                }],
            )
            subnet_id = subnet_resp["Subnet"]["SubnetId"]

        # 3. Provision Security Group (Idempotent)
        sg_id: str
        sgs = ec2.describe_security_groups()
        found_sg = None
        for g in sgs.get("SecurityGroups", []):
            if g.get("GroupName") == CONFIG.SECURITY_GROUP_NAME:
                found_sg = g
                break

        if found_sg:
            sg_id = found_sg["GroupId"]
        else:
            sg_resp = ec2.create_security_group(
                GroupName=CONFIG.SECURITY_GROUP_NAME,
                Description="Security group for Aegis production workload",
                VpcId=vpc_id,
            )
            sg_id = sg_resp["GroupId"]

        # 4. Provision S3 Buckets & Objects (Idempotent)
        for vault_bucket in [CONFIG.S3_VAULT_BUCKET, "aegis-customer-vault-prod"]:
            try:
                s3.create_bucket(Bucket=vault_bucket)
            except ClientError as e:
                if e.response.get("Error", {}).get("Code") not in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
                    raise

            s3.put_object(
                Bucket=vault_bucket,
                Key="customers/pii_records_2026.json",
                Body='{"records": 10000, "status": "CONFIDENTIAL", "salt": "cortex-aegis"}',
                ContentType="application/json",
            )
            s3.put_object(
                Bucket=vault_bucket,
                Key="financials/q3_earnings_preliminary.csv",
                Body="account_id,revenue,balance\nACC001,4500000,980000\nACC002,12000000,3400000",
                ContentType="text/csv",
            )

        # 4b. Provision Production Corporate Assets Bucket (Idempotent)
        prod_assets_bucket = "company-prod-assets"
        try:
            s3.create_bucket(Bucket=prod_assets_bucket)
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") not in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
                raise

        s3.put_object(
            Bucket=prod_assets_bucket,
            Key="dispatch_logs/daily_manifest.json",
            Body='{"facility": "Mumbai-Central", "active_shipments": 1420, "region": "ap-south-1", "currency": "INR"}',
            ContentType="application/json",
        )
        s3.put_object(
            Bucket=prod_assets_bucket,
            Key="invoices/october_summary.csv",
            Body="order_id,customer,amount_inr,status\nORD-IN-8401,Reliance Retail Logistics,429000,Dispatched\nORD-IN-8402,Tata Digital Supply,185500,Delivered\nORD-IN-8403,Apollo Health Logistics,92000,In-Transit\nORD-IN-8404,Flipkart Fulfillment,1240000,Processing",
            ContentType="text/csv",
        )

        # 4c. Alias company-dev-assets for backwards compatibility
        try:
            s3.create_bucket(Bucket="company-dev-assets")
            s3.put_object(
                Bucket="company-dev-assets",
                Key="assets/index.html",
                Body="<html><body>Corporate Logistics Assets</body></html>",
                ContentType="text/html",
            )
        except Exception:
            pass

        # 5. Provision Multi-Persona IAM Users & Keys
        personas = [
            ("dev-lead", "AKIA_DEV_LEAD_01", "Senior Backend Engineer"),
            ("qa-tester", "AKIA_QA_TESTER_02", "QA Automation Engineer"),
            ("devops-admin", "AKIA_OPS_ADMIN_03", "Cloud Infrastructure Lead"),
        ]
        for u_name, k_id, u_role in personas:
            try:
                iam.create_user(
                    UserName=u_name,
                    Path="/",
                    Tags=[{"Key": "Environment", "Value": "Production"}, {"Key": "Role", "Value": u_role}],
                )
            except ClientError as e:
                if e.response.get("Error", {}).get("Code") != "EntityAlreadyExists":
                    raise
            u_keys = iam.list_access_keys(UserName=u_name).get("AccessKeyMetadata", [])
            if not u_keys:
                try:
                    iam.create_access_key(UserName=u_name, AccessKeyId=k_id)
                except Exception:
                    iam.create_access_key(UserName=u_name)

        # 5b. Provision Compromised IAM User & Key (Idempotent)
        comp_user = CONFIG.COMPROMISED_USER
        try:
            iam.create_user(
                UserName=comp_user,
                Path="/",
                Tags=[{"Key": "Environment", "Value": "Production"}],
            )
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") != "EntityAlreadyExists":
                raise

        comp_keys = iam.list_access_keys(UserName=comp_user).get("AccessKeyMetadata", [])
        if comp_keys:
            comp_key_id = comp_keys[0]["AccessKeyId"]
        else:
            comp_key_resp = iam.create_access_key(UserName=comp_user)
            comp_key_id = comp_key_resp["AccessKey"]["AccessKeyId"]

        # 6. Provision Isolated Staging IAM User & Key (Idempotent)
        staging_user = CONFIG.ISOLATED_STAGING_USER
        try:
            iam.create_user(
                UserName=staging_user,
                Path="/staging/",
                Tags=[{"Key": "Environment", "Value": "Staging"}],
            )
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") != "EntityAlreadyExists":
                raise

        staging_keys = iam.list_access_keys(UserName=staging_user).get("AccessKeyMetadata", [])
        if staging_keys:
            staging_key_id = staging_keys[0]["AccessKeyId"]
        else:
            staging_key_resp = iam.create_access_key(UserName=staging_user)
            staging_key_id = staging_key_resp["AccessKey"]["AccessKeyId"]

        # 7. Provision SQS FIFO Telemetry Queue (Idempotent)
        queue_name = CONFIG.TELEMETRY_QUEUE_NAME
        queue_resp = sqs.create_queue(
            QueueName=queue_name,
            Attributes={
                "FifoQueue": "true",
                "ContentBasedDeduplication": "true",
                "VisibilityTimeout": "30",
            },
        )
        queue_url = queue_resp["QueueUrl"]

        return {
            "vpc": {"id": vpc_id, "name": CONFIG.VPC_NAME, "cidr": CONFIG.VPC_CIDR},
            "subnet": {"id": subnet_id, "name": CONFIG.SUBNET_NAME, "cidr": CONFIG.SUBNET_CIDR},
            "security_group": {"id": sg_id, "name": CONFIG.SECURITY_GROUP_NAME},
            "s3_vault": {"bucket": vault_bucket, "arn": f"arn:aws:s3:::{vault_bucket}"},
            "compromised_dev": {
                "user_name": comp_user,
                "arn": f"arn:aws:iam::{CONFIG.AWS_ACCOUNT_ID}:user/{comp_user}",
                "access_key_id": comp_key_id,
            },
            "isolated_staging_dev": {
                "user_name": staging_user,
                "arn": f"arn:aws:iam::{CONFIG.AWS_ACCOUNT_ID}:user/staging/{staging_user}",
                "access_key_id": staging_key_id,
            },
            "sqs_fifo": {
                "queue_name": queue_name,
                "queue_url": queue_url,
                "queue_arn": f"arn:aws:sqs:{self.region_name}:{CONFIG.AWS_ACCOUNT_ID}:{queue_name}",
            },
        }


# Global singleton harness
_GLOBAL_HARNESS: Optional[AegisAWSHarness] = None
_HARNESS_LOCK = threading.Lock()


def get_harness() -> AegisAWSHarness:
    global _GLOBAL_HARNESS
    if _GLOBAL_HARNESS is None:
        with _HARNESS_LOCK:
            if _GLOBAL_HARNESS is None:
                _GLOBAL_HARNESS = AegisAWSHarness()
    return _GLOBAL_HARNESS


def get_aws_client(service_name: str, **kwargs) -> Any:
    """Convenience getter for Boto3 client from default harness."""
    return get_harness().get_client(service_name, **kwargs)
