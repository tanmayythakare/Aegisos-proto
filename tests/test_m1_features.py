"""
Unit & Integration Test Suite covering Features 1 through 5 (Milestone 1).
Validates test cases across 4 tiers as specified in TEST_INFRA.md.
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import json
import os
import sys
import threading
import time
import urllib.parse
import urllib.request
import pytest
from botocore.exceptions import ClientError

# Ensure project root is in path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, project_root)

from aegis.aws.state_machine import LocalAWSStateMachine, get_state_machine
from aegis.aws.harness import AegisAWSHarness, LocalAWSClientProxy, get_harness
from aegis.aws.local_floci_server import (
    start_floci_server,
    stop_floci_server,
    is_floci_server_running,
    floci_server_scope,
)
from aegis.aws.attack_generator import AttackGenerator
from aegis.config import CONFIG


# =============================================================================
# Feature 1: Dual-Mode AWS Boto3 Harness
# =============================================================================

def test_tc_f01_01_happy_path_local_connect():
    """TC-F01-01 (Tier 1): Harness initializes when port 4566 is available."""
    sm = LocalAWSStateMachine()
    with floci_server_scope(port=4566, state_machine=sm):
        harness = AegisAWSHarness(endpoint_url="http://localhost:4566", force_mock=False)
        assert harness.is_live_floci_available() is True
        client = harness.get_client("iam")
        assert client is not None


def test_tc_f01_02_port_refused_fallback():
    """TC-F01-02 (Tier 2): Port offline fallback to LocalAWSStateMachine."""
    # Ensure port 4566 is offline
    assert not is_floci_server_running(port=4566)
    harness = AegisAWSHarness(endpoint_url="http://localhost:4566", force_mock=False)
    assert harness.is_live_floci_available() is False
    client = harness.get_client("iam")
    assert isinstance(client, LocalAWSClientProxy)
    # Create user and list keys without exception (AC1)
    client.create_user(UserName="compromised-dev")
    res = client.list_access_keys(UserName="compromised-dev")
    assert "AccessKeyMetadata" in res
    assert isinstance(res["AccessKeyMetadata"], list)

    # Calling with nonexistent user raises standard ClientError NoSuchEntity
    with pytest.raises(ClientError) as exc_info:
        client.list_access_keys(UserName="nonexistent-user")
    assert exc_info.value.response["Error"]["Code"] == "NoSuchEntity"


def test_tc_f01_03_custom_region_support():
    """TC-F01-03 (Tier 2): Custom region configuration."""
    sm = LocalAWSStateMachine(region="eu-west-1")
    harness = AegisAWSHarness(region_name="eu-west-1", force_mock=True, state_machine=sm)
    client = harness.get_client("iam")
    assert client.region_name == "eu-west-1"


def test_tc_f01_04_fallback_state_persistence():
    """TC-F01-04 (Tier 3): Consecutive calls persist state across client operations."""
    sm = LocalAWSStateMachine()
    harness = AegisAWSHarness(force_mock=True, state_machine=sm)
    iam = harness.get_client("iam")
    iam.create_user(UserName="persist-user")
    k = iam.create_access_key(UserName="persist-user")
    key_id = k["AccessKey"]["AccessKeyId"]

    # In a separate client reference backed by same state
    iam2 = harness.get_client("iam")
    keys = iam2.list_access_keys(UserName="persist-user")
    assert len(keys["AccessKeyMetadata"]) == 1
    assert keys["AccessKeyMetadata"][0]["AccessKeyId"] == key_id


def test_tc_f01_05_cloud_failure_simulation():
    """TC-F01-05 (Tier 4): Cloud failure routing without crashing process."""
    harness = AegisAWSHarness(endpoint_url="http://localhost:59999", force_mock=False)
    # Must transparently return proxy
    client = harness.get_client("iam")
    assert isinstance(client, LocalAWSClientProxy)


# =============================================================================
# Feature 2: Cloud Baseline Provisioner
# =============================================================================

def test_tc_f02_01_provision_standard_baseline():
    """TC-F02-01 (Tier 1): Provisions VPC, S3 vault, compromised-dev, isolated-staging-dev."""
    sm = LocalAWSStateMachine()
    harness = AegisAWSHarness(force_mock=True, state_machine=sm)
    b = harness.provision_baseline()
    assert b["vpc"]["name"] == "aegis-prod-vpc"
    assert b["s3_vault"]["bucket"] == "aegis-confidential-customer-vault"
    assert b["compromised_dev"]["user_name"] == "compromised-dev"
    assert b["compromised_dev"]["access_key_id"] == "AKIAIOSFODNN7EXAMPLE"


def test_tc_f02_02_idempotent_reprovisioning():
    """TC-F02-02 (Tier 2): Running provisioner multiple times succeeds without error."""
    sm = LocalAWSStateMachine()
    harness = AegisAWSHarness(force_mock=True, state_machine=sm)
    b1 = harness.provision_baseline()
    b2 = harness.provision_baseline()
    assert b1["vpc"]["id"] == b2["vpc"]["id"]
    assert b1["compromised_dev"]["access_key_id"] == b2["compromised_dev"]["access_key_id"]


def test_tc_f02_03_provisioner_to_state_machine_integration():
    """TC-F02-04 (Tier 3): State machine tracks all provisioned resources."""
    sm = LocalAWSStateMachine()
    harness = AegisAWSHarness(force_mock=True, state_machine=sm)
    harness.provision_baseline()
    state = sm.dump_state()
    assert "compromised-dev" in state["users"]
    assert "isolated-staging-dev" in state["users"]
    assert "aegis-confidential-customer-vault" in state["buckets"]
    assert "aegis-telemetry-ingest.fifo" in state["queues"]


def test_tc_f02_04_enterprise_multi_tier_environment():
    """TC-F02-05 (Tier 4): Provisions dual environments (production and staging)."""
    sm = LocalAWSStateMachine()
    harness = AegisAWSHarness(force_mock=True, state_machine=sm)
    b = harness.provision_baseline()
    iam = harness.get_client("iam")
    u_prod = iam.get_user(UserName="compromised-dev")
    u_stage = iam.get_user(UserName="isolated-staging-dev")
    assert u_prod["User"]["Path"] == "/"
    assert u_stage["User"]["Path"] == "/staging/"


def test_tc_f02_05_live_http_baseline_provisioning():
    """TC-F02-06 (Tier 4): Verifies baseline provisioning against live LocalFlociServer over HTTP wire protocol.

    Proves authentic Boto3 SDK execution over port 4566:
    - VPC (aegis-prod-vpc, 10.0.0.0/16)
    - Private Subnet (aegis-prod-subnet-private, 10.0.1.0/24)
    - Security Group (aegis-prod-sg)
    - S3 Confidential Customer Vault with confidential objects
    - IAM Users: compromised-dev (/) and isolated-staging-dev (/staging/)
    - SQS FIFO Queue (aegis-telemetry-ingest.fifo)
    - Verifies real Boto3 client instances (not mock proxy)
    - Performs independent post-provisioning HTTP wire queries to verify cloud state
    - Validates idempotency on consecutive live runs
    """
    sm = LocalAWSStateMachine()
    with floci_server_scope(host="127.0.0.1", port=4566, state_machine=sm):
        harness = AegisAWSHarness(endpoint_url="http://127.0.0.1:4566", force_mock=False, state_machine=sm)
        assert harness.is_live_floci_available(force_refresh=True) is True

        # 1. Verify clients are genuine Boto3 BaseClient instances, not LocalAWSClientProxy
        ec2_client = harness.get_client("ec2")
        s3_client = harness.get_client("s3")
        iam_client = harness.get_client("iam")
        sqs_client = harness.get_client("sqs")

        assert not isinstance(ec2_client, LocalAWSClientProxy), "Expected real Boto3 EC2 client"
        assert not isinstance(s3_client, LocalAWSClientProxy), "Expected real Boto3 S3 client"
        assert not isinstance(iam_client, LocalAWSClientProxy), "Expected real Boto3 IAM client"
        assert not isinstance(sqs_client, LocalAWSClientProxy), "Expected real Boto3 SQS client"

        # 2. Execute live wire baseline provisioning
        b = harness.provision_baseline()

        # 3. Assert baseline dictionary structure and identifiers
        assert b["vpc"]["name"] == "aegis-prod-vpc"
        assert b["vpc"]["cidr"] == "10.0.0.0/16"
        assert b["subnet"]["name"] == "aegis-prod-subnet-private"
        assert b["subnet"]["cidr"] == "10.0.1.0/24"
        assert b["security_group"]["name"] == "aegis-prod-sg"
        assert b["s3_vault"]["bucket"] == "aegis-confidential-customer-vault"
        assert b["compromised_dev"]["user_name"] == "compromised-dev"
        assert b["compromised_dev"]["access_key_id"] == "AKIAIOSFODNN7EXAMPLE"
        assert b["isolated_staging_dev"]["user_name"] == "isolated-staging-dev"
        assert b["isolated_staging_dev"]["access_key_id"] == "AKIAI44QH8DHBEXAMPLE"
        assert b["sqs_fifo"]["queue_name"] == "aegis-telemetry-ingest.fifo"

        # 4. Independent wire verification: EC2 VPC, Subnet, and Security Group
        vpcs = ec2_client.describe_vpcs(VpcIds=[b["vpc"]["id"]])
        assert len(vpcs.get("Vpcs", [])) == 1
        assert vpcs["Vpcs"][0]["CidrBlock"] == "10.0.0.0/16"

        subnets = ec2_client.describe_subnets(SubnetIds=[b["subnet"]["id"]])
        assert len(subnets.get("Subnets", [])) == 1
        assert subnets["Subnets"][0]["VpcId"] == b["vpc"]["id"]
        assert subnets["Subnets"][0]["CidrBlock"] == "10.0.1.0/24"

        sgs = ec2_client.describe_security_groups(GroupIds=[b["security_group"]["id"]])
        assert len(sgs.get("SecurityGroups", [])) == 1
        assert sgs["SecurityGroups"][0]["GroupName"] == "aegis-prod-sg"
        assert sgs["SecurityGroups"][0]["VpcId"] == b["vpc"]["id"]

        # 5. Independent wire verification: S3 Vault & Objects
        buckets = s3_client.list_buckets()
        bucket_names = [bk["Name"] for bk in buckets.get("Buckets", [])]
        assert "aegis-confidential-customer-vault" in bucket_names

        obj_pii = s3_client.get_object(Bucket="aegis-confidential-customer-vault", Key="customers/pii_records_2026.json")
        body_pii = obj_pii["Body"].read().decode("utf-8")
        assert "CONFIDENTIAL" in body_pii
        assert "cortex-aegis" in body_pii

        obj_fin = s3_client.get_object(Bucket="aegis-confidential-customer-vault", Key="financials/q3_earnings_preliminary.csv")
        body_fin = obj_fin["Body"].read().decode("utf-8")
        assert "revenue,balance" in body_fin

        # 6. Independent wire verification: IAM Users & Keys
        comp_user = iam_client.get_user(UserName="compromised-dev")
        assert comp_user["User"]["UserName"] == "compromised-dev"
        assert comp_user["User"]["Path"] == "/"

        comp_keys = iam_client.list_access_keys(UserName="compromised-dev")
        key_ids = [k["AccessKeyId"] for k in comp_keys.get("AccessKeyMetadata", [])]
        assert "AKIAIOSFODNN7EXAMPLE" in key_ids

        staging_user = iam_client.get_user(UserName="isolated-staging-dev")
        assert staging_user["User"]["UserName"] == "isolated-staging-dev"
        assert staging_user["User"]["Path"] == "/staging/"

        staging_keys = iam_client.list_access_keys(UserName="isolated-staging-dev")
        staging_key_ids = [k["AccessKeyId"] for k in staging_keys.get("AccessKeyMetadata", [])]
        assert "AKIAI44QH8DHBEXAMPLE" in staging_key_ids

        # 7. Independent wire verification: SQS FIFO Queue
        q_url_resp = sqs_client.get_queue_url(QueueName="aegis-telemetry-ingest.fifo")
        assert q_url_resp["QueueUrl"] == b["sqs_fifo"]["queue_url"]

        attrs = sqs_client.get_queue_attributes(
            QueueUrl=b["sqs_fifo"]["queue_url"],
            AttributeNames=["FifoQueue", "ContentBasedDeduplication", "VisibilityTimeout"],
        )
        assert attrs["Attributes"]["FifoQueue"] == "true"
        assert attrs["Attributes"]["ContentBasedDeduplication"] == "true"
        assert attrs["Attributes"]["VisibilityTimeout"] == "30"

        # 8. Idempotent re-provisioning against live server
        b2 = harness.provision_baseline()
        assert b2["vpc"]["id"] == b["vpc"]["id"]
        assert b2["subnet"]["id"] == b["subnet"]["id"]
        assert b2["security_group"]["id"] == b["security_group"]["id"]
        assert b2["compromised_dev"]["access_key_id"] == b["compromised_dev"]["access_key_id"]
        assert b2["sqs_fifo"]["queue_url"] == b["sqs_fifo"]["queue_url"]


# =============================================================================
# Feature 3: AWS CLI Attack Simulator
# =============================================================================

def test_tc_f03_01_cli_attack_execution():
    """TC-F03-01 (Tier 1): Executes CLI create-access-key and parses output."""
    sm = LocalAWSStateMachine()
    sm.create_user("compromised-dev")
    with floci_server_scope(port=4566, state_machine=sm):
        gen = AttackGenerator(endpoint_url="http://localhost:4566", state_machine=sm)
        res = gen.inject_attack("compromised-dev", prefer_cli=True)
        assert res.success is True
        assert res.access_key_id.startswith("AKIA")
        assert res.status == "Active"


def test_tc_f03_02_attack_telemetry_generation():
    """TC-F03-04 (Tier 3): Emits synthetic CloudTrail and GuardDuty records."""
    sm = LocalAWSStateMachine()
    sm.create_user("compromised-dev")
    gen = AttackGenerator(state_machine=sm)
    res = gen.run_programmatic_attack("compromised-dev")

    ct = res.cloudtrail_event
    assert ct["eventName"] == "CreateAccessKey"
    assert ct["eventSource"] == "iam.amazonaws.com"
    assert ct["userIdentity"]["userName"] == "compromised-dev"

    gd = res.guardduty_finding
    assert gd["Severity"]["Normalized"] == 70
    assert gd["Severity"]["Label"] == "HIGH"
    assert "PrivilegeEscalation:IAMUser/AdministrativePermissions" in gd["Types"]


def test_tc_f03_03_programmatic_fallback_offline_port():
    """TC-F03-05 (Tier 4): Programmatic fallback operates smoothly when port is dead."""
    sm = LocalAWSStateMachine()
    gen = AttackGenerator(endpoint_url="http://localhost:59998", state_machine=sm)
    res = gen.inject_attack("compromised-dev", prefer_cli=True)
    assert res.success is True
    assert res.execution_mode == "programmatic_fallback"


# =============================================================================
# Feature 4: High-Fidelity Local State Machine
# =============================================================================

def test_tc_f04_01_iam_lifecycle():
    """TC-F04-01 (Tier 1): Complete IAM lifecycle operations."""
    sm = LocalAWSStateMachine()
    sm.create_user("alice")
    k = sm.create_access_key("alice")
    key_id = k["AccessKey"]["AccessKeyId"]
    assert k["AccessKey"]["Status"] == "Active"

    keys = sm.list_access_keys("alice")
    assert len(keys["AccessKeyMetadata"]) == 1

    sm.update_access_key("alice", key_id, "Inactive")
    keys_after = sm.list_access_keys("alice")
    assert keys_after["AccessKeyMetadata"][0]["Status"] == "Inactive"

    sm.delete_access_key("alice", key_id)
    assert len(sm.list_access_keys("alice")["AccessKeyMetadata"]) == 0


def test_tc_f04_02_sqs_fifo_deduplication():
    """TC-F04-02 (Tier 2): SQS FIFO deduplication within 300s sliding window."""
    sm = LocalAWSStateMachine()
    q = sm.create_queue("fifo-dedup.fifo", {"FifoQueue": "true", "ContentBasedDeduplication": "true"})
    url = q["QueueUrl"]

    # Send 3 identical messages
    m1 = sm.send_message(url, "same-payload", MessageGroupId="g1")
    m2 = sm.send_message(url, "same-payload", MessageGroupId="g1")
    m3 = sm.send_message(url, "same-payload", MessageGroupId="g1")

    # Only 1 should be available
    rec = sm.receive_message(url, MaxNumberOfMessages=10)
    assert len(rec.get("Messages", [])) == 1


def test_tc_f04_03_sqs_fifo_message_group_locking():
    """TC-F04-03 (Tier 3): SQS FIFO respects message group in-flight locking."""
    sm = LocalAWSStateMachine()
    q = sm.create_queue("fifo-groups.fifo", {"FifoQueue": "true"})
    url = q["QueueUrl"]

    sm.send_message(url, "msg-g1-1", MessageGroupId="group-1", MessageDeduplicationId="d1")
    sm.send_message(url, "msg-g1-2", MessageGroupId="group-1", MessageDeduplicationId="d2")
    sm.send_message(url, "msg-g2-1", MessageGroupId="group-2", MessageDeduplicationId="d3")

    # Receive message with batch size 1 -> locks group-1
    rec1 = sm.receive_message(url, MaxNumberOfMessages=1, VisibilityTimeout=60)
    assert len(rec1.get("Messages", [])) == 1
    m_first = rec1["Messages"][0]
    assert m_first["Body"] == "msg-g1-1"

    # Next receive should return msg-g2-1 (group-1 is locked)
    rec2 = sm.receive_message(url, MaxNumberOfMessages=1, VisibilityTimeout=60)
    assert len(rec2.get("Messages", [])) == 1
    assert rec2["Messages"][0]["Body"] == "msg-g2-1"


def test_tc_f04_04_concurrent_access_integrity():
    """TC-F04-05 (Tier 4): Simultaneous multi-threaded state operations without race condition."""
    sm = LocalAWSStateMachine()
    sm.create_user("concurrent-dev")

    def worker(i: int):
        sm.create_access_key("concurrent-dev")
        sm.list_access_keys("concurrent-dev")

    with ThreadPoolExecutor(max_workers=8) as ex:
        futures = [ex.submit(worker, i) for i in range(20)]
        for f in futures:
            f.result()

    keys = sm.list_access_keys("concurrent-dev")
    assert len(keys["AccessKeyMetadata"]) == 20


# =============================================================================
# Feature 5: Embedded LocalFlociServer
# =============================================================================

def test_tc_f05_01_query_protocol_post():
    """TC-F05-01 (Tier 1): Responds to form-encoded Action=CreateAccessKey."""
    sm = LocalAWSStateMachine()
    sm.create_user("floci-user")
    with floci_server_scope(port=4566, state_machine=sm):
        data = urllib.parse.urlencode({"Action": "CreateAccessKey", "UserName": "floci-user"}).encode("utf-8")
        req = urllib.request.Request("http://127.0.0.1:4566/", data=data, method="POST")
        with urllib.request.urlopen(req) as resp:
            content = resp.read().decode()
            assert "<CreateAccessKeyResponse" in content
            assert "<UserName>floci-user</UserName>" in content


def test_tc_f05_02_unsupported_action_error():
    """TC-F05-02 (Tier 2): Unsupported action returns 400 Bad Request."""
    sm = LocalAWSStateMachine()
    with floci_server_scope(port=4566, state_machine=sm):
        data = urllib.parse.urlencode({"Action": "UnsupportedActionXYZ"}).encode("utf-8")
        req = urllib.request.Request("http://127.0.0.1:4566/", data=data, method="POST")
        try:
            urllib.request.urlopen(req)
            pytest.fail("Expected HTTPError 400")
        except urllib.error.HTTPError as e:
            assert e.code == 400
            err_body = e.read().decode()
            assert "<Code>InvalidAction</Code>" in err_body


def test_tc_f05_03_clean_teardown_and_restart():
    """TC-F05-05 (Tier 4): Server terminates and starts again on same port without socket leak."""
    sm = LocalAWSStateMachine()
    for _ in range(3):
        start_floci_server(port=4566, state_machine=sm)
        assert is_floci_server_running(port=4566)
        stop_floci_server()
        assert not is_floci_server_running(port=4566)
