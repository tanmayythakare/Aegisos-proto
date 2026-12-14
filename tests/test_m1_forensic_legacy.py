"""
Independent Forensic Integrity Audit Suite for Milestone 1 (M1)
Author: auditor_m1_1
Target: aegis.aws (state_machine, harness, local_floci_server, attack_generator) & aegis.config
"""

import sys
import os
import time
import json
import uuid
import socket
import hashlib
import urllib.parse
import urllib.request
from typing import Dict, Any

# Ensure project root is in path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, PROJECT_ROOT)

from botocore.exceptions import ClientError
from botocore.response import StreamingBody

from aegis.config import CONFIG, AegisConfig
from aegis.aws.state_machine import (
    LocalAWSStateMachine,
    IAMUserRecord,
    IAMAccessKeyRecord,
    S3BucketRecord,
    S3ObjectRecord,
    SQSQueueRecord,
    SQSMessageRecord,
    VPCRecord,
    SubnetRecord,
    SecurityGroupRecord,
)
from aegis.aws.harness import AegisAWSHarness, LocalAWSClientProxy, _MockExceptions
from aegis.aws.local_floci_server import (
    LocalFlociHTTPServer,
    start_floci_server,
    stop_floci_server,
    is_floci_server_running,
    floci_server_scope,
    IAM_NAMESPACE,
    SQS_NAMESPACE,
    S3_NAMESPACE,
)
from aegis.aws.attack_generator import AttackGenerator, AttackSimulationResult


def audit_test(name):
    def decorator(fn):
        def wrapper(*args, **kwargs):
            print(f"[RUNNING] {name}...", end=" ", flush=True)
            try:
                fn(*args, **kwargs)
                print("PASSED")
                return True
            except Exception as e:
                print(f"FAILED: {e}")
                import traceback
                traceback.print_exc()
                return False
        return wrapper
    return decorator


results = []

# =============================================================================
# 1. STATE MACHINE AUTHENTICITY & MUTATION TESTS
# =============================================================================

@audit_test("SM-01: Authentic IAM User & Access Key State Mutation")
def test_sm_iam_mutation():
    sm = LocalAWSStateMachine()
    # Create user
    u1 = sm.create_user("forensic-user-1")
    assert u1["User"]["UserName"] == "forensic-user-1"
    assert sm._users["forensic-user-1"].user_name == "forensic-user-1"

    # Create access key
    k1 = sm.create_access_key("forensic-user-1")
    key_id = k1["AccessKey"]["AccessKeyId"]
    assert k1["AccessKey"]["Status"] == "Active"
    assert sm._keys_by_id[key_id].status == "Active"

    # Mutate access key status to Inactive
    sm.update_access_key("forensic-user-1", key_id, "Inactive")
    assert sm._keys_by_id[key_id].status == "Inactive"

    # Verify query reflects mutation
    keys = sm.list_access_keys("forensic-user-1")
    assert keys["AccessKeyMetadata"][0]["Status"] == "Inactive"

    # Mutate back to Active
    sm.update_access_key("forensic-user-1", key_id, "Active")
    assert sm._keys_by_id[key_id].status == "Active"

    # Delete key and verify removal from internal records
    sm.delete_access_key("forensic-user-1", key_id)
    assert key_id not in sm._keys_by_id
    assert len(sm.list_access_keys("forensic-user-1")["AccessKeyMetadata"]) == 0


@audit_test("SM-02: Authentic S3 Object Storage & StreamingBody")
def test_sm_s3_storage():
    sm = LocalAWSStateMachine()
    sm.create_bucket("forensic-vault")
    assert "forensic-vault" in sm._s3_buckets

    test_bytes = b"BINARY_EVIDENCE_" + os.urandom(1024)
    expected_etag = f'"{hashlib.md5(test_bytes).hexdigest()}"'

    put_res = sm.put_object("forensic-vault", "logs/audit.bin", test_bytes, ContentType="application/octet-stream")
    assert put_res["ETag"] == expected_etag

    # Retrieve object and verify StreamingBody
    get_res = sm.get_object("forensic-vault", "logs/audit.bin")
    body = get_res["Body"]
    assert isinstance(body, StreamingBody), f"Expected StreamingBody, got {type(body)}"
    retrieved_data = body.read()
    assert retrieved_data == test_bytes
    assert get_res["ContentLength"] == len(test_bytes)
    assert get_res["ETag"] == expected_etag

    # Head object
    head_res = sm.head_object("forensic-vault", "logs/audit.bin")
    assert head_res["ContentLength"] == len(test_bytes)
    assert head_res["ETag"] == expected_etag

    # Delete object
    sm.delete_object("forensic-vault", "logs/audit.bin")
    try:
        sm.get_object("forensic-vault", "logs/audit.bin")
        assert False, "Should have raised ClientError NoSuchKey"
    except ClientError as e:
        assert e.response["Error"]["Code"] == "NoSuchKey"


@audit_test("SM-03: Authentic SQS FIFO Deduplication & Group In-Flight Locking")
def test_sm_sqs_fifo():
    sm = LocalAWSStateMachine()
    q = sm.create_queue("audit.fifo", {"FifoQueue": "true", "ContentBasedDeduplication": "true"})
    q_url = q["QueueUrl"]

    # 1. Deduplication within 300s (distinct groups to verify deduplication independently of group locking)
    m1 = sm.send_message(q_url, "payload-A", MessageGroupId="grp-1")
    m2 = sm.send_message(q_url, "payload-A", MessageGroupId="grp-1")  # exact dup
    m3 = sm.send_message(q_url, "payload-B", MessageGroupId="grp-2")  # diff payload in diff group

    # Receive
    rec = sm.receive_message(q_url, MaxNumberOfMessages=10)
    messages = rec.get("Messages", [])
    bodies = [m["Body"] for m in messages]
    assert "payload-A" in bodies
    assert "payload-B" in bodies
    assert bodies.count("payload-A") == 1, "Duplicate payload was delivered twice!"

    # 2. Message Group In-Flight Locking
    sm2 = LocalAWSStateMachine()
    q2 = sm2.create_queue("groups.fifo", {"FifoQueue": "true"})
    q2_url = q2["QueueUrl"]

    sm2.send_message(q2_url, "g1-msg-1", MessageGroupId="grp-A", MessageDeduplicationId="d1")
    sm2.send_message(q2_url, "g1-msg-2", MessageGroupId="grp-A", MessageDeduplicationId="d2")
    sm2.send_message(q2_url, "g2-msg-1", MessageGroupId="grp-B", MessageDeduplicationId="d3")

    # First receive gets g1-msg-1 and locks grp-A
    r1 = sm2.receive_message(q2_url, MaxNumberOfMessages=1, VisibilityTimeout=100)
    assert r1["Messages"][0]["Body"] == "g1-msg-1"

    # Second receive while grp-A is in flight MUST skip g1-msg-2 and return g2-msg-1
    r2 = sm2.receive_message(q2_url, MaxNumberOfMessages=1, VisibilityTimeout=100)
    assert r2["Messages"][0]["Body"] == "g2-msg-1", f"Expected g2-msg-1, got {r2['Messages'][0]['Body']}"


@audit_test("SM-04: Authentic ClientError Format Matching Botocore")
def test_client_error_signatures():
    sm = LocalAWSStateMachine()
    # Test NoSuchEntity
    try:
        sm.get_user("non-existent-user-xyz")
        assert False, "Should have raised ClientError"
    except ClientError as e:
        assert isinstance(e, ClientError)
        assert hasattr(e, "response")
        assert e.response["Error"]["Code"] == "NoSuchEntity"
        assert e.response["ResponseMetadata"]["HTTPStatusCode"] == 404
        assert e.operation_name == "GetUser"

    # Test EntityAlreadyExists
    sm.create_user("user-dup")
    try:
        sm.create_user("user-dup")
        assert False, "Should have raised ClientError"
    except ClientError as e:
        assert e.response["Error"]["Code"] == "EntityAlreadyExists"
        assert e.response["ResponseMetadata"]["HTTPStatusCode"] == 409
        assert e.operation_name == "CreateUser"


# =============================================================================
# 2. HARNESS & CLIENT PROXY INTEGRITY
# =============================================================================

@audit_test("HARNESS-01: Dual-Mode Zero-Failure Fallback & Duck Typing")
def test_harness_duck_typing():
    sm = LocalAWSStateMachine()
    harness = AegisAWSHarness(force_mock=True, state_machine=sm)
    client = harness.get_client("iam")
    assert isinstance(client, LocalAWSClientProxy)

    # Verify exception container
    assert issubclass(client.exceptions.ClientError, Exception)
    assert client.exceptions.NoSuchEntityException is ClientError

    # Perform call through proxy
    client.create_user(UserName="proxy-user")
    keys = client.list_access_keys(UserName="proxy-user")
    assert "AccessKeyMetadata" in keys

    # Verify baseline provisioning idempotency
    b1 = harness.provision_baseline()
    b2 = harness.provision_baseline()
    assert b1["vpc"]["id"] == b2["vpc"]["id"]
    assert b1["compromised_dev"]["access_key_id"] == b2["compromised_dev"]["access_key_id"]


# =============================================================================
# 3. HTTP WIRE PROTOCOL & SERIALIZATION IN LOCAL FLOCI SERVER
# =============================================================================

@audit_test("FLOCI-01: Real HTTP Wire Protocol Parsing & XML Serialization on Port 14566")
def test_floci_wire_protocol():
    # Use ephemeral port 14566 to isolate from any port 4566 contention
    port = 14566
    sm = LocalAWSStateMachine()
    sm.create_user("wire-user")

    server, thread = start_floci_server(host="127.0.0.1", port=port, state_machine=sm)
    try:
        # 1. Health endpoint
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health") as resp:
            data = json.loads(resp.read().decode())
            assert data["status"] == "ok"
            assert data["users_count"] == 1

        # 2. AWS Query Protocol POST CreateAccessKey
        form = urllib.parse.urlencode({"Action": "CreateAccessKey", "UserName": "wire-user"}).encode("utf-8")
        req = urllib.request.Request(f"http://127.0.0.1:{port}/", data=form, method="POST")
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            content = resp.read().decode("utf-8")
            assert f'xmlns="{IAM_NAMESPACE}"' in content
            assert "<CreateAccessKeyResponse" in content
            assert "<UserName>wire-user</UserName>" in content
            assert "<Status>Active</Status>" in content
            assert "<AccessKeyId>AKIA" in content

        # Verify mutation occurred in state machine
        keys = sm.list_access_keys("wire-user")
        assert len(keys["AccessKeyMetadata"]) == 1
        created_key_id = keys["AccessKeyMetadata"][0]["AccessKeyId"]

        # 3. AWS Query Protocol POST UpdateAccessKey
        form_update = urllib.parse.urlencode({
            "Action": "UpdateAccessKey",
            "UserName": "wire-user",
            "AccessKeyId": created_key_id,
            "Status": "Inactive",
        }).encode("utf-8")
        req = urllib.request.Request(f"http://127.0.0.1:{port}/", data=form_update, method="POST")
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            content = resp.read().decode("utf-8")
            assert "<UpdateAccessKeyResponse" in content

        # Verify state machine reflects Inactive
        keys_after = sm.list_access_keys("wire-user")
        assert keys_after["AccessKeyMetadata"][0]["Status"] == "Inactive"

        # 4. AWS Query Protocol POST ListAccessKeys
        form_list = urllib.parse.urlencode({"Action": "ListAccessKeys", "UserName": "wire-user"}).encode("utf-8")
        req = urllib.request.Request(f"http://127.0.0.1:{port}/", data=form_list, method="POST")
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            content = resp.read().decode("utf-8")
            assert "<ListAccessKeysResponse" in content
            assert "<Status>Inactive</Status>" in content
            assert created_key_id in content

        # 5. S3 REST Protocol: PUT Bucket, PUT Object, GET Object
        req = urllib.request.Request(f"http://127.0.0.1:{port}/floci-wire-vault", method="PUT")
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200

        obj_data = b"REAL_HTTP_BODY_PAYLOAD_12345"
        req = urllib.request.Request(f"http://127.0.0.1:{port}/floci-wire-vault/data.bin", data=obj_data, method="PUT")
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            assert "ETag" in resp.headers

        req = urllib.request.Request(f"http://127.0.0.1:{port}/floci-wire-vault/data.bin", method="GET")
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            assert resp.read() == obj_data

        # 6. SQS JSON Protocol
        sqs_body = json.dumps({"Action": "CreateQueue", "QueueName": "floci-wire.fifo"}).encode("utf-8")
        req = urllib.request.Request(f"http://127.0.0.1:{port}/", data=sqs_body, method="POST")
        req.add_header("Content-Type", "application/x-amz-json-1.0")
        req.add_header("X-Amz-Target", "AmazonSQS.CreateQueue")
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert "QueueUrl" in data

    finally:
        stop_floci_server()


# =============================================================================
# 4. ATTACK GENERATOR & AWS CLI DISCOVERY
# =============================================================================

@audit_test("ATTACK-01: AWS CLI Discovery & Telemetry Synthesis")
def test_attack_generator():
    sm = LocalAWSStateMachine()
    sm.create_user("compromised-dev")

    gen = AttackGenerator(state_machine=sm)
    cli_path = gen.find_aws_cli()
    print(f"(CLI path found: {cli_path})", end=" ")

    # Test programmatic attack
    res = gen.run_programmatic_attack("compromised-dev")
    assert res.success is True
    assert res.execution_mode == "programmatic_fallback"
    assert res.access_key_id.startswith("AKIA")
    assert res.status == "Active"

    # Validate CloudTrail schema conformance
    ct = res.cloudtrail_event
    assert ct["eventVersion"] == "1.08"
    assert ct["eventName"] == "CreateAccessKey"
    assert ct["userIdentity"]["userName"] == "compromised-dev"
    assert ct["responseElements"]["accessKey"]["status"] == "Active"

    # Validate GuardDuty ASFF schema conformance
    gd = res.guardduty_finding
    assert gd["SchemaVersion"] == "2018-10-25"
    assert gd["Severity"]["Normalized"] == 70
    assert gd["Severity"]["Label"] == "HIGH"
    assert gd["Resources"][0]["Details"]["AwsIamUser"]["UserName"] == "compromised-dev"


# =============================================================================
# 5. ADVERSARIAL STRESS TESTING
# =============================================================================

@audit_test("ADV-01: Non-Existent Entities & Malformed Parameters")
def test_adversarial_error_handling():
    sm = LocalAWSStateMachine()
    # 1. Update non-existent key
    try:
        sm.update_access_key("any-user", "AKIANOTEXISTING123", "Inactive")
        assert False, "Should raise NoSuchEntity"
    except ClientError as e:
        assert e.response["Error"]["Code"] == "NoSuchEntity"

    # 2. Update with invalid status
    sm.create_user("valid-user")
    k = sm.create_access_key("valid-user")
    kid = k["AccessKey"]["AccessKeyId"]
    try:
        sm.update_access_key("valid-user", kid, "INVALID_STATUS_FOO")
        assert False, "Should raise ValidationError"
    except ClientError as e:
        assert e.response["Error"]["Code"] == "ValidationError"

    # 3. Put object into non-existent bucket
    try:
        sm.put_object("ghost-bucket-xyz", "key.txt", b"data")
        assert False, "Should raise NoSuchBucket"
    except ClientError as e:
        assert e.response["Error"]["Code"] == "NoSuchBucket"


def main():
    print("=" * 70)
    print("  AEGISOS MILICENT 1 FORENSIC INTEGRITY AUDIT SUITE")
    print("=" * 70)

    tests = [
        test_sm_iam_mutation,
        test_sm_s3_storage,
        test_sm_sqs_fifo,
        test_client_error_signatures,
        test_harness_duck_typing,
        test_floci_wire_protocol,
        test_attack_generator,
        test_adversarial_error_handling,
    ]

    all_passed = True
    for t in tests:
        ok = t()
        if not ok:
            all_passed = False

    print("=" * 70)
    if all_passed:
        print(">>> ALL FORENSIC INTEGRITY CHECKS PASSED: VERDICT CLEAN <<<")
    else:
        print(">>> INTEGRITY VIOLATION DETECTED: CHECKS FAILED <<<")
    print("=" * 70)
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
