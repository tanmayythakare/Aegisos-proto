"""
Comprehensive verification test for Milestone 1 (M1) components:
- LocalAWSStateMachine
- AegisAWSHarness & LocalAWSClientProxy
- LocalFlociServer
- AttackGenerator
"""

import sys
import os
import time
import json
import urllib.request

# Ensure project root is in path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, project_root)

from aegis.aws.state_machine import LocalAWSStateMachine
from aegis.aws.harness import AegisAWSHarness, LocalAWSClientProxy
from aegis.aws.local_floci_server import (
    start_floci_server,
    stop_floci_server,
    is_floci_server_running,
    floci_server_scope,
)
from aegis.aws.attack_generator import AttackGenerator
from aegis.config import CONFIG


def test_state_machine():
    print("[1/4] Testing LocalAWSStateMachine...")
    sm = LocalAWSStateMachine()

    # IAM: Create, Get, CreateKey, UpdateKey, ListKeys, GetLastUsed, DeleteKey
    u = sm.create_user("compromised-dev")
    assert u["User"]["UserName"] == "compromised-dev"
    assert "AIDA" in u["User"]["UserId"]

    k = sm.create_access_key("compromised-dev", AccessKeyId="AKIAIOSFODNN7EXAMPLE")
    assert k["AccessKey"]["AccessKeyId"] == "AKIAIOSFODNN7EXAMPLE"
    assert k["AccessKey"]["Status"] == "Active"

    keys = sm.list_access_keys("compromised-dev")
    assert len(keys["AccessKeyMetadata"]) == 1
    assert keys["AccessKeyMetadata"][0]["AccessKeyId"] == "AKIAIOSFODNN7EXAMPLE"

    sm.update_access_key("compromised-dev", "AKIAIOSFODNN7EXAMPLE", "Inactive")
    keys2 = sm.list_access_keys("compromised-dev")
    assert keys2["AccessKeyMetadata"][0]["Status"] == "Inactive"

    last_used = sm.get_access_key_last_used("AKIAIOSFODNN7EXAMPLE")
    assert last_used["UserName"] == "compromised-dev"

    # S3: CreateBucket, PutObject, GetObject, ListObjectsV2, HeadBucket, DeleteObject
    sm.create_bucket("aegis-vault")
    sm.put_object("aegis-vault", "docs/secret.txt", b"top-secret-data", ContentType="text/plain")
    obj = sm.get_object("aegis-vault", "docs/secret.txt")
    assert obj["Body"].read() == b"top-secret-data"
    assert obj["ContentLength"] == len(b"top-secret-data")
    assert obj["ContentType"] == "text/plain"

    objs = sm.list_objects_v2("aegis-vault", Prefix="docs/")
    assert len(objs["Contents"]) == 1
    assert objs["Contents"][0]["Key"] == "docs/secret.txt"

    # SQS FIFO: Deduplication & Message Groups
    q = sm.create_queue("events.fifo", {"FifoQueue": "true", "ContentBasedDeduplication": "true"})
    q_url = q["QueueUrl"]

    m1 = sm.send_message(q_url, "audit-event-1", MessageGroupId="group-a")
    m2 = sm.send_message(q_url, "audit-event-1", MessageGroupId="group-a")  # Duplicate within 300s
    assert m1["SequenceNumber"] != m2["SequenceNumber"]

    # Only 1 message should be deliverable
    rec = sm.receive_message(q_url, MaxNumberOfMessages=10)
    messages = rec.get("Messages", [])
    assert len(messages) == 1, f"Expected 1 message due to deduplication, got {len(messages)}"
    assert messages[0]["Body"] == "audit-event-1"

    sm.delete_message(q_url, messages[0]["ReceiptHandle"])
    rec_empty = sm.receive_message(q_url, MaxNumberOfMessages=10)
    assert len(rec_empty.get("Messages", [])) == 0

    # EC2: VPC & Subnet
    vpc = sm.create_vpc("10.0.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": "prod-vpc"}]}])
    assert vpc["Vpc"]["CidrBlock"] == "10.0.0.0/16"
    sub = sm.create_subnet(vpc["Vpc"]["VpcId"], "10.0.1.0/24")
    assert sub["Subnet"]["VpcId"] == vpc["Vpc"]["VpcId"]

    print("  -> LocalAWSStateMachine: ALL CHECKS PASSED")


def test_harness_and_baseline():
    print("[2/4] Testing AegisAWSHarness and Baseline Provisioning...")
    sm = LocalAWSStateMachine()
    harness = AegisAWSHarness(force_mock=True, state_machine=sm)

    # In-process proxy
    iam = harness.get_client("iam")
    assert isinstance(iam, LocalAWSClientProxy)

    # Baseline provisioning
    baseline = harness.provision_baseline()
    assert baseline["vpc"]["name"] == "aegis-prod-vpc"
    assert baseline["s3_vault"]["bucket"] == "aegis-confidential-customer-vault"
    assert baseline["compromised_dev"]["user_name"] == "compromised-dev"
    assert baseline["compromised_dev"]["access_key_id"] == "AKIAIOSFODNN7EXAMPLE"
    assert baseline["isolated_staging_dev"]["user_name"] == "isolated-staging-dev"
    assert baseline["sqs_fifo"]["queue_name"] == "aegis-telemetry-ingest.fifo"

    # Idempotent re-run
    baseline2 = harness.provision_baseline()
    assert baseline2["vpc"]["id"] == baseline["vpc"]["id"]
    assert baseline2["compromised_dev"]["access_key_id"] == baseline["compromised_dev"]["access_key_id"]

    print("  -> AegisAWSHarness & Baseline: ALL CHECKS PASSED")


def test_local_floci_server():
    print("[3/4] Testing LocalFlociServer wire protocol on 127.0.0.1:4566...")
    sm = LocalAWSStateMachine()
    # Pre-seed user
    sm.create_user("compromised-dev")

    with floci_server_scope(host="127.0.0.1", port=4566, state_machine=sm):
        assert is_floci_server_running(host="127.0.0.1", port=4566)

        # 1. Health check
        with urllib.request.urlopen("http://127.0.0.1:4566/health") as resp:
            data = json.loads(resp.read().decode())
            assert data["status"] == "ok"
            assert data["users_count"] >= 1

        # 2. IAM CreateAccessKey via AWS Query protocol
        data = urllib.parse.urlencode({"Action": "CreateAccessKey", "UserName": "compromised-dev"}).encode("utf-8")
        req = urllib.request.Request("http://127.0.0.1:4566/", data=data, method="POST")
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        with urllib.request.urlopen(req) as resp:
            body = resp.read().decode()
            assert "<CreateAccessKeyResponse" in body
            assert "<AccessKeyId>AKIA" in body
            assert "<Status>Active</Status>" in body

        # 3. SQS CreateQueue & SendMessage via JSON protocol
        sqs_data = json.dumps({"Action": "CreateQueue", "QueueName": "floci-test.fifo"}).encode("utf-8")
        req = urllib.request.Request("http://127.0.0.1:4566/", data=sqs_data, method="POST")
        req.add_header("Content-Type", "application/x-amz-json-1.0")
        req.add_header("X-Amz-Target", "AmazonSQS.CreateQueue")
        with urllib.request.urlopen(req) as resp:
            q_res = json.loads(resp.read().decode())
            assert "QueueUrl" in q_res
            q_url = q_res["QueueUrl"]

        # 4. S3 REST-XML PUT bucket and object
        req = urllib.request.Request("http://127.0.0.1:4566/floci-vault", method="PUT")
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200

        req = urllib.request.Request("http://127.0.0.1:4566/floci-vault/test.txt", data=b"sample-data", method="PUT")
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            assert "ETag" in resp.headers

        req = urllib.request.Request("http://127.0.0.1:4566/floci-vault/test.txt", method="GET")
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            assert resp.read() == b"sample-data"

    assert not is_floci_server_running(host="127.0.0.1", port=4566)
    print("  -> LocalFlociServer: ALL CHECKS PASSED")


def test_attack_generator():
    print("[4/4] Testing AttackGenerator (CLI and programmatic fallback)...")
    sm = LocalAWSStateMachine()
    sm.create_user("compromised-dev")

    # 1. Programmatic attack
    gen_prog = AttackGenerator(state_machine=sm)
    res_prog = gen_prog.inject_attack("compromised-dev", prefer_cli=False)
    assert res_prog.success is True
    assert res_prog.execution_mode == "programmatic_fallback"
    assert res_prog.access_key_id.startswith("AKIA")
    assert res_prog.cloudtrail_event["eventName"] == "CreateAccessKey"
    assert res_prog.guardduty_finding["Severity"]["Normalized"] == 70

    # 2. CLI attack with live Floci server
    with floci_server_scope(host="127.0.0.1", port=4566, state_machine=sm):
        gen_cli = AttackGenerator(endpoint_url="http://localhost:4566", state_machine=sm)
        cli_bin = gen_cli.find_aws_cli()
        print(f"  AWS CLI binary found: {cli_bin}")
        res_cli = gen_cli.inject_attack("compromised-dev", prefer_cli=True)
        assert res_cli.success is True
        print(f"  Attack injection mode: {res_cli.execution_mode}")
        assert res_cli.access_key_id.startswith("AKIA")
        assert res_cli.cloudtrail_event["userIdentity"]["userName"] == "compromised-dev"
        assert res_cli.guardduty_finding["Resources"][0]["Details"]["AwsIamUser"]["UserName"] == "compromised-dev"

    print("  -> AttackGenerator: ALL CHECKS PASSED")


if __name__ == "__main__":
    test_state_machine()
    test_harness_and_baseline()
    test_local_floci_server()
    test_attack_generator()
    print("\n=======================================================")
    print(">>> ALL MILESTONE 1 VERIFICATION TESTS PASSED SUCCESSFULLY! <<<")
    print("=======================================================")
