"""
Empirical Reproduction Script for Milestone 1 Challenger Findings
Executes proof-of-failure demonstrations for:
1. BUG-M1-01 (CRITICAL): Floci wire protocol crashes during baseline provisioning (Missing DescribeSubnets/CreateSubnet/DescribeSecurityGroups/CreateSecurityGroup)
2. BUG-M1-02 (HIGH): Floci wire protocol fails on standard SQS GetQueueUrl operation (Missing GetQueueUrl in SQS JSON & Query protocol)
3. BUG-M1-03 (HIGH): Floci wire protocol fails on IAM DeleteAccessKey operation (Missing DeleteAccessKey in Query protocol)
4. BUG-M1-04 (MEDIUM): SQS FIFO ReceiveMessage restricts batch retrieval to 1 message per group even when MaxNumberOfMessages > 1
5. BUG-M1-05 (LOW): Non-enforcement of AWS IAM 2-key limit per user (divergence from TEST_INFRA.md TC-F03-03)
"""

import os
import sys
import boto3
from botocore.exceptions import ClientError

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from aegis.aws.state_machine import LocalAWSStateMachine
from aegis.aws.harness import AegisAWSHarness
from aegis.aws.local_floci_server import floci_server_scope


def test_reproduce_bug_m1_01():
    print("\n--- [REPRODUCING BUG-M1-01: Baseline Provisioning against Live Floci] ---")
    sm = LocalAWSStateMachine()
    with floci_server_scope(port=4566, state_machine=sm):
        harness = AegisAWSHarness(endpoint_url="http://127.0.0.1:4566", force_mock=False, state_machine=sm)
        assert harness.is_live_floci_available(force_refresh=True) is True
        try:
            harness.provision_baseline()
            print("UNEXPECTED: provision_baseline passed!")
            return False
        except ClientError as e:
            err_code = e.response["Error"]["Code"]
            err_msg = e.response["Error"]["Message"]
            print(f"CONFIRMED BUG-M1-01: ClientError raised: {err_code} - {err_msg}")
            assert err_code == "InvalidAction"
            assert "DescribeSubnets" in err_msg or "CreateSubnet" in err_msg
            return True


def test_reproduce_bug_m1_02():
    print("\n--- [REPRODUCING BUG-M1-02: SQS GetQueueUrl over Floci Wire] ---")
    sm = LocalAWSStateMachine()
    sm.create_queue("test-telemetry.fifo", {"FifoQueue": "true"})
    with floci_server_scope(port=4566, state_machine=sm):
        sqs = boto3.client(
            "sqs",
            endpoint_url="http://127.0.0.1:4566",
            aws_access_key_id="test",
            aws_secret_access_key="test",
            region_name="us-east-1",
        )
        try:
            sqs.get_queue_url(QueueName="test-telemetry.fifo")
            print("UNEXPECTED: get_queue_url passed!")
            return False
        except ClientError as e:
            err_msg = e.response["Error"]["Message"]
            print(f"CONFIRMED BUG-M1-02: ClientError raised: {err_msg}")
            assert "GetQueueUrl" in err_msg
            return True


def test_reproduce_bug_m1_03():
    print("\n--- [REPRODUCING BUG-M1-03: IAM DeleteAccessKey over Floci Wire] ---")
    sm = LocalAWSStateMachine()
    sm.create_user("temp-user")
    k = sm.create_access_key("temp-user")
    kid = k["AccessKey"]["AccessKeyId"]
    with floci_server_scope(port=4566, state_machine=sm):
        iam = boto3.client(
            "iam",
            endpoint_url="http://127.0.0.1:4566",
            aws_access_key_id="test",
            aws_secret_access_key="test",
            region_name="us-east-1",
        )
        try:
            iam.delete_access_key(UserName="temp-user", AccessKeyId=kid)
            print("UNEXPECTED: delete_access_key passed!")
            return False
        except ClientError as e:
            err_msg = e.response["Error"]["Message"]
            print(f"CONFIRMED BUG-M1-03: ClientError raised: {err_msg}")
            assert "DeleteAccessKey" in err_msg
            return True


def test_reproduce_bug_m1_04():
    print("\n--- [REPRODUCING BUG-M1-04: SQS FIFO Batch Receive Restriction] ---")
    sm = LocalAWSStateMachine()
    q = sm.create_queue("batch.fifo", {"FifoQueue": "true"})
    url = q["QueueUrl"]
    # Send 3 messages in same group
    sm.send_message(url, "msg1", MessageGroupId="group1", MessageDeduplicationId="d1")
    sm.send_message(url, "msg2", MessageGroupId="group1", MessageDeduplicationId="d2")
    sm.send_message(url, "msg3", MessageGroupId="group1", MessageDeduplicationId="d3")

    rec = sm.receive_message(url, MaxNumberOfMessages=10)
    delivered = len(rec.get("Messages", []))
    print(f"CONFIRMED BUG-M1-04: Requested MaxNumberOfMessages=10 for 3 available messages; delivered count = {delivered}")
    assert delivered == 1
    return True


def test_reproduce_bug_m1_05():
    print("\n--- [REPRODUCING BUG-M1-05: IAM 2-Key Limit Non-Enforcement] ---")
    sm = LocalAWSStateMachine()
    sm.create_user("unlimited-keys-user")
    for i in range(5):
        sm.create_access_key("unlimited-keys-user")
    listing = sm.list_access_keys("unlimited-keys-user")
    key_count = len(listing["AccessKeyMetadata"])
    print(f"CONFIRMED BUG-M1-05: Created 5 access keys without LimitExceededException (key count = {key_count})")
    assert key_count == 5
    return True


if __name__ == "__main__":
    b1 = test_reproduce_bug_m1_01()
    b2 = test_reproduce_bug_m1_02()
    b3 = test_reproduce_bug_m1_03()
    b4 = test_reproduce_bug_m1_04()
    b5 = test_reproduce_bug_m1_05()
    print("\n=======================================================")
    print(f"ALL 5 EMPIRICAL CHALLENGES CONFIRMED: {all([b1, b2, b3, b4, b5])}")
    print("=======================================================")
