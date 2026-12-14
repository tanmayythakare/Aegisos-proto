"""
Adversarial Empirical Challenge Suite: Milestone 1 Iteration 2
Authored by: challenger_m1_iter2_1

Empirically challenges:
1. BUG-M1-01: Baseline Provisioning over HTTP wire against LocalFlociServer on port 4566.
2. BUG-M1-02: SQS GetQueueUrl across both JSON (AWS JSON 1.0) and Query XML protocols.
3. BUG-M1-03: IAM DeleteAccessKey across Query XML protocol and Boto3 wire calls.
4. BUG-M1-04: SQS FIFO multi-message intra-batch retrieval for shared MessageGroupId.
5. BUG-M1-05: IAM key lifecycle, status transitions, and deletion verification.
6. Server Fault Tolerance: Malformed JSON, invalid Content-Length, and out-of-range harness ports.
"""

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
import pytest
import boto3
from botocore.exceptions import ClientError

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from aegis.aws.state_machine import LocalAWSStateMachine
from aegis.aws.harness import AegisAWSHarness, LocalAWSClientProxy
from aegis.aws.local_floci_server import floci_server_scope, is_floci_server_running


class TestChallengerMilestone1Iteration2:
    """Rigorous empirical validation of the M1 Gate 1 remediations."""

    def test_challenge_m1_01_live_baseline_provisioning_and_idempotency(self):
        """BUG-M1-01: Live baseline provisioning against port 4566 using genuine Boto3 clients."""
        sm = LocalAWSStateMachine()
        with floci_server_scope(port=4566, state_machine=sm):
            harness = AegisAWSHarness(endpoint_url="http://127.0.0.1:4566", force_mock=False, state_machine=sm)
            assert harness.is_live_floci_available(force_refresh=True) is True

            # Assert clients are genuine Boto3 BaseClient instances
            ec2 = harness.get_client("ec2")
            s3 = harness.get_client("s3")
            iam = harness.get_client("iam")
            sqs = harness.get_client("sqs")

            for client, name in [(ec2, "EC2"), (s3, "S3"), (iam, "IAM"), (sqs, "SQS")]:
                assert not isinstance(client, LocalAWSClientProxy), f"Expected real Boto3 {name} client"

            # Execute live baseline provisioning
            b1 = harness.provision_baseline()
            assert b1["vpc"]["name"] == "aegis-prod-vpc"
            assert b1["subnet"]["cidr"] == "10.0.1.0/24"
            assert b1["security_group"]["name"] == "aegis-prod-sg"
            assert b1["s3_vault"]["bucket"] == "aegis-confidential-customer-vault"
            assert b1["compromised_dev"]["user_name"] == "compromised-dev"
            assert b1["compromised_dev"]["access_key_id"] == "AKIAIOSFODNN7EXAMPLE"
            assert b1["isolated_staging_dev"]["user_name"] == "isolated-staging-dev"
            assert b1["isolated_staging_dev"]["access_key_id"] == "AKIAI44QH8DHBEXAMPLE"
            assert b1["sqs_fifo"]["queue_name"] == "aegis-telemetry-ingest.fifo"

            # Verify idempotency by running provision_baseline a second time over wire
            b2 = harness.provision_baseline()
            assert b1["vpc"]["id"] == b2["vpc"]["id"]
            assert b1["subnet"]["id"] == b2["subnet"]["id"]
            assert b1["security_group"]["id"] == b2["security_group"]["id"]
            assert b1["compromised_dev"]["access_key_id"] == b2["compromised_dev"]["access_key_id"]

            # Independent wire verification of EC2 tags
            vpcs = ec2.describe_vpcs(VpcIds=[b1["vpc"]["id"]])
            assert len(vpcs["Vpcs"]) == 1
            vpc_tags = {t["Key"]: t["Value"] for t in vpcs["Vpcs"][0].get("Tags", [])}
            assert vpc_tags.get("Name") == "aegis-prod-vpc"

            subnets = ec2.describe_subnets(SubnetIds=[b1["subnet"]["id"]])
            assert len(subnets["Subnets"]) == 1
            subnet_tags = {t["Key"]: t["Value"] for t in subnets["Subnets"][0].get("Tags", [])}
            assert subnet_tags.get("Name") == "aegis-prod-subnet-private"

            sgs = ec2.describe_security_groups(GroupIds=[b1["security_group"]["id"]])
            assert len(sgs["SecurityGroups"]) == 1
            assert sgs["SecurityGroups"][0]["GroupName"] == "aegis-prod-sg"

    def test_challenge_m1_02_sqs_get_queue_url_dual_protocol(self):
        """BUG-M1-02: GetQueueUrl across both JSON and Query XML protocols."""
        sm = LocalAWSStateMachine()
        sm.create_queue("challenge-events.fifo", {"FifoQueue": "true"})

        with floci_server_scope(port=4566, state_machine=sm):
            # 1. AWS JSON 1.0 protocol
            json_body = json.dumps({"QueueName": "challenge-events.fifo"}).encode("utf-8")
            json_req = urllib.request.Request(
                "http://127.0.0.1:4566/",
                data=json_body,
                method="POST",
                headers={
                    "Content-Type": "application/x-amz-json-1.0",
                    "X-Amz-Target": "AmazonSQS.GetQueueUrl",
                },
            )
            with urllib.request.urlopen(json_req) as resp:
                assert resp.status == 200
                data = json.loads(resp.read().decode())
                assert "QueueUrl" in data
                assert "challenge-events.fifo" in data["QueueUrl"]

            # 2. AWS Query XML protocol
            form_body = urllib.parse.urlencode({
                "Action": "GetQueueUrl",
                "QueueName": "challenge-events.fifo",
            }).encode("utf-8")
            query_req = urllib.request.Request(
                "http://127.0.0.1:4566/",
                data=form_body,
                method="POST",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            with urllib.request.urlopen(query_req) as resp:
                assert resp.status == 200
                xml_text = resp.read().decode()
                assert "<GetQueueUrlResponse" in xml_text
                assert "<QueueUrl>" in xml_text
                assert "challenge-events.fifo" in xml_text

            # 3. Standard Boto3 SQS client
            sqs_client = boto3.client(
                "sqs",
                endpoint_url="http://127.0.0.1:4566",
                aws_access_key_id="test",
                aws_secret_access_key="test",
                region_name="us-east-1",
            )
            res = sqs_client.get_queue_url(QueueName="challenge-events.fifo")
            assert "challenge-events.fifo" in res["QueueUrl"]

            # 4. Negative test: non-existent queue raises 400 QueueDoesNotExist
            with pytest.raises(ClientError) as exc_info:
                sqs_client.get_queue_url(QueueName="ghost-queue.fifo")
            assert exc_info.value.response["Error"]["Code"] == "QueueDoesNotExist"

    def test_challenge_m1_03_iam_delete_access_key_wire_protocol(self):
        """BUG-M1-03: DeleteAccessKey across Query XML protocol and Boto3 wire calls."""
        sm = LocalAWSStateMachine()
        sm.create_user("challenge-user")
        key_res = sm.create_access_key("challenge-user")
        key_id = key_res["AccessKey"]["AccessKeyId"]

        with floci_server_scope(port=4566, state_machine=sm):
            iam = boto3.client(
                "iam",
                endpoint_url="http://127.0.0.1:4566",
                aws_access_key_id="test",
                aws_secret_access_key="test",
                region_name="us-east-1",
            )

            # 1. Verify key is present
            listing = iam.list_access_keys(UserName="challenge-user")
            assert any(k["AccessKeyId"] == key_id for k in listing["AccessKeyMetadata"])

            # 2. Delete access key over wire
            del_res = iam.delete_access_key(UserName="challenge-user", AccessKeyId=key_id)
            assert del_res["ResponseMetadata"]["HTTPStatusCode"] == 200

            # 3. Verify key is removed
            listing_post = iam.list_access_keys(UserName="challenge-user")
            assert not any(k["AccessKeyId"] == key_id for k in listing_post["AccessKeyMetadata"])

            # 4. Deleting non-existent key returns 404 NoSuchEntity
            with pytest.raises(ClientError) as exc_info:
                iam.delete_access_key(UserName="challenge-user", AccessKeyId=key_id)
            assert exc_info.value.response["Error"]["Code"] == "NoSuchEntity"

    def test_challenge_m1_04_sqs_fifo_multi_message_intra_batch_retrieval(self):
        """BUG-M1-04: SQS FIFO multi-message intra-batch retrieval for shared MessageGroupId."""
        sm = LocalAWSStateMachine()
        q = sm.create_queue("intra-batch.fifo", {"FifoQueue": "true"})
        queue_url = q["QueueUrl"]

        # Enqueue 5 messages belonging to the SAME MessageGroupId
        for i in range(1, 6):
            sm.send_message(
                queue_url,
                f"payload-{i}",
                MessageGroupId="unified-telemetry-group",
                MessageDeduplicationId=f"dedup-msg-{i}",
            )

        # Retrieve with MaxNumberOfMessages=5: ALL 5 must be delivered in single call!
        rec = sm.receive_message(queue_url, MaxNumberOfMessages=5, VisibilityTimeout=10)
        delivered = rec.get("Messages", [])
        assert len(delivered) == 5, f"Expected 5 messages in intra-batch delivery, got {len(delivered)}"
        delivered_bodies = [m["Body"] for m in delivered]
        assert delivered_bodies == ["payload-1", "payload-2", "payload-3", "payload-4", "payload-5"]

        # In-flight group locking: while those 5 are in flight, next receive MUST return 0 messages
        rec2 = sm.receive_message(queue_url, MaxNumberOfMessages=5)
        assert len(rec2.get("Messages", [])) == 0, "Expected group to remain locked while messages are in-flight"

        # Delete all 5 messages
        for m in delivered:
            sm.delete_message(queue_url, m["ReceiptHandle"])

        # Enqueue 2 new messages in the same group and verify delivery succeeds now that previous batch is deleted
        sm.send_message(queue_url, "payload-6", MessageGroupId="unified-telemetry-group", MessageDeduplicationId="dedup-msg-6")
        sm.send_message(queue_url, "payload-7", MessageGroupId="unified-telemetry-group", MessageDeduplicationId="dedup-msg-7")

        rec3 = sm.receive_message(queue_url, MaxNumberOfMessages=5)
        assert len(rec3.get("Messages", [])) == 2
        assert [m["Body"] for m in rec3["Messages"]] == ["payload-6", "payload-7"]

    def test_challenge_m1_05_iam_key_lifecycle_and_transition(self):
        """BUG-M1-05: IAM key creation, active/inactive state mutation, and verified transition."""
        sm = LocalAWSStateMachine()
        sm.create_user("operator-dev")
        k = sm.create_access_key("operator-dev")
        kid = k["AccessKey"]["AccessKeyId"]
        assert k["AccessKey"]["Status"] == "Active"

        # Mutate to Inactive
        sm.update_access_key("operator-dev", kid, "Inactive")
        keys = sm.list_access_keys("operator-dev")["AccessKeyMetadata"]
        assert keys[0]["Status"] == "Inactive"

        # Mutate back to Active
        sm.update_access_key("operator-dev", kid, "Active")
        keys = sm.list_access_keys("operator-dev")["AccessKeyMetadata"]
        assert keys[0]["Status"] == "Active"

        # Delete key
        sm.delete_access_key("operator-dev", kid)
        keys_final = sm.list_access_keys("operator-dev")["AccessKeyMetadata"]
        assert len(keys_final) == 0

    def test_challenge_server_fault_tolerance_and_crash_boundaries(self):
        """Stress testing server boundaries: malformed JSON, invalid Content-Length, out-of-range port."""
        sm = LocalAWSStateMachine()
        with floci_server_scope(port=4566, state_machine=sm):
            # 1. Malformed JSON returns 400 SerializationException without server crash
            req_bad_json = urllib.request.Request(
                "http://127.0.0.1:4566/",
                data=b"{this is not valid json; broken}",
                method="POST",
                headers={
                    "Content-Type": "application/x-amz-json-1.0",
                    "X-Amz-Target": "AmazonSQS.SendMessage",
                },
            )
            with pytest.raises(urllib.error.HTTPError) as exc_json:
                urllib.request.urlopen(req_bad_json)
            assert exc_json.value.code == 400
            err_data = json.loads(exc_json.value.read().decode())
            assert err_data.get("__type") == "SerializationException"

            # 2. Non-numeric Content-Length returns 400 InvalidParameterValue
            req_bad_cl = urllib.request.Request(
                "http://127.0.0.1:4566/",
                data=b"Action=DescribeVpcs",
                method="POST",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Content-Length": "not-a-number",
                },
            )
            with pytest.raises(urllib.error.HTTPError) as exc_cl:
                urllib.request.urlopen(req_bad_cl)
            assert exc_cl.value.code == 400
            assert "InvalidParameterValue" in exc_cl.value.read().decode()

            # 3. Negative Content-Length returns 400 InvalidParameterValue
            req_neg_cl = urllib.request.Request(
                "http://127.0.0.1:4566/",
                data=b"Action=DescribeVpcs",
                method="POST",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Content-Length": "-50",
                },
            )
            with pytest.raises(urllib.error.HTTPError) as exc_neg:
                urllib.request.urlopen(req_neg_cl)
            assert exc_neg.value.code == 400

            # 4. Out-of-range port in harness safely returns False and engages mock proxy
            harness_bad_port = AegisAWSHarness(endpoint_url="http://localhost:999999", force_mock=False)
            assert harness_bad_port.is_live_floci_available() is False
            client = harness_bad_port.get_client("iam")
            assert isinstance(client, LocalAWSClientProxy)
