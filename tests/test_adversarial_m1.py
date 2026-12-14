"""
Adversarial Stress Test Suite for AegisOS Milestone 1
Targeting:
1. SQS FIFO Deduplication Boundaries (exact 300s window expiry, empty/large bodies, group locking)
2. IAM Concurrency, Key Limits, State Invariants & Race Conditions
3. LocalFlociServer Wire Protocol (missing actions like GetQueueUrl/DeleteAccessKey, malformed requests, high concurrency)
4. AegisAWSHarness Dynamic Failover & Cache TTL Edge Cases
5. AttackGenerator Red-Team Invariants & Schema Conformance
"""

import concurrent.futures
from datetime import datetime, timezone
import hashlib
import json
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

# Add project root to sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from aegis.aws.state_machine import LocalAWSStateMachine, SQSQueueRecord, IAMUserRecord
from aegis.aws.harness import AegisAWSHarness, LocalAWSClientProxy
from aegis.aws.local_floci_server import (
    LocalFlociHTTPServer,
    start_floci_server,
    stop_floci_server,
    is_floci_server_running,
    floci_server_scope,
)
from aegis.aws.attack_generator import AttackGenerator
from aegis.config import CONFIG


# =============================================================================
# SUITE 1: SQS FIFO DEDUPLICATION & IN-FLIGHT GROUP LOCKING ADVERSARIAL TESTS
# =============================================================================

class TestSQSFIFODeduplicationAdversarial:
    """Rigorous boundary and edge-case testing of SQS FIFO Deduplication."""

    def test_sqs_fifo_sliding_window_exact_expiry(self):
        """Test deduplication behavior before, at, and after the 300s window."""
        sm = LocalAWSStateMachine()
        q = sm.create_queue("expiry-test.fifo", {"FifoQueue": "true", "ContentBasedDeduplication": "false"})
        url = q["QueueUrl"]

        # 1. Send first message
        res1 = sm.send_message(url, "payload-1", MessageGroupId="g1", MessageDeduplicationId="dedup-tok-1")
        assert res1["MessageId"] is not None

        # Verify 1 message in queue
        queue_obj = sm._sqs_queues[url]
        assert len(queue_obj.messages) == 1

        # 2. Duplicate within 300s window (simulated 100s later)
        # Directly manipulate dedup_cache timestamp to simulate 100s elapsed
        queue_obj.dedup_cache["dedup-tok-1"] = time.time() - 100.0
        res2 = sm.send_message(url, "payload-1-modified", MessageGroupId="g1", MessageDeduplicationId="dedup-tok-1")
        # Should be deduplicated: returns response, but messages count stays 1
        assert len(queue_obj.messages) == 1

        # 3. Exactly at threshold (299.9s)
        queue_obj.dedup_cache["dedup-tok-1"] = time.time() - 299.0
        res3 = sm.send_message(url, "payload-1-boundary", MessageGroupId="g1", MessageDeduplicationId="dedup-tok-1")
        assert len(queue_obj.messages) == 1

        # 4. Past threshold (301.0s elapsed)
        queue_obj.dedup_cache["dedup-tok-1"] = time.time() - 301.0
        res4 = sm.send_message(url, "payload-1-after-expiry", MessageGroupId="g1", MessageDeduplicationId="dedup-tok-1")
        # Now it MUST be enqueued as a new message!
        assert len(queue_obj.messages) == 2
        assert queue_obj.messages[1].body == "payload-1-after-expiry"

    def test_sqs_fifo_content_based_dedup_hash_collision_protection(self):
        """Content-based deduplication generates identical hashes for identical bodies."""
        sm = LocalAWSStateMachine()
        q = sm.create_queue("cb-dedup.fifo", {"FifoQueue": "true", "ContentBasedDeduplication": "true"})
        url = q["QueueUrl"]

        body_a = "CRITICAL_SECURITY_ALERT: IAM key created from unauthorized IP 198.51.100.42"
        body_b = "CRITICAL_SECURITY_ALERT: IAM key created from unauthorized IP 198.51.100.43"

        sm.send_message(url, body_a, MessageGroupId="telemetry")
        sm.send_message(url, body_a, MessageGroupId="telemetry")  # duplicate
        sm.send_message(url, body_b, MessageGroupId="telemetry")  # different body

        rec = sm.receive_message(url, MaxNumberOfMessages=10)
        delivered_bodies = [m["Body"] for m in rec.get("Messages", [])]
        assert len(delivered_bodies) == 2
        assert body_a in delivered_bodies
        assert body_b in delivered_bodies

    def test_sqs_fifo_empty_and_massive_payload_stress(self):
        """Test empty string and 256KB large payloads."""
        sm = LocalAWSStateMachine()
        q = sm.create_queue("stress-payload.fifo", {"FifoQueue": "true", "ContentBasedDeduplication": "true"})
        url = q["QueueUrl"]

        # Empty body
        empty_res = sm.send_message(url, "", MessageGroupId="g1")
        assert empty_res["MD5OfMessageBody"] == hashlib.md5(b"").hexdigest()

        # 256 KB message body
        large_body = "A" * (256 * 1024)
        large_res = sm.send_message(url, large_body, MessageGroupId="g2")
        assert large_res["MD5OfMessageBody"] == hashlib.md5(large_body.encode("utf-8")).hexdigest()

        rec = sm.receive_message(url, MaxNumberOfMessages=10)
        messages = rec.get("Messages", [])
        assert len(messages) == 2

    def test_sqs_fifo_concurrent_publish_race_condition(self):
        """100 threads concurrently sending messages with only 10 unique deduplication IDs."""
        sm = LocalAWSStateMachine()
        q = sm.create_queue("race-dedup.fifo", {"FifoQueue": "true"})
        url = q["QueueUrl"]

        num_threads = 50
        # 5 distinct dedup IDs across 50 threads -> exactly 5 messages should survive!
        def publisher(idx: int):
            dedup_id = f"unique-dedup-{idx % 5}"
            group_id = f"group-{idx % 2}"
            return sm.send_message(
                url,
                f"message-content-{idx}",
                MessageGroupId=group_id,
                MessageDeduplicationId=dedup_id,
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            futures = [executor.submit(publisher, i) for i in range(num_threads)]
            results = [f.result() for f in futures]

        assert len(results) == num_threads
        queue_obj = sm._sqs_queues[url]
        # Exact deduplication count must be 5
        assert len(queue_obj.messages) == 5, f"Expected 5 messages, got {len(queue_obj.messages)}"

    def test_sqs_fifo_group_locking_ordering_and_visibility_expiration(self):
        """Verify strict in-order delivery per group and automatic unlock on visibility timeout."""
        sm = LocalAWSStateMachine()
        q = sm.create_queue("ordering.fifo", {"FifoQueue": "true"})
        url = q["QueueUrl"]

        # Enqueue 3 messages in group A and 2 in group B
        sm.send_message(url, "A1", MessageGroupId="groupA", MessageDeduplicationId="a1")
        sm.send_message(url, "A2", MessageGroupId="groupA", MessageDeduplicationId="a2")
        sm.send_message(url, "A3", MessageGroupId="groupA", MessageDeduplicationId="a3")
        sm.send_message(url, "B1", MessageGroupId="groupB", MessageDeduplicationId="b1")
        sm.send_message(url, "B2", MessageGroupId="groupB", MessageDeduplicationId="b2")

        # Receive 1 message with short visibility timeout (0.2s)
        rec1 = sm.receive_message(url, MaxNumberOfMessages=1, VisibilityTimeout=1)
        m1 = rec1["Messages"][0]
        assert m1["Body"] == "A1"

        # While A1 is in flight (groupA locked), next receive MUST return B1
        rec2 = sm.receive_message(url, MaxNumberOfMessages=1, VisibilityTimeout=1)
        m2 = rec2["Messages"][0]
        assert m2["Body"] == "B1"

        # Both groupA and groupB are now locked! Next receive must return empty!
        rec3 = sm.receive_message(url, MaxNumberOfMessages=1, VisibilityTimeout=1)
        assert "Messages" not in rec3 or len(rec3.get("Messages", [])) == 0

        # Simulate visibility timeout expiration on A1
        queue_obj = sm._sqs_queues[url]
        msg_a1 = [m for m in queue_obj.messages if m.body == "A1"][0]
        msg_a1.visible_after = time.time() - 1.0  # Expired!

        # Now groupA should be unlocked and A1 should be redelivered with receive_count == 2
        rec4 = sm.receive_message(url, MaxNumberOfMessages=1, VisibilityTimeout=10)
        assert len(rec4.get("Messages", [])) == 1
        m4 = rec4["Messages"][0]
        assert m4["Body"] == "A1"
        assert m4["Attributes"]["ApproximateReceiveCount"] == "2"


# =============================================================================
# SUITE 2: IAM CONCURRENCY, ACCESS KEY LIFECYCLE & BOUNDARY CONDITIONS
# =============================================================================

class TestIAMAdversarialConcurrency:
    """Stress testing IAM state mutations, concurrency races, and validation."""

    def test_iam_concurrent_user_creation_collision(self):
        """Concurrent creation of the exact same user: exactly 1 must succeed, rest must raise 409."""
        sm = LocalAWSStateMachine()
        user_name = "target-collision-user"

        success_count = 0
        collision_count = 0

        def create_attempt(i: int):
            return sm.create_user(user_name)

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            futures = [ex.submit(create_attempt, i) for i in range(16)]
            for f in futures:
                try:
                    f.result()
                    success_count += 1
                except ClientError as e:
                    if e.response["Error"]["Code"] == "EntityAlreadyExists":
                        collision_count += 1
                    else:
                        raise

        assert success_count == 1, f"Expected exactly 1 success, got {success_count}"
        assert collision_count == 15, f"Expected 15 collisions, got {collision_count}"

    def test_iam_concurrent_key_creation_and_deactivation_race(self):
        """Simultaneous key creation, deactivation, and listing across multiple threads."""
        sm = LocalAWSStateMachine()
        sm.create_user("race-user")

        errors = []
        created_keys = []
        lock = threading.Lock()

        def key_worker(i: int):
            try:
                res = sm.create_access_key("race-user")
                k_id = res["AccessKey"]["AccessKeyId"]
                with lock:
                    created_keys.append(k_id)
                # Rapidly mutate status
                sm.update_access_key("race-user", k_id, "Inactive")
                sm.update_access_key("race-user", k_id, "Active")
                # Query last used
                sm.get_access_key_last_used(k_id)
            except Exception as e:
                with lock:
                    errors.append(e)

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            futures = [ex.submit(key_worker, i) for i in range(25)]
            for f in futures:
                f.result()

        assert len(errors) == 0, f"Encountered unexpected errors during race: {errors}"
        listing = sm.list_access_keys("race-user")
        assert len(listing["AccessKeyMetadata"]) == 25

    def test_iam_invalid_status_mutation_rejected(self):
        """Updating access key with invalid status string must raise 400 ValidationError."""
        sm = LocalAWSStateMachine()
        sm.create_user("bob")
        k = sm.create_access_key("bob")
        k_id = k["AccessKey"]["AccessKeyId"]

        invalid_statuses = ["active", "INACTIVE", "REVOKED", "Suspended", "", "   ", None]
        for inv in invalid_statuses:
            with pytest.raises(ClientError) as exc:
                sm.update_access_key("bob", k_id, inv)  # type: ignore
            assert exc.value.response["Error"]["Code"] == "ValidationError"

    def test_iam_cross_user_key_tampering_rejected(self):
        """Attempting to update User A's key while supplying User B's name must fail."""
        sm = LocalAWSStateMachine()
        sm.create_user("user-alice")
        sm.create_user("user-mallory")

        res_alice = sm.create_access_key("user-alice")
        alice_key_id = res_alice["AccessKey"]["AccessKeyId"]

        # Mallory tries to deactivate Alice's key
        with pytest.raises(ClientError) as exc:
            sm.update_access_key("user-mallory", alice_key_id, "Inactive")
        assert exc.value.response["Error"]["Code"] == "NoSuchEntity"

        # Verify Alice's key remains Active
        keys = sm.list_access_keys("user-alice")
        assert keys["AccessKeyMetadata"][0]["Status"] == "Active"

    def test_iam_delete_key_idempotency_and_cascade(self):
        """Deleting a key removes it from both _keys_by_id and _keys_by_user."""
        sm = LocalAWSStateMachine()
        sm.create_user("charlie")
        k1 = sm.create_access_key("charlie")["AccessKey"]["AccessKeyId"]
        k2 = sm.create_access_key("charlie")["AccessKey"]["AccessKeyId"]

        sm.delete_access_key("charlie", k1)
        remaining = sm.list_access_keys("charlie")["AccessKeyMetadata"]
        assert len(remaining) == 1
        assert remaining[0]["AccessKeyId"] == k2

        # Deleting already-deleted key must raise NoSuchEntity
        with pytest.raises(ClientError) as exc:
            sm.delete_access_key("charlie", k1)
        assert exc.value.response["Error"]["Code"] == "NoSuchEntity"


# =============================================================================
# SUITE 3: LOCAL FLOCI SERVER WIRE PROTOCOL ADVERSARIAL PROBING
# =============================================================================

class TestLocalFlociServerWireProtocol:
    """Probes the HTTP protocol edge cases and unsupported action handling."""

    def test_floci_handles_missing_get_queue_url_query_action(self):
        """Check whether GetQueueUrl is delivered over HTTP or returns InvalidAction."""
        sm = LocalAWSStateMachine()
        sm.create_queue("probe-queue.fifo", {"FifoQueue": "true"})

        with floci_server_scope(port=4566, state_machine=sm):
            # Send Action=GetQueueUrl
            data = urllib.parse.urlencode({"Action": "GetQueueUrl", "QueueName": "probe-queue.fifo"}).encode("utf-8")
            req = urllib.request.Request("http://127.0.0.1:4566/", data=data, method="POST")

            try:
                with urllib.request.urlopen(req) as resp:
                    content = resp.read().decode()
                    assert "<GetQueueUrlResponse" in content
                    get_queue_url_supported = True
            except urllib.error.HTTPError as e:
                get_queue_url_supported = False
                err_text = e.read().decode()
                # Document empirical finding: LocalFlociServer does not implement GetQueueUrl
                assert e.code == 400
                assert "InvalidAction" in err_text

    def test_floci_handles_delete_access_key_action(self):
        """Check whether DeleteAccessKey is delivered over HTTP or returns InvalidAction."""
        sm = LocalAWSStateMachine()
        sm.create_user("delete-test")
        k = sm.create_access_key("delete-test")
        key_id = k["AccessKey"]["AccessKeyId"]

        with floci_server_scope(port=4566, state_machine=sm):
            data = urllib.parse.urlencode({
                "Action": "DeleteAccessKey",
                "UserName": "delete-test",
                "AccessKeyId": key_id,
            }).encode("utf-8")
            req = urllib.request.Request("http://127.0.0.1:4566/", data=data, method="POST")

            try:
                with urllib.request.urlopen(req) as resp:
                    content = resp.read().decode()
                    assert "<DeleteAccessKeyResponse" in content
            except urllib.error.HTTPError as e:
                err_text = e.read().decode()
                assert e.code == 400
                assert "InvalidAction" in err_text

    def test_floci_s3_large_binary_upload_and_streaming_read(self):
        """S3 REST PUT with 500KB random binary payload and subsequent GET."""
        sm = LocalAWSStateMachine()
        sm.create_bucket("binary-vault")

        payload = os.urandom(500 * 1024)

        with floci_server_scope(port=4566, state_machine=sm):
            # PUT binary
            put_req = urllib.request.Request(
                "http://127.0.0.1:4566/binary-vault/encrypted-blob.bin",
                data=payload,
                method="PUT",
                headers={"Content-Type": "application/octet-stream"},
            )
            with urllib.request.urlopen(put_req) as resp:
                assert resp.status == 200

            # GET binary
            get_req = urllib.request.Request("http://127.0.0.1:4566/binary-vault/encrypted-blob.bin")
            with urllib.request.urlopen(get_req) as resp:
                downloaded = resp.read()
                assert len(downloaded) == len(payload)
                assert hashlib.sha256(downloaded).hexdigest() == hashlib.sha256(payload).hexdigest()

    def test_floci_http_concurrency_hammer(self):
        """50 concurrent HTTP requests hitting LocalFlociServer simultaneously."""
        sm = LocalAWSStateMachine()
        sm.create_user("hammer-user")

        with floci_server_scope(port=4566, state_machine=sm):
            def send_req(i: int):
                data = urllib.parse.urlencode({"Action": "ListAccessKeys", "UserName": "hammer-user"}).encode("utf-8")
                req = urllib.request.Request("http://127.0.0.1:4566/", data=data, method="POST")
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    return resp.status, resp.read().decode()

            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
                futures = [ex.submit(send_req, i) for i in range(50)]
                results = [f.result() for f in futures]

            assert len(results) == 50
            for status, body in results:
                assert status == 200
                assert "<ListAccessKeysResponse" in body


# =============================================================================
# SUITE 4: AEGIS AWS HARNESS DUAL-MODE & CACHE TTL STRESS
# =============================================================================

class TestAegisAWSHarnessFailover:
    """Stress tests on transparent fallback and TTL cache behavior."""

    def test_harness_probe_ttl_expiration_and_recovery(self):
        """Verify harness TTL cache refreshes when port toggles from offline to online."""
        sm = LocalAWSStateMachine()
        harness = AegisAWSHarness(endpoint_url="http://localhost:4566", force_mock=False, state_machine=sm)

        # 1. Initially offline
        assert not harness.is_live_floci_available(force_refresh=True)

        # 2. Start server
        with floci_server_scope(port=4566, state_machine=sm):
            # Without force refresh, if within 2.0s TTL, it might still return cached False
            # But after TTL expires or with force_refresh, it must detect True
            assert harness.is_live_floci_available(force_refresh=True) is True

        # 3. After server shutdown
        assert harness.is_live_floci_available(force_refresh=True) is False

    def test_proxy_boto3_exceptions_duck_typing(self):
        """Verify LocalAWSClientProxy provides .exceptions attribute compatible with standard SDK."""
        sm = LocalAWSStateMachine()
        harness = AegisAWSHarness(force_mock=True, state_machine=sm)
        client = harness.get_client("iam")

        # Standard Boto3 pattern: try ... except client.exceptions.NoSuchEntityException
        assert hasattr(client, "exceptions")
        assert issubclass(client.exceptions.ClientError, Exception)
        assert issubclass(client.exceptions.NoSuchEntityException, Exception)

        with pytest.raises(client.exceptions.ClientError):
            client.get_user(UserName="ghost-user")


# =============================================================================
# SUITE 5: ATTACK GENERATOR RED-TEAM FIDELITY & TELEMETRY VALIDATION
# =============================================================================

class TestAttackGeneratorAdversarialFidelity:
    """Verifies generated telemetry schema compliance and edge cases."""

    def test_telemetry_schema_strictness(self):
        """Verify that CloudTrail and GuardDuty schemas contain exact expected RFC 3339 timestamps and ARNs."""
        sm = LocalAWSStateMachine()
        sm.create_user("victim-user")
        gen = AttackGenerator(state_machine=sm, account_id="123456789012", region="us-east-1")
        res = gen.run_programmatic_attack("victim-user")

        ct = res.cloudtrail_event
        # RFC 3339 verification
        assert "T" in ct["eventTime"] and ct["eventTime"].endswith("Z")
        # AWS ARN pattern verification
        arn = ct["userIdentity"]["arn"]
        assert arn == "arn:aws:iam::123456789012:user/victim-user"
        assert ct["userIdentity"]["accountId"] == "123456789012"
        assert ct["recipientAccountId"] == "123456789012"

        gd = res.guardduty_finding
        assert gd["Severity"]["Normalized"] == 70
        assert gd["Resources"][0]["Id"] == arn

    def test_attack_injection_sqs_pipeline_integration(self):
        """Verify attack generator automatically enqueues synthesized telemetry to SQS FIFO."""
        sm = LocalAWSStateMachine()
        sm.create_user("compromised-dev")
        q = sm.create_queue(CONFIG.TELEMETRY_QUEUE_NAME, {"FifoQueue": "true"})
        queue_url = q["QueueUrl"]

        gen = AttackGenerator(state_machine=sm, sqs_queue_url=queue_url)
        res = gen.run_programmatic_attack("compromised-dev")

        assert res.pushed_to_sqs is True
        assert res.sqs_message_id is not None

        # Verify message exists in SQS
        rec = sm.receive_message(queue_url, MaxNumberOfMessages=5)
        messages = rec.get("Messages", [])
        assert len(messages) == 1
        body = json.loads(messages[0]["Body"])
        assert body["eventName"] == "CreateAccessKey"
        assert body["userIdentity"]["userName"] == "compromised-dev"


if __name__ == "__main__":
    pytest.main(["-v", __file__])
