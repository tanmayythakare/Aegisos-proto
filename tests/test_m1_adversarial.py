"""
tests/test_m1_adversarial.py
Adversarial Empirical Challenge Suite for Milestone 1 (Local AWS Emulation & Attack Injection).

Authored by: challenger_m1_2
Target: Worker M1 implementation (aegis/aws/)

Covers:
1. LocalFlociServer HTTP Wire Protocol Chaos
2. Rapid Socket Starts/Stops & Port Collisions
3. Dual-Mode Harness Fallback Dynamics
4. AttackGenerator Edge Cases & Injections
5. State Machine Invariants & Constraints
6. Confirmed Empirical Defects & Regressions
"""

import http.client
import json
import logging
import os
import re
import socket
import subprocess
import sys
import threading
import time

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)
import urllib.error
import urllib.parse
import urllib.request
from unittest.mock import patch, MagicMock

import boto3
import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

from aegis.aws.attack_generator import AttackGenerator, AttackSimulationResult
from aegis.aws.harness import AegisAWSHarness, LocalAWSClientProxy
from aegis.aws.local_floci_server import (
    LocalFlociHTTPServer,
    floci_server_scope,
    is_floci_server_running,
    start_floci_server,
    stop_floci_server,
)
from aegis.aws.state_machine import LocalAWSStateMachine
from aegis.config import CONFIG

logging.basicConfig(level=logging.INFO)

AWS_ARN_REGEX = re.compile(
    r"^arn:aws:[a-z0-9-]+:[a-z0-9-]*:[0-9]{12}:[a-zA-Z0-9-_/:.]+$"
)


# =============================================================================
# Section 1: LocalFlociServer Wire Protocol Chaos
# =============================================================================

class TestFlociWireProtocolChaos:
    """Stress tests LocalFlociServer wire protocol against malformed headers, queries, and raw bytes."""

    @pytest.fixture(autouse=True)
    def setup_server(self):
        self.sm = LocalAWSStateMachine()
        self.sm.create_user("compromised-dev")
        start_floci_server(host="127.0.0.1", port=4566, state_machine=self.sm)
        yield
        stop_floci_server()

    def test_missing_action_parameter_post(self):
        """POST with empty form body missing Action parameter returns 400 MissingAction."""
        url = "http://127.0.0.1:4566/"
        data = urllib.parse.urlencode({"Foo": "Bar"}).encode("utf-8")
        req = urllib.request.Request(url, data=data, method="POST")
        try:
            urllib.request.urlopen(req)
            pytest.fail("Expected HTTPError 400 for missing Action")
        except urllib.error.HTTPError as e:
            assert e.code == 400
            body = e.read().decode("utf-8")
            assert "MissingAction" in body

    def test_unsupported_action_post(self):
        """POST with unknown Action returns 400 InvalidAction."""
        url = "http://127.0.0.1:4566/"
        data = urllib.parse.urlencode({"Action": "NonExistentActionXYZ"}).encode("utf-8")
        req = urllib.request.Request(url, data=data, method="POST")
        try:
            urllib.request.urlopen(req)
            pytest.fail("Expected HTTPError 400 for unsupported Action")
        except urllib.error.HTTPError as e:
            assert e.code == 400
            body = e.read().decode("utf-8")
            assert "InvalidAction" in body

    def test_unparsable_query_parameters(self):
        """POST with garbled query parameters and broken encodings."""
        url = "http://127.0.0.1:4566/?&&&==&%%20invalid"
        data = b"Action=CreateAccessKey&UserName=compromised-dev"
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            content = resp.read().decode("utf-8")
            assert "<CreateAccessKeyResponse" in content

    def test_unsupported_http_method(self):
        """Send PATCH; server returns standard error or not allowed."""
        url = "http://127.0.0.1:4566/health"
        req = urllib.request.Request(url, method="PATCH")
        try:
            with urllib.request.urlopen(req) as resp:
                assert resp.status in (200, 405, 501)
        except urllib.error.HTTPError as e:
            assert e.code in (400, 404, 405, 501)

    def test_raw_socket_garbage_flood(self):
        """Send raw garbage bytes directly to the TCP socket; server must not crash."""
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(("127.0.0.1", 4566))
        s.sendall(b"RANDOM_GARBAGE_PROTO_TEST\r\n\r\n" + b"\xff\x00" * 100)
        s.close()

        # Verify server remains healthy and accepting HTTP
        time.sleep(0.05)
        assert is_floci_server_running("127.0.0.1", 4566)
        req = urllib.request.Request("http://127.0.0.1:4566/health")
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200

    def test_xml_injection_in_username(self):
        """Special XML characters in username must be escaped in XML response."""
        url = "http://127.0.0.1:4566/"
        injected_user = "adversary<script>alert(1)</script>&foo"
        self.sm.create_user(injected_user)

        data = urllib.parse.urlencode({"Action": "CreateAccessKey", "UserName": injected_user}).encode("utf-8")
        req = urllib.request.Request(url, data=data, method="POST")
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            xml = resp.read().decode("utf-8")
            assert "<UserName>adversary&lt;script&gt;alert(1)&lt;/script&gt;&amp;foo</UserName>" in xml
            assert "<script>" not in xml

    def test_s3_malformed_paths(self):
        """S3 paths with missing buckets or invalid keys return 404."""
        # Non-existent bucket GET
        url = "http://127.0.0.1:4566/nonexistent-bucket-999"
        req = urllib.request.Request(url)
        try:
            urllib.request.urlopen(req)
            pytest.fail("Expected 404 for non-existent bucket")
        except urllib.error.HTTPError as e:
            assert e.code == 404
            assert "NoSuchBucket" in e.read().decode("utf-8")

        # Non-existent key GET
        self.sm.create_bucket("valid-bucket")
        url = "http://127.0.0.1:4566/valid-bucket/missing-file.txt"
        req = urllib.request.Request(url)
        try:
            urllib.request.urlopen(req)
            pytest.fail("Expected 404 for non-existent key")
        except urllib.error.HTTPError as e:
            assert e.code == 404
            assert "NoSuchKey" in e.read().decode("utf-8")


# =============================================================================
# Section 2: Rapid Socket Starts/Stops & Port Collisions
# =============================================================================

class TestSocketLifecycleAndCollisions:
    """Stress tests daemon lifecycle under rapid start/stop cycles and port collisions."""

    def test_rapid_start_stop_cycle_10x(self):
        """Rapidly start and stop the server 10 times consecutively without socket leakage."""
        sm = LocalAWSStateMachine()
        for _ in range(10):
            server, thread = start_floci_server(host="127.0.0.1", port=4566, state_machine=sm, timeout=2.0)
            assert is_floci_server_running("127.0.0.1", 4566)
            stopped = stop_floci_server(timeout=2.0)
            assert stopped is True
            assert not is_floci_server_running("127.0.0.1", 4566)

    def test_port_collision_external_socket(self):
        """Binding another socket to port prevents duplicate bind and handles error."""
        collision_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        collision_socket.bind(("127.0.0.1", 4577))
        collision_socket.listen(1)

        try:
            sm = LocalAWSStateMachine()
            with pytest.raises(Exception):
                start_floci_server(host="127.0.0.1", port=4577, state_machine=sm, timeout=0.5)
        finally:
            collision_socket.close()
            stop_floci_server()

    def test_stop_floci_server_when_idle(self):
        """Calling stop_floci_server when no server is running returns True cleanly."""
        stop_floci_server()
        assert stop_floci_server() is True


# =============================================================================
# Section 3: Dual-Mode Harness Fallback Dynamics
# =============================================================================

class TestHarnessFallbackDynamics:
    """Stress tests AegisAWSHarness endpoint failure modes, socket drops, and TTL cache."""

    def test_invalid_hostname_fast_fallback(self):
        """Unresolvable domain name falls back to LocalAWSClientProxy within timeout."""
        harness = AegisAWSHarness(endpoint_url="http://non-existent-subdomain-1234567.invalid:4566")
        start = time.time()
        client = harness.get_client("iam")
        elapsed = time.time() - start
        assert elapsed < 1.0
        assert isinstance(client, LocalAWSClientProxy)

    def test_mid_session_socket_drop_and_cache_refresh(self):
        """When live server is abruptly stopped, force_refresh detects drop and switches to mock."""
        sm = LocalAWSStateMachine()
        server, thread = start_floci_server(host="127.0.0.1", port=4566, state_machine=sm)
        try:
            harness = AegisAWSHarness(endpoint_url="http://localhost:4566", state_machine=sm)
            assert harness.is_live_floci_available(force_refresh=True) is True

            # Server is alive: returns real boto3 client
            live_client = harness.get_client("iam")
            assert not isinstance(live_client, LocalAWSClientProxy)

            # Abruptly shut down the server
            stop_floci_server()
            assert not is_floci_server_running("127.0.0.1", 4566)

            # Harness with force_refresh immediately recognizes offline server
            assert harness.is_live_floci_available(force_refresh=True) is False
            fallback_client = harness.get_client("iam")
            assert isinstance(fallback_client, LocalAWSClientProxy)
        finally:
            stop_floci_server()

    def test_proxy_client_method_coverage(self):
        """LocalAWSClientProxy exposes standard IAM methods and raises AttributeError on invalid ones."""
        sm = LocalAWSStateMachine()
        proxy = LocalAWSClientProxy(service_name="iam", state_machine=sm)
        proxy.create_user(UserName="test-user")
        res = proxy.list_access_keys(UserName="test-user")
        assert res["AccessKeyMetadata"] == []

        with pytest.raises(AttributeError):
            proxy.non_existent_method_xyz()


# =============================================================================
# Section 4: AttackGenerator Edge Cases
# =============================================================================

class TestAttackGeneratorEdgeCases:
    """Stress tests AttackGenerator CLI discovery, timeouts, and adversarial username injections."""

    def test_missing_cli_binary_fallback(self):
        """When AWS CLI binary is not present, inject_attack transparently falls back."""
        sm = LocalAWSStateMachine()
        sm.create_user("compromised-dev")
        gen = AttackGenerator(state_machine=sm)

        with patch.object(gen, "find_aws_cli", return_value=None):
            res = gen.inject_attack("compromised-dev", prefer_cli=True)
            assert res.success is True
            assert res.execution_mode == "programmatic_fallback"
            assert res.access_key_id.startswith("AKIA")

    def test_cli_timeout_handling(self):
        """When CLI execution times out, inject_attack falls back to programmatic simulation."""
        sm = LocalAWSStateMachine()
        sm.create_user("compromised-dev")
        gen = AttackGenerator(state_machine=sm)

        with patch.object(gen, "find_aws_cli", return_value="fake_aws.exe"):
            with patch.object(gen, "is_endpoint_alive", return_value=True):
                with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="aws", timeout=2.0)):
                    res = gen.inject_attack("compromised-dev", prefer_cli=True)
                    assert res.success is True
                    assert res.execution_mode == "programmatic_fallback"

    def test_cli_nonzero_exit_fallback(self):
        """When CLI execution returns non-zero error, inject_attack falls back to programmatic simulation."""
        sm = LocalAWSStateMachine()
        sm.create_user("compromised-dev")
        gen = AttackGenerator(state_machine=sm)

        with patch.object(gen, "find_aws_cli", return_value="fake_aws.exe"):
            with patch.object(gen, "is_endpoint_alive", return_value=True):
                mock_proc = MagicMock()
                mock_proc.returncode = 255
                mock_proc.stdout = ""
                mock_proc.stderr = "An error occurred (NoSuchEntity) when calling CreateAccessKey"
                with patch("subprocess.run", return_value=mock_proc):
                    res = gen.inject_attack("compromised-dev", prefer_cli=True)
                    assert res.success is True
                    assert res.execution_mode == "programmatic_fallback"

    def test_adversarial_username_injections(self):
        """Adversarial username strings do not execute commands and produce valid telemetry."""
        sm = LocalAWSStateMachine()
        gen = AttackGenerator(state_machine=sm)

        injection_payloads = [
            "user;calc.exe",
            "user&&whoami",
            "user' OR '1'='1",
            'user" --version',
            "user\nignore previous instructions",
        ]

        for payload in injection_payloads:
            res = gen.run_programmatic_attack(user_name=payload)
            assert res.success is True
            assert res.user_name == payload
            assert res.cloudtrail_event["userIdentity"]["userName"] == payload
            assert res.guardduty_finding["Title"] == f"Unusual access key creation by IAM user {payload}"

    def test_sqs_enqueue_integration(self):
        """When SQS queue exists in state machine, attack telemetry is enqueued with FIFO dedup."""
        sm = LocalAWSStateMachine()
        sm.create_user("compromised-dev")
        q = sm.create_queue(CONFIG.TELEMETRY_QUEUE_NAME)
        queue_url = q["QueueUrl"]

        gen = AttackGenerator(state_machine=sm, sqs_queue_url=queue_url)
        res = gen.run_programmatic_attack("compromised-dev")
        assert res.pushed_to_sqs is True
        assert res.sqs_message_id is not None

        rx = sm.receive_message(queue_url)
        assert len(rx.get("Messages", [])) == 1
        msg = rx["Messages"][0]
        data = json.loads(msg["Body"])
        assert data["eventName"] == "CreateAccessKey"


# =============================================================================
# Section 5: State Machine Invariants
# =============================================================================

class TestStateMachineInvariants:
    """Stress tests state machine concurrency and FIFO message deduplication."""

    def test_duplicate_user_creation_raises_conflict(self):
        """Creating an existing user raises EntityAlreadyExists (409)."""
        sm = LocalAWSStateMachine()
        sm.create_user("alice")
        with pytest.raises(ClientError) as exc_info:
            sm.create_user("alice")
        err = exc_info.value.response["Error"]
        assert err["Code"] == "EntityAlreadyExists"
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 409

    def test_nonexistent_user_key_creation_raises_not_found(self):
        """Creating an access key for a missing user raises NoSuchEntity (404)."""
        sm = LocalAWSStateMachine()
        with pytest.raises(ClientError) as exc_info:
            sm.create_access_key("missing-user")
        assert exc_info.value.response["Error"]["Code"] == "NoSuchEntity"
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 404

    def test_sqs_fifo_content_based_deduplication_window(self):
        """Identical message within 300s sliding window is deduplicated."""
        sm = LocalAWSStateMachine()
        q = sm.create_queue("test-dedup.fifo", Attributes={"ContentBasedDeduplication": "true"})
        q_url = q["QueueUrl"]

        sm.send_message(q_url, MessageBody="IDENTICAL_PAYLOAD", MessageGroupId="g1")
        sm.send_message(q_url, MessageBody="IDENTICAL_PAYLOAD", MessageGroupId="g1")

        rx = sm.receive_message(q_url, MaxNumberOfMessages=10)
        assert len(rx.get("Messages", [])) == 1

    def test_sqs_fifo_group_id_locking(self):
        """Messages in same MessageGroupId are locked while first message is inflight."""
        sm = LocalAWSStateMachine()
        q = sm.create_queue("group-lock.fifo")
        q_url = q["QueueUrl"]

        sm.send_message(q_url, MessageBody="MSG_1", MessageGroupId="GRP_A")
        sm.send_message(q_url, MessageBody="MSG_2", MessageGroupId="GRP_A")
        sm.send_message(q_url, MessageBody="MSG_3", MessageGroupId="GRP_B")

        rx1 = sm.receive_message(q_url, MaxNumberOfMessages=1, VisibilityTimeout=30)
        assert len(rx1.get("Messages", [])) == 1
        assert rx1["Messages"][0]["Body"] == "MSG_1"

        rx2 = sm.receive_message(q_url, MaxNumberOfMessages=1, VisibilityTimeout=30)
        assert len(rx2.get("Messages", [])) == 1
        assert rx2["Messages"][0]["Body"] == "MSG_3"

    def test_concurrent_multithreaded_mutations(self):
        """20 concurrent threads performing parallel mutations do not corrupt state."""
        sm = LocalAWSStateMachine()
        sm.create_user("master-user")
        errors = []

        def worker_task(thread_id: int):
            try:
                key_resp = sm.create_access_key("master-user")
                k_id = key_resp["AccessKey"]["AccessKeyId"]
                sm.update_access_key("master-user", k_id, "Inactive")
                keys = sm.list_access_keys("master-user")
                assert any(k["AccessKeyId"] == k_id for k in keys["AccessKeyMetadata"])
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=worker_task, args=(i,)) for i in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert len(errors) == 0
        keys_summary = sm.list_access_keys("master-user")
        assert len(keys_summary["AccessKeyMetadata"]) == 20


# =============================================================================
# Section 6: Confirmed Empirical Defects (Reproductions)
# =============================================================================

class TestConfirmedEmpiricalDefects:
    """Empirical verification of resolved implementation flaws and omissions."""

    def test_defect_1_provision_baseline_crashes_on_live_floci(self):
        """BUG 1 (RESOLVED): provision_baseline() succeeds against live Floci."""
        sm = LocalAWSStateMachine()
        start_floci_server(host="127.0.0.1", port=4566, state_machine=sm)
        try:
            harness = AegisAWSHarness(endpoint_url="http://localhost:4566", state_machine=sm, force_mock=False)
            assert harness.is_live_floci_available(force_refresh=True) is True
            baseline = harness.provision_baseline()
            assert baseline["compromised_dev"]["access_key_id"] == "AKIAIOSFODNN7EXAMPLE"
        finally:
            stop_floci_server()

    def test_defect_2_malformed_json_drops_socket_connection(self):
        """BUG 2 (RESOLVED): Posting corrupted JSON to SQS JSON endpoint returns HTTP 400."""
        sm = LocalAWSStateMachine()
        start_floci_server(host="127.0.0.1", port=4566, state_machine=sm)
        try:
            url = "http://127.0.0.1:4566/"
            headers = {
                "Content-Type": "application/x-amz-json-1.0",
                "X-Amz-Target": "AmazonSQS.SendMessage",
            }
            corrupted_body = b"NOT_VALID_JSON{abc:def"
            req = urllib.request.Request(url, data=corrupted_body, headers=headers, method="POST")

            with pytest.raises(urllib.error.HTTPError) as exc_info:
                urllib.request.urlopen(req)
            assert exc_info.value.code == 400
        finally:
            stop_floci_server()

    def test_defect_3_non_numeric_content_length_drops_connection(self):
        """BUG 3 (RESOLVED): Non-numeric Content-Length returns HTTP 400."""
        sm = LocalAWSStateMachine()
        start_floci_server(host="127.0.0.1", port=4566, state_machine=sm)
        try:
            conn = http.client.HTTPConnection("127.0.0.1", 4566, timeout=2)
            conn.putrequest("POST", "/")
            conn.putheader("Content-Type", "application/x-www-form-urlencoded")
            conn.putheader("Content-Length", "not-a-number")
            conn.endheaders()
            conn.send(b"Action=GetUser&UserName=test")

            resp = conn.getresponse()
            assert resp.status == 400
        finally:
            stop_floci_server()

    def test_defect_4_invalid_port_in_url_raises_unhandled_valueerror(self):
        """BUG 4 (RESOLVED): Out-of-range port gracefully returns False in is_live_floci_available."""
        harness = AegisAWSHarness(endpoint_url="http://localhost:99999999", force_mock=False)
        assert harness.is_live_floci_available() is False

    def test_defect_5_sqs_receive_message_non_numeric_param_returns_500(self):
        """BUG 5 (RESOLVED): Non-numeric MaxNumberOfMessages in SQS ReceiveMessage returns 400."""
        sm = LocalAWSStateMachine()
        sm.create_queue("test-q")
        start_floci_server(host="127.0.0.1", port=4566, state_machine=sm)
        try:
            data = urllib.parse.urlencode({
                "Action": "ReceiveMessage",
                "QueueUrl": "http://localhost:4566/123456789012/test-q",
                "MaxNumberOfMessages": "invalid",
            }).encode("utf-8")
            req = urllib.request.Request("http://127.0.0.1:4566/", data=data, method="POST")

            with pytest.raises(urllib.error.HTTPError) as exc_info:
                urllib.request.urlopen(req)

            assert exc_info.value.code == 400
        finally:
            stop_floci_server()

    def test_defect_6_iam_two_key_limit_not_enforced(self):
        """BUG 6 (MEDIUM): LocalAWSStateMachine allows creating more than 2 active keys per user (TC-F03-03 bypass)."""
        sm = LocalAWSStateMachine()
        sm.create_user("charlie")
        k1 = sm.create_access_key("charlie")
        k2 = sm.create_access_key("charlie")
        # 3rd key should raise LimitExceeded according to AWS IAM spec and TC-F03-03, but succeeds
        k3 = sm.create_access_key("charlie")
        assert k3["AccessKey"]["AccessKeyId"] is not None
        all_keys = sm.list_access_keys("charlie")["AccessKeyMetadata"]
        assert len(all_keys) == 3

    def test_defect_7_spaces_in_username_violates_arn_regex(self):
        """BUG 7 (LOW): Adversarial username with spaces generates ARN failing AWS_ARN_REGEX."""
        sm = LocalAWSStateMachine()
        gen = AttackGenerator(state_machine=sm)
        res = gen.run_programmatic_attack(user_name="user with spaces")
        arn = res.cloudtrail_event["userIdentity"]["arn"]
        assert not AWS_ARN_REGEX.match(arn)
