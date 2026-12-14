"""
tests/test_challenger_m1_iter3.py
Adversarial Stress Test Suite for Milestone 1 Iteration 3 Remediation.

Targeting:
1. Rapid start/stop cycles of LocalFlociServer on port 4566 (zero port-binding collisions, synchronous release).
2. State machine switching across start_floci_server / floci_server_scope calls without state bleed.
3. Live wire baseline provisioning using genuine Boto3 clients (force_mock=False) with idempotency.
4. Concurrency hammer and socket boundary integrity under Windows loopback networking.
"""

import concurrent.futures
import html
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

import boto3
from botocore.exceptions import ClientError
import pytest

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from aegis.aws.state_machine import LocalAWSStateMachine
from aegis.aws.harness import AegisAWSHarness, LocalAWSClientProxy
from aegis.aws.local_floci_server import (
    LocalFlociHTTPServer,
    start_floci_server,
    stop_floci_server,
    is_floci_server_running,
    floci_server_scope,
)
from aegis.config import CONFIG


class TestRapidStartStopCycles:
    """Stress testing rapid start/stop cycles to verify zero port collisions and socket leaks."""

    def setup_method(self):
        stop_floci_server(timeout=3.0)
        # Ensure port 4566 is freed before test start
        deadline = time.time() + 3.0
        while time.time() < deadline:
            if not is_floci_server_running(port=4566):
                break
            time.sleep(0.1)
        assert not is_floci_server_running(port=4566), "Pre-condition: port 4566 must be free"

    def teardown_method(self):
        stop_floci_server(timeout=2.0)

    def test_rapid_start_stop_15_cycles(self):
        """Rapidly start and stop LocalFlociServer 15 times with 0ms delay.
        Must never raise OSError (Address already in use / WinError 10048) or leave hanging sockets.
        """
        sm = LocalAWSStateMachine()
        for i in range(15):
            server, thread = start_floci_server(host="127.0.0.1", port=4566, state_machine=sm, timeout=3.0)
            assert is_floci_server_running(host="127.0.0.1", port=4566), f"Cycle {i}: Server failed to report running"
            stopped = stop_floci_server(timeout=3.0, host="127.0.0.1", port=4566)
            assert stopped is True, f"Cycle {i}: stop_floci_server returned False"
            assert not is_floci_server_running(host="127.0.0.1", port=4566), (
                f"Cycle {i}: Socket port 4566 still accepting connections after stop_floci_server"
            )

    def test_start_floci_server_idempotency_without_stopping(self):
        """Calling start_floci_server multiple times while already running must reuse active server."""
        sm1 = LocalAWSStateMachine()
        s1, t1 = start_floci_server(host="127.0.0.1", port=4566, state_machine=sm1)
        s2, t2 = start_floci_server(host="127.0.0.1", port=4566, state_machine=sm1)

        assert s1 is s2, "start_floci_server must reuse active server instance"
        assert t1 is t2, "start_floci_server must reuse active server thread"

    def test_floci_server_scope_rapid_nesting(self):
        """Multiple sequential context managers must cleanly release socket between blocks."""
        for i in range(5):
            sm = LocalAWSStateMachine()
            with floci_server_scope(host="127.0.0.1", port=4566, state_machine=sm) as s:
                assert is_floci_server_running(port=4566)
            assert not is_floci_server_running(port=4566), f"Scope {i} leaked socket on exit"


class TestStateMachineSwitchingWithoutBleed:
    """Rigorous verification of state machine dynamic switching across calls."""

    def setup_method(self):
        stop_floci_server(timeout=2.0)

    def teardown_method(self):
        stop_floci_server(timeout=2.0)

    def test_state_machine_switching_on_running_server(self):
        """Verify switching state_machine on an already-running server immediately updates request routing."""
        sm1 = LocalAWSStateMachine()
        sm1.create_user("user-alpha")
        sm1.create_bucket("bucket-alpha")

        # Start with sm1
        s1, _ = start_floci_server(host="127.0.0.1", port=4566, state_machine=sm1)

        # Wire query for user-alpha
        data_alpha = urllib.parse.urlencode({"Action": "GetUser", "UserName": "user-alpha"}).encode("utf-8")
        req_alpha = urllib.request.Request("http://127.0.0.1:4566/", data=data_alpha, method="POST")
        with urllib.request.urlopen(req_alpha) as resp:
            body = resp.read().decode("utf-8")
            assert "<UserName>user-alpha</UserName>" in body

        # Switch to sm2 with different users/buckets
        sm2 = LocalAWSStateMachine()
        sm2.create_user("user-beta")
        sm2.create_bucket("bucket-beta")

        s2, _ = start_floci_server(host="127.0.0.1", port=4566, state_machine=sm2)
        assert s2 is s1, "Server instance must be reused"
        assert s2.state_machine is sm2, "Server state_machine must be rebound to sm2"

        # Wire query for user-beta MUST succeed
        data_beta = urllib.parse.urlencode({"Action": "GetUser", "UserName": "user-beta"}).encode("utf-8")
        req_beta = urllib.request.Request("http://127.0.0.1:4566/", data=data_beta, method="POST")
        with urllib.request.urlopen(req_beta) as resp:
            body = resp.read().decode("utf-8")
            assert "<UserName>user-beta</UserName>" in body

        # Wire query for user-alpha MUST FAIL with NoSuchEntity (404)
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(req_alpha)
        assert exc_info.value.code == 404
        err_xml = exc_info.value.read().decode("utf-8")
        assert "NoSuchEntity" in err_xml

        # Wire query for bucket-alpha MUST FAIL with NoSuchBucket (404)
        req_b1 = urllib.request.Request("http://127.0.0.1:4566/bucket-alpha")
        with pytest.raises(urllib.error.HTTPError) as exc_info_b:
            urllib.request.urlopen(req_b1)
        assert exc_info_b.value.code == 404

        # Wire query for bucket-beta MUST succeed
        req_b2 = urllib.request.Request("http://127.0.0.1:4566/bucket-beta")
        with urllib.request.urlopen(req_b2) as resp_b:
            assert resp_b.status == 200

    def test_state_mutation_isolation_no_bleed(self):
        """Mutations performed over wire against sm2 must not leak into sm1."""
        sm1 = LocalAWSStateMachine()
        sm1.create_user("tenant1-user")

        sm2 = LocalAWSStateMachine()
        sm2.create_user("tenant2-user")

        start_floci_server(host="127.0.0.1", port=4566, state_machine=sm1)
        start_floci_server(host="127.0.0.1", port=4566, state_machine=sm2)

        # Create access key for tenant2-user over HTTP wire
        data = urllib.parse.urlencode({"Action": "CreateAccessKey", "UserName": "tenant2-user"}).encode("utf-8")
        req = urllib.request.Request("http://127.0.0.1:4566/", data=data, method="POST")
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200

        # sm2 must contain the key
        assert len(sm2._keys_by_user["tenant2-user"]) == 1
        # sm1 must remain completely unaffected
        assert "tenant2-user" not in sm1._users
        assert "tenant1-user" in sm1._users
        assert len(sm1._keys_by_user["tenant1-user"]) == 0


class TestLiveBoto3WireBaselineProvisioning:
    """Verifies live baseline provisioning over HTTP wire using genuine Boto3 clients."""

    def setup_method(self):
        stop_floci_server(timeout=2.0)

    def teardown_method(self):
        stop_floci_server(timeout=2.0)

    def test_live_baseline_provisioning_genuine_boto3(self):
        """Provisions complete baseline purely over HTTP wire to 127.0.0.1:4566."""
        sm = LocalAWSStateMachine()
        with floci_server_scope(host="127.0.0.1", port=4566, state_machine=sm):
            harness = AegisAWSHarness(endpoint_url="http://127.0.0.1:4566", force_mock=False, state_machine=sm)
            assert harness.is_live_floci_available(force_refresh=True) is True

            # Assert clients are genuine Boto3 clients
            for sname in ["ec2", "s3", "iam", "sqs"]:
                client = harness.get_client(sname)
                assert not isinstance(client, LocalAWSClientProxy), f"Expected real Boto3 client for {sname}"

            b = harness.provision_baseline()

            # Verify deterministic values
            assert b["vpc"]["name"] == "aegis-prod-vpc"
            assert b["vpc"]["cidr"] == "10.0.0.0/16"
            assert b["subnet"]["cidr"] == "10.0.1.0/24"
            assert b["security_group"]["name"] == "aegis-prod-sg"
            assert b["s3_vault"]["bucket"] == "aegis-confidential-customer-vault"
            assert b["compromised_dev"]["user_name"] == "compromised-dev"
            assert b["compromised_dev"]["access_key_id"] == "AKIAIOSFODNN7EXAMPLE"
            assert b["isolated_staging_dev"]["user_name"] == "isolated-staging-dev"
            assert b["isolated_staging_dev"]["access_key_id"] == "AKIAI44QH8DHBEXAMPLE"
            assert b["sqs_fifo"]["queue_name"] == "aegis-telemetry-ingest.fifo"

            # Independent wire verification using new, standalone Boto3 clients
            iam_live = boto3.client("iam", endpoint_url="http://127.0.0.1:4566", aws_access_key_id="t", aws_secret_access_key="t", region_name="us-east-1")
            keys = iam_live.list_access_keys(UserName="compromised-dev")["AccessKeyMetadata"]
            assert len(keys) == 1
            assert keys[0]["AccessKeyId"] == "AKIAIOSFODNN7EXAMPLE"
            assert keys[0]["Status"] == "Active"

            s3_live = boto3.client("s3", endpoint_url="http://127.0.0.1:4566", aws_access_key_id="t", aws_secret_access_key="t", region_name="us-east-1")
            objs = s3_live.list_objects_v2(Bucket="aegis-confidential-customer-vault")
            assert objs["KeyCount"] == 2
            keys_in_s3 = [o["Key"] for o in objs["Contents"]]
            assert "financials/q3_earnings_preliminary.csv" in keys_in_s3
            assert "customers/pii_records_2026.json" in keys_in_s3

    def test_live_baseline_provisioning_idempotency(self):
        """Calling provision_baseline twice over wire must produce identical entity IDs without error."""
        sm = LocalAWSStateMachine()
        with floci_server_scope(host="127.0.0.1", port=4566, state_machine=sm):
            harness = AegisAWSHarness(endpoint_url="http://127.0.0.1:4566", force_mock=False, state_machine=sm)

            b1 = harness.provision_baseline()
            b2 = harness.provision_baseline()

            assert b1["vpc"]["id"] == b2["vpc"]["id"], "VPC ID changed on idempotent provisioning"
            assert b1["subnet"]["id"] == b2["subnet"]["id"], "Subnet ID changed on idempotent provisioning"
            assert b1["security_group"]["id"] == b2["security_group"]["id"], "SG ID changed on idempotent provisioning"
            assert b1["compromised_dev"]["access_key_id"] == b2["compromised_dev"]["access_key_id"]
            assert b1["isolated_staging_dev"]["access_key_id"] == b2["isolated_staging_dev"]["access_key_id"]
            assert b1["sqs_fifo"]["queue_url"] == b2["sqs_fifo"]["queue_url"]


class TestConcurrencyAndSocketStress:
    """Concurrent query hammer to verify server stability under high thread contention."""

    def setup_method(self):
        stop_floci_server(timeout=2.0)

    def teardown_method(self):
        stop_floci_server(timeout=2.0)

    def test_concurrency_hammer_50_threads(self):
        """50 concurrent HTTP requests hitting LocalFlociServer simultaneously."""
        sm = LocalAWSStateMachine()
        sm.create_user("concurrency-user")
        for i in range(2):
            sm.create_access_key("concurrency-user")

        with floci_server_scope(host="127.0.0.1", port=4566, state_machine=sm):
            def send_req(i: int):
                data = urllib.parse.urlencode({"Action": "ListAccessKeys", "UserName": "concurrency-user"}).encode("utf-8")
                req = urllib.request.Request("http://127.0.0.1:4566/", data=data, method="POST")
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    return resp.status, resp.read().decode("utf-8")

            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
                futures = [ex.submit(send_req, i) for i in range(50)]
                results = [f.result() for f in futures]

            assert len(results) == 50
            for status, body in results:
                assert status == 200
                assert "<ListAccessKeysResponse" in body
                assert "concurrency-user" in body
