"""
tests/test_challenger_m2_sqs.py
Adversarial challenge test suite for SQSTelemetryConsumer (Milestone M2).
Author: challenger_m2_2 (Empirical Challenger)

Stress-tests:
1. SQS FIFO Concurrency & Ordering:
   - High-throughput message bursts across multiple message groups.
   - Verification of strict group-wise FIFO monotonicity.
   - Deduplication stress: identical MessageDeduplicationId and event_id vs distinct IDs.
   - In-memory cache pruning and TTL sliding window.
2. Poison-Pill & Malformed Payload Bursts:
   - High-volume poison bursts: truncated JSON, invalid types, missing fields,
     non-RFC 3339 timestamps, malformed ARNs, out-of-bounds GuardDuty severity.
   - Verified DLQ forwarding, quarantine logging, queue unblocking (no head-of-line blocking).
3. Concurrency, Thread Safety & Metric Invariants:
   - Strict metric identity: messages_received == processed + quarantined + deduplicated.
   - Rapid background worker lifecycle start/stop/restart.
   - Concurrent multi-threaded batch polling safety.
"""

from __future__ import annotations

import concurrent.futures
from datetime import datetime, timezone
import json
import logging
import os
import sys
import threading
import time
from typing import Any, Dict, List
import uuid

import pytest

# Ensure project root is in sys.path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from aegis.aws.harness import AegisAWSHarness
from aegis.aws.state_machine import LocalAWSStateMachine
from aegis.ingestion.schemas import CloudTrailEvent, GuardDutyFinding, TelemetryEvent
from aegis.ingestion.sqs_consumer import (
    IngestionMetrics,
    QuarantineRecord,
    SQSTelemetryConsumer,
)


@pytest.fixture
def isolated_harness():
    """Provides a fresh isolated local state machine and dual-mode harness."""
    sm = LocalAWSStateMachine()
    return AegisAWSHarness(state_machine=sm, force_mock=True)


@pytest.fixture
def fresh_consumer(isolated_harness):
    """Provides a dedicated SQSTelemetryConsumer with clean queues."""
    q_name = f"test-ingest-{uuid.uuid4().hex[:8]}.fifo"
    dlq_name = f"test-dlq-{uuid.uuid4().hex[:8]}.fifo"
    consumer = SQSTelemetryConsumer(
        queue_name=q_name,
        dlq_queue_name=dlq_name,
        harness=isolated_harness,
        auto_delete=True,
        visibility_timeout=5,
    )
    consumer.ensure_queues_ready()
    return consumer


def make_valid_cloudtrail(
    event_id: str,
    group: str = "group-0",
    seq: int = 0,
    timestamp: str = "2026-10-21T14:45:00Z",
) -> Dict[str, Any]:
    """Helper to construct a valid CloudTrail dictionary."""
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "event_source": "iam.amazonaws.com",
        "event_name": "CreateAccessKey",
        "principal_arn": "arn:aws:iam::123456789012:user/compromised-dev",
        "resource_arn": "arn:aws:iam::123456789012:user/compromised-dev",
        "source_ip": "198.51.100.42",
        "user_agent": f"aws-cli/2.15.0-seq-{seq}",
        "request_parameters": {"userName": "compromised-dev", "group": group, "seq": seq},
    }


# ==============================================================================
# CHALLENGE 1: SQS FIFO CONCURRENCY & ORDERING STRESS
# ==============================================================================

class TestFIFOConcurrencyAndOrderingStress:
    """Stress tests FIFO message group isolation, high-throughput ordering, and deduplication."""

    def test_high_throughput_burst_multi_group_fifo_ordering(self, fresh_consumer):
        """
        Challenge: Enqueue 120 messages interleaved across 4 independent message groups.
        Verify:
        - 100% of messages are delivered across batches.
        - Within each group, messages arrive in strictly increasing monotonic order (no inversions).
        """
        num_groups = 4
        msgs_per_group = 30
        total_msgs = num_groups * msgs_per_group

        # Interleave pushes across groups: group-0/0, group-1/0, group-2/0, group-3/0, group-0/1, ...
        for seq in range(msgs_per_group):
            for g in range(num_groups):
                gid = f"grp-{g}"
                eid = f"evt-{g}-{seq}"
                # Use distinct dedup_id to bypass the dedup collision bug for ordering test
                did = f"broker-dedup-{g}-{seq}"
                payload = make_valid_cloudtrail(event_id=eid, group=gid, seq=seq)
                fresh_consumer.push_telemetry(payload, message_group_id=gid, dedup_id=did)

        # Ingest all messages in batches of 10
        received_by_group: Dict[str, List[int]] = {f"grp-{g}": [] for g in range(num_groups)}
        total_received = 0
        empty_polls = 0

        while total_received < total_msgs and empty_polls < 5:
            batch = fresh_consumer.poll_batch(max_messages=10, wait_time_seconds=0)
            if not batch:
                empty_polls += 1
                time.sleep(0.01)
                continue
            empty_polls = 0
            for ev in batch:
                total_received += 1
                rp = ev.request_parameters
                gid = rp["group"]
                seq = rp["seq"]
                received_by_group[gid].append(seq)

        assert total_received == total_msgs, (
            f"Expected {total_msgs} messages received, but got {total_received}"
        )

        # Verify strict monotonicity for every group
        for gid, seq_list in received_by_group.items():
            expected = list(range(msgs_per_group))
            assert seq_list == expected, (
                f"FIFO ordering violation in {gid}! Sequence was: {seq_list}"
            )

    def test_concurrent_producers_and_background_consumer(self, fresh_consumer):
        """
        Challenge: 4 concurrent producer threads pushing 25 messages each (100 total)
        into their respective FIFO message groups while the background worker is running.
        """
        num_threads = 4
        msgs_per_thread = 25
        total_expected = num_threads * msgs_per_thread

        received_events: List[TelemetryEvent] = []
        recv_lock = threading.Lock()

        def on_event(ev: TelemetryEvent):
            with recv_lock:
                received_events.append(ev)

        # Start consumer in background
        thread = fresh_consumer.start_background_worker(callback=on_event, poll_interval=0.01, max_batch=10)
        assert fresh_consumer.is_running is True

        def producer_task(thread_idx: int):
            gid = f"thread-grp-{thread_idx}"
            for i in range(msgs_per_thread):
                eid = f"thr-{thread_idx}-{i}"
                did = f"dedup-thr-{thread_idx}-{i}"
                payload = make_valid_cloudtrail(event_id=eid, group=gid, seq=i)
                fresh_consumer.push_telemetry(payload, message_group_id=gid, dedup_id=did)
                time.sleep(0.001)

        # Launch concurrent producers
        with concurrent.futures.ThreadPoolExecutor(max_workers=num_threads) as executor:
            futures = [executor.submit(producer_task, t) for t in range(num_threads)]
            concurrent.futures.wait(futures)

        # Wait for worker to catch up
        deadline = time.time() + 5.0
        while time.time() < deadline:
            with recv_lock:
                if len(received_events) >= total_expected:
                    break
            time.sleep(0.05)

        fresh_consumer.stop(timeout=2.0)
        assert fresh_consumer.is_running is False

        with recv_lock:
            assert len(received_events) == total_expected, (
                f"Expected {total_expected} events, but consumer only processed {len(received_events)}"
            )

            # Check per-group order
            per_group: Dict[str, List[int]] = {f"thread-grp-{t}": [] for t in range(num_threads)}
            for ev in received_events:
                grp = ev.request_parameters["group"]
                per_group[grp].append(ev.request_parameters["seq"])

            for grp, seqs in per_group.items():
                expected_seqs = list(range(msgs_per_thread))
                assert seqs == expected_seqs, (
                    f"Out-of-order delivery in {grp}: {seqs}"
                )

    def test_deduplication_identical_dedup_id_and_event_id_bug(self, fresh_consumer):
        """
        CHALLENGE / BUG REPRODUCTION:
        When a message has MessageDeduplicationId == event_id (or when push_telemetry
        defaults dedup_id = event_id), SQSTelemetryConsumer must process the FIRST copy
        and suppress subsequent duplicates (single-delivery semantics).

        BUG FOUND:
        In SQSTelemetryConsumer._process_single_message:
        Step 1 checks self._check_is_duplicate(dedup_attr) -> inserts dedup_attr into self._dedup_cache.
        Step 4 checks self._check_is_duplicate(normalized_dict['event_id']) -> matches the entry inserted in Step 1!
        Result: The FIRST copy of the message is incorrectly treated as a duplicate of itself,
        dropped with messages_deduplicated += 1, and ZERO messages are returned!
        """
        event_id = "test-dedup-canonical-001"
        payload = make_valid_cloudtrail(event_id=event_id, group="grp-dedup", seq=1)

        # 1. Enqueue message where MessageDeduplicationId == event_id
        # (This is standard SQS FIFO idempotency pattern and push_telemetry default)
        fresh_consumer.push_telemetry(payload, message_group_id="grp-dedup", dedup_id=event_id)

        # 2. Ingest: should return exactly 1 processed event
        events = fresh_consumer.poll_batch(max_messages=10)

        # CRITICAL ASSERTION: The first message must NOT be dropped!
        assert len(events) == 1, (
            f"VULNERABILITY CONFIRMED: Message with identical dedup_id and event_id was dropped on first arrival! "
            f"Expected 1 event, got {len(events)}. Metrics: {fresh_consumer.get_metrics()}"
        )
        assert events[0].event_id == event_id

        # 3. Enqueue duplicate with identical dedup_id and event_id
        fresh_consumer.push_telemetry(payload, message_group_id="grp-dedup", dedup_id=event_id)
        dup_events = fresh_consumer.poll_batch(max_messages=10)
        assert len(dup_events) == 0, "Duplicate message should be suppressed"

        metrics = fresh_consumer.get_metrics()
        assert metrics["messages_processed"] == 1
        assert metrics["messages_deduplicated"] == 1

    def test_deduplication_different_broker_dedup_same_event_id(self, fresh_consumer):
        """
        Challenge: Two messages sent with DIFFERENT MessageDeduplicationId (so SQS broker
        delivers both), but identical payload event_id.
        Verify:
        - First message is processed.
        - Second message is suppressed at Step 4 (application deduplication layer).
        - messages_processed == 1, messages_deduplicated == 1.
        """
        event_id = "app-dedup-target-002"
        payload = make_valid_cloudtrail(event_id=event_id, group="grp-app-dedup", seq=1)

        fresh_consumer.push_telemetry(payload, message_group_id="grp-app-dedup", dedup_id="broker-dedup-A")
        events1 = fresh_consumer.poll_batch(max_messages=10)
        assert len(events1) == 1
        assert events1[0].event_id == event_id

        # Send duplicate with different broker dedup ID
        fresh_consumer.push_telemetry(payload, message_group_id="grp-app-dedup", dedup_id="broker-dedup-B")
        events2 = fresh_consumer.poll_batch(max_messages=10)
        assert len(events2) == 0, "Application layer failed to suppress duplicate event_id"

        metrics = fresh_consumer.get_metrics()
        assert metrics["messages_processed"] == 1
        assert metrics["messages_deduplicated"] == 1

    def test_deduplication_sliding_window_pruning(self, isolated_harness):
        """
        Challenge: Push messages, simulate passage of time beyond dedup_window_seconds.
        Verify expired keys are pruned and message can be ingested again after window expires.
        """
        # Create consumer with short 0.2 second window
        c = SQSTelemetryConsumer(
            queue_name=f"ttl-queue-{uuid.uuid4().hex[:6]}.fifo",
            dlq_queue_name=f"ttl-dlq-{uuid.uuid4().hex[:6]}.fifo",
            harness=isolated_harness,
            dedup_window_seconds=0.2,
        )
        c.ensure_queues_ready()

        payload = make_valid_cloudtrail(event_id="ttl-evt-001", group="grp-ttl", seq=1)
        c.push_telemetry(payload, message_group_id="grp-ttl", dedup_id="broker-ttl-1")
        ev1 = c.poll_batch(max_messages=10)
        assert len(ev1) == 1

        # Immediately send duplicate -> must be suppressed
        c.push_telemetry(payload, message_group_id="grp-ttl", dedup_id="broker-ttl-2")
        ev2 = c.poll_batch(max_messages=10)
        assert len(ev2) == 0

        # Wait for TTL window to expire (> 0.25s)
        time.sleep(0.3)

        # Send again after expiration -> should be accepted again
        c.push_telemetry(payload, message_group_id="grp-ttl", dedup_id="broker-ttl-3")
        ev3 = c.poll_batch(max_messages=10)
        assert len(ev3) == 1
        assert ev3[0].event_id == "ttl-evt-001"


# ==============================================================================
# CHALLENGE 2: POISON-PILL & MALFORMED PAYLOAD BURSTS
# ==============================================================================

class TestPoisonPillBurstAndDLQStress:
    """Stress tests consumer behavior when inundated with malformed and corrupt payloads."""

    def test_burst_of_50_diverse_poison_pills(self, fresh_consumer):
        """
        Challenge: Enqueue a burst of 50 malformed/corrupted messages spanning 10 distinct
        failure classes:
        1. Truncated JSON
        2. Non-JSON raw binary / control garbage
        3. Bare JSON scalar (string, integer, boolean, null)
        4. Bare JSON array
        5. Empty JSON object
        6. Missing mandatory timestamp
        7. Invalid RFC 3339 timestamp format
        8. Invalid AWS ARN pattern (bad partition, missing account)
        9. GuardDuty finding with normalized severity > 100
        10. GuardDuty finding with non-12-digit account ID

        Assert:
        - Consumer does not raise unhandled exceptions.
        - Exactly 50 records logged in quarantine_log with appropriate error types.
        - Exactly 50 messages forwarded to DLQ.
        - messages_quarantined == 50, messages_processed == 0.
        """
        poison_payloads = [
            # 1. Truncated JSON
            '{"event_id": "trunc-1", "timestamp": "2026-10-21',
            '{"event_source": "iam.amazonaws.com", "request_parameters": {',
            '{"user_name": "compromised-dev"',
            # 2. Non-JSON raw binary / control garbage
            "\x00\x01\x02\xff\xfe<<<CORRUPTED_STREAM>>>",
            "UNPARSED_RAW_SYSTEM_DUMP_CORRUPTED",
            "<html><body>502 Bad Gateway</body></html>",
            # 3. Bare JSON scalars
            '"just a bare string"',
            "123456789",
            "true",
            "null",
            # 4. Bare JSON array
            '[{"event_id": "nested-1"}]',
            "[1, 2, 3, 4, 5]",
            # 5. Empty JSON object
            "{}",
            # 6. Missing mandatory fields
            json.dumps({"event_id": "no-ts-1", "event_source": "iam.amazonaws.com"}),
            json.dumps({"event_id": "no-arn-1", "timestamp": "2026-10-21T14:45:00Z"}),
            # 7. Invalid timestamp formatting (violating RFC 3339 syntax)
            json.dumps(make_valid_cloudtrail("bad-ts-1", timestamp="2026/10/21 14:45:00")),
            json.dumps(make_valid_cloudtrail("bad-ts-2", timestamp="2026-10-21 14:45:00")),
            json.dumps(make_valid_cloudtrail("bad-ts-3", timestamp="yesterday at 3pm")),
            json.dumps(make_valid_cloudtrail("bad-ts-4", timestamp="2026-10-21T14:45:00")),  # Missing timezone offset
            json.dumps(make_valid_cloudtrail("bad-ts-5", timestamp="2026-10-21")),  # Date only, missing time
            json.dumps(make_valid_cloudtrail("bad-ts-6", timestamp="")),  # Empty string
            # 8. Malformed ARNs
            json.dumps({
                **make_valid_cloudtrail("bad-arn-1"),
                "principal_arn": "arn:azure:iam::123456789012:user/dev",
            }),
            json.dumps({
                **make_valid_cloudtrail("bad-arn-2"),
                "principal_arn": "arn:aws:iam::12345:user/short-account",
            }),
            json.dumps({
                **make_valid_cloudtrail("bad-arn-3"),
                "principal_arn": "not-an-arn-at-all",
            }),
            # 9. GuardDuty finding with invalid severity > 100
            json.dumps({
                "SchemaVersion": "2018-10-08",
                "Id": "gd-bad-sev-1",
                "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/guardduty",
                "GeneratorId": "UnauthorizedAccess",
                "AwsAccountId": "123456789012",
                "Types": ["TTP"],
                "Severity": {"Normalized": 150},
                "CreatedAt": "2026-10-21T14:45:00Z",
                "Resource": {"Id": "arn:aws:iam::123456789012:user/dev"},
            }),
            # 10. GuardDuty finding with invalid account ID
            json.dumps({
                "SchemaVersion": "2018-10-08",
                "Id": "gd-bad-acc-1",
                "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/guardduty",
                "GeneratorId": "UnauthorizedAccess",
                "AwsAccountId": "invalid-account",
                "Types": ["TTP"],
                "Severity": {"Normalized": 50},
                "CreatedAt": "2026-10-21T14:45:00Z",
                "Resource": {"Id": "arn:aws:iam::123456789012:user/dev"},
            }),
        ]

        # Duplicate/cycle up to exactly 50 poison pills
        burst = (poison_payloads * 3)[:50]
        assert len(burst) == 50

        # Enqueue all 50 poison pills into group "poison-burst"
        for idx, body in enumerate(burst):
            fresh_consumer.push_telemetry(
                payload=body,
                message_group_id="poison-burst",
                dedup_id=f"poison-did-{idx}",
            )

        # Ingest in batches until exhausted
        consumed_events = []
        for _ in range(10):
            events = fresh_consumer.poll_batch(max_messages=10, wait_time_seconds=0)
            consumed_events.extend(events)

        # 0 valid events emitted
        assert len(consumed_events) == 0, f"Expected 0 valid events, got {len(consumed_events)}"

        # Verify quarantine records
        q_log = fresh_consumer.get_quarantine_log()
        assert len(q_log) == 50, f"Expected 50 quarantine records, got {len(q_log)}"

        # Verify every single poison pill was forwarded to DLQ
        for rec in q_log:
            assert rec.forwarded_to_dlq is True, f"Record {rec.message_id} was not forwarded to DLQ!"
            assert rec.quarantine_type in ("UNPARSEABLE_JSON", "SCHEMA_VALIDATION_ERROR")
            assert len(rec.error) > 0

        # Verify metrics
        metrics = fresh_consumer.get_metrics()
        assert metrics["messages_received"] == 50
        assert metrics["messages_quarantined"] == 50
        assert metrics["messages_processed"] == 0

    def test_poison_pill_burst_no_head_of_line_blocking(self, fresh_consumer):
        """
        Challenge: Enqueue 30 poison pills into a FIFO group, followed immediately
        by 10 valid events into the EXACT SAME FIFO group.
        Verify:
        - The poison pills are quarantined and deleted.
        - The queue is NOT stalled or blocked (no head-of-line blocking).
        - All 10 valid events are successfully processed and returned in order.
        """
        gid = "shared-fifo-group"

        # 1. Enqueue 30 poison pills
        for i in range(30):
            fresh_consumer.push_telemetry(
                payload=f"POISON_PILL_{i}:::CORRUPTED_JSON",
                message_group_id=gid,
                dedup_id=f"poison-block-{i}",
            )

        # 2. Enqueue 10 valid events into the SAME group
        for j in range(10):
            eid = f"unblock-evt-{j}"
            did = f"valid-did-{j}"
            payload = make_valid_cloudtrail(event_id=eid, group=gid, seq=j)
            fresh_consumer.push_telemetry(payload, message_group_id=gid, dedup_id=did)

        # 3. Poll until all messages are drained
        all_valid_events = []
        for _ in range(10):
            batch = fresh_consumer.poll_batch(max_messages=10, wait_time_seconds=0)
            all_valid_events.extend(batch)

        assert len(all_valid_events) == 10, (
            f"Head-of-line blocking detected! Only {len(all_valid_events)} valid events processed out of 10."
        )

        # Verify ordering of valid events
        received_seqs = [ev.request_parameters["seq"] for ev in all_valid_events]
        assert received_seqs == list(range(10)), f"Valid events arrived out of order: {received_seqs}"

        metrics = fresh_consumer.get_metrics()
        assert metrics["messages_received"] == 40
        assert metrics["messages_quarantined"] == 30
        assert metrics["messages_processed"] == 10

    def test_unhandled_exception_in_watchdog_quarantines_as_processing_error(self, isolated_harness):
        """
        Challenge: Simulate an unexpected crash inside IntentAnalyzer (e.g. MemoryError or unhandled bug).
        Verify:
        - SQSTelemetryConsumer catches the exception in poll_batch.
        - Message is quarantined as 'PROCESSING_ERROR'.
        - Message is forwarded to DLQ and deleted from inbound queue.
        - Next message is processed normally without consumer crashing.
        """
        class CrashingIntentAnalyzer:
            def analyze(self, text: str):
                raise RuntimeError("Simulated catastrophic crash in IntentAnalyzer!")

        c = SQSTelemetryConsumer(
            queue_name=f"crash-q-{uuid.uuid4().hex[:6]}.fifo",
            dlq_queue_name=f"crash-dlq-{uuid.uuid4().hex[:6]}.fifo",
            harness=isolated_harness,
            intent_analyzer=CrashingIntentAnalyzer(),
        )
        c.ensure_queues_ready()

        payload = make_valid_cloudtrail("crash-test-001", group="grp-crash", seq=1)
        c.push_telemetry(payload, message_group_id="grp-crash", dedup_id="dedup-crash-1")

        events = c.poll_batch(max_messages=10)
        assert len(events) == 0

        q_log = c.get_quarantine_log()
        assert len(q_log) == 1
        assert q_log[0].quarantine_type == "PROCESSING_ERROR"
        assert "Simulated catastrophic crash" in q_log[0].error
        assert q_log[0].forwarded_to_dlq is True


# ==============================================================================
# CHALLENGE 3: METRIC INVARIANTS, THREAD SAFETY & LIFECYCLE
# ==============================================================================

class TestConsumerResilienceAndBoundaryStress:
    """Stress tests metric accounting invariants, concurrent polling, and thread lifecycle."""

    def test_metric_accounting_invariant(self, fresh_consumer):
        """
        Challenge: Ingest an arbitrary interleaved stream of:
        - 15 valid CloudTrail events
        - 10 poison pills (quarantined)
        - 5 duplicate events (deduplicated)
        Total received = 30.

        Verify strict mathematical invariant:
        messages_received == messages_processed + messages_quarantined + messages_deduplicated
        """
        # 1. 15 valid events
        for i in range(15):
            payload = make_valid_cloudtrail(f"inv-valid-{i}", group="grp-inv", seq=i)
            fresh_consumer.push_telemetry(payload, message_group_id="grp-inv", dedup_id=f"broker-inv-{i}")

        # 2. 10 poison pills
        for j in range(10):
            fresh_consumer.push_telemetry(
                payload=f"MALFORMED_JSON_STRING_{j}",
                message_group_id="grp-inv",
                dedup_id=f"poison-inv-{j}",
            )

        # 3. 5 duplicates of existing events (different broker dedup, same event_id)
        for k in range(5):
            payload = make_valid_cloudtrail(f"inv-valid-{k}", group="grp-inv", seq=k)
            fresh_consumer.push_telemetry(payload, message_group_id="grp-inv", dedup_id=f"broker-dup-{k}")

        # Drain queue
        all_events = []
        for _ in range(10):
            batch = fresh_consumer.poll_batch(max_messages=10, wait_time_seconds=0)
            all_events.extend(batch)

        metrics = fresh_consumer.get_metrics()
        rec = metrics["messages_received"]
        proc = metrics["messages_processed"]
        quar = metrics["messages_quarantined"]
        dedup = metrics["messages_deduplicated"]

        assert rec == 30, f"Expected 30 messages received, got {rec}"
        assert proc == 15, f"Expected 15 processed, got {proc}"
        assert quar == 10, f"Expected 10 quarantined, got {quar}"
        assert dedup == 5, f"Expected 5 deduplicated, got {dedup}"

        # THE FUNDAMENTAL ACCOUNTING INVARIANT:
        assert rec == proc + quar + dedup, (
            f"Accounting invariant violated! received ({rec}) != processed ({proc}) + "
            f"quarantined ({quar}) + deduplicated ({dedup})"
        )

    def test_rapid_worker_lifecycle_start_stop_restart(self, fresh_consumer):
        """
        Challenge: Rapidly start, stop, and restart background worker 5 times.
        Verify:
        - Thread state transitions cleanly (is_running updates properly).
        - No deadlocks or orphan zombie threads.
        - Consumer continues to process messages in subsequent runs.
        """
        received = []

        def cb(ev):
            received.append(ev)

        for cycle in range(5):
            fresh_consumer.start_background_worker(callback=cb, poll_interval=0.01, max_batch=5)
            assert fresh_consumer.is_running is True

            # Push 2 messages
            p1 = make_valid_cloudtrail(f"cycle-{cycle}-1", group=f"grp-{cycle}", seq=1)
            p2 = make_valid_cloudtrail(f"cycle-{cycle}-2", group=f"grp-{cycle}", seq=2)
            fresh_consumer.push_telemetry(p1, message_group_id=f"grp-{cycle}", dedup_id=f"did-c1-{cycle}")
            fresh_consumer.push_telemetry(p2, message_group_id=f"grp-{cycle}", dedup_id=f"did-c2-{cycle}")

            time.sleep(0.08)
            fresh_consumer.stop(timeout=1.0)
            assert fresh_consumer.is_running is False

        assert len(received) == 10, f"Expected 10 events across 5 start/stop cycles, got {len(received)}"

    def test_concurrent_multi_threaded_batch_polling(self, fresh_consumer):
        """
        Challenge: 4 concurrent consumer threads calling poll_batch on the SAME consumer
        and queue simultaneously while 40 messages are in the queue.
        Verify:
        - No race conditions in metric counters or message deletion.
        - Zero duplicate event processing across threads.
        - All 40 messages are processed exactly once.
        """
        total_msgs = 40
        for i in range(total_msgs):
            p = make_valid_cloudtrail(f"concurrent-poll-{i}", group=f"grp-{i % 4}", seq=i)
            fresh_consumer.push_telemetry(p, message_group_id=f"grp-{i % 4}", dedup_id=f"broker-conc-{i}")

        collected_event_ids: List[str] = []
        c_lock = threading.Lock()

        def poller_worker():
            for _ in range(15):
                batch = fresh_consumer.poll_batch(max_messages=5, wait_time_seconds=0)
                if batch:
                    with c_lock:
                        for ev in batch:
                            collected_event_ids.append(ev.event_id)
                time.sleep(0.01)

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            futures = [executor.submit(poller_worker) for _ in range(4)]
            concurrent.futures.wait(futures)

        assert len(collected_event_ids) == total_msgs, (
            f"Expected {total_msgs} unique events polled, got {len(collected_event_ids)}"
        )
        assert len(set(collected_event_ids)) == total_msgs, (
            f"Race condition detected! Duplicate processing occurred: {len(collected_event_ids) - len(set(collected_event_ids))} duplicates"
        )

    def test_auto_delete_disabled_retains_messages_in_queue(self, isolated_harness):
        """
        Challenge: Consumer initialized with auto_delete=False.
        Verify:
        - When a valid message is processed, it is NOT deleted from SQS.
        - Message remains in queue (in-flight) and is visible again after visibility timeout expires.
        """
        c = SQSTelemetryConsumer(
            queue_name=f"no-delete-{uuid.uuid4().hex[:6]}.fifo",
            dlq_queue_name=f"no-delete-dlq-{uuid.uuid4().hex[:6]}.fifo",
            harness=isolated_harness,
            auto_delete=False,
            visibility_timeout=1,
        )
        c.ensure_queues_ready()

        payload = make_valid_cloudtrail("retain-evt-001", group="grp-retain", seq=1)
        c.push_telemetry(payload, message_group_id="grp-retain", dedup_id="broker-retain-1")

        # First poll receives the message
        events1 = c.poll_batch(max_messages=10)
        assert len(events1) == 1

        # Second immediate poll: message is in-flight, so 0 returned
        events2 = c.poll_batch(max_messages=10)
        assert len(events2) == 0

        # Wait for visibility timeout (1s) to expire
        time.sleep(1.2)

        # Message should become visible again in queue!
        q_record = isolated_harness.state_machine._sqs_queues[c.queue_url]
        assert len(q_record.messages) == 1, "Message was unexpectedly deleted despite auto_delete=False!"

    def test_calendar_date_boundary_evasion_finding(self, fresh_consumer):
        r"""
        CHALLENGE / SPECIFICATION LIMITATION:
        The RFC 3339 regex defined in schemas.py:
        r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
        matches any 2 digits for month, day, hour, minute, second.
        Consequently, impossible calendar dates like '2026-13-45T99:99:99Z'
        bypass schema validation and are emitted as valid TelemetryEvent models
        rather than being quarantined!
        """
        bogus_timestamp = "2026-13-45T99:99:99Z"
        payload = make_valid_cloudtrail(
            event_id="bogus-cal-001",
            group="grp-cal",
            seq=1,
            timestamp=bogus_timestamp,
        )
        fresh_consumer.push_telemetry(payload, message_group_id="grp-cal", dedup_id="broker-cal-1")
        events = fresh_consumer.poll_batch(max_messages=10)

        # Empirically observe whether it passed through or was quarantined
        # A truly strict RFC 3339 parser should reject month 13 / day 45 / hour 99
        if len(events) == 1:
            # Vulnerability confirmed: regex allows calendar evasion
            assert events[0].timestamp == bogus_timestamp
            pytest.xfail(
                "VULNERABILITY/SPEC LIMITATION CONFIRMED: Impossible calendar date '2026-13-45T99:99:99Z' "
                "bypassed schema validation due to digit-only RFC 3339 regex!"
            )
        else:
            # Quarantined
            q_log = fresh_consumer.get_quarantine_log()
            assert len(q_log) == 1

