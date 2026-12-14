"""
aegis.aws: Local AWS Cloud Emulation & Attack Injection package.
Provides high-fidelity state machine, dual-mode Boto3 harness, embedded Floci server, and attack simulator.
"""

from aegis.aws.state_machine import LocalAWSStateMachine, get_state_machine
from aegis.aws.harness import AegisAWSHarness, LocalAWSClientProxy, get_harness, get_aws_client
from aegis.aws.local_floci_server import (
    start_floci_server,
    stop_floci_server,
    is_floci_server_running,
    floci_server_scope,
)
from aegis.aws.attack_generator import AttackGenerator, AttackSimulationResult

__all__ = [
    "LocalAWSStateMachine",
    "get_state_machine",
    "AegisAWSHarness",
    "LocalAWSClientProxy",
    "get_harness",
    "get_aws_client",
    "start_floci_server",
    "stop_floci_server",
    "is_floci_server_running",
    "floci_server_scope",
    "AttackGenerator",
    "AttackSimulationResult",
]
