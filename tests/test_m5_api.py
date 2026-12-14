"""
tests/test_m5_api.py
Integration test suite for AegisOS FastAPI application & pipeline handlers (Milestone M5).
Directly tests async endpoints (get_system_status, trigger_attack, execute_remediation, reset_system)
and DTPG graph generation with zero reliance on optional testclient libraries.
"""

import os
import sys
import pytest

# Ensure project root is in path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from app import (
    APP_STATE,
    AttackRequest,
    RemediateRequest,
    execute_remediation,
    generate_dtpg_topology,
    get_system_status,
    reset_system,
    serve_index,
)


@pytest.fixture(autouse=True)
def reset_state():
    APP_STATE.reset()
    yield
    APP_STATE.reset()


@pytest.mark.anyio
class TestAegisAPIHandlers:
    async def test_serve_index_returns_html(self):
        res = await serve_index()
        assert res.status_code == 200
        assert "AegisOS" in res.body.decode("utf-8")
        assert "Directed Temporal Provenance Graph" in res.body.decode("utf-8")

    async def test_get_system_status_initial(self):
        data = await get_system_status()
        assert data["status"] == "ONLINE"
        assert data["system_status"] == "IDLE"
        assert data["blast_radius_index"] == 0.0
        assert "dtpg" in data
        assert len(data["dtpg"]["nodes"]) == 4
        assert len(data["audit_ledger"]) >= 1  # Genesis block

    async def test_e2e_attack_and_remediation_lifecycle(self):
        # 1. Trigger Attack
        attack_req = AttackRequest(user_name="compromised-dev", use_cli=False)
        from app import trigger_attack
        attack_res = await trigger_attack(attack_req)

        assert attack_res["success"] is True
        assert attack_res["blast_radius_index"] == 72.00
        assert attack_res["risk_level"] == "CRITICAL"
        assert "T1098.001" in attack_res["mitre_techniques"]
        assert attack_res["hil_state"] == "PENDING_APPROVAL"
        assert attack_res["proposal"]["template_id"] == "DISABLE_IAM_ACCESS_KEY"

        # Check status reflects attack state
        status_data = await get_system_status()
        assert status_data["system_status"] == "AWAITING_HIL"
        assert status_data["blast_radius_index"] == 72.00

        # Check DTPG graph nodes and edges
        dtpg = status_data["dtpg"]
        assert len(dtpg["nodes"]) == 4
        assert len(dtpg["edges"]) == 3
        assert dtpg["edges"][0]["animated"] is True

        # 2. Execute Remediation (M6 HIL Approval)
        remed_req = RemediateRequest(
            operator_id="secops-lead@enterprise.cloud",
            token="APPROVED",
            operator_role="SecOps Lead",
        )
        remed_res = await execute_remediation(remed_req)

        assert remed_res["success"] is True
        assert remed_res["outcome"]["post_state_status"] == "Inactive"
        assert remed_res["outcome"]["execution_status"] == "SUCCESS"
        assert remed_res["ledger_block"]["index"] >= 1
        assert len(remed_res["ledger_block"]["block_hash"]) == 64

        # Verify status transitioned to REMEDIATED
        post_status = await get_system_status()
        assert post_status["system_status"] == "REMEDIATED"

        # 3. Reset System
        reset_res = await reset_system()
        assert reset_res["success"] is True
        assert reset_res["status"] == "IDLE"

        idle_status = await get_system_status()
        assert idle_status["system_status"] == "IDLE"
