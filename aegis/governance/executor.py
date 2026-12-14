"""
aegis/governance/executor.py
Static Boto3 Remediation Executor & State Transition Verifier (AC8).
Executes pre-approved, deterministic AWS SDK mutations and verifies post-state invariants.
Enforces Architectural Decision AD-001: Zero Arbitrary Code Generation.
"""

from datetime import datetime, timezone
import hashlib
import json
import logging
import time
from typing import Any, Dict, Optional
from pydantic import BaseModel, Field

from aegis.aws.harness import AegisAWSHarness, get_harness
from aegis.risk.declarative_remediation import RemediationProposal

logger = logging.getLogger("aegis.governance.executor")


class RemediationExecutionOutcome(BaseModel):
    """Immutable report of a remediation execution action and post-state audit."""

    execution_id: str
    incident_id: str
    action_template: str
    target_resource_arn: str
    target_user: str
    target_access_key_id: str
    pre_state_status: str
    pre_state_hash: str
    post_state_status: str
    post_state_hash: str
    execution_status: str  # "SUCCESS" | "FAILED" | "VERIFICATION_MISMATCH"
    duration_ms: float
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    details: str = ""


class StaticBoto3Executor:
    """
    Deterministic cloud state mutation handler executing pre-compiled Boto3 actions.
    Guarantees that no dynamic string code is evaluated at runtime.
    """

    def __init__(self, harness: Optional[AegisAWSHarness] = None):
        self.harness = harness or get_harness()

    def _get_iam_client(self) -> Any:
        """Retrieves IAM client from harness flexibly."""
        if hasattr(self.harness, "get_client"):
            return self.harness.get_client("iam")
        elif hasattr(self.harness, "get_iam_client"):
            return self.harness.get_iam_client()
        elif hasattr(self.harness, "iam_client"):
            return self.harness.iam_client
        raise AttributeError("Harness does not provide IAM client access.")

    def execute_disable_iam_access_key(
        self,
        proposal: RemediationProposal,
        execution_id: Optional[str] = None,
    ) -> RemediationExecutionOutcome:
        """
        Executes the DISABLE_IAM_ACCESS_KEY catalog template.
        1. Queries Floci/AWS state to capture pre-state and compute pre_state_hash.
        2. Calls update_access_key(UserName=..., AccessKeyId=..., Status='Inactive').
        3. Queries Floci/AWS state to verify post-state is 'Inactive'.
        4. Returns execution outcome with audit hashes.
        """
        start_time = time.time()
        client = self._get_iam_client()
        exec_id = execution_id or f"exec-{int(start_time * 1000)}"

        user_name = proposal.parameters.get("user_name", proposal.target_user)
        key_id = proposal.parameters.get("access_key_id", "")
        if not key_id:
            raise ValueError(f"RemediationProposal missing required parameter 'access_key_id'")

        # Ensure client aligns with where the key actually lives (in-memory state machine vs live Floci endpoint)
        if hasattr(self.harness, "state_machine") and self.harness.state_machine:
            try:
                keys_res = client.list_access_keys(UserName=user_name)
                key_list = keys_res.get("AccessKeyMetadata", [])
                if not any(k.get("AccessKeyId") == key_id for k in key_list):
                    from aegis.aws.harness import LocalAWSClientProxy
                    client = LocalAWSClientProxy(
                        service_name="iam",
                        state_machine=self.harness.state_machine,
                        region_name=getattr(self.harness, "region_name", "ap-south-1"),
                    )
            except Exception:
                from aegis.aws.harness import LocalAWSClientProxy
                client = LocalAWSClientProxy(
                    service_name="iam",
                    state_machine=self.harness.state_machine,
                    region_name=getattr(self.harness, "region_name", "ap-south-1"),
                )

        # 1. Capture Pre-State
        try:
            keys_res = client.list_access_keys(UserName=user_name)
            key_list = keys_res.get("AccessKeyMetadata", [])
            target_key_meta = next((k for k in key_list if k.get("AccessKeyId") == key_id), None)
            pre_status = target_key_meta.get("Status", "UNKNOWN") if target_key_meta else "NOT_FOUND"
        except Exception as e:
            pre_status = f"ERROR_{type(e).__name__}"

        pre_state_payload = json.dumps({
            "access_key_id": key_id,
            "status": pre_status,
            "user_name": user_name,
        }, sort_keys=True)
        pre_state_hash = hashlib.sha256(pre_state_payload.encode("utf-8")).hexdigest()

        # 2. Execute Mutation (Zero Arbitrary Code Generation)
        try:
            update_res = client.update_access_key(
                UserName=user_name,
                AccessKeyId=key_id,
                Status="Inactive",
            )
            http_status = update_res.get("ResponseMetadata", {}).get("HTTPStatusCode", 200)
            if http_status not in (200, 204):
                raise RuntimeError(f"AWS API returned non-success HTTP status code: {http_status}")
        except Exception as e:
            logger.error("[REMEDIATION FAILED] Mutation failed for %s/%s: %s", user_name, key_id, e)
            duration_ms = round((time.time() - start_time) * 1000, 2)
            return RemediationExecutionOutcome(
                execution_id=exec_id,
                incident_id=proposal.incident_id,
                action_template=proposal.template_id,
                target_resource_arn=proposal.target_resource_arn,
                target_user=user_name,
                target_access_key_id=key_id,
                pre_state_status=pre_status,
                pre_state_hash=pre_state_hash,
                post_state_status="UNCHANGED",
                post_state_hash=pre_state_hash,
                execution_status="FAILED",
                duration_ms=duration_ms,
                details=f"AWS Boto3 mutation failed: {str(e)}",
            )

        # 3. Verify Post-State Invariant Transition (Active -> Inactive)
        try:
            post_keys_res = client.list_access_keys(UserName=user_name)
            post_key_list = post_keys_res.get("AccessKeyMetadata", [])
            post_target_meta = next((k for k in post_key_list if k.get("AccessKeyId") == key_id), None)
            post_status = post_target_meta.get("Status", "UNKNOWN") if post_target_meta else "NOT_FOUND"
        except Exception as e:
            post_status = f"ERROR_{type(e).__name__}"

        post_state_payload = json.dumps({
            "access_key_id": key_id,
            "status": post_status,
            "user_name": user_name,
        }, sort_keys=True)
        post_state_hash = hashlib.sha256(post_state_payload.encode("utf-8")).hexdigest()
        duration_ms = round((time.time() - start_time) * 1000, 2)

        if post_status != "Inactive":
            logger.critical(
                "[STATE VERIFICATION MISMATCH] Key %s expected 'Inactive' but found '%s'",
                key_id,
                post_status,
            )
            return RemediationExecutionOutcome(
                execution_id=exec_id,
                incident_id=proposal.incident_id,
                action_template=proposal.template_id,
                target_resource_arn=proposal.target_resource_arn,
                target_user=user_name,
                target_access_key_id=key_id,
                pre_state_status=pre_status,
                pre_state_hash=pre_state_hash,
                post_state_status=post_status,
                post_state_hash=post_state_hash,
                execution_status="VERIFICATION_MISMATCH",
                duration_ms=duration_ms,
                details=f"Post-state verification mismatch: Status is '{post_status}' instead of 'Inactive'.",
            )

        logger.info(
            "[REMEDIATION VERIFIED] Target key %s status transitioned '%s' -> 'Inactive' in %.2f ms",
            key_id,
            pre_status,
            duration_ms,
        )

        return RemediationExecutionOutcome(
            execution_id=exec_id,
            incident_id=proposal.incident_id,
            action_template=proposal.template_id,
            target_resource_arn=proposal.target_resource_arn,
            target_user=user_name,
            target_access_key_id=key_id,
            pre_state_status=pre_status,
            pre_state_hash=pre_state_hash,
            post_state_status="Inactive",
            post_state_hash=post_state_hash,
            execution_status="SUCCESS",
            duration_ms=duration_ms,
            details=f"Target key {key_id} status successfully transitioned from '{pre_status}' to 'Inactive'.",
        )
