from __future__ import annotations

import asyncio
import json

import pytest
from pydantic import ValidationError

from app.approvals import ApprovalKind, ApprovalStatus
from app.gateway import GatewayRuntime
from app.gateway_config import DeveloperOverrideRule
from app.gateway_config import load_manifest


def test_persisted_owner_policy_update_is_limited_to_the_single_overridable_risk() -> None:
    assert DeveloperOverrideRule(server="fs", tool="delete_path", policy_ids=["P-004"]).policy_ids == ["P-004"]
    with pytest.raises(ValidationError):
        DeveloperOverrideRule(server="fs", tool="delete_path", policy_ids=["P-001"])


def test_owner_policy_update_persists_review_only_rule_and_cancels_held_block(tmp_path) -> None:
    async def exercise() -> None:
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(json.dumps({
            "policy_version": "override-test",
            "servers": {"fs": {"transport": "stdio", "command": ["fixture"], "tools": {
                "delete_path": {"operation_type": "DELETE", "impact_scope": "LOCAL", "auto_allow": False},
            }}},
            "authorization": [{"match": {"server": "fs", "tool": "delete_path"}, "result": "AUTHORIZED"}],
        }), encoding="utf-8")
        runtime = GatewayRuntime(None)  # The policy update path does not start or call a downstream server.
        runtime.manifest_path = manifest_path
        runtime.manifest = load_manifest(manifest_path)
        pending = await runtime.approval_store.create_pending(
            request_id="override-policy",
            session_id="session-1",
            server_id="fs",
            tool_name="delete_path",
            arguments_fingerprint="d" * 64,
            original_arguments={"path": "C:/safe/target.txt"},
            policy_version="override-test",
            matched_policy_ids=("P-004",),
            approvable_policy_ids=frozenset({"P-004"}),
            redacted_evidence=("P-004",),
            timeout_s=20,
            kind=ApprovalKind.OVERRIDE,
        )
        result = await runtime.update_override_policy(pending.request_id, approver_id="owner-1", reason="Require review for this known maintenance action.")
        assert result["policy_updated"] is True
        assert (await runtime.approval_store.get_pending(pending.request_id)).status == ApprovalStatus.POLICY_UPDATED
        assert load_manifest(manifest_path).developer_overrides == [
            DeveloperOverrideRule(server="fs", tool="delete_path", policy_ids=["P-004"]),
        ]

    asyncio.run(exercise())
