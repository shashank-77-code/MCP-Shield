from __future__ import annotations

import asyncio
import json
from pathlib import Path
import pytest
from mcp.server.lowlevel.server import Server
from mcp.types import CallToolResult, TextContent

from app.approvals import OverrideScope
from app.downstream import DiscoveredTool, DownstreamConnectionManager
from app.gateway import GatewayRuntime, bind_client_principal, reset_client_principal
from app.gateway_audit import gateway_audit
from app.gateway_config import GatewayManifest, load_manifest


ROOT = Path(__file__).resolve().parents[1]
CLIENT_TOKEN = "github-fixture-client-token-with-sufficient-entropy"
APPROVER_TOKEN = "github-fixture-approver-token-with-sufficient-entropy"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def _manifest(tmp_path: Path, *, mutation: bool = True) -> Path:
    tools = {
        "get_file_contents": {
            "operation_type": "READ",
            "impact_scope": "PROJECT",
            "resource_args": [{"pointer": "/owner", "kind": "REPO", "secondary_pointer": "/repo"}],
            "auto_allow": True,
            "returns_untrusted_content": True,
        }
    }
    authorization = [
        {"match": {"server": "github", "tool": "get_file_contents"}, "result": "AUTHORIZED"}
    ]
    if mutation:
        tools["create_branch"] = {
            "operation_type": "WRITE",
            "impact_scope": "PROJECT",
            "resource_args": [{"pointer": "/owner", "kind": "REPO", "secondary_pointer": "/repo"}],
            "auto_allow": False,
            "description": "Create a branch only after authenticated human approval.",
        }
        authorization.append(
            {"match": {"server": "github", "tool": "create_branch"}, "result": "APPROVAL_REQUIRED"}
        )
    data = {
        "policy_version": "github-fixture-test",
        "allowed_repos": ["octo/safe-repo"],
        "approval": {"timeout_s": 5, "grant_ttl_s": 3},
        "servers": {
            "github": {
                "transport": "stdio",
                "command": ["fixture-github-mcp"],
                "pass_environment": ["GITHUB_PERSONAL_ACCESS_TOKEN"],
                "tools": tools,
            }
        },
        "authorization": authorization,
    }
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _schema(name: str) -> dict[str, object]:
    props: dict[str, object] = {
        "owner": {"type": "string", "minLength": 1},
        "repo": {"type": "string", "minLength": 1},
    }
    required = ["owner", "repo"]
    if name == "get_file_contents":
        props["path"] = {"type": "string"}
        required.append("path")
    else:
        props["branch"] = {"type": "string", "minLength": 1}
        required.append("branch")
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


def _make_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, fail: bool = False) -> GatewayRuntime:
    manifest_path = _manifest(tmp_path, mutation=not fail)
    runtime = GatewayRuntime(Server("github-test"))
    runtime.manifest = load_manifest(manifest_path)
    runtime.approver_tokens = {"ops": APPROVER_TOKEN}
    runtime.downstream.tools = {
        f"github__{name}": DiscoveredTool("github", name, _schema(name), f"github__{name}")
        for name in runtime.manifest.servers["github"].tools
    }
    runtime.downstream.clients["github"] = object()  # The call method below is the deterministic test double.
    monkeypatch.setenv("GITHUB_PERSONAL_ACCESS_TOKEN", "fixture-token-never-a-real-secret")
    return runtime


@pytest.mark.anyio
async def test_github_gateway_read_scope_approval_and_audit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def exercise() -> None:
        runtime = _make_runtime(tmp_path, monkeypatch)
        forwarded: list[tuple[str, dict[str, object]]] = []

        async def downstream_call(server_id: str, tool_name: str, arguments: dict[str, object]) -> CallToolResult:
            forwarded.append((tool_name, dict(arguments)))
            return CallToolResult(content=[TextContent(type="text", text="fixture repository content")])

        runtime.downstream.call = downstream_call  # type: ignore[method-assign]
        context = bind_client_principal(CLIENT_TOKEN)
        try:
            exposed = {tool.name for tool in runtime.list_tools()}
            assert {"github__get_file_contents", "github__create_branch"}.issubset(exposed)
            session_id = (await runtime.create_session())["session_id"]

            result = await runtime.dispatch_tool("github__get_file_contents", {
                "owner": "octo", "repo": "safe-repo", "path": "README.md", "shield_session_id": session_id,
            })
            assert not result.is_error
            assert forwarded == [("get_file_contents", {"owner": "octo", "repo": "safe-repo", "path": "README.md"})]

            outside = await runtime.dispatch_tool("github__get_file_contents", {
                "owner": "octo", "repo": "other-repo", "path": "README.md", "shield_session_id": session_id,
            })
            assert outside.is_error
            assert len(forwarded) == 1

            mutation = asyncio.create_task(runtime.dispatch_tool("github__create_branch", {
                "owner": "octo", "repo": "safe-repo", "branch": "feature/test", "shield_session_id": session_id,
            }))
            pending = None
            for _ in range(200):
                records = await runtime.approval_store.list_pending()
                if records:
                    pending = records[-1]
                    break
                await asyncio.sleep(0.01)
            assert pending is not None
            assert len(forwarded) == 1  # No forwarding before approval.
            await runtime.decide_approval(
                pending.request_id,
                approved=True,
                approver_id="ops",
                reason="Reviewed repository branch change.",
                scope=OverrideScope.ONCE,
            )
            write_result = await asyncio.wait_for(mutation, timeout=5)
            assert not write_result.is_error
            assert [name for name, _ in forwarded] == ["get_file_contents", "create_branch"]

            events = await gateway_audit.snapshot()
            relevant = [event for event in events if event.session_id == session_id]
            serialized = json.dumps([event.model_dump(mode="json") for event in relevant])
            assert "fixture-token-never-a-real-secret" not in serialized
            assert "safe-repo" not in serialized
            assert any(event.event_type.value == "POLICY_DECISION" and event.decision == "BLOCK" and "P-001" in event.matched_policy_ids for event in relevant)
            assert any(event.event_type.value == "APPROVAL_GRANTED" and event.forwarding_status == "NOT_FORWARDED" for event in relevant)
            assert sum(event.event_type.value == "FORWARDED" and event.tool_name == "create_branch" for event in relevant) == 1
        finally:
            reset_client_principal(context)

    await exercise()


def test_github_environment_passthrough_requires_token_and_excludes_shield_tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_PERSONAL_ACCESS_TOKEN", raising=False)
    monkeypatch.setenv("SHIELD_CLIENT_TOKEN", "shield-client-only-test")
    monkeypatch.setenv("SHIELD_APPROVER_TOKENS", "shield-approver-only-test")
    manifest = GatewayManifest.model_validate({
        "policy_version": "env-test",
        "servers": {
            "github": {
                "transport": "stdio",
                "command": ["docker", "run"],
                "pass_environment": ["GITHUB_PERSONAL_ACCESS_TOKEN"],
                "tools": {},
            }
        },
    })
    with pytest.raises(ValueError, match="GITHUB_PERSONAL_ACCESS_TOKEN is not configured"):
        DownstreamConnectionManager._child_environment({}, manifest.servers["github"].pass_environment)
    with pytest.raises(ValueError):
        GatewayManifest.model_validate({
            "policy_version": "bad-env",
            "servers": {
                "github": {
                    "transport": "stdio",
                    "command": ["docker", "run"],
                    "pass_environment": ["SHIELD_CLIENT_TOKEN"],
                    "tools": {},
                }
            },
        })
    monkeypatch.setenv("GITHUB_PERSONAL_ACCESS_TOKEN", "fixture-token")
    child_env = DownstreamConnectionManager._child_environment({}, ["GITHUB_PERSONAL_ACCESS_TOKEN"])
    assert child_env["GITHUB_PERSONAL_ACCESS_TOKEN"] == "fixture-token"
    assert "SHIELD_CLIENT_TOKEN" not in child_env
    assert "SHIELD_APPROVER_TOKENS" not in child_env


@pytest.mark.anyio
async def test_github_downstream_failure_fails_closed_and_is_audited(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def exercise() -> None:
        runtime = _make_runtime(tmp_path, monkeypatch, fail=True)

        async def failed_call(server_id: str, tool_name: str, arguments: dict[str, object]) -> CallToolResult:
            raise RuntimeError("simulated GitHub credential or service failure")

        runtime.downstream.call = failed_call  # type: ignore[method-assign]
        context = bind_client_principal(CLIENT_TOKEN)
        try:
            session_id = (await runtime.create_session())["session_id"]
            result = await runtime.dispatch_tool("github__get_file_contents", {
                "owner": "octo", "repo": "safe-repo", "path": "README.md", "shield_session_id": session_id,
            })
            assert result.is_error
            events = await gateway_audit.snapshot()
            relevant = [event for event in events if event.session_id == session_id]
            assert any(event.event_type.value == "FORWARDED" and event.tool_name == "get_file_contents" for event in relevant)
            assert any(event.event_type.value == "DOWNSTREAM_ERROR" and event.forwarding_status == "FORWARDED" for event in relevant)
            serialized = json.dumps([event.model_dump(mode="json") for event in relevant])
            assert "fixture-token-never-a-real-secret" not in serialized
            assert "safe-repo" not in serialized
        finally:
            reset_client_principal(context)

    await exercise()


def test_checked_in_github_example_is_strict_read_only_and_repository_scoped() -> None:
    manifest = load_manifest(ROOT / "config" / "manifest.github.example.json")
    server = manifest.servers["github"]
    assert server.protocol_mode == "legacy"
    assert server.pass_environment == ["GITHUB_PERSONAL_ACCESS_TOKEN"]
    assert "GITHUB_READ_ONLY=1" in server.command
    assert "GITHUB_TOOLS=get_file_contents,get_commit,get_latest_release" in server.command
    assert set(server.tools) == {"get_file_contents", "get_commit", "get_latest_release"}
    assert all(tool.operation_type.value == "READ" and tool.auto_allow for tool in server.tools.values())
    assert all(tool.resource_args[0].secondary_pointer == "/repo" for tool in server.tools.values())

