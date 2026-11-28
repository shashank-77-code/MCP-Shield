from __future__ import annotations

import pytest

from app.downstream import DownstreamConnectionManager
from app.gateway_config import GatewayManifest


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


class _FakeTool:
    def __init__(self, name: str) -> None:
        self.name = name
        self.input_schema = {"type": "object", "properties": {}}


class _FakeClient:
    created: list["_FakeClient"] = []

    def __init__(self, parameters, *, mode: str, read_timeout_seconds: int) -> None:
        self.parameters = parameters
        self.mode = mode
        self.read_timeout_seconds = read_timeout_seconds
        type(self).created.append(self)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args) -> None:
        return None

    async def list_tools(self):
        names = (
            ["read_text_file"]
            if self.parameters.command == "filesystem-server"
            else ["get_file_contents", "get_commit", "get_latest_release"]
        )
        return type("ListedTools", (), {"tools": [_FakeTool(name) for name in names]})()


@pytest.mark.anyio
async def test_stdio_downstreams_use_legacy_handshake_and_discover_filesystem_and_github_tools(monkeypatch) -> None:
    import app.downstream as downstream_module

    _FakeClient.created.clear()
    monkeypatch.setattr(downstream_module, "Client", _FakeClient)
    manifest = GatewayManifest.model_validate({
        "policy_version": "stdio-legacy-compat",
        "servers": {
            "filesystem": {
                "transport": "stdio",
                "command": ["filesystem-server"],
                "tools": {
                    "read_text_file": {"operation_type": "READ", "impact_scope": "LOCAL"}
                },
            },
            "github": {
                "transport": "stdio",
                "protocol_mode": "legacy",
                "command": ["github-mcp-server"],
                "tools": {
                    name: {"operation_type": "READ", "impact_scope": "PROJECT"}
                    for name in ("get_file_contents", "get_commit", "get_latest_release")
                },
            },
        },
    })
    manager = DownstreamConnectionManager()
    try:
        await manager.start(manifest)
        assert [client.mode for client in _FakeClient.created] == ["auto", "legacy"]
        assert set(manager.tools) == {
            "filesystem__read_text_file",
            "github__get_file_contents",
            "github__get_commit",
            "github__get_latest_release",
        }
    finally:
        await manager.stop()
