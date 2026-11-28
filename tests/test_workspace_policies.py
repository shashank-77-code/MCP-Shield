from types import SimpleNamespace

from app.gateway_config import Authorization, GatewayManifest, ToolManifest
from app.security_context import build_security_context


def _manifest(paths: list[str]) -> GatewayManifest:
    return GatewayManifest.model_validate({
        "policy_version": "workspace-test",
        "allowed_repos": ["octo/safe-repo"],
        "github_workspaces": [{
            "repository": "octo/safe-repo",
            "paths": paths,
            "permissions": {"read": "allow", "create": "deny", "edit": "deny", "delete": "deny", "settings": "deny"},
        }],
        "servers": {"github": {"transport": "stdio", "command": ["fixture"], "tools": {
            "get_file_contents": {
                "operation_type": "READ", "impact_scope": "PROJECT", "auto_allow": True,
                "resource_args": [{"pointer": "/owner", "kind": "REPO", "secondary_pointer": "/repo"}],
            }
        }}},
        "authorization": [{"match": {"server": "github", "tool": "get_file_contents"}, "result": "AUTHORIZED"}],
    })


def _context(paths: list[str], path: str):
    policy = ToolManifest.model_validate({
        "operation_type": "READ", "impact_scope": "PROJECT", "auto_allow": True,
        "resource_args": [{"pointer": "/owner", "kind": "REPO", "secondary_pointer": "/repo"}],
    })
    return build_security_context(
        request_id="test", session_id="session", session=SimpleNamespace(integrity="TRUSTED", confidentiality="PUBLIC", resources=[]),
        discovered=SimpleNamespace(server_id="github", tool_name="get_file_contents"), tool_policy=policy,
        arguments={"owner": "octo", "repo": "safe-repo", "path": path}, authorization=Authorization.AUTHORIZED,
        manifest=_manifest(paths),
    )


def test_workspace_folder_allows_descendants_but_not_prefix_siblings() -> None:
    assert _context(["app"], "app/main.py").resource_boundaries_satisfied
    blocked = _context(["app"], "app-secret/token.txt")
    assert not blocked.resource_boundaries_satisfied
    assert any("allowlist" in message for message in blocked.missing_fields)


def test_workspace_path_traversal_fails_closed() -> None:
    blocked = _context(["app"], "../config/secrets.json")
    assert not blocked.resource_boundaries_satisfied
    assert any("allowlist" in message for message in blocked.missing_fields)


def test_workspace_encoded_traversal_fails_closed() -> None:
    blocked = _context(["app"], "app/%2e%2e/config/secrets.json")
    assert not blocked.resource_boundaries_satisfied


def test_workspace_path_prefix_sibling_is_denied() -> None:
    blocked = _context(["app"], "app-secret/config.json")
    assert not blocked.resource_boundaries_satisfied


def test_folder_restricted_workspace_blocks_pathless_github_tools() -> None:
    policy = ToolManifest.model_validate({
        "operation_type": "READ", "impact_scope": "PROJECT", "auto_allow": True,
        "resource_args": [{"pointer": "/owner", "kind": "REPO", "secondary_pointer": "/repo"}],
    })
    context = build_security_context(
        request_id="test", session_id="session", session=SimpleNamespace(integrity="TRUSTED", confidentiality="PUBLIC", resources=[]),
        discovered=SimpleNamespace(server_id="github", tool_name="get_commit"), tool_policy=policy,
        arguments={"owner": "octo", "repo": "safe-repo"}, authorization=Authorization.AUTHORIZED,
        manifest=_manifest(["app"]),
    )
    assert not context.resource_boundaries_satisfied
