# Official GitHub MCP Server through MCP Shield

MCP Shield can launch the official GitHub MCP Server as a local STDIO child. The intended route is:

```text
Codex → MCP Shield → official GitHub MCP Server → GitHub API
```

Do not add GitHub as a separate Codex MCP server. The included [GitHub manifest example](../config/manifest.github.example.json) enables only `get_file_contents`, `get_commit`, and `get_latest_release`, and runs the official server with its read-only mode enabled. Each tool is mapped to an explicit `allowed_repos` boundary. Repository names and tool arguments are omitted from gateway audit records; Shield records a repository placeholder and argument fingerprint. GitHub response contents are returned to the MCP client as required for these read operations, but Shield does not persist them in its audit store.

## Preserve the existing filesystem manifest

Do not replace an existing `config/manifest.json` with the GitHub-only example. Merge the GitHub server entry from the example into the existing `servers` object, add the three matching authorization entries, and put repositories you intend to expose in `allowed_repos`. Keep all existing filesystem entries, roots, and policies. The gateway rejects GitHub repository arguments that are not in that allowlist.

`protocol_mode: "legacy"` is required for this GitHub STDIO integration. It selects the stateful `initialize` handshake directly and avoids the Python SDK's newer `server/discover` probe, which this server session does not complete safely before initialization. The filesystem entry keeps its default `protocol_mode: "auto"`.

The server stanza added by the example is:

```json
"github": {
  "transport": "stdio",
  "protocol_mode": "legacy",
  "command": [
    "docker", "run", "-i", "--rm",
    "-e", "GITHUB_PERSONAL_ACCESS_TOKEN",
    "-e", "GITHUB_READ_ONLY=1",
    "-e", "GITHUB_TOOLS=get_file_contents,get_commit,get_latest_release",
    "ghcr.io/github/github-mcp-server"
  ],
  "pass_environment": ["GITHUB_PERSONAL_ACCESS_TOKEN"],
  "tools": {
    "get_file_contents": {
      "operation_type": "READ",
      "impact_scope": "PROJECT",
      "resource_args": [{"pointer": "/owner", "kind": "REPO", "secondary_pointer": "/repo"}],
      "auto_allow": true,
      "returns_untrusted_content": true
    },
    "get_commit": {
      "operation_type": "READ",
      "impact_scope": "PROJECT",
      "resource_args": [{"pointer": "/owner", "kind": "REPO", "secondary_pointer": "/repo"}],
      "auto_allow": true,
      "returns_untrusted_content": true
    },
    "get_latest_release": {
      "operation_type": "READ",
      "impact_scope": "PROJECT",
      "resource_args": [{"pointer": "/owner", "kind": "REPO", "secondary_pointer": "/repo"}],
      "auto_allow": true,
      "returns_untrusted_content": true
    }
  }
}
```

Add these authorization entries to the existing `authorization` array:

```json
{ "match": { "server": "github", "tool": "get_file_contents" }, "result": "AUTHORIZED" },
{ "match": { "server": "github", "tool": "get_commit" }, "result": "AUTHORIZED" },
{ "match": { "server": "github", "tool": "get_latest_release" }, "result": "AUTHORIZED" }
```

Set `allowed_repos` to repositories the token and Codex may access, for example `"allowed_repos": ["OWNER/REPOSITORY"]`. Do not leave the example placeholder in an active manifest.

## Windows PowerShell setup

Install and start Docker Desktop, then pull the official image:

```powershell
docker pull ghcr.io/github/github-mcp-server
```

Enter the PAT without placing it in a command or PowerShell history. The value is held in the launcher process environment and passed only to the GitHub downstream process; it is not printed or written by Shield.

```powershell
$securePat = Read-Host 'GitHub PAT' -AsSecureString
$patPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePat)
try {
    $env:GITHUB_PERSONAL_ACCESS_TOKEN = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($patPointer)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($patPointer)
}
$env:SHIELD_MANIFEST = (Resolve-Path '.\config\manifest.json').Path
.\run_mcp_shield.ps1
```

Run this from the project directory after merging the GitHub stanza into your existing manifest. Keep the launcher process open. When finished, stop the launcher and remove the PAT from that PowerShell process:

```powershell
Remove-Item Env:GITHUB_PERSONAL_ACCESS_TOKEN
Remove-Item Env:SHIELD_MANIFEST
```

Use a fine-grained PAT limited to the selected repositories with read-only contents and metadata permissions. Do not put it in `SHIELD_CLIENT_TOKEN`, `SHIELD_APPROVER_TOKEN`, `SHIELD_APPROVER_TOKENS`, the manifest, or Codex's MCP configuration.

## Mutations and approval

This initial GitHub configuration does not expose mutation tools, and the official server is started in read-only mode. Unmapped GitHub tools remain inaccessible through Shield. The gateway policy now sends tools explicitly marked as mutations with `APPROVAL_REQUIRED` authorization to the authenticated review flow; local gateway tests exercise that flow with a deterministic downstream double, while existing tests cover real STDIO forwarding and approval API authentication separately. To enable a GitHub mutation later, remove upstream read-only mode only after adding an explicit tool mapping with `operation_type` set to `WRITE`, `DELETE`, `EXECUTE`, or `PERMISSION_MODIFY`, `auto_allow: false`, an exact repository boundary, and `APPROVAL_REQUIRED` authorization. Do not automatically enable destructive operations.

## Verification boundary

The GitHub-specific regression tests use a deterministic downstream double and do not call GitHub. Existing generic tests cover Shield's STDIO transport. A real GitHub discovery and API call requires Docker and a valid PAT. Do not treat passing fixture tests as proof that a real GitHub account, token scope, repository permission, or official image version has been verified. The image reference is not digest-pinned, so review and pin an approved image digest before production use.
