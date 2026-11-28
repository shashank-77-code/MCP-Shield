from __future__ import annotations

"""Durable, manifest-preserving GitHub workspace policy overlays."""

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .gateway_config import GatewayManifest, GitHubWorkspacePolicy


class WorkspaceChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str
    changed_at: datetime
    workspaces: list[GitHubWorkspacePolicy]


class WorkspaceOverlay(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int = 1
    changes: list[WorkspaceChange] = Field(default_factory=list)

    @property
    def active_workspaces(self) -> list[GitHubWorkspacePolicy]:
        return self.changes[-1].workspaces if self.changes else []


class WorkspacePolicyStore:
    """Keep self-service policy state beside, not inside, operator manifests.

    The original manifest is never overwritten. Each activation writes a complete
    validated overlay atomically and keeps the immediately previous file as a
    rollback artifact.
    """

    def __init__(self, manifest_path: Path) -> None:
        self.path = manifest_path.with_suffix(manifest_path.suffix + ".workspaces.json")
        self.backup_path = self.path.with_suffix(self.path.suffix + ".bak")

    def read(self) -> WorkspaceOverlay:
        if not self.path.exists():
            return WorkspaceOverlay()
        try:
            return WorkspaceOverlay.model_validate_json(self.path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError("workspace policy overlay is invalid") from exc

    def apply(self, manifest: GatewayManifest) -> GatewayManifest:
        overlay = self.read()
        workspaces = overlay.active_workspaces
        if not workspaces:
            return manifest
        raw = manifest.model_dump(mode="json")
        raw["github_workspaces"] = [workspace.model_dump(mode="json") for workspace in workspaces]
        raw["allowed_repos"] = sorted(set(raw.get("allowed_repos", [])) | {workspace.repository for workspace in workspaces})
        return GatewayManifest.model_validate(raw)

    def history(self) -> list[dict[str, Any]]:
        return [
            {"actor_id": change.actor_id, "changed_at": change.changed_at.isoformat(), "workspace_count": len(change.workspaces)}
            for change in self.read().changes
        ]

    def activate(self, manifest: GatewayManifest, workspaces: list[GitHubWorkspacePolicy], *, actor_id: str) -> GatewayManifest:
        # Validate the effective configuration before touching disk.
        raw = manifest.model_dump(mode="json")
        raw["github_workspaces"] = [workspace.model_dump(mode="json") for workspace in workspaces]
        raw["allowed_repos"] = sorted(set(raw.get("allowed_repos", [])) | {workspace.repository for workspace in workspaces})
        effective = GatewayManifest.model_validate(raw)
        overlay = self.read()
        overlay.changes.append(WorkspaceChange(
            actor_id=actor_id,
            changed_at=datetime.now(timezone.utc),
            workspaces=workspaces,
        ))
        encoded = overlay.model_dump_json(indent=2) + "\n"
        replacement = self.path.with_suffix(self.path.suffix + ".new")
        replacement.write_text(encoded, encoding="utf-8", newline="\n")
        if self.path.exists():
            self.backup_path.write_bytes(self.path.read_bytes())
        os.replace(replacement, self.path)
        return effective

    def rollback(self, manifest: GatewayManifest, *, actor_id: str) -> GatewayManifest:
        overlay = self.read()
        if len(overlay.changes) < 2:
            raise ValueError("no prior workspace policy version is available")
        overlay.changes.pop()
        encoded = overlay.model_dump_json(indent=2) + "\n"
        replacement = self.path.with_suffix(self.path.suffix + ".new")
        replacement.write_text(encoded, encoding="utf-8", newline="\n")
        self.backup_path.write_bytes(self.path.read_bytes())
        os.replace(replacement, self.path)
        return self.apply(manifest)
