"""Operator-facing output: redacted logging and structured run reports.

Everything that leaves the process passes through :class:`SafeLogger` or
:meth:`RunReport.write`, both of which apply the registered secret redactor.  A
report contains key names, counts, statuses, timings, paths and encrypted-archive
checksums only.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

from .fileops import write_private_text
from .models import Check, Status
from .redaction import SecretRedactor

_LEVELS = {
    "debug": 10,
    "info": 20,
    "warning": 30,
    "warn": 30,
    "error": 40,
}
_PREFIX = "env-to-infisical"


class SafeLogger:
    """Minimal logger that redacts every message before writing it."""

    def __init__(
        self,
        stream: TextIO,
        redactor: SecretRedactor,
        level: str = "info",
    ) -> None:
        self.stream = stream
        self.redactor = redactor
        self.threshold = _LEVELS.get(level.lower(), 20)

    def log(self, level: str, message: str) -> None:
        normalized = level.lower()
        if _LEVELS.get(normalized, 20) < self.threshold:
            return
        rendered = self.redactor.redact(message)
        self.stream.write(f"{_PREFIX}: {normalized}: {rendered}\n")
        try:
            self.stream.flush()
        except (AttributeError, ValueError):
            pass

    def debug(self, message: str) -> None:
        self.log("debug", message)

    def info(self, message: str) -> None:
        self.log("info", message)

    def warning(self, message: str) -> None:
        self.log("warning", message)

    def error(self, message: str) -> None:
        self.log("error", message)


@dataclass
class StageRecord:
    """One workflow stage in a run report."""

    name: str
    status: Status
    detail: str = ""
    key_count: int | None = None
    duration_seconds: float | None = None

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": self.name,
            "status": self.status.value,
            "detail": self.detail,
        }
        if self.key_count is not None:
            payload["key_count"] = self.key_count
        if self.duration_seconds is not None:
            payload["duration_seconds"] = round(self.duration_seconds, 3)
        return payload

    def render(self) -> str:
        meta: list[str] = []
        if self.key_count is not None:
            meta.append(f"{self.key_count} key(s)")
        if self.duration_seconds is not None:
            meta.append(f"{self.duration_seconds:.3f}s")
        suffix = f" ({', '.join(meta)})" if meta else ""
        detail = f" - {self.detail}" if self.detail else ""
        return f"[{self.status.value}] {self.name}{suffix}{detail}"


@dataclass
class RunReport:
    """Structured, secret-free summary of a migration or readiness check."""

    command: str
    mode: str
    env_file: str
    project_root: str
    provider: str
    environment: str
    secret_path: str
    tool_version: str
    env_file_present: bool = True
    key_count: int = 0
    sync_key_count: int = 0
    key_names: list[str] = field(default_factory=list)
    empty_value_keys: list[str] = field(default_factory=list)
    empty_values_skipped: bool = False
    warnings: list[str] = field(default_factory=list)
    checks: list[Check] = field(default_factory=list)
    stages: list[StageRecord] = field(default_factory=list)
    plan: list[dict[str, Any]] = field(default_factory=list)
    archive: dict[str, Any] | None = None
    verification: dict[str, Any] | None = None
    deletion: dict[str, Any] | None = None
    env_deleted: bool | None = None
    started_at: str = ""
    finished_at: str | None = None
    final_status: str = Status.PLANNED.value
    exit_code: int | None = None
    schema_version: int = 1

    def add_stage(
        self,
        name: str,
        status: Status,
        detail: str = "",
        *,
        key_count: int | None = None,
        duration_seconds: float | None = None,
    ) -> StageRecord:
        stage = StageRecord(
            name=name,
            status=status,
            detail=detail,
            key_count=key_count,
            duration_seconds=duration_seconds,
        )
        self.stages.append(stage)
        return stage

    def record_failure(self, stage: str, detail: str) -> None:
        if self.stages and self.stages[-1].name == stage and self.stages[-1].status is Status.FAIL:
            return
        self.add_stage(stage, Status.FAIL, detail)

    def finalize(self, status: Status, exit_code: int) -> None:
        self.final_status = status.value
        self.exit_code = exit_code
        self.finished_at = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tool_version": self.tool_version,
            "command": self.command,
            "mode": self.mode,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "final_status": self.final_status,
            "exit_code": self.exit_code,
            "env_file": self.env_file,
            "env_file_present": self.env_file_present,
            "project_root": self.project_root,
            "provider": self.provider,
            "environment": self.environment,
            "secret_path": self.secret_path,
            "key_count": self.key_count,
            "sync_key_count": self.sync_key_count,
            "key_names": list(self.key_names),
            "empty_value_keys": list(self.empty_value_keys),
            "empty_values_skipped": self.empty_values_skipped,
            "warnings": list(self.warnings),
            "checks": [check.as_dict() for check in self.checks],
            "stages": [stage.as_dict() for stage in self.stages],
            "plan": list(self.plan),
            "archive": self.archive,
            "verification": self.verification,
            "deletion": self.deletion,
            "env_deleted": self.env_deleted,
        }

    def render_lines(self) -> list[str]:
        keys = _format_keys(self.key_names)
        env_note = (
            ""
            if self.env_file_present
            else " (absent; interactive secret entry, no .env written)"
        )
        sync_note = (
            f"; vault sync: {self.sync_key_count}"
            if self.sync_key_count != self.key_count
            else ""
        )
        lines = [
            f"{_PREFIX} {self.tool_version} - {self.command} ({self.mode})",
            f"env file: {self.env_file}{env_note}",
            f"project root: {self.project_root}",
            f"keys: {self.key_count}" + (f" ({keys})" if keys else "") + sync_note,
            f"provider: {self.provider} (env={self.environment}, path={self.secret_path})",
        ]
        if self.empty_value_keys:
            note = (
                " (omitted from vault sync; .env retained)"
                if self.empty_values_skipped
                else ""
            )
            lines.append(
                f"empty values: {_format_keys(self.empty_value_keys)}{note}"
            )
        if self.warnings:
            lines.append("warnings:")
            lines.extend(f"  - {warning}" for warning in self.warnings)
        if self.checks:
            lines.append("checks:")
            lines.extend(f"  {check.render()}" for check in self.checks)
        if self.plan:
            lines.append("plan:")
            for step in self.plan:
                action = step.get("action", "step")
                count = step.get("key_count", 0)
                detail = step.get("detail", "")
                lines.append(f"  - {action} ({count} key(s)) {detail}".rstrip())
        if self.stages:
            lines.append("stages:")
            lines.extend(f"  {stage.render()}" for stage in self.stages)
        if self.archive:
            lines.append(
                f"archive: {self.archive.get('path')} "
                f"({self.archive.get('size_bytes', 0)} bytes, "
                f"verified={self.archive.get('verified')})"
            )
        if self.verification:
            lines.append(
                f"verification: {self.verification.get('status')} - "
                f"{self.verification.get('detail', '')}"
            )
        if self.deletion:
            lines.append(
                f"deletion: {self.deletion.get('status')} - "
                f"{self.deletion.get('detail', '')}"
            )
        lines.append(
            f"result: {self._final_label()} (exit {self.exit_code})"
        )
        return lines

    def _final_label(self) -> str:
        if self.mode == "dry-run" and self.final_status == Status.PLANNED.value:
            return "DRY-RUN"
        return self.final_status.upper()

    def write(self, path: Path, redactor: SecretRedactor) -> Path:
        """Serialize the report as JSON, refusing to write if a secret is present."""
        payload = json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"
        redactor.assert_clean(payload, context="report")
        write_private_text(Path(path), payload)
        return Path(path)


def _format_keys(names: list[str], limit: int = 12) -> str:
    if not names:
        return ""
    if len(names) <= limit:
        return ", ".join(names)
    shown = ", ".join(names[:limit])
    return f"{shown}, +{len(names) - limit} more"
