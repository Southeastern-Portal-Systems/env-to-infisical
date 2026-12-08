"""Infisical vault provider.

Uses the Infisical CLI so authentication stays in the CLI's own credential
store (or ``INFISICAL_TOKEN``) and never passes through this tool's arguments.

Secret values do reach the ``infisical secrets set`` argument vector because the
CLI only accepts values as positional arguments.  That exposure is limited to
local process listings; the token itself is always supplied through the
environment, and this module never logs or renders command arguments.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .errors import VaultSyncError
from .models import CheckList, ProjectOption, Status
from .redaction import SecretRedactor
from .runner import CommandRunner
from .vault_provider import (
    PlanStep,
    ProviderSettings,
    ReadbackResult,
    SyncResult,
    VaultProvider,
    find_empty_values,
    register_provider,
)

_CREDENTIAL_CONFIG = Path.home() / ".infisical" / "infisical-config.json"
_DETAIL_LIMIT = 400
_PROJECT_ID_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{7,}$")
_HEADER_CELLS = frozenset(
    {
        "id",
        "project id",
        "projectid",
        "project_id",
        "name",
        "project name",
        "slug",
    }
)


def _clean_text(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned or None


def _parse_projects_json(text: str) -> list[ProjectOption]:
    try:
        payload = json.loads(text)
    except (TypeError, ValueError):
        return []
    if isinstance(payload, dict):
        if "projects" in payload:
            items = payload.get("projects")
        elif any(
            key in payload for key in ("id", "_id", "projectId", "workspaceId")
        ):
            items = [payload]
        else:
            items = []
    else:
        items = payload
    if not isinstance(items, list):
        return []
    projects: list[ProjectOption] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        project_id = None
        for key in ("id", "_id", "projectId", "workspaceId"):
            project_id = _clean_text(item.get(key))
            if project_id:
                break
        if not project_id:
            continue
        name = (
            _clean_text(item.get("name"))
            or _clean_text(item.get("projectName"))
            or project_id
        )
        slug = _clean_text(item.get("slug")) or ""
        projects.append(ProjectOption(project_id=project_id, name=name, slug=slug))
    return projects


def parse_projects_output(text: str) -> list[ProjectOption]:
    """Parse ``infisical projects list`` output without exposing extra columns.

    JSON is preferred when the CLI supports ``--json``; a plain table is parsed
    as a fallback.  Rows are reduced to an id, a display name and an optional
    slug, all of which are non-secret.
    """
    projects = _parse_projects_json(text)
    if projects:
        return projects

    parsed: list[ProjectOption] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line[0] in "┌└├│─+":
            continue
        if "|" in line:
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            cells = [cell for cell in cells if cell]
        else:
            cells = [cell.strip() for cell in re.split(r"\t+|\s{2,}", line)]
            cells = [cell for cell in cells if cell]
        if not cells:
            continue
        if any(cell.lower() in _HEADER_CELLS for cell in cells):
            continue
        project_id = cells[0]
        if not _PROJECT_ID_TOKEN.match(project_id) or project_id in seen:
            continue
        name = cells[1] if len(cells) > 1 else project_id
        slug = cells[2] if len(cells) > 2 else ""
        seen.add(project_id)
        parsed.append(ProjectOption(project_id=project_id, name=name, slug=slug))
    return parsed


def _resolve_external_binary(configured: str) -> str | None:
    found = shutil.which(configured)
    if found:
        return found
    candidate = Path(configured).expanduser()
    if candidate.is_file():
        return str(candidate)
    return None


def list_projects(
    runner: CommandRunner,
    *,
    binary: str = "infisical",
    token_env: str = "INFISICAL_TOKEN",
    timeout: float = 30.0,
) -> list[ProjectOption]:
    """Return non-secret project choices, or ``[]`` when discovery fails.

    Infisical CLI 0.45.x moved project listing under
    ``secrets-manager projects get`` and uses ``-o json`` (not ``--json``); the
    older top-level ``projects list`` form is kept as a fallback for other CLI
    releases.  Command output is parsed in memory and never logged.  An empty
    stdin is supplied so a CLI that wants to start an interactive login fails
    fast instead of blocking the selection prompt.
    """
    resolved = _resolve_external_binary(binary)
    if resolved is None:
        return []
    env = dict(os.environ)
    if token_env and token_env != "INFISICAL_TOKEN":
        token = os.environ.get(token_env)
        if token:
            env["INFISICAL_TOKEN"] = token
    budget = max(1.0, min(float(timeout), 30.0))
    for args in (
        ("secrets-manager", "projects", "get", "-o", "json"),
        ("secrets-manager", "projects", "get"),
        ("projects", "list", "--json"),
        ("projects", "list"),
    ):
        try:
            result = runner.run(
                [resolved, *args], env=env, stdin="", timeout=budget
            )
        except (OSError, ValueError):
            continue
        if not result.ok:
            continue
        projects = parse_projects_output(result.stdout)
        if projects:
            return projects
    return []


class InfisicalProvider(VaultProvider):
    """Vault backend backed by the ``infisical`` command line interface."""

    name = "infisical"
    capabilities = frozenset({"bulk_write", "readback", "runtime_injection"})
    # ``infisical secrets set`` validates every argument before writing and
    # rejects empty values, so an empty key would abort a whole chunk.
    supports_empty_values = False

    def __init__(
        self,
        settings: ProviderSettings,
        runner: CommandRunner,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self.settings = settings
        self.runner = runner
        self.redactor = redactor or SecretRedactor()

    # ---------------------------------------------------------------- helpers
    def _scrub(self, text: str) -> str:
        return self.redactor.redact(text.strip())[:_DETAIL_LIMIT]

    def _binary(self) -> str | None:
        candidate = shutil.which(self.settings.binary)
        if candidate:
            return candidate
        expanded = Path(self.settings.binary).expanduser()
        if expanded.is_file():
            return str(expanded)
        return None

    def _child_env(self) -> dict[str, str]:
        env = dict(os.environ)
        token_name = self.settings.token_env
        if token_name and token_name != "INFISICAL_TOKEN":
            token = os.environ.get(token_name)
            if token:
                env["INFISICAL_TOKEN"] = token
        return env

    def _scope_flags(self) -> list[str]:
        flags: list[str] = []
        if self.settings.project_id:
            flags.extend(["--projectId", self.settings.project_id])
        flags.extend(["--env", self.settings.environment])
        flags.extend(["--path", self.settings.normalized_path()])
        return flags

    def _set_argv(self, chunk: Sequence[tuple[str, str]]) -> list[str]:
        binary = self._binary() or self.settings.binary
        assignments = [f"{key}={value}" for key, value in chunk]
        return [binary, "secrets", "set", *assignments, *self._scope_flags()]

    def _get_argv(self, key: str) -> list[str]:
        binary = self._binary() or self.settings.binary
        return [
            binary,
            "secrets",
            "get",
            key,
            "--plain",
            *self._scope_flags(),
        ]

    def _chunks(self, keys: Sequence[str], secrets: Mapping[str, str]) -> list[list[tuple[str, str]]]:
        size = max(1, int(self.settings.chunk_size))
        # Keep each argument vector below the platform limit.  Values can be
        # large (certificates, JSON blobs), so count both key and value bytes.
        argv_budget = 24_000 if os.name == "nt" else 100_000
        chunks: list[list[tuple[str, str]]] = []
        current: list[tuple[str, str]] = []
        current_size = 0
        for key in keys:
            entry_size = len(key) + len(secrets[key]) + 2
            if current and (len(current) >= size or current_size + entry_size > argv_budget):
                chunks.append(current)
                current = []
                current_size = 0
            current.append((key, secrets[key]))
            current_size += entry_size
        if current:
            chunks.append(current)
        return chunks

    # --------------------------------------------------------------- preflight
    def preflight(self) -> CheckList:
        checks = CheckList()

        binary = self._binary()
        if binary is None:
            checks.add(
                "infisical_binary",
                Status.FAIL,
                f"`{self.settings.binary}` was not found on PATH",
            )
        else:
            checks.add("infisical_binary", Status.OK, binary)
            version = self.runner.run(
                [binary, "--version"], timeout=min(15.0, self.settings.timeout)
            )
            if version.ok:
                first_line = next(
                    (line.strip() for line in version.stdout.splitlines() if line.strip()),
                    "unknown",
                )
                checks.add("infisical_cli", Status.OK, self._scrub(first_line[:80]))
            else:
                checks.add(
                    "infisical_cli",
                    Status.WARN,
                    f"`--version` exited with {version.returncode}",
                )

        token = os.environ.get(self.settings.token_env, "")
        if token:
            checks.add(
                "infisical_credentials",
                Status.OK,
                f"token supplied via ${self.settings.token_env}",
            )
        elif _CREDENTIAL_CONFIG.is_file():
            checks.add(
                "infisical_credentials",
                Status.OK,
                f"CLI login config found at {_CREDENTIAL_CONFIG}",
            )
        else:
            checks.add(
                "infisical_credentials",
                Status.FAIL,
                f"set ${self.settings.token_env} or run `infisical login`",
            )

        if self.settings.project_id:
            checks.add("infisical_project", Status.OK, self.settings.project_id)
        else:
            checks.add(
                "infisical_project",
                Status.FAIL,
                "no project id; pass --project-id or set INFISICAL_PROJECT_ID",
            )

        if self.settings.environment.strip():
            checks.add(
                "infisical_environment", Status.OK, self.settings.environment
            )
        else:
            checks.add(
                "infisical_environment", Status.FAIL, "secret environment slug is empty"
            )

        if (self.settings.secret_path or "").startswith("/"):
            checks.add("infisical_path", Status.OK, self.settings.normalized_path())
        else:
            checks.add(
                "infisical_path",
                Status.WARN,
                f"path {self.settings.secret_path!r} will be normalized to "
                f"{self.settings.normalized_path()}",
            )

        return checks

    # -------------------------------------------------------------------- plan
    def plan_import(self, keys: Sequence[str]) -> list[PlanStep]:
        ordered = list(keys)
        size = max(1, int(self.settings.chunk_size))
        steps = [
            PlanStep(
                action="secrets.set",
                keys=tuple(ordered[offset : offset + size]),
                detail=(
                    f"write {len(ordered[offset : offset + size])} key(s) to "
                    f"Infisical env {self.settings.environment!r} "
                    f"path {self.settings.normalized_path()!r} (values redacted)"
                ),
            )
            for offset in range(0, len(ordered), size)
        ]
        steps.append(
            PlanStep(
                action="secrets.readback",
                keys=tuple(ordered),
                detail="re-read every key and compare values in memory",
            )
        )
        return steps

    # ------------------------------------------------------------------ import
    def import_secrets(
        self, secrets: Mapping[str, str], *, dry_run: bool
    ) -> SyncResult:
        keys = list(secrets)
        started = time.monotonic()

        empty = find_empty_values(secrets)
        if empty:
            # Fail before the first command so a rejected chunk cannot leave an
            # earlier chunk written and the rest unsynced.
            raise VaultSyncError(
                f"{self.name} does not accept empty secret values; "
                f"{len(empty)} key(s) have no value ({', '.join(empty)}); "
                "nothing was written"
            )

        if not keys:
            return SyncResult(
                provider=self.name,
                status=Status.SKIP,
                dry_run=dry_run,
                detail="no keys to import",
            )

        if dry_run:
            return SyncResult(
                provider=self.name,
                status=Status.PLANNED,
                dry_run=True,
                requested_keys=keys,
                steps=self.plan_import(keys),
                detail="dry-run: no vault writes performed",
                duration_seconds=time.monotonic() - started,
            )

        written: list[str] = []
        for chunk in self._chunks(keys, secrets):
            result = self.runner.run(
                self._set_argv(chunk),
                env=self._child_env(),
                timeout=self.settings.timeout,
            )
            if not result.ok:
                names = ", ".join(key for key, _ in chunk)
                reason = self._scrub(result.stderr) or f"exit code {result.returncode}"
                raise VaultSyncError(
                    f"infisical secrets set failed for {len(chunk)} key(s) "
                    f"({names}): {reason}"
                )
            written.extend(key for key, _ in chunk)

        missing = [key for key in keys if key not in written]
        return SyncResult(
            provider=self.name,
            status=Status.OK if not missing else Status.FAIL,
            dry_run=False,
            requested_keys=keys,
            written_keys=written,
            missing_keys=missing,
            steps=self.plan_import(keys),
            detail=f"wrote {len(written)} key(s)",
            duration_seconds=time.monotonic() - started,
        )

    # ---------------------------------------------------------------- readback
    def readback(self, secrets: Mapping[str, str]) -> ReadbackResult:
        started = time.monotonic()
        matched: list[str] = []
        missing: list[str] = []
        mismatched: list[str] = []
        error_count = 0

        empty = find_empty_values(secrets)
        if empty:
            return ReadbackResult(
                provider=self.name,
                status=Status.FAIL,
                missing_keys=empty,
                detail=(
                    f"{len(empty)} key(s) have empty values and cannot be read "
                    f"back from {self.name}: {', '.join(empty)}"
                ),
                duration_seconds=time.monotonic() - started,
            )

        for key, expected in secrets.items():
            result = self.runner.run(
                self._get_argv(key),
                env=self._child_env(),
                timeout=self.settings.timeout,
            )
            if not result.ok:
                missing.append(key)
                error_count += 1
                continue
            actual = result.stdout
            if actual.endswith("\n"):
                actual = actual[:-1]
            if actual.endswith("\r"):
                actual = actual[:-1]
            if actual == expected:
                matched.append(key)
            else:
                mismatched.append(key)

        if missing or mismatched:
            status = Status.FAIL
            parts = []
            if missing:
                parts.append(f"missing: {', '.join(missing)}")
            if mismatched:
                parts.append(f"value mismatch: {', '.join(mismatched)}")
            if error_count:
                parts.append(f"{error_count} read error(s)")
            detail = "; ".join(parts)
        else:
            status = Status.OK
            detail = f"read back and matched {len(matched)} key(s)"

        return ReadbackResult(
            provider=self.name,
            status=status,
            matched_keys=matched,
            missing_keys=missing,
            mismatched_keys=mismatched,
            detail=detail,
            duration_seconds=time.monotonic() - started,
        )

    # ----------------------------------------------------------------- runtime
    def runtime_argv(self, argv: Sequence[str]) -> list[str]:
        binary = self._binary() or self.settings.binary
        return [binary, "run", *self._scope_flags(), "--", *[str(part) for part in argv]]


def _factory(settings: ProviderSettings, runner: Any, redactor: Any) -> InfisicalProvider:
    return InfisicalProvider(settings, runner, redactor)


register_provider("infisical", _factory)
