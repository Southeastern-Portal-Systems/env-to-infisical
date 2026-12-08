"""Shared test fixtures.

All secret-looking values in this suite are synthetic placeholders.  They exist
only to prove that values never leak; they are not credentials.
"""

from __future__ import annotations

import base64
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

import pytest

from env_to_infisical.cli import Dependencies
from env_to_infisical.encryption import EncryptionError
from env_to_infisical.errors import VaultSyncError
from env_to_infisical.models import CheckList, Status
from env_to_infisical.runner import CommandResult
from env_to_infisical.vault_provider import (
    PlanStep,
    ProviderSettings,
    ReadbackResult,
    SyncResult,
    VaultProvider,
)

FIXED_NOW = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)
ENV_PAYLOAD = (
    "# synthetic test values only\n"
    "E2I_DATABASE_URL=postgres://example-user:example-password@localhost/example\n"
    "E2I_API_TOKEN=synthetic-token-alpha\n"
    "E2I_SIGNING_KEY=synthetic-signing-value-beta\n"
)


class FakeRunner:
    """Scriptable command runner that records every invocation."""

    def __init__(
        self,
        *,
        probe_missing: Sequence[str] = (),
        probe_mismatch: Sequence[str] = (),
        probe_rc: int = 0,
        probe_stderr: str = "",
        probe_payload: Mapping[str, Any] | None = None,
        set_rc: int = 0,
        set_stderr: str = "",
        smoke_rc: int = 0,
        smoke_stderr: str = "",
        get_overrides: Mapping[str, str] | None = None,
        get_rc: Mapping[str, int] | None = None,
    ) -> None:
        self.probe_missing = tuple(probe_missing)
        self.probe_mismatch = tuple(probe_mismatch)
        self.probe_rc = probe_rc
        self.probe_stderr = probe_stderr
        self.probe_payload = dict(probe_payload) if probe_payload else None
        self.set_rc = set_rc
        self.set_stderr = set_stderr
        self.smoke_rc = smoke_rc
        self.smoke_stderr = smoke_stderr
        self.get_overrides = dict(get_overrides or {})
        self.get_rc = dict(get_rc or {})
        self.calls: list[dict[str, Any]] = []
        self.written: dict[str, str] = {}

    # ------------------------------------------------------------------ helpers
    @property
    def argvs(self) -> list[list[str]]:
        return [call["argv"] for call in self.calls]

    def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        stdin: str | None = None,
        timeout: float | None = None,
        cwd: str | Path | None = None,
    ) -> CommandResult:
        command = [str(part) for part in argv]
        environment = dict(env or {})
        self.calls.append(
            {
                "argv": command,
                "env": environment,
                "stdin": stdin,
                "cwd": str(cwd) if cwd is not None else None,
                "timeout": timeout,
            }
        )

        if len(command) > 1 and command[1] == "run":
            out_path = environment.get("ENV2INFISICAL_PROBE_OUT")
            if out_path:
                payload = environment.get("ENV2INFISICAL_PROBE_EXPECTED", "")
                expected = json.loads(base64.b64decode(payload))
                if self.probe_payload is not None:
                    result = dict(self.probe_payload)
                else:
                    present = {key: True for key in expected}
                    match = {key: True for key in expected}
                    for key in self.probe_missing:
                        present[key] = False
                        match[key] = False
                    for key in self.probe_mismatch:
                        match[key] = False
                    result = {"present": present, "match": match}
                Path(out_path).write_text(json.dumps(result), encoding="utf-8")
                return CommandResult(
                    tuple(command),
                    self.probe_rc,
                    "",
                    self.probe_stderr,
                )
            return CommandResult(
                tuple(command), self.smoke_rc, "", self.smoke_stderr
            )

        if len(command) > 2 and command[1] == "secrets" and command[2] == "set":
            if self.set_rc != 0:
                return CommandResult(tuple(command), self.set_rc, "", self.set_stderr)
            for part in command[3:]:
                if part.startswith("--"):
                    break
                if "=" in part:
                    key, value = part.split("=", 1)
                    self.written[key] = value
            return CommandResult(tuple(command), 0, "", "")

        if len(command) > 3 and command[1] == "secrets" and command[2] == "get":
            key = command[3]
            if self.get_rc.get(key, 0) != 0:
                return CommandResult(
                    tuple(command), self.get_rc[key], "", "not found"
                )
            value = self.get_overrides.get(key, self.written.get(key, ""))
            return CommandResult(tuple(command), 0, value + "\n", "")

        return CommandResult(tuple(command), 0, "", "")


class FakeProvider(VaultProvider):
    """In-memory provider used by CLI/integration tests."""

    name = "fake"
    capabilities = frozenset({"bulk_write", "readback", "runtime_injection"})

    def __init__(
        self,
        *,
        preflight_ok: bool = True,
        fail_sync: bool = False,
        sync_stderr: str = "",
        readback_missing: Sequence[str] = (),
        readback_mismatch: Sequence[str] = (),
        readback_fail_all: bool = False,
    ) -> None:
        self.preflight_ok = preflight_ok
        self.fail_sync = fail_sync
        self.sync_stderr = sync_stderr
        self.readback_missing = tuple(readback_missing)
        self.readback_mismatch = tuple(readback_mismatch)
        self.readback_fail_all = readback_fail_all
        self.import_calls: list[dict[str, str]] = []
        self.readback_calls: list[dict[str, str]] = []

    def preflight(self) -> CheckList:
        checks = CheckList()
        checks.add(
            "fake_provider",
            Status.OK if self.preflight_ok else Status.FAIL,
            "in-memory provider ready" if self.preflight_ok else "forced failure",
        )
        return checks

    def plan_import(self, keys: Sequence[str]) -> list[PlanStep]:
        return [PlanStep(action="fake.write", keys=tuple(keys), detail="values redacted")]

    def import_secrets(
        self, secrets: Mapping[str, str], *, dry_run: bool
    ) -> SyncResult:
        keys = list(secrets)
        if dry_run:
            return SyncResult(
                provider=self.name,
                status=Status.PLANNED,
                dry_run=True,
                requested_keys=keys,
                steps=self.plan_import(keys),
            )
        if self.fail_sync:
            raise VaultSyncError(f"synthetic sync failure: {self.sync_stderr}")
        self.import_calls.append(dict(secrets))
        return SyncResult(
            provider=self.name,
            status=Status.OK,
            dry_run=False,
            requested_keys=keys,
            written_keys=keys,
            steps=self.plan_import(keys),
            detail=f"wrote {len(keys)} key(s)",
        )

    def readback(self, secrets: Mapping[str, str]) -> ReadbackResult:
        self.readback_calls.append(dict(secrets))
        if self.readback_fail_all:
            return ReadbackResult(
                provider=self.name,
                status=Status.FAIL,
                missing_keys=list(secrets),
                detail="forced read-back failure",
            )
        matched = [
            key
            for key in secrets
            if key not in self.readback_missing and key not in self.readback_mismatch
        ]
        status = (
            Status.FAIL
            if self.readback_missing or self.readback_mismatch
            else Status.OK
        )
        return ReadbackResult(
            provider=self.name,
            status=status,
            matched_keys=matched,
            missing_keys=list(self.readback_missing),
            mismatched_keys=list(self.readback_mismatch),
            detail=f"read back {len(matched)} key(s)",
        )

    def runtime_argv(self, argv: Sequence[str]) -> list[str]:
        return ["fake-infisical", "run", "--", *[str(part) for part in argv]]


class FakeEncryptor:
    """Reversible test-only 'encryption' so plaintext presence can be asserted."""

    name = "fake"
    extension = ".fake"
    MAGIC = b"E2I-FAKE-ENCRYPTED\x00"
    KEY = 0x5A

    def __init__(self, *, fail_encrypt: bool = False, corrupt: bool = False) -> None:
        self.fail_encrypt = fail_encrypt
        self.corrupt = corrupt
        self.encrypt_calls = 0
        self.decrypt_calls = 0

    def preflight(self) -> CheckList:
        checks = CheckList()
        checks.add("fake_encryptor", Status.OK, "test encryptor ready")
        return checks

    def encrypt(self, source: Path, destination: Path) -> None:
        self.encrypt_calls += 1
        if self.fail_encrypt:
            raise EncryptionError("synthetic encryption failure")
        data = Path(source).read_bytes()
        scrambled = bytes(byte ^ self.KEY for byte in data)
        Path(destination).write_bytes(self.MAGIC + scrambled)

    def decrypt(self, source: Path, destination: Path) -> None:
        self.decrypt_calls += 1
        if self.corrupt:
            raise EncryptionError("synthetic decryption failure")
        data = Path(source).read_bytes()
        if not data.startswith(self.MAGIC):
            raise EncryptionError("not a fake-encrypted archive")
        payload = data[len(self.MAGIC) :]
        Path(destination).write_bytes(bytes(byte ^ self.KEY for byte in payload))


@pytest.fixture
def fake_runner() -> FakeRunner:
    return FakeRunner()


@pytest.fixture
def env_file_factory(tmp_path: Path):
    def make(text: str = ENV_PAYLOAD, name: str = ".env") -> Path:
        path = tmp_path / name
        path.write_text(text, encoding="utf-8", newline="")
        return path

    return make


@pytest.fixture
def deps_factory():
    def make(
        *,
        provider: VaultProvider | None = None,
        runner: FakeRunner | None = None,
        encryptor: FakeEncryptor | None = None,
        stdin: Any = None,
        stdout: Any = None,
        stderr: Any = None,
        secret_reader: Any = None,
    ) -> Dependencies:
        chosen_provider = provider or FakeProvider()
        chosen_runner = runner or FakeRunner()
        chosen_encryptor = encryptor or FakeEncryptor()
        return Dependencies(
            runner=chosen_runner,
            provider_factory=(
                lambda settings, cmd_runner, redactor: chosen_provider
            ),
            encryptor_factory=(
                lambda settings, cmd_runner, redactor: chosen_encryptor
            ),
            clock=lambda: FIXED_NOW,
            stdout=stdout if stdout is not None else io.StringIO(),
            stderr=stderr if stderr is not None else io.StringIO(),
            stdin=stdin if stdin is not None else io.StringIO(),
            secret_reader=secret_reader,
        )

    return make


def migrate_args(
    env_file: Path,
    archive_dir: Path,
    *extra: str,
    apply: bool = False,
) -> list[str]:
    args = [
        "migrate",
        "--env-file",
        str(env_file),
        "--project-id",
        "test-project",
        "--archive-dir",
        str(archive_dir),
    ]
    if apply:
        args.append("--apply")
    args.extend(extra)
    return args


@pytest.fixture
def project_env(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    env_file = project / ".env"
    env_file.write_text(ENV_PAYLOAD, encoding="utf-8", newline="")
    archive_dir = tmp_path / "cold-storage"
    return env_file, archive_dir
