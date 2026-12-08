"""Focused tests for the non-secret ``setup`` command and identity handling."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from conftest import FIXED_NOW, FakeEncryptor, FakeProvider, FakeRunner
from env_to_infisical import setup as setup_pkg
from env_to_infisical.cli import Dependencies, run
from env_to_infisical.errors import PreflightError, UsageError
from env_to_infisical.runner import CommandResult
from env_to_infisical.setup import apply_setup, is_configured, plan_setup

PUBLIC_KEY = "age1syntheticrecipient"
PRIVATE_LINE = "AGE-SECRET-KEY-1SYNTHETICPLACEHOLDER"


def _deps(*, runner=None) -> Dependencies:
    return Dependencies(
        runner=runner or FakeRunner(),
        provider_factory=lambda settings, cmd_runner, redactor: FakeProvider(),
        encryptor_factory=lambda settings, cmd_runner, redactor: FakeEncryptor(),
        clock=lambda: FIXED_NOW,
        stdout=io.StringIO(),
        stderr=io.StringIO(),
        stdin=io.StringIO(),
    )


def _write_identity(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f"# public key: {PUBLIC_KEY}\n{PRIVATE_LINE}\n",
        encoding="utf-8",
        newline="",
    )
    return path


class _GeneratingRunner(FakeRunner):
    """Fake ``age-keygen`` that writes a synthetic identity file."""

    def run(self, argv, **kwargs) -> CommandResult:
        command = [str(part) for part in argv]
        if "-o" in command:
            target = Path(command[command.index("-o") + 1])
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(
                f"# public key: {PUBLIC_KEY}\n{PRIVATE_LINE}\n",
                encoding="utf-8",
                newline="",
            )
        return CommandResult(tuple(command), 0, "", "")


def test_setup_dry_run_does_not_write_or_generate(tmp_path) -> None:
    config = tmp_path / "config.json"
    identity = _write_identity(tmp_path / "env-backup.key")
    deps = _deps()

    code = run(
        [
            "setup",
            "--archive-base",
            str(tmp_path / "cold-storage"),
            "--age-identity",
            str(identity),
            "--config",
            str(config),
        ],
        deps=deps,
    )

    output = deps.stdout.getvalue()
    assert code == 0, deps.stderr.getvalue()
    assert not config.exists()
    assert "dry-run" in output
    assert PUBLIC_KEY in output
    assert PRIVATE_LINE not in output


def test_setup_apply_persists_only_non_secret_paths(tmp_path) -> None:
    config = tmp_path / "config.json"
    identity = _write_identity(tmp_path / "env-backup.key")
    base = tmp_path / "cold-storage"
    deps = _deps()

    code = run(
        [
            "setup",
            "--archive-base",
            str(base),
            "--age-identity",
            str(identity),
            "--config",
            str(config),
            "--apply",
        ],
        deps=deps,
    )

    assert code == 0, deps.stderr.getvalue()
    payload = json.loads(config.read_text(encoding="utf-8"))
    assert payload == {
        "archive_base": str(base.absolute()),
        "age_identity": str(identity.absolute()),
    }
    text = config.read_text(encoding="utf-8")
    assert PRIVATE_LINE not in text
    assert PRIVATE_LINE not in deps.stdout.getvalue()
    assert is_configured(config) is True


def test_setup_apply_generates_missing_identity(tmp_path) -> None:
    config = tmp_path / "config.json"
    identity = tmp_path / "generated" / "env-backup.key"
    deps = _deps(runner=_GeneratingRunner())

    code = run(
        [
            "setup",
            "--archive-base",
            str(tmp_path / "cold-storage"),
            "--age-identity",
            str(identity),
            "--config",
            str(config),
            "--apply",
        ],
        deps=deps,
    )

    output = deps.stdout.getvalue()
    assert code == 0, deps.stderr.getvalue()
    assert identity.is_file()
    assert "generated" in output
    assert PUBLIC_KEY in output
    assert PRIVATE_LINE not in output
    payload = json.loads(config.read_text(encoding="utf-8"))
    assert payload["age_identity"] == str(identity.absolute())


def test_setup_headless_requires_archive_base(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(
        setup_pkg, "_detect_archive_base", lambda environ, settings: None
    )

    with pytest.raises(UsageError):
        plan_setup(
            config_path=tmp_path / "config.json",
            environ={},
            interactive=False,
        )


def test_apply_setup_reports_missing_identity_without_writing(tmp_path) -> None:
    config = tmp_path / "config.json"
    plan = plan_setup(
        config_path=config,
        archive_base=tmp_path / "cold-storage",
        age_identity=tmp_path / "missing.key",
        environ={},
        interactive=False,
    )

    with pytest.raises(PreflightError) as excinfo:
        apply_setup(plan, FakeRunner())

    assert "age-keygen" in str(excinfo.value)
    assert not config.exists()
