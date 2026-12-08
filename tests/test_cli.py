"""Integration-style CLI tests using injected fakes (no real Infisical calls)."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

from conftest import (
    ENV_PAYLOAD,
    FIXED_NOW,
    FakeEncryptor,
    FakeProvider,
    FakeRunner,
    migrate_args,
)
from env_to_infisical.cli import Dependencies, run
from env_to_infisical.infisical_provider import InfisicalProvider
from env_to_infisical.redaction import SecretRedactor
from env_to_infisical.vault_provider import ProviderSettings

SECRET_VALUES = (
    "synthetic-token-alpha",
    "synthetic-signing-value-beta",
    "postgres://example-user:example-password@localhost/example",
)


def assert_no_secret_values(text: str) -> None:
    for value in SECRET_VALUES:
        assert value not in text


def test_dry_run_is_default_and_mutates_nothing(project_env, deps_factory) -> None:
    env_file, archive_dir = project_env
    runner = FakeRunner()
    provider = FakeProvider()
    deps = deps_factory(provider=provider, runner=runner)

    code = run(migrate_args(env_file, archive_dir), deps=deps)

    assert code == 0
    assert env_file.exists()
    assert not archive_dir.exists()
    assert provider.import_calls == []
    assert runner.calls == []
    stdout, stderr = deps.stdout.getvalue(), deps.stderr.getvalue()
    assert "(dry-run)" in stdout
    assert "DRY-RUN" in stdout
    assert_no_secret_values(stdout + stderr)


def test_apply_syncs_verifies_archives_and_deletes(project_env, deps_factory) -> None:
    env_file, archive_dir = project_env
    provider = FakeProvider()
    encryptor = FakeEncryptor()
    deps = deps_factory(provider=provider, encryptor=encryptor)

    code = run(migrate_args(env_file, archive_dir, apply=True), deps=deps)

    stdout, stderr = deps.stdout.getvalue(), deps.stderr.getvalue()
    assert code == 0, stderr
    assert not env_file.exists()
    assert len(provider.import_calls) == 1
    assert len(provider.readback_calls) == 1

    archives = list(archive_dir.glob("*.fake"))
    assert len(archives) == 1
    assert archives[0].stat().st_size > 0
    assert encryptor.decrypt_calls >= 1

    sidecars = list(archive_dir.glob("*.manifest.json"))
    assert len(sidecars) == 1
    sidecar = json.loads(sidecars[0].read_text(encoding="utf-8"))
    assert sidecar["key_count"] == 3

    reports = list(archive_dir.glob("*.report.json"))
    assert len(reports) == 1
    report_text = reports[0].read_text(encoding="utf-8")
    report = json.loads(report_text)
    assert report["mode"] == "apply"
    assert report["final_status"] == "ok"
    assert report["archive"]["verified"] is True
    assert set(report["key_names"]) == {"E2I_DATABASE_URL", "E2I_API_TOKEN", "E2I_SIGNING_KEY"}
    assert "synthetic-token" not in report_text

    assert "(apply)" in stdout
    assert_no_secret_values(stdout + stderr + report_text)


def test_keep_dotenv_archives_without_deleting(project_env, deps_factory) -> None:
    env_file, archive_dir = project_env
    deps = deps_factory()

    code = run(
        migrate_args(env_file, archive_dir, "--keep-dotenv", apply=True), deps=deps
    )

    assert code == 0
    assert env_file.exists()
    assert len(list(archive_dir.glob("*.fake"))) == 1
    assert "retained by request" in deps.stdout.getvalue()


@pytest.mark.parametrize(
    "provider, expected_code",
    [
        (FakeProvider(fail_sync=True), 5),
        (FakeProvider(readback_missing=["E2I_API_TOKEN"]), 5),
    ],
)
def test_vault_failures_block_deletion(
    project_env, deps_factory, provider, expected_code
) -> None:
    env_file, archive_dir = project_env
    deps = deps_factory(provider=provider)

    code = run(migrate_args(env_file, archive_dir, apply=True), deps=deps)

    assert code == expected_code
    assert env_file.exists()
    assert not list(archive_dir.glob("*.fake"))


def test_verification_failure_blocks_deletion(project_env, deps_factory) -> None:
    env_file, archive_dir = project_env
    runner = FakeRunner(probe_missing=["E2I_API_TOKEN"])
    encryptor = FakeEncryptor()
    deps = deps_factory(runner=runner, encryptor=encryptor)

    code = run(migrate_args(env_file, archive_dir, apply=True), deps=deps)

    assert code == 6
    assert env_file.exists()
    assert encryptor.encrypt_calls == 0
    assert not list(archive_dir.glob("*.fake"))
    assert ".env was not deleted" in deps.stderr.getvalue()


def test_archive_failure_blocks_deletion(project_env, deps_factory) -> None:
    env_file, archive_dir = project_env
    encryptor = FakeEncryptor(fail_encrypt=True)
    deps = deps_factory(encryptor=encryptor)

    code = run(migrate_args(env_file, archive_dir, apply=True), deps=deps)

    assert code == 7
    assert env_file.exists()
    assert not list(archive_dir.glob("*.fake"))


def test_sync_failure_output_is_redacted(project_env, deps_factory, tmp_path) -> None:
    env_file, archive_dir = project_env
    provider = FakeProvider(
        fail_sync=True, sync_stderr="API_TOKEN=synthetic-token-alpha"
    )
    report_path = tmp_path / "failure-report.json"
    deps = deps_factory(provider=provider)

    code = run(
        migrate_args(
            env_file, archive_dir, "--report", str(report_path), apply=True
        ),
        deps=deps,
    )

    stdout, stderr = deps.stdout.getvalue(), deps.stderr.getvalue()
    assert code == 5
    assert env_file.exists()
    assert_no_secret_values(stdout + stderr)
    assert "[REDACTED]" in stderr
    assert report_path.is_file()
    report_text = report_path.read_text(encoding="utf-8")
    assert "synthetic-token-alpha" not in report_text
    assert json.loads(report_text)["final_status"] == "fail"


def test_json_mode_emits_secret_free_report(project_env, deps_factory) -> None:
    env_file, archive_dir = project_env
    deps = deps_factory()

    code = run(migrate_args(env_file, archive_dir, "--json", apply=True), deps=deps)

    assert code == 0
    payload = json.loads(deps.stdout.getvalue())
    assert payload["mode"] == "apply"
    assert payload["exit_code"] == 0
    assert "synthetic-token-alpha" not in deps.stdout.getvalue()


def test_duplicate_keys_fail_closed_unless_allowed(
    tmp_path, deps_factory
) -> None:
    env_file = tmp_path / "project" / ".env"
    env_file.parent.mkdir()
    env_file.write_text("ALPHA=one\nALPHA=two\n", encoding="utf-8", newline="")
    archive_dir = tmp_path / "cold"

    failing = deps_factory()
    assert run(migrate_args(env_file, archive_dir), deps=failing) == 3
    assert "duplicate key" in failing.stderr.getvalue()

    allowed = deps_factory()
    code = run(
        migrate_args(
            env_file,
            archive_dir,
            "--allow-duplicate-keys",
            apply=True,
        ),
        deps=allowed,
    )
    assert code == 0
    assert not env_file.exists()


def _write_empty_value_env(tmp_path: Path) -> tuple[Path, Path]:
    project = tmp_path / "project"
    project.mkdir()
    env_file = project / ".env"
    env_file.write_text(
        "E2I_API_TOKEN=synthetic-token-alpha\nE2I_OPTIONAL=\n",
        encoding="utf-8",
        newline="",
    )
    return env_file, tmp_path / "cold"


def test_empty_values_block_before_any_vault_write(tmp_path, deps_factory) -> None:
    env_file, archive_dir = _write_empty_value_env(tmp_path)
    provider = FakeProvider()
    runner = FakeRunner()
    deps = deps_factory(provider=provider, runner=runner)

    code = run(migrate_args(env_file, archive_dir, apply=True), deps=deps)

    stdout, stderr = deps.stdout.getvalue(), deps.stderr.getvalue()
    assert code == 4
    assert env_file.exists()
    assert provider.import_calls == []
    assert provider.readback_calls == []
    assert not [call for call in runner.argvs if call[1:3] == ["secrets", "set"]]
    assert "E2I_OPTIONAL" in stderr
    assert "--skip-empty-values" in stderr
    assert "synthetic-token-alpha" not in stdout + stderr


def test_skip_empty_values_syncs_the_rest_and_retains_dotenv(
    tmp_path, deps_factory
) -> None:
    env_file, archive_dir = _write_empty_value_env(tmp_path)
    provider = FakeProvider()
    deps = deps_factory(provider=provider)

    code = run(
        migrate_args(
            env_file,
            archive_dir,
            "--skip-empty-values",
            "--json",
            apply=True,
        ),
        deps=deps,
    )

    stdout, stderr = deps.stdout.getvalue(), deps.stderr.getvalue()
    assert code == 0, stderr
    assert env_file.exists()
    assert provider.import_calls == [{"E2I_API_TOKEN": "synthetic-token-alpha"}]
    assert provider.readback_calls == [{"E2I_API_TOKEN": "synthetic-token-alpha"}]
    assert len(list(archive_dir.glob("*.fake"))) == 1

    report = json.loads(stdout)
    assert report["key_count"] == 2
    assert report["sync_key_count"] == 1
    assert report["empty_value_keys"] == ["E2I_OPTIONAL"]
    assert report["empty_values_skipped"] is True
    assert report["deletion"]["status"] == "skip"
    assert "retaining .env" in report["deletion"]["detail"]
    assert "E2I_OPTIONAL" in stderr
    assert "synthetic-token-alpha" not in stdout + stderr


def test_skip_empty_values_with_nothing_left_to_sync_fails(
    tmp_path, deps_factory
) -> None:
    env_file = tmp_path / "project" / ".env"
    env_file.parent.mkdir()
    env_file.write_text("E2I_OPTIONAL=\n", encoding="utf-8", newline="")
    archive_dir = tmp_path / "cold"
    provider = FakeProvider()
    deps = deps_factory(provider=provider)

    code = run(
        migrate_args(env_file, archive_dir, "--skip-empty-values", apply=True),
        deps=deps,
    )

    assert code == 4
    assert env_file.exists()
    assert provider.import_calls == []
    assert "all 1 key(s) have empty values" in deps.stderr.getvalue()

    doctor_deps = deps_factory()
    doctor_code = run(
        [
            "doctor",
            "--env-file",
            str(env_file),
            "--archive-dir",
            str(archive_dir),
            "--skip-empty-values",
        ],
        deps=doctor_deps,
    )
    assert doctor_code == 4
    assert "all 1 key(s) have empty values" in doctor_deps.stdout.getvalue()


def test_doctor_reports_empty_values_and_skip_policy(
    tmp_path, deps_factory
) -> None:
    env_file, archive_dir = _write_empty_value_env(tmp_path)

    blocking = deps_factory()
    code = run(
        [
            "doctor",
            "--env-file",
            str(env_file),
            "--archive-dir",
            str(archive_dir),
        ],
        deps=blocking,
    )
    output = blocking.stdout.getvalue()
    assert code == 4
    assert "E2I_OPTIONAL" in output
    assert "empty_secret_values" in output
    assert "synthetic-token-alpha" not in output

    allowed = deps_factory()
    code = run(
        [
            "doctor",
            "--env-file",
            str(env_file),
            "--archive-dir",
            str(archive_dir),
            "--skip-empty-values",
        ],
        deps=allowed,
    )
    allowed_output = allowed.stdout.getvalue()
    assert code == 0
    assert "empty_value_policy" in allowed_output
    assert "E2I_OPTIONAL" in allowed_output
    assert "synthetic-token-alpha" not in allowed_output


def test_missing_env_file_returns_parse_error(tmp_path, deps_factory) -> None:
    deps = deps_factory()
    code = run(
        migrate_args(tmp_path / "missing.env", tmp_path / "cold"),
        deps=deps,
    )
    assert code == 3
    assert "not found" in deps.stderr.getvalue()


def test_doctor_reports_readiness(project_env, deps_factory) -> None:
    env_file, archive_dir = project_env
    deps = deps_factory()
    code = run(
        [
            "doctor",
            "--env-file",
            str(env_file),
            "--archive-dir",
            str(archive_dir),
        ],
        deps=deps,
    )
    assert code == 0
    assert "env_file" in deps.stdout.getvalue()
    assert "OK" in deps.stdout.getvalue()


def test_doctor_fails_when_env_file_missing(tmp_path, deps_factory) -> None:
    deps = deps_factory()
    code = run(
        [
            "doctor",
            "--env-file",
            str(tmp_path / "absent.env"),
            "--archive-dir",
            str(tmp_path / "cold"),
        ],
        deps=deps,
    )
    assert code == 4
    assert "FAIL" in deps.stdout.getvalue()


def test_providers_lists_builtin_provider(deps_factory) -> None:
    deps = deps_factory()
    code = run(["providers"], deps=deps)
    assert code == 0
    output = deps.stdout.getvalue()
    assert "infisical" in output
    assert "age" in output
    assert "gpg" in output


def test_conflicting_mode_flags_are_usage_errors(project_env, deps_factory) -> None:
    env_file, archive_dir = project_env
    code = run(
        migrate_args(env_file, archive_dir, "--apply", "--dry-run"),
        deps=deps_factory(),
    )
    assert code == 2


def test_default_command_is_migrate(project_env, deps_factory) -> None:
    env_file, archive_dir = project_env
    deps = deps_factory()
    code = run(
        [
            "--env-file",
            str(env_file),
            "--project-id",
            "test-project",
            "--archive-dir",
            str(archive_dir),
        ],
        deps=deps,
    )
    assert code == 0
    assert "(dry-run)" in deps.stdout.getvalue()


def test_verify_command_is_parsed_and_executed(project_env, deps_factory) -> None:
    env_file, archive_dir = project_env
    runner = FakeRunner()
    deps = deps_factory(runner=runner)

    code = run(
        migrate_args(
            env_file,
            archive_dir,
            "--verify-command",
            'fake-smoke --flag "value with space"',
            apply=True,
        ),
        deps=deps,
    )

    assert code == 0
    smoke_calls = [
        call["argv"]
        for call in runner.calls
        if call["argv"][-3:] == ["fake-smoke", "--flag", "value with space"]
    ]
    assert len(smoke_calls) == 1


def test_full_apply_with_real_provider_and_fake_commands(
    project_env, monkeypatch
) -> None:
    """Exercise the real Infisical provider command construction end to end."""
    monkeypatch.setenv("INFISICAL_TOKEN", "synthetic-token")
    for key in ("E2I_DATABASE_URL", "E2I_API_TOKEN", "E2I_SIGNING_KEY"):
        monkeypatch.delenv(key, raising=False)

    env_file, archive_dir = project_env
    runner = FakeRunner()
    provider = InfisicalProvider(
        ProviderSettings(
            provider="infisical",
            project_id="test-project",
            environment="dev",
            secret_path="/",
            binary=sys.executable,
            timeout=10.0,
        ),
        runner,
        SecretRedactor(),
    )
    encryptor = FakeEncryptor()
    deps = Dependencies(
        runner=runner,
        provider_factory=lambda settings, cmd_runner, redactor: provider,
        encryptor_factory=lambda settings, cmd_runner, redactor: encryptor,
        clock=lambda: FIXED_NOW,
        stdout=io.StringIO(),
        stderr=io.StringIO(),
    )

    code = run(migrate_args(env_file, archive_dir, apply=True), deps=deps)

    stdout, stderr = deps.stdout.getvalue(), deps.stderr.getvalue()
    assert code == 0, stderr
    assert not env_file.exists()
    assert len([call for call in runner.argvs if call[1:3] == ["secrets", "set"]]) == 1
    assert len([call for call in runner.argvs if call[1:3] == ["secrets", "get"]]) == 3
    assert len(list(archive_dir.glob("*.fake"))) == 1
    assert_no_secret_values(stdout + stderr)


def test_doctor_flags_private_key_material_in_project(
    project_env, deps_factory
) -> None:
    env_file, archive_dir = project_env
    stray = env_file.parent / "age1straykeymaterial000000000000000"
    stray.write_text("AGE-SECRET-KEY-1STRAYSTRAYSTRAYSTRAY\n", encoding="utf-8")

    deps = deps_factory()
    code = run(
        ["doctor", "--env-file", str(env_file), "--archive-dir", str(archive_dir)],
        deps=deps,
    )

    assert code == 4
    stdout = deps.stdout.getvalue()
    assert "private_key_material" in stdout
    assert stray.name in stdout
    assert "AGE-SECRET-KEY" not in stdout


def test_migrate_blocks_age_identity_inside_project(
    project_env, deps_factory
) -> None:
    env_file, archive_dir = project_env
    identity = env_file.parent / "age.key"
    identity.write_text("AGE-SECRET-KEY-1LOCALLOCALLOCALLOCAL\n", encoding="utf-8")

    deps = deps_factory()
    code = run(
        migrate_args(env_file, archive_dir, "--age-identity", str(identity)),
        deps=deps,
    )

    assert code == 4
    assert "inside the project" in deps.stderr.getvalue()
    assert env_file.exists()


def test_migrate_allows_age_identity_outside_project(
    project_env, deps_factory, tmp_path
) -> None:
    env_file, archive_dir = project_env
    identity = tmp_path / "keys" / "env-backup.key"
    identity.parent.mkdir()
    identity.write_text("AGE-SECRET-KEY-1EXTERNALEXTERNALEXTERN\n", encoding="utf-8")

    deps = deps_factory()
    code = run(
        migrate_args(env_file, archive_dir, "--age-identity", str(identity)),
        deps=deps,
    )

    assert code == 0
    assert "(dry-run)" in deps.stdout.getvalue()
