"""Unit tests for the Infisical provider (CLI-driven, no network)."""

from __future__ import annotations

import sys

import pytest

from conftest import FakeRunner
from env_to_infisical import infisical_provider
from env_to_infisical.errors import VaultSyncError
from env_to_infisical.infisical_provider import (
    InfisicalProvider,
    list_projects,
    parse_projects_output,
)
from env_to_infisical.models import ProjectOption
from env_to_infisical.redaction import SecretRedactor
from env_to_infisical.runner import CommandResult
from env_to_infisical.vault_provider import ProviderSettings

SECRET = "synthetic-token-alpha"
PROJECT_ID = "11111111-1111-1111-1111-111111111111"


def make_settings(**overrides) -> ProviderSettings:
    values = {
        "provider": "infisical",
        "project_id": "test-project",
        "environment": "dev",
        "secret_path": "/",
        "binary": sys.executable,
        "token_env": "INFISICAL_TOKEN",
        "chunk_size": 20,
        "timeout": 10.0,
    }
    values.update(overrides)
    return ProviderSettings(**values)


def make_provider(runner: FakeRunner, redactor: SecretRedactor | None = None, **overrides):
    return InfisicalProvider(make_settings(**overrides), runner, redactor)


def test_preflight_ready(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("INFISICAL_TOKEN", "synthetic-token")
    provider = make_provider(FakeRunner())
    checks = provider.preflight()
    assert checks.ok
    names = {check.name for check in checks.checks}
    assert {"infisical_binary", "infisical_cli", "infisical_credentials",
            "infisical_project", "infisical_environment", "infisical_path"} <= names


def test_preflight_reports_missing_credentials_and_project(monkeypatch, tmp_path) -> None:
    monkeypatch.delenv("INFISICAL_TOKEN", raising=False)
    monkeypatch.setattr(
        infisical_provider, "_CREDENTIAL_CONFIG", tmp_path / "missing-config.json"
    )
    provider = make_provider(FakeRunner(), project_id=None)
    checks = provider.preflight()
    failures = {check.name for check in checks.failures}
    assert "infisical_credentials" in failures
    assert "infisical_project" in failures


def test_preflight_reports_missing_binary(monkeypatch) -> None:
    monkeypatch.setenv("INFISICAL_TOKEN", "synthetic-token")
    provider = make_provider(FakeRunner(), binary="definitely-not-a-real-binary-xyz")
    checks = provider.preflight()
    assert any(check.name == "infisical_binary" for check in checks.failures)


def test_dry_run_performs_no_commands() -> None:
    runner = FakeRunner()
    provider = make_provider(runner)
    result = provider.import_secrets({"ALPHA": SECRET}, dry_run=True)
    assert runner.calls == []
    assert result.dry_run
    assert result.written_keys == []
    assert result.requested_keys == ["ALPHA"]
    rendered = repr(result.as_dict())
    assert SECRET not in rendered
    assert "redacted" in result.steps[0].detail


def test_validate_secrets_flags_empty_values_by_name_only() -> None:
    provider = make_provider(FakeRunner())
    checks = provider.validate_secrets(
        {"E2I_ALPHA": "", "E2I_BETA": "synthetic-value-beta"}
    )
    assert not checks.ok
    failure = checks.failures[0]
    assert failure.name == "empty_secret_values"
    assert "E2I_ALPHA" in failure.detail
    assert "E2I_BETA" not in failure.detail
    assert "synthetic-value-beta" not in repr(checks.as_dicts())

    clean = provider.validate_secrets({"E2I_ALPHA": SECRET})
    assert clean.ok


@pytest.mark.parametrize("dry_run", [False, True])
def test_import_rejects_empty_values_before_any_command(dry_run: bool) -> None:
    runner = FakeRunner()
    provider = make_provider(runner)
    with pytest.raises(VaultSyncError) as excinfo:
        provider.import_secrets(
            {"E2I_ALPHA": "", "E2I_BETA": "synthetic-value-beta"},
            dry_run=dry_run,
        )
    message = str(excinfo.value)
    assert "E2I_ALPHA" in message
    assert "synthetic-value-beta" not in message
    assert runner.calls == []


def test_readback_rejects_empty_values_without_commands() -> None:
    runner = FakeRunner()
    provider = make_provider(runner)
    result = provider.readback({"E2I_ALPHA": ""})
    assert not result.complete
    assert result.missing_keys == ["E2I_ALPHA"]
    assert "E2I_ALPHA" in result.detail
    assert runner.calls == []


def test_apply_chunks_writes_and_reports_keys() -> None:
    runner = FakeRunner()
    provider = make_provider(runner, chunk_size=2)
    secrets = {f"KEY_{index}": f"synthetic-value-{index}" for index in range(5)}
    result = provider.import_secrets(secrets, dry_run=False)
    assert result.complete
    assert runner.written == secrets
    set_calls = [call for call in runner.argvs if call[1:3] == ["secrets", "set"]]
    assert len(set_calls) == 3
    # Values appear only in the argument vector, never in the result payload.
    rendered = repr(result.as_dict())
    assert "synthetic-value-0" not in rendered


def test_apply_failure_raises_with_redacted_message() -> None:
    runner = FakeRunner(set_rc=1, set_stderr=f"error applying E2I_ALPHA={SECRET}")
    redactor = SecretRedactor()
    redactor.register(SECRET)
    provider = make_provider(runner, redactor)
    with pytest.raises(VaultSyncError) as excinfo:
        provider.import_secrets({"E2I_ALPHA": SECRET}, dry_run=False)
    message = str(excinfo.value)
    assert SECRET not in message
    assert "synthetic sync failure" not in message


def test_readback_matches_values_without_exposing_them() -> None:
    runner = FakeRunner()
    provider = make_provider(runner)
    secrets = {"ALPHA": SECRET, "BETA": "synthetic-value-beta"}
    runner.get_overrides = dict(secrets)
    result = provider.readback(secrets)
    assert result.complete
    assert result.matched_keys == ["ALPHA", "BETA"]
    assert SECRET not in repr(result.as_dict())


def test_readback_detects_missing_and_mismatched_keys() -> None:
    runner = FakeRunner(
        get_rc={"ALPHA": 1},
        get_overrides={"BETA": "different-value"},
    )
    provider = make_provider(runner)
    result = provider.readback({"ALPHA": SECRET, "BETA": "synthetic-value-beta"})
    assert not result.complete
    assert result.missing_keys == ["ALPHA"]
    assert result.mismatched_keys == ["BETA"]
    assert SECRET not in repr(result.as_dict())


def test_runtime_argv_uses_scope_and_double_dash() -> None:
    provider = make_provider(FakeRunner())
    argv = provider.runtime_argv(["python", "-c", "print('ok')"])
    assert argv[1] == "run"
    assert "--" in argv
    assert argv[-3:] == ["python", "-c", "print('ok')"]
    assert "test-project" in argv
    assert "INFISICAL_TOKEN" not in argv


def test_custom_token_env_is_mapped_into_child_environment(monkeypatch) -> None:
    monkeypatch.setenv("MY_INFISICAL_TOKEN", "synthetic-token")
    provider = make_provider(FakeRunner(), token_env="MY_INFISICAL_TOKEN")
    env = provider._child_env()
    assert env["INFISICAL_TOKEN"] == "synthetic-token"
    assert "MY_INFISICAL_TOKEN" not in " ".join(provider._set_argv([("A", "b")]))

# ------------------------------------------------------------ project discovery
PROJECTS_TABLE = (
    "PROJECT ID                            NAME              SLUG\n"
    f"{PROJECT_ID}   Alpha Project     alpha-project\n"
    "22222222-2222-2222-2222-222222222222   Beta Project      beta-project\n"
)


def test_parse_projects_table_reduces_to_non_secret_labels() -> None:
    projects = parse_projects_output(PROJECTS_TABLE)

    assert [project.project_id for project in projects] == [
        PROJECT_ID,
        "22222222-2222-2222-2222-222222222222",
    ]
    assert projects[0].label == "Alpha Project (alpha-project)"


def test_parse_projects_json_supports_list_and_projects_wrapper() -> None:
    payload = (
        '[{"id": "' + PROJECT_ID + '", "name": "Alpha Project", '
        '"slug": "alpha-project", "token": "synthetic-placeholder"}]'
    )
    projects = parse_projects_output(payload)

    assert projects == [
        ProjectOption(PROJECT_ID, "Alpha Project", "alpha-project")
    ]
    assert "synthetic-placeholder" not in repr(projects)

    wrapped = '{"projects": [{"_id": "' + PROJECT_ID + '", "name": "Wrapped"}]}'
    assert parse_projects_output(wrapped)[0].name == "Wrapped"


class _ProjectsRunner(FakeRunner):
    def run(self, argv, **kwargs) -> CommandResult:
        command = [str(part) for part in argv]
        self.calls.append({"argv": command, "env": dict(kwargs.get("env") or {})})
        if command[1:3] == ["projects", "list"]:
            return CommandResult(tuple(command), 0, PROJECTS_TABLE, "")
        return super().run(argv, **kwargs)


def test_list_projects_uses_cli_and_never_needs_a_pasted_uuid() -> None:
    runner = _ProjectsRunner()
    projects = list_projects(runner, binary=sys.executable)

    assert len(projects) == 2
    assert projects[1].name == "Beta Project"


class _SecretsManagerProjectsRunner(FakeRunner):
    """Answer the Infisical 0.45.x ``secrets-manager projects get -o json``."""

    def run(self, argv, **kwargs) -> CommandResult:
        command = [str(part) for part in argv]
        self.calls.append({"argv": command, "stdin": kwargs.get("stdin")})
        if command[1:6] == [
            "secrets-manager",
            "projects",
            "get",
            "-o",
            "json",
        ]:
            payload = (
                '[{"id": "'
                + PROJECT_ID
                + '", "name": "Alpha Project", "slug": "alpha-project", '
                '"environments": [{"slug": "dev"}]}]'
            )
            return CommandResult(tuple(command), 0, payload, "")
        return CommandResult(tuple(command), 1, "", "Error: unknown command")


def test_list_projects_prefers_secrets_manager_projects_get() -> None:
    runner = _SecretsManagerProjectsRunner()
    projects = list_projects(runner, binary=sys.executable)

    assert projects == [
        ProjectOption(PROJECT_ID, "Alpha Project", "alpha-project")
    ]
    assert runner.calls[0]["argv"][1:6] == [
        "secrets-manager",
        "projects",
        "get",
        "-o",
        "json",
    ]
    assert runner.calls[0]["stdin"] == ""

