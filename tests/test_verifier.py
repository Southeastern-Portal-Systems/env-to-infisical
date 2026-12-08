"""Unit tests for runtime injection verification."""

from __future__ import annotations

from conftest import FakeProvider, FakeRunner
from env_to_infisical.models import Status
from env_to_infisical.redaction import SecretRedactor
from env_to_infisical.verifier import RuntimeVerifier

SECRET = "synthetic-token-alpha"
SECRETS = {"E2I_ALPHA": SECRET, "E2I_BETA": "synthetic-value-beta"}


def make_verifier(runner: FakeRunner, redactor: SecretRedactor | None = None, **kwargs):
    return RuntimeVerifier(
        FakeProvider(),
        runner,
        redactor or SecretRedactor(),
        timeout=10.0,
        **kwargs,
    )


def test_successful_verification_and_environment_isolation(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.delenv("E2I_ALPHA", raising=False)
    monkeypatch.delenv("E2I_BETA", raising=False)
    runner = FakeRunner()
    verifier = make_verifier(runner)
    result = verifier.verify(SECRETS, project_dir=tmp_path)

    assert result.passed
    assert result.missing_keys == []
    assert result.mismatched_keys == []
    probe_calls = [call for call in runner.calls if "ENV2INFISICAL_PROBE_OUT" in call["env"]]
    assert len(probe_calls) == 1
    probe_env = probe_calls[0]["env"]
    assert "E2I_ALPHA" not in probe_env
    assert "E2I_BETA" not in probe_env
    assert probe_env["ENV2INFISICAL_VERIFY"] == "1"


def test_missing_injected_key_fails(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("E2I_ALPHA", raising=False)
    runner = FakeRunner(probe_missing=["E2I_ALPHA"])
    result = make_verifier(runner).verify(SECRETS, project_dir=tmp_path)
    assert not result.passed
    assert result.missing_keys == ["E2I_ALPHA"]
    assert any(
        check.name == "injected_presence" and check.status is Status.FAIL
        for check in result.checks
    )


def test_mismatched_value_fails(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("E2I_BETA", raising=False)
    runner = FakeRunner(probe_mismatch=["E2I_BETA"])
    result = make_verifier(runner).verify(SECRETS, project_dir=tmp_path)
    assert not result.passed
    assert result.mismatched_keys == ["E2I_BETA"]


def test_ambient_conflict_fails_unless_allowed(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("E2I_ALPHA", "ambient-value")
    runner = FakeRunner()
    result = make_verifier(runner).verify(SECRETS, project_dir=tmp_path)
    assert not result.passed
    assert result.ambient_conflicts == ["E2I_ALPHA"]

    allowed = make_verifier(runner, allow_ambient_env=True).verify(
        SECRETS, project_dir=tmp_path
    )
    assert allowed.passed
    assert any(
        check.name == "ambient_environment" and check.status is Status.WARN
        for check in allowed.checks
    )


def test_probe_failure_detail_is_redacted(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("E2I_ALPHA", raising=False)
    redactor = SecretRedactor()
    redactor.register(SECRET)
    runner = FakeRunner(probe_rc=3, probe_stderr=f"probe leaked {SECRET}")
    result = make_verifier(runner, redactor).verify(SECRETS, project_dir=tmp_path)
    assert not result.passed
    rendered = repr(result.as_dict())
    assert SECRET not in rendered


def test_malformed_probe_result_fails(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("E2I_ALPHA", raising=False)
    runner = FakeRunner(probe_payload={"unexpected": True})
    result = make_verifier(runner).verify(SECRETS, project_dir=tmp_path)
    assert not result.passed


def test_smoke_command_failure_fails_and_redacts(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("E2I_ALPHA", raising=False)
    redactor = SecretRedactor()
    redactor.register(SECRET)
    runner = FakeRunner(smoke_rc=7, smoke_stderr=f"smoke failed {SECRET}")
    verifier = make_verifier(runner, redactor, smoke_commands=[["synthetic-smoke"]])
    result = verifier.verify(SECRETS, project_dir=tmp_path)
    assert not result.passed
    assert result.smoke_exit_codes == [7]
    assert SECRET not in repr(result.as_dict())


def test_dry_run_does_not_execute(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("E2I_ALPHA", raising=False)
    runner = FakeRunner()
    result = make_verifier(runner).verify(SECRETS, project_dir=tmp_path, dry_run=True)
    assert runner.calls == []
    assert result.status is Status.PLANNED


def test_dry_run_still_reports_ambient_conflict(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("E2I_ALPHA", "ambient-value")
    result = make_verifier(FakeRunner()).verify(
        SECRETS, project_dir=tmp_path, dry_run=True
    )
    assert result.status is Status.FAIL


def test_missing_project_directory_fails(tmp_path) -> None:
    result = make_verifier(FakeRunner()).verify(
        SECRETS, project_dir=tmp_path / "absent"
    )
    assert not result.passed
