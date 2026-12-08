"""Focused tests for non-secret defaults and .infisical.json detection.

Every value used here is a synthetic placeholder.  No real credential is
stored, read or asserted against.
"""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from conftest import ENV_PAYLOAD, FIXED_NOW, FakeEncryptor, FakeProvider, FakeRunner
from env_to_infisical import defaults as defaults_module
from env_to_infisical.cli import Dependencies, run
from env_to_infisical.defaults import (
    CONFIG_AGE_IDENTITY,
    CONFIG_AGE_RECIPIENT,
    CONFIG_ARCHIVE_BASE,
    CONFIG_PROJECT_ID,
    DERIVED_RECIPIENT_SOURCE,
    ResolvedDefaults,
    derive_age_recipient,
    discover_infisical_workspace,
    load_user_config,
    read_infisical_workspace_id,
    resolve_defaults,
    save_user_config,
)
from env_to_infisical.runner import CommandResult

PROJECT_DIR_NAME = "demo-project"
SYNTHETIC_PUBLIC_KEY = "age1syntheticderivedrecipient"
SYNTHETIC_PRIVATE_LINE = "AGE-SECRET-KEY-1SYNTHETICPLACEHOLDER"


def _write_env(project: Path) -> Path:
    project.mkdir(parents=True, exist_ok=True)
    env_file = project / ".env"
    env_file.write_text(ENV_PAYLOAD, encoding="utf-8", newline="")
    return env_file


def _write_infisical_json(project: Path, payload: object) -> None:
    (project / ".infisical.json").write_text(
        json.dumps(payload), encoding="utf-8", newline=""
    )


def _capturing_deps() -> tuple[Dependencies, dict[str, object]]:
    captured: dict[str, object] = {}
    provider = FakeProvider()
    encryptor = FakeEncryptor()

    def provider_factory(settings, runner, redactor):
        captured["provider"] = settings
        return provider

    def encryptor_factory(settings, runner, redactor):
        captured["archive"] = settings
        return encryptor

    deps = Dependencies(
        runner=FakeRunner(),
        provider_factory=provider_factory,
        encryptor_factory=encryptor_factory,
        clock=lambda: FIXED_NOW,
        stdout=io.StringIO(),
        stderr=io.StringIO(),
    )
    return deps, captured


def _clear_default_env(monkeypatch, config_path: Path) -> None:
    for name in (
        "ENV_TO_INFISICAL_PROJECT_ID",
        "INFISICAL_PROJECT_ID",
        "ENV_TO_INFISICAL_ARCHIVE_BASE",
        "ENV_TO_INFISICAL_ARCHIVE_DIR",
        "ENV2INFISICAL_ARCHIVE_DIR",
        "ENV_TO_INFISICAL_AGE_RECIPIENT",
        "ENV_TO_INFISICAL_AGE_IDENTITY",
        "ENV2INFISICAL_AGE_IDENTITY",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ENV_TO_INFISICAL_CONFIG", str(config_path))


# ------------------------------------------------------- .infisical.json
def test_reads_workspace_id_from_infisical_json(tmp_path) -> None:
    project = tmp_path / PROJECT_DIR_NAME
    project.mkdir()
    _write_infisical_json(project, {"workspaceId": "workspace-from-file"})

    assert read_infisical_workspace_id(project) == "workspace-from-file"


@pytest.mark.parametrize(
    "payload",
    [
        None,
        {},
        {"workspaceId": ""},
        {"workspaceId": 42},
        {"workspaceId": ["not", "a", "string"]},
        ["not", "an", "object"],
    ],
)
def test_invalid_workspace_payloads_are_ignored(tmp_path, payload) -> None:
    project = tmp_path / PROJECT_DIR_NAME
    project.mkdir()
    _write_infisical_json(project, payload)

    assert read_infisical_workspace_id(project) is None


def test_missing_or_malformed_infisical_json_is_ignored(tmp_path) -> None:
    project = tmp_path / PROJECT_DIR_NAME
    project.mkdir()
    assert read_infisical_workspace_id(project) is None

    (project / ".infisical.json").write_text("{not json", encoding="utf-8")
    assert read_infisical_workspace_id(project) is None


def test_project_id_falls_back_to_infisical_json(tmp_path) -> None:
    project = tmp_path / PROJECT_DIR_NAME
    project.mkdir()
    _write_infisical_json(project, {"workspaceId": "detected-workspace"})

    resolved = resolve_defaults(project_root=project, environ={}, config={})

    expected = (project / ".infisical.json").resolve()
    assert resolved.project_id == "detected-workspace"
    assert resolved.project_id_source == f".infisical.json at {expected}"


def test_project_id_walks_up_to_parent_infisical_json(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(defaults_module, "_home_boundary", lambda: tmp_path)
    workspace = tmp_path / "workspace"
    project = workspace / "apps" / "alpha"
    project.mkdir(parents=True)
    _write_infisical_json(workspace, {"workspaceId": "parent-workspace"})

    resolved = resolve_defaults(project_root=project, environ={}, config={})

    expected = (workspace / ".infisical.json").resolve()
    assert resolved.project_id == "parent-workspace"
    assert resolved.project_id_source == f".infisical.json at {expected}"


def test_project_id_search_uses_env_file_parent(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(defaults_module, "_home_boundary", lambda: tmp_path)
    workspace = tmp_path / "workspace"
    project = workspace / "nested" / "alpha"
    project.mkdir(parents=True)
    env_file = _write_env(project)
    _write_infisical_json(workspace, {"workspaceId": "env-parent-workspace"})

    resolved = resolve_defaults(
        project_root=tmp_path / "unrelated-root",
        env_file=env_file,
        environ={},
        config={},
    )

    assert resolved.project_id == "env-parent-workspace"
    assert resolved.project_id_source.startswith(".infisical.json at ")


def test_nearest_infisical_json_wins(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(defaults_module, "_home_boundary", lambda: tmp_path)
    workspace = tmp_path / "workspace"
    project = workspace / "apps" / "alpha"
    project.mkdir(parents=True)
    _write_infisical_json(workspace, {"workspaceId": "parent-workspace"})
    _write_infisical_json(project, {"workspaceId": "nearest-workspace"})

    resolved = resolve_defaults(project_root=project, environ={}, config={})

    assert resolved.project_id == "nearest-workspace"


def test_project_id_search_stops_at_home_boundary(tmp_path, monkeypatch) -> None:
    home = tmp_path / "home"
    project = home / "repo" / "alpha"
    project.mkdir(parents=True)
    _write_infisical_json(home.parent, {"workspaceId": "above-boundary"})
    monkeypatch.setattr(defaults_module, "_home_boundary", lambda: home)

    resolved = resolve_defaults(project_root=project, environ={}, config={})

    assert resolved.project_id is None
    assert resolved.project_id_source is None


def test_discover_skips_invalid_config_and_keeps_walking(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(defaults_module, "_home_boundary", lambda: tmp_path)
    workspace = tmp_path / "workspace"
    project = workspace / "apps" / "alpha"
    project.mkdir(parents=True)
    _write_infisical_json(project, {"workspaceId": ""})
    _write_infisical_json(workspace, {"workspaceId": "valid-workspace"})

    found = discover_infisical_workspace(project)

    assert found == (
        "valid-workspace",
        (workspace / ".infisical.json").resolve(),
    )


def test_explicit_project_id_wins_over_infisical_json(tmp_path) -> None:
    project = tmp_path / PROJECT_DIR_NAME
    project.mkdir()
    _write_infisical_json(project, {"workspaceId": "detected-workspace"})

    resolved = resolve_defaults(
        project_root=project,
        project_id="explicit-workspace",
        environ={},
        config={},
    )

    assert resolved.project_id == "explicit-workspace"
    assert resolved.project_id_source == "--project-id"


def test_env_project_id_wins_over_infisical_json(tmp_path) -> None:
    project = tmp_path / PROJECT_DIR_NAME
    project.mkdir()
    _write_infisical_json(project, {"workspaceId": "detected-workspace"})

    resolved = resolve_defaults(
        project_root=project,
        environ={"ENV_TO_INFISICAL_PROJECT_ID": "env-workspace"},
        config={},
    )

    assert resolved.project_id == "env-workspace"
    assert resolved.project_id_source == "ENV_TO_INFISICAL_PROJECT_ID"


# -------------------------------------------------------- archive defaults
def test_archive_base_resolves_to_project_folder(tmp_path) -> None:
    project = tmp_path / PROJECT_DIR_NAME
    project.mkdir()
    base = tmp_path / "cold-storage"

    resolved = resolve_defaults(
        project_root=project,
        environ={"ENV_TO_INFISICAL_ARCHIVE_BASE": str(base)},
        config={},
    )

    assert resolved.archive_dir == base / PROJECT_DIR_NAME
    assert resolved.archive_dir_source == "ENV_TO_INFISICAL_ARCHIVE_BASE"


def test_explicit_archive_dir_wins_over_archive_base(tmp_path) -> None:
    project = tmp_path / PROJECT_DIR_NAME
    project.mkdir()

    resolved = resolve_defaults(
        project_root=project,
        archive_dir=tmp_path / "explicit-cold",
        environ={"ENV_TO_INFISICAL_ARCHIVE_BASE": str(tmp_path / "base-cold")},
        config={},
    )

    assert resolved.archive_dir == tmp_path / "explicit-cold"
    assert resolved.archive_dir_source == "--archive-dir"


def test_age_defaults_come_from_env(tmp_path) -> None:
    project = tmp_path / PROJECT_DIR_NAME
    project.mkdir()
    identity = tmp_path / "age.key"

    resolved = resolve_defaults(
        project_root=project,
        environ={
            "ENV_TO_INFISICAL_AGE_RECIPIENT": "age1syntheticone, age1synthetictwo",
            "ENV_TO_INFISICAL_AGE_IDENTITY": str(identity),
        },
        config={},
    )

    assert resolved.age_recipients == ("age1syntheticone", "age1synthetictwo")
    assert resolved.age_identity == identity


class _KeygenRunner:
    """Stub runner that answers ``age-keygen -y`` with a synthetic public key."""

    def __init__(self, public_key: str = SYNTHETIC_PUBLIC_KEY) -> None:
        self.public_key = public_key
        self.calls: list[list[str]] = []

    def run(self, argv, **kwargs) -> CommandResult:
        self.calls.append([str(part) for part in argv])
        return CommandResult(tuple(str(part) for part in argv), 0, self.public_key + "\n", "")


def _write_identity(path: Path, *, with_header: bool = True) -> Path:
    lines = []
    if with_header:
        lines.append(f"# public key: {SYNTHETIC_PUBLIC_KEY}")
    lines.append(SYNTHETIC_PRIVATE_LINE)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="")
    return path


def test_public_key_derived_from_identity_header(tmp_path) -> None:
    project = tmp_path / PROJECT_DIR_NAME
    project.mkdir()
    identity = _write_identity(tmp_path / "env-backup.key")

    assert derive_age_recipient(identity) == SYNTHETIC_PUBLIC_KEY
    resolved = resolve_defaults(
        project_root=project,
        age_identity=identity,
        environ={},
        config={},
    )

    assert resolved.age_recipients == (SYNTHETIC_PUBLIC_KEY,)
    assert resolved.age_recipients_source == DERIVED_RECIPIENT_SOURCE
    assert SYNTHETIC_PRIVATE_LINE not in repr(resolved)


def test_public_key_derived_via_age_keygen_fallback(tmp_path) -> None:
    project = tmp_path / PROJECT_DIR_NAME
    project.mkdir()
    identity = _write_identity(tmp_path / "env-backup.key", with_header=False)
    runner = _KeygenRunner()

    resolved = resolve_defaults(
        project_root=project,
        age_identity=identity,
        environ={},
        config={},
        age_keygen_runner=runner,
    )

    assert resolved.age_recipients == (SYNTHETIC_PUBLIC_KEY,)
    assert runner.calls == [["age-keygen", "-y", str(identity)]]
    assert SYNTHETIC_PRIVATE_LINE not in repr(resolved)


def test_explicit_recipient_wins_over_derivation(tmp_path) -> None:
    project = tmp_path / PROJECT_DIR_NAME
    project.mkdir()
    identity = _write_identity(tmp_path / "env-backup.key")

    resolved = resolve_defaults(
        project_root=project,
        age_recipients=["age1explicitrecipient"],
        age_identity=identity,
        environ={},
        config={},
    )

    assert resolved.age_recipients == ("age1explicitrecipient",)
    assert resolved.age_recipients_source == "--age-recipient"


def test_missing_identity_derives_no_recipient(tmp_path) -> None:
    project = tmp_path / PROJECT_DIR_NAME
    project.mkdir()

    resolved = resolve_defaults(
        project_root=project,
        age_identity=tmp_path / "missing.key",
        environ={},
        config={},
    )

    assert resolved.age_recipients == ()
    assert resolved.age_recipients_source is None


# ----------------------------------------------------------- user config
def test_user_config_resolves_non_secret_defaults(tmp_path) -> None:
    project = tmp_path / PROJECT_DIR_NAME
    project.mkdir()
    base = tmp_path / "cold-storage"
    identity = tmp_path / "age.key"
    config_path = tmp_path / "config.json"
    config_path.write_text(
        json.dumps(
            {
                CONFIG_PROJECT_ID: "config-workspace",
                CONFIG_ARCHIVE_BASE: str(base),
                CONFIG_AGE_RECIPIENT: "age1syntheticrecipient",
                CONFIG_AGE_IDENTITY: str(identity),
            }
        ),
        encoding="utf-8",
    )

    config = load_user_config(config_path)
    resolved = resolve_defaults(project_root=project, environ={}, config=config)

    assert resolved.project_id == "config-workspace"
    assert resolved.archive_dir == base / PROJECT_DIR_NAME
    assert resolved.age_recipients == ("age1syntheticrecipient",)
    assert resolved.age_identity == identity


def test_user_config_ignores_unknown_and_malformed_values(tmp_path) -> None:
    config_path = tmp_path / "config.json"
    config_path.write_text(
        json.dumps(
            {
                "token": "synthetic-placeholder-not-a-real-secret",
                CONFIG_PROJECT_ID: "config-workspace",
            }
        ),
        encoding="utf-8",
    )

    config = load_user_config(config_path)

    assert config == {CONFIG_PROJECT_ID: "config-workspace"}
    assert "synthetic-placeholder-not-a-real-secret" not in str(config)

    config_path.write_text("{malformed", encoding="utf-8")
    assert load_user_config(config_path) == {}


def test_missing_user_config_is_optional(tmp_path) -> None:
    assert load_user_config(tmp_path / "absent.json") == {}


def test_save_user_config_keeps_only_allowlisted_values(tmp_path) -> None:
    target = tmp_path / "config.json"
    base = tmp_path / "cold-storage"
    identity = tmp_path / "env-backup.key"

    saved = save_user_config(
        {
            "archive_base": base,
            "age_identity": identity,
            "token": "synthetic-placeholder-not-a-real-secret",
        },
        target,
    )

    assert saved == target
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload == {
        "age_identity": str(identity),
        "archive_base": str(base),
    }
    assert "synthetic-placeholder-not-a-real-secret" not in target.read_text(
        encoding="utf-8"
    )


# --------------------------------------------------------- CLI integration
def test_cli_autodetects_workspace_and_archive_base(tmp_path, monkeypatch) -> None:
    project = tmp_path / PROJECT_DIR_NAME
    env_file = _write_env(project)
    _write_infisical_json(project, {"workspaceId": "detected-workspace"})
    base = tmp_path / "cold-storage"
    _clear_default_env(monkeypatch, tmp_path / "absent-config.json")
    monkeypatch.setenv("ENV_TO_INFISICAL_ARCHIVE_BASE", str(base))

    deps, captured = _capturing_deps()
    code = run(["migrate", "--env-file", str(env_file)], deps=deps)

    assert code == 0, deps.stderr.getvalue()
    provider_settings = captured["provider"]
    archive_settings = captured["archive"]
    assert provider_settings.project_id == "detected-workspace"
    assert archive_settings.archive_dir == base / PROJECT_DIR_NAME


def test_cli_autodetects_workspace_from_repository_root(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(defaults_module, "_home_boundary", lambda: tmp_path)
    workspace = tmp_path / "workspace"
    project = workspace / "apps" / "alpha"
    env_file = _write_env(project)
    _write_infisical_json(workspace, {"workspaceId": "parent-workspace"})
    base = tmp_path / "cold-storage"
    _clear_default_env(monkeypatch, tmp_path / "absent-config.json")
    monkeypatch.setenv("ENV_TO_INFISICAL_ARCHIVE_BASE", str(base))

    deps, captured = _capturing_deps()
    code = run(["migrate", "--env-file", str(env_file)], deps=deps)

    assert code == 0, deps.stderr.getvalue()
    assert captured["provider"].project_id == "parent-workspace"


def test_cli_explicit_flags_override_env_and_detection(tmp_path, monkeypatch) -> None:
    project = tmp_path / PROJECT_DIR_NAME
    env_file = _write_env(project)
    _write_infisical_json(project, {"workspaceId": "detected-workspace"})
    _clear_default_env(monkeypatch, tmp_path / "absent-config.json")
    monkeypatch.setenv("ENV_TO_INFISICAL_PROJECT_ID", "env-workspace")
    monkeypatch.setenv("ENV_TO_INFISICAL_ARCHIVE_BASE", str(tmp_path / "base-cold"))

    explicit_dir = tmp_path / "explicit-cold"
    deps, captured = _capturing_deps()
    code = run(
        [
            "migrate",
            "--env-file",
            str(env_file),
            "--project-id",
            "explicit-workspace",
            "--archive-dir",
            str(explicit_dir),
        ],
        deps=deps,
    )

    assert code == 0, deps.stderr.getvalue()
    provider_settings = captured["provider"]
    archive_settings = captured["archive"]
    assert provider_settings.project_id == "explicit-workspace"
    assert archive_settings.archive_dir == explicit_dir


def test_resolved_defaults_dataclass_has_no_secret_fields() -> None:
    field_names = set(ResolvedDefaults.__dataclass_fields__)

    assert not any(
        marker in name
        for name in field_names
        for marker in ("secret", "token", "password", "value")
    )
