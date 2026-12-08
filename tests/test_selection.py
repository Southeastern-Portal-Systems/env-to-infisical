"""Focused tests for interactive folder/project selection (no real dialogs)."""

from __future__ import annotations

import argparse
import io
import json
import sys
from pathlib import Path

import pytest

from conftest import ENV_PAYLOAD, FIXED_NOW, FakeEncryptor, FakeProvider, FakeRunner
from env_to_infisical import cli, selection
from env_to_infisical.cli import Dependencies, run
from env_to_infisical.errors import SelectionCancelled
from env_to_infisical.models import ProjectOption
from env_to_infisical.runner import CommandResult
from env_to_infisical.selection import (
    DialogUnavailable,
    choose_project,
    prompt_for_project_id,
    select_project_folder,
)

PROJECT_ID = "11111111-1111-1111-1111-111111111111"
SECOND_PROJECT_ID = "22222222-2222-2222-2222-222222222222"
PUBLIC_KEY = "age1syntheticrecipient"
PRIVATE_LINE = "AGE-SECRET-KEY-1SYNTHETICPLACEHOLDER"
PROJECTS_JSON = json.dumps(
    [{"id": PROJECT_ID, "name": "Alpha Project", "slug": "alpha-project"}]
)


class FakeTTY(io.StringIO):
    """String stream that claims to be an interactive terminal."""

    def isatty(self) -> bool:
        return True


class _ProjectRunner(FakeRunner):
    """Answer the Infisical 0.45.x project-listing command shape."""

    def run(self, argv, **kwargs) -> CommandResult:
        command = [str(part) for part in argv]
        self.calls.append(
            {
                "argv": command,
                "env": dict(kwargs.get("env") or {}),
                "stdin": kwargs.get("stdin"),
            }
        )
        if command[1:4] == ["secrets-manager", "projects", "get"]:
            return CommandResult(tuple(command), 0, PROJECTS_JSON, "")
        return super().run(argv, **kwargs)


class _NoProjectsRunner(FakeRunner):
    """Simulate a CLI whose project listing is unavailable."""

    def run(self, argv, **kwargs) -> CommandResult:
        command = [str(part) for part in argv]
        self.calls.append(
            {
                "argv": command,
                "env": dict(kwargs.get("env") or {}),
                "stdin": kwargs.get("stdin"),
            }
        )
        if "projects" in command:
            return CommandResult(
                tuple(command), 1, "", "Error: unknown command"
            )
        return super().run(argv, **kwargs)


def _write_env(project: Path) -> Path:
    project.mkdir(parents=True, exist_ok=True)
    env_file = project / ".env"
    env_file.write_text(ENV_PAYLOAD, encoding="utf-8", newline="")
    return env_file


def _configure(tmp_path: Path, monkeypatch) -> tuple[Path, Path]:
    identity = tmp_path / "env-backup.key"
    identity.write_text(
        f"# public key: {PUBLIC_KEY}\n{PRIVATE_LINE}\n",
        encoding="utf-8",
        newline="",
    )
    config = tmp_path / "config.json"
    config.write_text(
        json.dumps(
            {
                "archive_base": str(tmp_path / "cold-storage"),
                "age_identity": str(identity),
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("ENV_TO_INFISICAL_CONFIG", str(config))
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
    return config, identity


def _deps(stdin_text: str = "", *, runner=None):
    captured: dict[str, object] = {}
    provider = FakeProvider()
    encryptor = FakeEncryptor()

    def provider_factory(settings, cmd_runner, redactor):
        captured["provider"] = settings
        return provider

    def encryptor_factory(settings, cmd_runner, redactor):
        captured["archive"] = settings
        return encryptor

    deps = Dependencies(
        runner=runner or FakeRunner(),
        provider_factory=provider_factory,
        encryptor_factory=encryptor_factory,
        clock=lambda: FIXED_NOW,
        stdout=FakeTTY(),
        stderr=FakeTTY(),
        stdin=FakeTTY(stdin_text),
    )
    return deps, captured


# ----------------------------------------------------------- folder selection
def test_tui_folder_selection_resolves_env_and_defaults(tmp_path, monkeypatch) -> None:
    portals = tmp_path / "Portals"
    project = portals / "alpha"
    env_file = _write_env(project)
    _configure(tmp_path, monkeypatch)
    monkeypatch.setattr(cli, "default_folder_root", lambda: portals)
    deps, captured = _deps("1\n")

    code = run(
        ["migrate", "--tui-select", "--project-id", "test-project"], deps=deps
    )

    assert code == 0, deps.stderr.getvalue()
    assert str(env_file) in deps.stdout.getvalue()
    archive_settings = captured["archive"]
    assert archive_settings.archive_dir == tmp_path / "cold-storage" / "alpha"


def test_omitted_env_file_selects_automatically_in_a_tty(
    tmp_path, monkeypatch
) -> None:
    portals = tmp_path / "Portals"
    env_file = _write_env(portals / "alpha")
    _configure(tmp_path, monkeypatch)
    monkeypatch.setattr(cli, "default_folder_root", lambda: portals)

    def unavailable(_initial: Path) -> Path | None:
        raise DialogUnavailable()

    monkeypatch.setattr(selection, "_ask_directory_dialog", unavailable)
    deps, _ = _deps("1\n")

    code = run(["migrate", "--project-id", "test-project"], deps=deps)

    assert code == 0, deps.stderr.getvalue()
    assert str(env_file) in deps.stdout.getvalue()


def test_explicit_env_file_wins_over_selection(tmp_path, monkeypatch) -> None:
    explicit_project = tmp_path / "explicit"
    env_file = _write_env(explicit_project)
    _configure(tmp_path, monkeypatch)
    deps, _ = _deps("")

    code = run(
        [
            "migrate",
            "--env-file",
            str(env_file),
            "--tui-select",
            "--project-id",
            "test-project",
        ],
        deps=deps,
    )

    assert code == 0, deps.stderr.getvalue()
    assert str(env_file) in deps.stdout.getvalue()


def test_tui_cancellation_is_clean_non_zero(tmp_path, monkeypatch) -> None:
    _write_env(tmp_path / "Portals" / "alpha")
    _configure(tmp_path, monkeypatch)
    monkeypatch.setattr(
        cli, "default_folder_root", lambda: tmp_path / "Portals"
    )
    deps, _ = _deps("0\n")

    code = run(["migrate", "--tui-select", "--project-id", "p"], deps=deps)

    combined = deps.stdout.getvalue() + deps.stderr.getvalue()
    assert code == 2
    assert "no project folder selected" in deps.stderr.getvalue()
    assert "Traceback" not in combined


def test_dialog_cancellation_does_not_fall_back(tmp_path) -> None:
    (tmp_path / "alpha").mkdir()
    result = select_project_folder(
        initial_dir=tmp_path,
        stdin=io.StringIO("1\n"),
        prompt_stream=io.StringIO(),
        dialog=lambda _initial: None,
    )

    assert result is None


def test_headless_dialog_failure_falls_back_to_numbered_list(tmp_path) -> None:
    alpha = tmp_path / "alpha"
    beta = tmp_path / "beta"
    alpha.mkdir()
    beta.mkdir()

    def unavailable(_initial: Path) -> Path | None:
        raise DialogUnavailable()

    prompt = io.StringIO()
    result = select_project_folder(
        initial_dir=tmp_path,
        stdin=io.StringIO("2\n"),
        prompt_stream=prompt,
        dialog=unavailable,
    )

    assert result == beta.resolve()
    assert "[1] alpha" in prompt.getvalue()
    assert "[2] beta" in prompt.getvalue()


def test_choose_project_returns_selected_project() -> None:
    projects = [
        ProjectOption("id-one", "First"),
        ProjectOption("id-two", "Second"),
    ]
    choice = choose_project(
        projects, stdin=io.StringIO("2\n"), prompt_stream=io.StringIO()
    )

    assert choice == projects[1]


# --------------------------------------------------------- project fallback
def test_unresolved_project_prompts_from_infisical_list(tmp_path, monkeypatch) -> None:
    project = tmp_path / "alpha"
    env_file = _write_env(project)
    _configure(tmp_path, monkeypatch)
    runner = _ProjectRunner()
    deps, captured = _deps("1\n", runner=runner)

    code = run(
        [
            "migrate",
            "--env-file",
            str(env_file),
            "--archive-dir",
            str(tmp_path / "cold"),
            "--infisical-binary",
            sys.executable,
        ],
        deps=deps,
    )

    assert code == 0, deps.stderr.getvalue()
    assert "Infisical projects" in deps.stderr.getvalue()
    assert captured["provider"].project_id == PROJECT_ID
    listing = [call for call in runner.calls if "projects" in call["argv"]]
    assert listing[0]["argv"][1:4] == ["secrets-manager", "projects", "get"]
    assert listing[0]["stdin"] == ""


def test_project_listing_failure_falls_back_to_manual_prompt(
    tmp_path, monkeypatch
) -> None:
    project = tmp_path / "alpha"
    env_file = _write_env(project)
    _configure(tmp_path, monkeypatch)
    runner = _NoProjectsRunner()
    deps, captured = _deps(f"{PROJECT_ID}\n", runner=runner)

    code = run(
        [
            "migrate",
            "--env-file",
            str(env_file),
            "--archive-dir",
            str(tmp_path / "cold"),
            "--infisical-binary",
            sys.executable,
        ],
        deps=deps,
    )

    stderr = deps.stderr.getvalue()
    assert code == 0, stderr
    assert "Could not list Infisical projects" in stderr
    assert "Project id:" in stderr
    assert captured["provider"].project_id == PROJECT_ID


def test_manual_project_prompt_reprompts_on_invalid_input(
    tmp_path, monkeypatch
) -> None:
    project = tmp_path / "alpha"
    env_file = _write_env(project)
    _configure(tmp_path, monkeypatch)
    deps, captured = _deps(
        f"https://example.invalid/not-a-project\n{SECOND_PROJECT_ID}\n",
        runner=_NoProjectsRunner(),
    )

    code = run(
        [
            "migrate",
            "--env-file",
            str(env_file),
            "--archive-dir",
            str(tmp_path / "cold"),
            "--infisical-binary",
            sys.executable,
        ],
        deps=deps,
    )

    assert code == 0, deps.stderr.getvalue()
    assert deps.stderr.getvalue().count("invalid project id") == 1
    assert captured["provider"].project_id == SECOND_PROJECT_ID


def test_prompt_for_project_id_cancel_and_eof_return_none() -> None:
    for text in ("", "\n", "0\n", "quit\n"):
        assert (
            prompt_for_project_id(
                stdin=io.StringIO(text), prompt_stream=io.StringIO()
            )
            is None
        )


# ---------------------------------------------------------- first-run prompt
def test_first_run_prompt_can_decline_without_writing(tmp_path, monkeypatch) -> None:
    config = tmp_path / "absent-config.json"
    monkeypatch.setenv("ENV_TO_INFISICAL_CONFIG", str(config))
    # Ambient defaults in the operator's shell must not hide the first-run path.
    for name in (
        "ENV_TO_INFISICAL_ARCHIVE_BASE",
        "ENV_TO_INFISICAL_ARCHIVE_DIR",
        "ENV2INFISICAL_ARCHIVE_DIR",
        "ENV_TO_INFISICAL_AGE_IDENTITY",
        "ENV2INFISICAL_AGE_IDENTITY",
    ):
        monkeypatch.delenv(name, raising=False)
    deps, _ = _deps("n\n")
    args = argparse.Namespace(json=False, archive_dir=None, age_identity=None)

    with pytest.raises(SelectionCancelled):
        cli._maybe_offer_setup(args, deps)

    assert "setup --apply" in deps.stderr.getvalue()
    assert not config.exists()
