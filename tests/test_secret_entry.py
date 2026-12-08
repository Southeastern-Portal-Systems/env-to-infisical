"""Interactive secret entry: template seeding, hidden reads and zero .env writes."""

from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path

import pytest

from conftest import FakeEncryptor, FakeProvider, FakeRunner
from env_to_infisical import cli as cli_module
from env_to_infisical.dotenv_parser import parse_dotenv_text
from env_to_infisical.errors import SelectionCancelled
from env_to_infisical.secret_entry import (
    SecretEntry,
    build_collection,
    collect_secrets,
    serialize_entries,
    template_keys,
)

SYNTHETIC_VALUES = (
    "synthetic-token-alpha",
    "synthetic-signing-value-beta",
    'quote"and\\slash-value',
)


class TTYStringIO(io.StringIO):
    """String stream that pretends to be an interactive terminal."""

    def isatty(self) -> bool:  # noqa: D401 - test double
        return True


class ScriptedReader:
    """Deterministic stand-in for getpass that records prompts."""

    def __init__(self, answers: dict[str, str]) -> None:
        self.answers = dict(answers)
        self.prompts: list[str] = []

    def __call__(self, prompt: str) -> str:
        self.prompts.append(prompt)
        key = prompt.split(":", 1)[0].strip()
        return self.answers.get(key, "")


def write_template(folder: Path, name: str = ".env.example", text: str = "") -> Path:
    path = folder / name
    path.write_text(text, encoding="utf-8", newline="")
    return path


def test_template_keys_reads_names_only_and_skips_noise(tmp_path: Path) -> None:
    tmpl = write_template(
        tmp_path,
        text=(
            "# comment, never a prompt\n"
            "\n"
            "E2I_API_TOKEN=placeholder-not-used\n"
            "export E2I_SIGNING_KEY=\n"
            "E2I_API_TOKEN=duplicate\n"
            "not-a-valid-key=ignored\n"
        ),
    )
    assert template_keys(tmpl) == ["E2I_API_TOKEN", "E2I_SIGNING_KEY"]
    assert template_keys(tmp_path / "absent.example") == []


def test_collect_secrets_seeds_from_template_and_accepts_extras(tmp_path: Path) -> None:
    write_template(
        tmp_path,
        text="E2I_API_TOKEN=\nE2I_SIGNING_KEY=\n# optional below\nE2I_OPTIONAL=\n",
    )
    reader = ScriptedReader(
        {
            "E2I_API_TOKEN": "synthetic-token-alpha",
            "E2I_SIGNING_KEY": 'quote"and\\slash-value',
            "E2I_OPTIONAL": "",
            "EXTRA_KEY": "synthetic-signing-value-beta",
        }
    )
    stdin = io.StringIO("EXTRA_KEY\nEXTRA_KEY=\n\n")
    prompt_stream = io.StringIO()

    collected = collect_secrets(
        project_root=tmp_path,
        stdin=stdin,
        prompt_stream=prompt_stream,
        secret_reader=reader,
    )

    assert collected.document.keys == [
        "E2I_API_TOKEN",
        "E2I_SIGNING_KEY",
        "EXTRA_KEY",
    ]
    assert collected.document.values["E2I_SIGNING_KEY"] == 'quote"and\\slash-value'
    assert collected.template_path == tmp_path / ".env.example"

    rendered = prompt_stream.getvalue()
    assert "E2I_OPTIONAL" in rendered
    for value in SYNTHETIC_VALUES:
        assert value not in rendered
        assert value not in repr(collected.entries)
    assert all("=" not in prompt for prompt in reader.prompts)

    reparsed = parse_dotenv_text(collected.payload.decode("utf-8"))
    assert reparsed.values == collected.document.values
    assert collected.document.content_sha256 == reparsed.content_sha256
    assert not (tmp_path / ".env").exists()


def test_collect_secrets_cancels_without_entries(tmp_path: Path) -> None:
    reader = ScriptedReader({})
    with pytest.raises(SelectionCancelled, match="no secrets entered"):
        collect_secrets(
            project_root=tmp_path,
            stdin=io.StringIO(""),
            prompt_stream=io.StringIO(),
            secret_reader=reader,
        )


def test_serialization_quotes_safely_and_round_trips() -> None:
    entries = [
        SecretEntry(key="PLAIN", value="abc123"),
        SecretEntry(key="SPACED", value=" leading and trailing "),
        SecretEntry(key="HASHED", value="value # not a comment"),
        SecretEntry(key="QUOTED", value='say "hello" \\ bye'),
        SecretEntry(key="CONTROL", value="tab\there"),
    ]
    payload = serialize_entries(entries)
    document = parse_dotenv_text(payload.decode("utf-8"))
    assert document.values == {entry.key: entry.value for entry in entries}
    assert b"value # not a comment" in payload  # quoted, still exact bytes
    assert build_collection(entries).payload == payload


def _base_args(project: Path, archive_dir: Path, *extra: str) -> list[str]:
    return [
        "migrate",
        "--env-file",
        str(project / ".env"),
        "--project-root",
        str(project),
        "--project-id",
        "test-project",
        "--archive-dir",
        str(archive_dir),
        *extra,
    ]


def test_dry_run_auto_enters_when_no_env_in_interactive_session(
    tmp_path: Path, deps_factory, monkeypatch
) -> None:
    monkeypatch.setattr(cli_module, "is_configured", lambda: True)
    project = tmp_path / "project"
    project.mkdir()
    write_template(project, text="E2I_API_TOKEN=\n")
    archive_dir = tmp_path / "cold-storage"
    stdin = TTYStringIO("EXTRA_KEY\n\n")
    stdout = TTYStringIO()
    reader = ScriptedReader(
        {"E2I_API_TOKEN": "synthetic-token-alpha", "EXTRA_KEY": "synthetic-signing-value-beta"}
    )
    provider = FakeProvider()
    deps = deps_factory(
        provider=provider,
        stdin=stdin,
        stdout=stdout,
        stderr=TTYStringIO(),
        secret_reader=reader,
    )

    code = cli_module.run(_base_args(project, archive_dir), deps=deps)

    output = stdout.getvalue() + deps.stderr.getvalue()
    assert code == 0, output
    assert "(dry-run)" in output
    assert "absent; interactive secret entry" in output
    assert "no plaintext .env" in output
    assert not (project / ".env").exists()
    assert not archive_dir.exists()
    assert provider.import_calls == []
    assert deps.runner.calls == []
    for value in SYNTHETIC_VALUES[:2]:
        assert value not in output


def test_apply_with_init_archives_and_skips_missing_env_deletion(
    tmp_path: Path, deps_factory
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    write_template(
        project,
        text="E2I_API_TOKEN=\n# optional\nE2I_OPTIONAL=\n",
    )
    archive_dir = tmp_path / "cold-storage"
    reader = ScriptedReader(
        {
            "E2I_API_TOKEN": "synthetic-token-alpha",
            "E2I_OPTIONAL": "",
            "EXTRA_KEY": "synthetic-signing-value-beta",
        }
    )
    provider = FakeProvider()
    encryptor = FakeEncryptor()
    deps = deps_factory(
        provider=provider,
        encryptor=encryptor,
        stdin=io.StringIO("EXTRA_KEY\n\n"),
        secret_reader=reader,
    )

    code = cli_module.run(_base_args(project, archive_dir, "--init", "--apply"), deps=deps)

    output = deps.stdout.getvalue() + deps.stderr.getvalue()
    assert code == 0, output
    assert not (project / ".env").exists()
    assert provider.import_calls == [
        {
            "E2I_API_TOKEN": "synthetic-token-alpha",
            "EXTRA_KEY": "synthetic-signing-value-beta",
        }
    ]
    assert encryptor.decrypt_calls >= 1

    archives = list(archive_dir.glob("*.fake"))
    assert len(archives) == 1
    encrypted = archives[0].read_bytes()
    for value in ("synthetic-token-alpha", "synthetic-signing-value-beta"):
        assert value.encode() not in encrypted

    # The encrypted bundle round-trips to the in-memory snapshot only.
    decrypted = tmp_path / "roundtrip.tar.gz"
    encryptor.decrypt(archives[0], decrypted)
    with tarfile.open(decrypted, "r:gz") as archive:
        manifest = json.loads(
            archive.extractfile("manifest.json").read().decode("utf-8")
        )
        backup = archive.extractfile("env.backup").read().decode("utf-8")
    assert manifest["source"] == "in-memory"
    assert manifest["keys"] == ["E2I_API_TOKEN", "EXTRA_KEY"]
    assert "synthetic-token-alpha" in backup  # inside the encrypted archive only

    reports = list(archive_dir.glob("*.report.json"))
    assert len(reports) == 1
    report = json.loads(reports[0].read_text(encoding="utf-8"))
    report_text = reports[0].read_text(encoding="utf-8")
    assert report["env_file_present"] is False
    assert report["deletion"]["status"] == "skip"
    assert report["deletion"]["deleted"] is False
    assert report["env_deleted"] is False
    assert report["archive"]["verified"] is True
    assert report["final_status"] == "ok"
    for value in ("synthetic-token-alpha", "synthetic-signing-value-beta"):
        assert value not in report_text
        assert value not in output


def test_apply_without_apply_flag_still_mutates_nothing(tmp_path: Path, deps_factory) -> None:
    project = tmp_path / "project"
    project.mkdir()
    archive_dir = tmp_path / "cold-storage"
    provider = FakeProvider()
    deps = deps_factory(
        provider=provider,
        stdin=io.StringIO("ONLY_KEY\n\n"),
        secret_reader=ScriptedReader({"ONLY_KEY": "synthetic-token-alpha"}),
    )

    code = cli_module.run(_base_args(project, archive_dir, "--init"), deps=deps)

    assert code == 0
    assert provider.import_calls == []
    assert not archive_dir.exists()
    assert not (project / ".env").exists()


def test_prompt_secrets_with_existing_env_fails_closed(
    tmp_path: Path, deps_factory
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    env_file = project / ".env"
    env_file.write_text("ONLY_KEY=synthetic-token-alpha\n", encoding="utf-8", newline="")
    provider = FakeProvider()
    deps = deps_factory(
        provider=provider,
        stdin=io.StringIO("\n"),
        secret_reader=ScriptedReader({"ONLY_KEY": "synthetic-token-alpha"}),
    )

    code = cli_module.run(
        _base_args(project, tmp_path / "cold-storage", "--init", "--apply"), deps=deps
    )

    assert code == 4
    assert env_file.exists()
    assert provider.import_calls == []
    assert "interactive secret entry requested" in deps.stderr.getvalue()


def test_entered_values_are_redacted_from_failure_output(
    tmp_path: Path, deps_factory
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    provider = FakeProvider(
        fail_sync=True, sync_stderr="E2I_API_TOKEN=synthetic-token-alpha"
    )
    deps = deps_factory(
        provider=provider,
        stdin=io.StringIO("E2I_API_TOKEN\n\n"),
        secret_reader=ScriptedReader({"E2I_API_TOKEN": "synthetic-token-alpha"}),
    )

    code = cli_module.run(
        _base_args(project, tmp_path / "cold-storage", "--init", "--apply"), deps=deps
    )

    output = deps.stdout.getvalue() + deps.stderr.getvalue()
    assert code == 5
    assert "synthetic-token-alpha" not in output
    assert "[REDACTED]" in output
    assert not (project / ".env").exists()
