"""Unit tests for encrypted cold storage and the gated deletion."""

from __future__ import annotations

import hashlib
import json
import tarfile
from pathlib import Path

import pytest

from conftest import ENV_PAYLOAD, FakeEncryptor
from env_to_infisical.archiver import (
    ColdStorageArchiver,
    DeletionEvidence,
    FORMAT_NAME,
)
from env_to_infisical.dotenv_parser import parse_dotenv_file
from env_to_infisical.errors import ArchiveError, DeletionBlocked
from env_to_infisical.models import Status
from env_to_infisical.secret_entry import SecretEntry, build_collection


@pytest.fixture
def layout(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    env_file = project / ".env"
    env_file.write_text(ENV_PAYLOAD, encoding="utf-8", newline="")
    archive_dir = tmp_path / "cold-storage"
    return project, env_file, archive_dir


def make_archiver(archive_dir, project, encryptor=None) -> ColdStorageArchiver:
    return ColdStorageArchiver(
        encryptor or FakeEncryptor(), archive_dir, project
    )


def test_preflight_rejects_archive_directory_inside_project(layout) -> None:
    project, _env_file, _archive_dir = layout
    archiver = make_archiver(project / "backups", project)
    checks = archiver.preflight()
    assert not checks.ok
    assert any(
        check.name == "archive_directory_outside_project" for check in checks.failures
    )


def test_preflight_requires_archive_directory(layout) -> None:
    project, _env_file, _archive_dir = layout
    archiver = ColdStorageArchiver(FakeEncryptor(), None, project)
    checks = archiver.preflight()
    assert any(check.name == "archive_directory" for check in checks.failures)


def test_dry_run_plans_without_writing(layout) -> None:
    project, env_file, archive_dir = layout
    archiver = make_archiver(archive_dir, project)
    result = archiver.create(env_file, parse_dotenv_file(env_file), dry_run=True)
    assert result.status is Status.PLANNED
    assert not result.verified
    assert not archive_dir.exists()
    assert result.plan is not None
    assert not result.plan.archive_path.exists()


def test_create_writes_encrypts_and_verifies(layout) -> None:
    project, env_file, archive_dir = layout
    encryptor = FakeEncryptor()
    archiver = make_archiver(archive_dir, project, encryptor)
    document = parse_dotenv_file(env_file)
    result = archiver.create(env_file, document, dry_run=False)

    assert result.verified
    assert result.status is Status.OK
    assert result.plan is not None
    archive_path = result.plan.archive_path
    assert archive_path.is_file()
    assert archive_path.stat().st_size > 0
    assert encryptor.decrypt_calls >= 1

    encrypted = archive_path.read_bytes()
    assert b"E2I_API_TOKEN" not in encrypted
    assert b"synthetic-token-alpha" not in encrypted

    sidecar = json.loads(result.plan.sidecar_path.read_text(encoding="utf-8"))
    assert sidecar["sha256"] == hashlib.sha256(encrypted).hexdigest()
    assert sidecar["key_count"] == document.key_count
    assert "keys" not in sidecar

    decrypted = archive_dir / "roundtrip.tar.gz"
    encryptor.decrypt(archive_path, decrypted)
    with tarfile.open(decrypted, "r:gz") as archive:
        assert sorted(archive.getnames()) == ["env.backup", "manifest.json"]
        manifest = json.loads(
            archive.extractfile("manifest.json").read().decode("utf-8")
        )
    assert manifest["format"] == FORMAT_NAME
    assert manifest["keys"] == sorted(document.keys)
    assert manifest["env_sha256"] == document.content_sha256


def test_create_refuses_changed_env_file(layout) -> None:
    project, env_file, archive_dir = layout
    archiver = make_archiver(archive_dir, project)
    document = parse_dotenv_file(env_file)
    env_file.write_text("E2I_NEW=synthetic-new\n", encoding="utf-8", newline="")
    with pytest.raises(ArchiveError, match="changed"):
        archiver.create(env_file, document, dry_run=False)
    assert not list(archive_dir.glob("*.fake"))


def test_create_cleans_up_after_encryption_failure(layout) -> None:
    project, env_file, archive_dir = layout
    encryptor = FakeEncryptor(fail_encrypt=True)
    archiver = make_archiver(archive_dir, project, encryptor)
    with pytest.raises(ArchiveError, match="synthetic encryption failure"):
        archiver.create(env_file, parse_dotenv_file(env_file), dry_run=False)
    assert not list(archive_dir.glob("*.fake"))
    assert not list(archive_dir.glob("*.partial"))


def test_create_cleans_up_after_verification_failure(layout) -> None:
    project, env_file, archive_dir = layout
    encryptor = FakeEncryptor(corrupt=True)
    archiver = make_archiver(archive_dir, project, encryptor)
    with pytest.raises(ArchiveError, match="synthetic decryption failure"):
        archiver.create(env_file, parse_dotenv_file(env_file), dry_run=False)
    assert not list(archive_dir.glob("*.fake"))


def _evidence(env_file: Path, archive_path: Path, **overrides) -> DeletionEvidence:
    values = {
        "apply_requested": True,
        "expected_keys": 3,
        "synced_keys": 3,
        "verification_passed": True,
        "archive_verified": True,
        "archive_path": archive_path,
        "archive_outside_project": True,
        "archived_env_sha256": hashlib.sha256(env_file.read_bytes()).hexdigest(),
    }
    values.update(overrides)
    return DeletionEvidence(**values)


def test_gated_delete_succeeds_with_full_evidence(layout) -> None:
    project, env_file, archive_dir = layout
    archive_dir.mkdir()
    archive_path = archive_dir / "bundle.fake"
    archive_path.write_bytes(b"encrypted-placeholder")
    archiver = make_archiver(archive_dir, project)
    result = archiver.gated_delete(env_file, _evidence(env_file, archive_path))
    assert result.deleted
    assert not env_file.exists()


@pytest.mark.parametrize(
    "override, expected",
    [
        ({"apply_requested": False}, "apply_not_requested"),
        ({"synced_keys": 2}, "vault_sync_incomplete"),
        ({"verification_passed": False}, "runtime_verification_failed"),
        ({"archive_verified": False}, "archive_not_verified"),
        ({"archive_outside_project": False}, "archive_not_outside_project"),
    ],
)
def test_gated_delete_blocks_on_missing_prerequisite(
    layout, override, expected
) -> None:
    project, env_file, archive_dir = layout
    archive_dir.mkdir()
    archive_path = archive_dir / "bundle.fake"
    archive_path.write_bytes(b"encrypted-placeholder")
    archiver = make_archiver(archive_dir, project)
    with pytest.raises(DeletionBlocked) as excinfo:
        archiver.gated_delete(env_file, _evidence(env_file, archive_path, **override))
    assert expected in excinfo.value.failed_prerequisites
    assert env_file.exists()


def test_gated_delete_blocks_when_archive_missing(layout) -> None:
    project, env_file, archive_dir = layout
    archive_dir.mkdir()
    archiver = make_archiver(archive_dir, project)
    evidence = _evidence(env_file, archive_dir / "absent.fake")
    with pytest.raises(DeletionBlocked) as excinfo:
        archiver.gated_delete(env_file, evidence)
    assert "archive_missing" in excinfo.value.failed_prerequisites
    assert env_file.exists()


def test_gated_delete_blocks_when_env_changed_after_archive(layout) -> None:
    project, env_file, archive_dir = layout
    archive_dir.mkdir()
    archive_path = archive_dir / "bundle.fake"
    archive_path.write_bytes(b"encrypted-placeholder")
    archiver = make_archiver(archive_dir, project)
    evidence = _evidence(env_file, archive_path, archived_env_sha256="0" * 64)
    with pytest.raises(DeletionBlocked) as excinfo:
        archiver.gated_delete(env_file, evidence)
    assert "env_file_changed_after_archive" in excinfo.value.failed_prerequisites
    assert env_file.exists()


def test_gated_delete_blocks_archive_inside_project(layout) -> None:
    project, env_file, _archive_dir = layout
    inside = project / "bundle.fake"
    inside.write_bytes(b"encrypted-placeholder")
    archiver = make_archiver(project / "backups", project)
    evidence = _evidence(env_file, inside, archive_outside_project=True)
    with pytest.raises(DeletionBlocked) as excinfo:
        archiver.gated_delete(env_file, evidence)
    assert "archive_inside_project" in excinfo.value.failed_prerequisites


def test_gated_delete_blocks_changed_archive_after_verification(layout) -> None:
    project, env_file, archive_dir = layout
    archive_dir.mkdir()
    archive_path = archive_dir / "bundle.fake"
    archive_path.write_bytes(b"encrypted-placeholder")
    archiver = make_archiver(archive_dir, project)
    evidence = _evidence(env_file, archive_path, archive_sha256="0" * 64)
    with pytest.raises(DeletionBlocked) as excinfo:
        archiver.gated_delete(env_file, evidence)
    assert "archive_changed_after_verification" in excinfo.value.failed_prerequisites
    assert env_file.exists()


def test_keep_dotenv_skips_deletion(layout) -> None:
    project, env_file, archive_dir = layout
    archive_dir.mkdir()
    archive_path = archive_dir / "bundle.fake"
    archive_path.write_bytes(b"encrypted-placeholder")
    archiver = make_archiver(archive_dir, project)
    result = archiver.gated_delete(
        env_file, _evidence(env_file, archive_path), keep_dotenv=True
    )
    assert not result.deleted
    assert result.status is Status.SKIP
    assert env_file.exists()


def test_create_from_in_memory_payload_without_env_file(tmp_path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    archive_dir = tmp_path / "cold-storage"
    env_file = project / ".env"  # deliberately never created
    entries = [
        SecretEntry(key="E2I_API_TOKEN", value="synthetic-token-alpha"),
        SecretEntry(key="E2I_SIGNING_KEY", value="synthetic-signing-value-beta"),
    ]
    collected = build_collection(entries)
    encryptor = FakeEncryptor()
    archiver = make_archiver(archive_dir, project, encryptor)

    result = archiver.create(
        env_file, collected.document, dry_run=False, payload=collected.payload
    )

    assert result.verified
    assert result.plan is not None
    assert result.plan.archive_path.is_file()
    assert not env_file.exists()
    assert encryptor.decrypt_calls >= 1

    decrypted = tmp_path / "roundtrip.tar.gz"
    encryptor.decrypt(result.plan.archive_path, decrypted)
    with tarfile.open(decrypted, "r:gz") as archive:
        manifest = json.loads(
            archive.extractfile("manifest.json").read().decode("utf-8")
        )
    assert manifest["source"] == "in-memory"
    assert manifest["keys"] == sorted(entry.key for entry in entries)
    assert manifest["env_sha256"] == collected.document.content_sha256

    sidecar = json.loads(result.plan.sidecar_path.read_text(encoding="utf-8"))
    assert sidecar["key_count"] == len(entries)
    assert "keys" not in sidecar


def test_create_rejects_mismatched_in_memory_payload(tmp_path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    archive_dir = tmp_path / "cold-storage"
    document = build_collection(
        [SecretEntry(key="E2I_API_TOKEN", value="synthetic-token-alpha")]
    ).document
    other_payload = build_collection(
        [SecretEntry(key="E2I_API_TOKEN", value="synthetic-other-value")]
    ).payload
    archiver = make_archiver(archive_dir, project)

    with pytest.raises(ArchiveError, match="in-memory snapshot changed"):
        archiver.create(
            project / ".env", document, dry_run=False, payload=other_payload
        )
    assert not list(archive_dir.glob("*.fake"))


def test_skip_delete_records_no_file(layout) -> None:
    project, env_file, archive_dir = layout
    archiver = make_archiver(archive_dir, project)
    env_file.unlink()
    result = archiver.skip_delete(env_file, reason="no plaintext .env existed")
    assert result.status is Status.SKIP
    assert result.deleted is False
    assert str(env_file) in result.as_dict()["env_file"]
    assert not env_file.exists()
