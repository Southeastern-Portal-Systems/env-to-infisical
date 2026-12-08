"""Tests for read-only private key material detection."""

from __future__ import annotations

from pathlib import Path

from env_to_infisical.project_scan import find_private_key_material


def test_clean_project_reports_nothing(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text("print('hello')\n", encoding="utf-8")
    (tmp_path / ".env").write_text("TOKEN=value\n", encoding="utf-8")

    assert find_private_key_material(tmp_path) == []


def test_age_secret_key_file_is_detected_by_content(tmp_path: Path) -> None:
    key = tmp_path / "backup.key"
    key.write_text("AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQ\n", encoding="utf-8")

    assert find_private_key_material(tmp_path) == [Path("backup.key")]


def test_age_key_detected_by_filename_even_without_readable_content(
    tmp_path: Path,
) -> None:
    stray = tmp_path / "age1abcdefghijklmnopqrstuvwxyz0123456789"
    stray.write_bytes(b"\x00\x01binary")

    assert find_private_key_material(tmp_path) == [Path(stray.name)]


def test_ssh_private_key_filename_is_detected(tmp_path: Path) -> None:
    key = tmp_path / "id_ed25519"
    key.write_text("not readable as a key but the name is unambiguous\n", encoding="utf-8")

    assert find_private_key_material(tmp_path) == [Path("id_ed25519")]


def test_public_key_file_is_not_reported(tmp_path: Path) -> None:
    public = tmp_path / "id_ed25519.pub"
    public.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample user@host\n", encoding="utf-8")

    assert find_private_key_material(tmp_path) == []


def test_pem_block_embedded_in_source_is_not_reported(tmp_path: Path) -> None:
    fixture = tmp_path / "test_fixture.py"
    fixture.write_text(
        'BLOCK = "-----BEGIN PRIVATE KEY-----\\nsynthetic\\n"\n', encoding="utf-8"
    )

    assert find_private_key_material(tmp_path) == []


def test_private_key_file_with_pem_header_is_detected(tmp_path: Path) -> None:
    key = tmp_path / "key.pem"
    key.write_text(
        "-----BEGIN RSA PRIVATE KEY-----\nsynthetic-material\n"  # gitleaks:allow - synthetic fixture
        "-----END RSA PRIVATE KEY-----\n",
        encoding="utf-8",
    )

    assert find_private_key_material(tmp_path) == [Path("key.pem")]


def test_skipped_directories_are_ignored(tmp_path: Path) -> None:
    nested = tmp_path / ".git" / "objects"
    nested.mkdir(parents=True)
    (nested / "age1shouldnotbeflagged").write_text("AGE-SECRET-KEY-1x\n", encoding="utf-8")

    assert find_private_key_material(tmp_path) == []


def test_max_files_bounds_the_walk(tmp_path: Path) -> None:
    for index in range(5):
        (tmp_path / f"file{index}.txt").write_text("plain\n", encoding="utf-8")

    assert find_private_key_material(tmp_path, max_files=2) == []
