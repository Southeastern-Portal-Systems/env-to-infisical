"""Encrypted cold-storage archiving and the gated ``.env`` deletion.

The deletion gate is intentionally implemented here, next to the archive that
makes deletion safe.  Every prerequisite is re-checked from evidence supplied by
the caller; a caller cannot delete ``.env`` through :meth:`ColdStorageArchiver.gated_delete`
without a verified archive that lives outside the project tree.
"""

from __future__ import annotations

import gzip
import io
import json
import os
import tarfile
import tempfile
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .dotenv_parser import DotenvDocument
from .encryption import Encryptor
from .errors import ArchiveError, DeletionBlocked
from .fileops import (
    chmod_private,
    ensure_private_dir,
    fsync_file,
    is_inside,
    nearest_existing_ancestor,
    secure_cleanup,
    sha256_bytes,
    sha256_file,
    write_private_text,
)
from .models import Check, CheckList, Status

FORMAT_NAME = "env-to-infisical-cold-storage"
FORMAT_VERSION = 1


@dataclass(frozen=True)
class ArchivePlan:
    """Resolved output locations for one archive."""

    archive_path: Path
    sidecar_path: Path
    archive_dir: Path
    key_count: int

    def as_dict(self) -> dict[str, object]:
        return {
            "archive_path": str(self.archive_path),
            "sidecar_path": str(self.sidecar_path),
            "archive_directory": str(self.archive_dir),
            "key_count": self.key_count,
        }


@dataclass
class ArchiveResult:
    """Outcome of archive creation and verification."""

    status: Status
    plan: ArchivePlan | None
    checks: list[Check]
    verified: bool
    encrypted_size: int = 0
    archive_sha256: str | None = None
    detail: str = ""
    duration_seconds: float = 0.0

    def as_dict(self) -> dict[str, object]:
        return {
            "status": self.status.value,
            "plan": self.plan.as_dict() if self.plan else None,
            "checks": [check.as_dict() for check in self.checks],
            "verified": self.verified,
            "encrypted_size": self.encrypted_size,
            "archive_sha256": self.archive_sha256,
            "detail": self.detail,
            "duration_seconds": round(self.duration_seconds, 3),
        }


@dataclass(frozen=True)
class DeletionEvidence:
    """Evidence the caller must present before ``.env`` may be deleted."""

    apply_requested: bool
    expected_keys: int
    synced_keys: int
    verification_passed: bool
    archive_verified: bool
    archive_path: Path | None
    archive_outside_project: bool
    archived_env_sha256: str | None = None
    archive_sha256: str | None = None


@dataclass(frozen=True)
class DeletionResult:
    """Outcome of the gated deletion step."""

    status: Status
    deleted: bool
    env_file: Path
    size_bytes: int = 0
    detail: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "status": self.status.value,
            "deleted": self.deleted,
            "env_file": str(self.env_file),
            "size_bytes": self.size_bytes,
            "detail": self.detail,
        }


def _add_bytes(
    archive: tarfile.TarFile, name: str, data: bytes, mtime: int
) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    info.mode = 0o600
    info.mtime = mtime
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    archive.addfile(info, io.BytesIO(data))


class ColdStorageArchiver:
    """Create, verify and report an encrypted archive outside the project."""

    def __init__(
        self,
        encryptor: Encryptor,
        archive_dir: Path | None,
        project_root: Path,
        *,
        clock: Callable[[], datetime] | None = None,
        tool_version: str = __version__,
    ) -> None:
        self.encryptor = encryptor
        self.archive_dir = Path(archive_dir).expanduser() if archive_dir else None
        self.project_root = Path(project_root).expanduser()
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self.tool_version = tool_version

    # --------------------------------------------------------------- preflight
    def preflight(self) -> CheckList:
        checks = CheckList()
        if self.archive_dir is None:
            checks.add(
                "archive_directory",
                Status.FAIL,
                "no archive directory configured; pass --archive-dir or set "
                "ENV2INFISICAL_ARCHIVE_DIR",
            )
        elif is_inside(self.archive_dir, self.project_root):
            checks.add(
                "archive_directory_outside_project",
                Status.FAIL,
                f"archive directory {self.archive_dir} is inside the project root "
                f"{self.project_root}; cold storage must live elsewhere",
            )
        else:
            checks.add(
                "archive_directory_outside_project",
                Status.OK,
                str(self.archive_dir),
            )
            if self.archive_dir.exists() and not self.archive_dir.is_dir():
                checks.add(
                    "archive_directory",
                    Status.FAIL,
                    f"archive path exists but is not a directory: {self.archive_dir}",
                )
            else:
                ancestor = nearest_existing_ancestor(self.archive_dir)
                if os.access(ancestor, os.W_OK):
                    checks.add(
                        "archive_directory_writable",
                        Status.OK,
                        f"writable ancestor: {ancestor}",
                    )
                else:
                    checks.add(
                        "archive_directory_writable",
                        Status.FAIL,
                        f"no write permission on {ancestor}",
                    )

        checks.extend(self.encryptor.preflight().checks)
        return checks

    # -------------------------------------------------------------------- plan
    def plan(self, key_count: int) -> ArchivePlan:
        if self.archive_dir is None:
            raise ArchiveError(
                "no archive directory configured; pass --archive-dir or set "
                "ENV2INFISICAL_ARCHIVE_DIR"
            )
        now = self._clock()
        slug = now.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        token = uuid.uuid4().hex[:8]
        suffix = self.encryptor.extension or ".enc"
        filename = f"env-backup-{slug}-{token}.tar.gz{suffix}"
        return ArchivePlan(
            archive_path=self.archive_dir / filename,
            sidecar_path=self.archive_dir / f"{filename}.manifest.json",
            archive_dir=self.archive_dir,
            key_count=key_count,
        )

    # ------------------------------------------------------------------ create
    def create(
        self,
        env_file: Path,
        document: DotenvDocument,
        *,
        dry_run: bool,
        payload: bytes | None = None,
    ) -> ArchiveResult:
        """Create and verify the archive.

        ``payload`` supplies plaintext bytes from memory (interactive secret
        entry) instead of reading ``env_file`` from disk.  No file is ever
        written to the project folder in either case; only the encrypted archive
        and its sidecar are created outside the project.
        """
        started = time.monotonic()
        plan = self.plan(document.key_count)

        if dry_run:
            checks = CheckList()
            checks.add("archive_directory", Status.OK, str(plan.archive_dir))
            checks.extend(self.preflight().checks)
            checks.add(
                "archive_write",
                Status.PLANNED,
                f"would write {plan.archive_path.name}",
            )
            checks.add(
                "archive_verify",
                Status.PLANNED,
                "would decrypt the archive and compare manifest and .env backup",
            )
            status = Status.FAIL if checks.failures else Status.PLANNED
            return ArchiveResult(
                status=status,
                plan=plan,
                checks=checks.checks,
                verified=False,
                detail=(
                    "dry-run: no archive written"
                    if status is not Status.FAIL
                    else "archive configuration is incomplete"
                ),
                duration_seconds=time.monotonic() - started,
            )

        preflight = self.preflight()
        if not preflight.ok:
            names = ", ".join(check.name for check in preflight.failures)
            raise ArchiveError(f"archive preflight failed: {names}")

        env_path = Path(env_file)
        if payload is None:
            try:
                env_bytes = env_path.read_bytes()
            except OSError as exc:
                raise ArchiveError(
                    f"cannot read env file for archiving: {exc.strerror or exc.__class__.__name__}"
                ) from None
        else:
            env_bytes = bytes(payload)

        digest = sha256_bytes(env_bytes)
        if digest != document.content_sha256:
            source = "in-memory snapshot" if payload is not None else "env file"
            raise ArchiveError(
                f"{source} changed after parsing; refusing to archive an "
                "inconsistent snapshot"
            )

        if is_inside(plan.archive_dir, self.project_root):
            raise ArchiveError(
                "archive directory resolves inside the project root; refusing to write"
            )
        try:
            ensure_private_dir(plan.archive_dir)
        except OSError as exc:
            raise ArchiveError(
                f"cannot prepare archive directory {plan.archive_dir}: "
                f"{exc.strerror or exc.__class__.__name__}"
            ) from None

        try:
            staging = Path(tempfile.mkdtemp(prefix="env2infisical-archive-"))
            if is_inside(staging, self.project_root):
                secure_cleanup(staging)
                ensure_private_dir(plan.archive_dir)
                staging = Path(
                    tempfile.mkdtemp(prefix=".staging-", dir=plan.archive_dir)
                )
        except OSError as exc:
            raise ArchiveError(
                f"cannot create archive staging directory: "
                f"{exc.strerror or exc.__class__.__name__}"
            ) from None

        now = self._clock()
        created_at = now.astimezone(timezone.utc).isoformat()
        created_ts = int(now.timestamp())

        manifest = {
            "format": FORMAT_NAME,
            "format_version": FORMAT_VERSION,
            "created_at": created_at,
            "tool": "env-to-infisical",
            "tool_version": self.tool_version,
            "source_basename": env_path.name,
            "source": "in-memory" if payload is not None else "file",
            "key_count": document.key_count,
            "keys": sorted(document.keys),
            "env_sha256": digest,
            "env_bytes": len(env_bytes),
            "note": "plaintext backup is stored inside this encrypted archive",
        }
        manifest_bytes = json.dumps(
            manifest, indent=2, sort_keys=True
        ).encode("utf-8")

        tar_path = staging / "secrets.tar.gz"
        partial = plan.archive_path.with_name(plan.archive_path.name + ".partial")
        checks = CheckList()
        try:
            try:
                with (
                    tar_path.open("wb") as handle,
                    gzip.GzipFile(fileobj=handle, mode="wb", mtime=0) as gzip_handle,
                    tarfile.open(fileobj=gzip_handle, mode="w") as archive,
                ):
                    _add_bytes(archive, "env.backup", env_bytes, created_ts)
                    _add_bytes(archive, "manifest.json", manifest_bytes, created_ts)
            except (OSError, tarfile.TarError) as exc:
                raise ArchiveError(
                    f"failed to build the archive bundle: {exc.__class__.__name__}"
                ) from None

            tar_digest = sha256_file(tar_path)
            self.encryptor.encrypt(tar_path, partial)
            if not partial.is_file() or partial.stat().st_size == 0:
                raise ArchiveError("encryptor produced an empty archive")
            os.replace(partial, plan.archive_path)
            chmod_private(plan.archive_path)
            fsync_file(plan.archive_path)
            checks.add(
                "archive_written",
                Status.OK,
                f"{plan.archive_path} ({plan.archive_path.stat().st_size} bytes)",
            )
            checks.add(
                "archive_outside_project",
                Status.OK,
                str(plan.archive_dir),
            )

            self._verify_archive(
                plan.archive_path,
                staging,
                document,
                digest,
                tar_digest,
            )
            checks.add(
                "archive_decrypted_and_verified",
                Status.OK,
                "decrypted archive checksum matches",
            )
            checks.add(
                "archive_manifest",
                Status.OK,
                "manifest key list and env checksum match",
            )

            archive_digest = sha256_file(plan.archive_path)
            encrypted_size = plan.archive_path.stat().st_size
            sidecar = {
                "format": FORMAT_NAME,
                "format_version": FORMAT_VERSION,
                "archive": plan.archive_path.name,
                "sha256": archive_digest,
                "size_bytes": encrypted_size,
                "key_count": document.key_count,
                "created_at": created_at,
                "tool_version": self.tool_version,
            }
            write_private_text(
                plan.sidecar_path, json.dumps(sidecar, indent=2, sort_keys=True) + "\n"
            )
            checks.add("archive_sidecar", Status.OK, str(plan.sidecar_path))
        except Exception as exc:
            partial.unlink(missing_ok=True)
            plan.archive_path.unlink(missing_ok=True)
            plan.sidecar_path.unlink(missing_ok=True)
            if isinstance(exc, ArchiveError):
                raise
            if isinstance(exc, OSError):
                raise ArchiveError(
                    f"archive I/O failed: {exc.strerror or exc.__class__.__name__}"
                ) from None
            raise
        finally:
            secure_cleanup(staging)

        return ArchiveResult(
            status=Status.OK,
            plan=plan,
            checks=checks.checks,
            verified=True,
            encrypted_size=encrypted_size,
            archive_sha256=archive_digest,
            detail=(
                f"wrote and verified {document.key_count} key(s) in "
                f"{plan.archive_path.name}"
            ),
            duration_seconds=time.monotonic() - started,
        )

    def _verify_archive(
        self,
        archive_path: Path,
        staging: Path,
        document: DotenvDocument,
        env_digest: str,
        tar_digest: str,
    ) -> None:
        roundtrip = staging / "roundtrip.tar.gz"
        self.encryptor.decrypt(archive_path, roundtrip)
        if not roundtrip.is_file() or roundtrip.stat().st_size == 0:
            raise ArchiveError("decrypted archive is empty or missing")
        if sha256_file(roundtrip) != tar_digest:
            raise ArchiveError("decrypted archive does not match the written archive")

        try:
            with tarfile.open(roundtrip, "r:gz") as archive:
                names = sorted(archive.getnames())
                if names != ["env.backup", "manifest.json"]:
                    raise ArchiveError(
                        "archive contains unexpected members: " + ", ".join(names)
                    )
                backup_handle = archive.extractfile("env.backup")
                manifest_handle = archive.extractfile("manifest.json")
                if backup_handle is None or manifest_handle is None:
                    raise ArchiveError("archive is missing required members")
                backup_bytes = backup_handle.read()
                manifest_bytes = manifest_handle.read()
        except (tarfile.TarError, OSError) as exc:
            raise ArchiveError(
                f"decrypted archive is not a readable tar.gz: {exc.__class__.__name__}"
            ) from None

        if sha256_bytes(backup_bytes) != env_digest:
            raise ArchiveError("archived .env backup checksum does not match the source")

        try:
            manifest = json.loads(manifest_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ArchiveError("archive manifest is not valid JSON") from None

        if not isinstance(manifest, dict):
            raise ArchiveError("archive manifest has an unexpected shape")
        if manifest.get("format") != FORMAT_NAME:
            raise ArchiveError("archive manifest has an unexpected format marker")
        if manifest.get("env_sha256") != env_digest:
            raise ArchiveError("archive manifest env checksum does not match")
        if manifest.get("keys") != sorted(document.keys):
            raise ArchiveError("archive manifest key list does not match the source")
        if manifest.get("key_count") != document.key_count:
            raise ArchiveError("archive manifest key count does not match the source")

    # ------------------------------------------------------------------ delete
    def skip_delete(self, env_file: Path, *, reason: str) -> DeletionResult:
        """Record that no plaintext ``.env`` existed, so nothing was deleted."""
        return DeletionResult(
            status=Status.SKIP,
            deleted=False,
            env_file=Path(env_file),
            detail=reason,
        )

    def gated_delete(
        self,
        env_file: Path,
        evidence: DeletionEvidence,
        *,
        keep_dotenv: bool = False,
    ) -> DeletionResult:
        """Delete ``.env`` only when every prerequisite holds."""
        env_path = Path(env_file)
        failures: list[str] = []

        if not evidence.apply_requested:
            failures.append("apply_not_requested")
        if evidence.expected_keys <= 0 or evidence.synced_keys < evidence.expected_keys:
            failures.append("vault_sync_incomplete")
        if not evidence.verification_passed:
            failures.append("runtime_verification_failed")
        if not evidence.archive_verified:
            failures.append("archive_not_verified")
        if not evidence.archive_outside_project:
            failures.append("archive_not_outside_project")

        archive_path = Path(evidence.archive_path) if evidence.archive_path else None
        if archive_path is None or not archive_path.is_file():
            failures.append("archive_missing")
        else:
            if archive_path.stat().st_size <= 0:
                failures.append("archive_empty")
            if is_inside(archive_path, self.project_root):
                failures.append("archive_inside_project")
            if evidence.archive_sha256:
                try:
                    current_archive = sha256_file(archive_path)
                except OSError:
                    current_archive = ""
                if current_archive != evidence.archive_sha256:
                    failures.append("archive_changed_after_verification")

        if evidence.archived_env_sha256 and env_path.is_file():
            try:
                current = sha256_file(env_path)
            except OSError:
                current = ""
            if current != evidence.archived_env_sha256:
                failures.append("env_file_changed_after_archive")

        if failures:
            raise DeletionBlocked(tuple(failures))

        if keep_dotenv:
            return DeletionResult(
                status=Status.SKIP,
                deleted=False,
                env_file=env_path,
                detail="retained by request (--keep-dotenv)",
            )

        if not env_path.exists():
            return DeletionResult(
                status=Status.SKIP,
                deleted=False,
                env_file=env_path,
                detail="env file was already absent",
            )

        try:
            size = env_path.stat().st_size
            env_path.unlink()
        except OSError as exc:
            raise ArchiveError(
                f"failed to delete env file after successful archive: "
                f"{exc.strerror or exc.__class__.__name__}"
            ) from None

        return DeletionResult(
            status=Status.OK,
            deleted=True,
            env_file=env_path,
            size_bytes=size,
            detail=f"deleted {env_path} after verified archive",
        )
