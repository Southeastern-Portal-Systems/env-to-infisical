"""Small filesystem helpers shared by the archiver and verifier."""

from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    """Return the hex SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    """Return the hex SHA-256 digest of a file, streaming it."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def chmod_private(path: Path, *, directory: bool = False) -> None:
    """Best-effort 0700/0600 permissions; no-ops where the platform ignores it."""
    mode = 0o700 if directory else 0o600
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def fsync_file(path: Path) -> None:
    """Best-effort flush of a file's contents to stable storage."""
    try:
        with path.open("rb") as handle:
            os.fsync(handle.fileno())
    except OSError:
        pass


def ensure_private_dir(path: Path) -> None:
    """Create ``path`` (and parents) with best-effort private permissions."""
    path.mkdir(parents=True, exist_ok=True)
    chmod_private(path, directory=True)


def write_private_text(path: Path, text: str) -> None:
    """Atomically write UTF-8 text with best-effort 0600 permissions."""
    ensure_private_dir(path.parent)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    chmod_private(temporary)
    os.replace(temporary, path)


def is_inside(candidate: Path, parent: Path) -> bool:
    """Return ``True`` when ``candidate`` resolves inside (or equals) ``parent``."""
    try:
        resolved_candidate = candidate.resolve()
        resolved_parent = parent.resolve()
    except OSError:
        return True  # fail closed when containment cannot be proven
    try:
        return resolved_candidate == resolved_parent or resolved_candidate.is_relative_to(
            resolved_parent
        )
    except ValueError:
        return False


def secure_cleanup(directory: Path) -> None:
    """Delete a temporary tree, overwriting regular files first as a best effort."""
    if not directory.exists():
        return
    for child in sorted(directory.rglob("*"), reverse=True):
        try:
            if child.is_file():
                try:
                    size = child.stat().st_size
                    with child.open("r+b") as handle:
                        handle.write(b"\0" * min(size, 1024 * 1024))
                        handle.flush()
                        os.fsync(handle.fileno())
                except OSError:
                    pass
                child.unlink(missing_ok=True)
        except OSError:
            pass
    shutil.rmtree(directory, ignore_errors=True)


def nearest_existing_ancestor(path: Path) -> Path:
    """Return the closest existing ancestor of ``path`` (``path`` itself if present)."""
    candidate = path
    while not candidate.exists() and candidate != candidate.parent:
        candidate = candidate.parent
    return candidate
