"""Read-only detection of private key material stored inside a project.

The check exists because a key file sitting beside the secrets it protects
defeats the point of an external encrypted archive, and because a key left in a
project folder is one ``git add`` away from being published.  Nothing here reads
or returns key contents: only paths and the reason they matched.

Design notes:

* Content is only inspected at the start of a file, and only for standalone key
  formats.  A PEM block embedded in source code (a test fixture, for example) is
  not reported; a file whose first meaningful line is ``-----BEGIN ... PRIVATE
  KEY-----`` is.
* File-name matching catches binary key stores that cannot be sniffed as text.
* Well-known dependency and VCS directories are skipped so the walk stays cheap.
"""

from __future__ import annotations

from pathlib import Path

SKIP_DIRECTORIES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        "build",
        "dist",
        ".eggs",
    }
)

KEY_FILE_SUFFIXES = frozenset({".pem", ".key", ".p12", ".pfx", ".ppk"})
KEY_FILE_NAMES = frozenset({"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "keys.txt"})
AGE_KEY_PREFIX = "age1"
SNIFF_BYTES = 4096


def _looks_like_standalone_key(text: str) -> bool:
    """Return True when a file *begins* with private key material."""
    head = text.lstrip()[:SNIFF_BYTES]
    if head.startswith("AGE-SECRET-KEY-1"):
        return True
    if head.startswith("PuTTY-User-Key-File"):
        return True
    first_line = head.split("\n", 1)[0].strip()
    return first_line.startswith("-----BEGIN ") and "PRIVATE KEY-----" in first_line


def _is_key_filename(path: Path) -> bool:
    name = path.name.lower()
    return (
        path.suffix.lower() in KEY_FILE_SUFFIXES
        or name in KEY_FILE_NAMES
        or path.name.startswith(AGE_KEY_PREFIX)
    )


def find_private_key_material(
    root: Path, *, max_files: int = 20000
) -> list[Path]:
    """Return project-relative paths that look like standalone private keys.

    The walk is bounded by ``max_files`` so a pathological tree cannot stall a
    preflight.  Unreadable files are skipped silently rather than failing the
    whole check.
    """
    root = Path(root)
    findings: list[Path] = []
    visited = 0

    for current, dirnames, filenames in _walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRECTORIES)
        for filename in sorted(filenames):
            if visited >= max_files:
                return findings
            path = current / filename
            visited += 1
            if _is_key_filename(path):
                findings.append(_relative(path, root))
                continue
            try:
                with path.open("rb") as handle:
                    raw = handle.read(SNIFF_BYTES)
            except OSError:
                continue
            if not raw or b"\x00" in raw:
                continue
            try:
                text = raw.decode("utf-8", errors="ignore")
            except (UnicodeDecodeError, LookupError):
                continue
            if _looks_like_standalone_key(text):
                findings.append(_relative(path, root))

    return findings


def _walk(root: Path):
    """Yield ``(dirpath, dirnames, filenames)`` without following symlinks."""
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            entries = list(current.iterdir())
        except OSError:
            continue
        dirnames = []
        filenames = []
        for entry in entries:
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir():
                    dirnames.append(entry.name)
                elif entry.is_file():
                    filenames.append(entry.name)
            except OSError:
                continue
        yield current, dirnames, filenames
        for dirname in dirnames:
            if dirname not in SKIP_DIRECTORIES:
                stack.append(current / dirname)


def _relative(path: Path, root: Path) -> Path:
    try:
        return path.relative_to(root)
    except ValueError:
        return path

