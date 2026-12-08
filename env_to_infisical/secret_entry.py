"""Interactive, in-memory secret entry for projects without a ``.env`` file.

This module is the only place in the tool where an operator types secret
values.  Values are read with :func:`getpass.getpass` by default, are kept in
memory only, and are never echoed, logged or written to the project folder.

The collected entries are serialized to plaintext bytes *in memory* solely so the
encrypted cold-storage archiver can receive a byte-exact backup.  No ``.env``
file is created.  Only key names, counts and the template file path are ever
written to the prompt stream.
"""

from __future__ import annotations

import getpass
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO

from .dotenv_parser import DotenvDocument, normalize_key, parse_dotenv_text
from .errors import DotenvError, SelectionCancelled

TEMPLATE_NAMES = (".env.example", ".env.template")
_SOURCE_LABEL = "<interactive>"
_HEADER_COMMENT = (
    "# env-to-infisical interactive secret entry; never written to the project\n"
)


@dataclass(frozen=True)
class SecretEntry:
    """One key/value pair entered interactively.  ``value`` is excluded from repr."""

    key: str
    value: str = field(repr=False, compare=False)


@dataclass(frozen=True)
class CollectedSecrets:
    """In-memory result of interactive entry, safe to hand to the pipeline."""

    document: DotenvDocument
    payload: bytes = field(repr=False)
    entries: tuple[SecretEntry, ...] = field(default=(), repr=False)
    template_path: Path | None = None
    source: str = _SOURCE_LABEL


def find_template(project_root: Path) -> Path | None:
    """Return the first existing ``.env.example``/``.env.template`` in a folder."""
    for name in TEMPLATE_NAMES:
        candidate = Path(project_root) / name
        if candidate.is_file():
            return candidate
    return None


def template_keys(template_path: Path) -> list[str]:
    """Read non-comment key names from a template file.

    Values and comments never leave this function; invalid or duplicate names are
    skipped.  Unreadable templates yield an empty list rather than an error.
    """
    try:
        text = Path(template_path).read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return []

    keys: list[str] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        body = line
        if body.startswith("export "):
            body = body[len("export ") :].lstrip()
        key_part = body.partition("=")[0]
        try:
            key = normalize_key(key_part)
        except DotenvError:
            continue
        if key not in seen:
            seen.add(key)
            keys.append(key)
    return keys


def _coerce_key_name(raw: str) -> str:
    """Normalize an operator-entered key, accepting ``export KEY=`` pastes."""
    body = raw.strip()
    if body.startswith("export "):
        body = body[len("export ") :].lstrip()
    body = body.partition("=")[0]
    return normalize_key(body)


def _format_value(value: str) -> str:
    """Serialize one value so :func:`parse_dotenv_text` round-trips it exactly."""
    if value == "":
        return '""'
    needs_quotes = (
        value != value.strip()
        or any(char in value for char in ' \t#"\'\\')
        or any(ord(char) < 0x20 for char in value)
    )
    if not needs_quotes:
        return value
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def serialize_entries(entries: Sequence[SecretEntry]) -> bytes:
    """Serialize entries to UTF-8 plaintext bytes for the encrypted archiver only."""
    lines = [_HEADER_COMMENT.rstrip("\n")]
    lines.extend(f"{entry.key}={_format_value(entry.value)}" for entry in entries)
    return ("\n".join(lines) + "\n").encode("utf-8")


def _default_reader(prompt: str) -> str:
    return getpass.getpass(prompt)


def build_collection(
    entries: Sequence[SecretEntry],
    *,
    template_path: Path | None = None,
) -> CollectedSecrets:
    """Build an in-memory document and archive payload from entered entries."""
    if not entries:
        raise SelectionCancelled("no secrets entered; nothing was changed")

    payload = serialize_entries(entries)
    try:
        document = parse_dotenv_text(
            payload.decode("utf-8"),
            source=_SOURCE_LABEL,
            content_sha256=None,
            byte_size=len(payload),
        )
    except DotenvError as exc:
        raise DotenvError(
            f"could not assemble the in-memory secret set: {exc.message}"
        ) from None

    expected = {entry.key: entry.value for entry in entries}
    if document.values != expected:
        raise DotenvError(
            "in-memory serialization did not round-trip; nothing was written"
        )

    return CollectedSecrets(
        document=document,
        payload=payload,
        entries=tuple(entries),
        template_path=template_path,
    )


def collect_secrets(
    *,
    project_root: Path,
    stdin: TextIO,
    prompt_stream: TextIO,
    secret_reader: Callable[[str], str] | None = None,
) -> CollectedSecrets:
    """Prompt for template keys, then extra keys, reading values hidden.

    A blank value skips a template key (so optional keys are easy to omit).  The
    extra-key loop ends on a blank key name, ``done``, ``q`` or EOF.  Secret
    values are obtained from ``secret_reader`` (``getpass.getpass`` by default)
    and are never written to ``prompt_stream``.
    """
    reader = secret_reader or _default_reader
    project = Path(project_root)
    entries: list[SecretEntry] = []
    seen: set[str] = set()

    def write(message: str) -> None:
        prompt_stream.write(message + "\n")
        try:
            prompt_stream.flush()
        except (AttributeError, ValueError):
            pass

    def prompt(message: str) -> None:
        prompt_stream.write(message)
        try:
            prompt_stream.flush()
        except (AttributeError, ValueError):
            pass

    def add_value(key: str) -> None:
        value = reader(f"{key}: ")
        if not value:
            write(f"  skipped {key} (no value entered)")
            return
        if "\x00" in value:
            write(f"  skipped {key} (value contains a NUL byte)")
            return
        entries.append(SecretEntry(key=key, value=value))
        seen.add(key)

    write("Interactive secret entry (no plaintext .env will be written)")
    template_path = find_template(project)
    seeded: list[str] = []
    if template_path is not None:
        seeded = template_keys(template_path)
        write(
            f"Template: {template_path} ({len(seeded)} key name(s)); "
            "press Enter to skip a key"
        )
        for key in seeded:
            add_value(key)

    write("Add extra key names next; a blank name finishes.")
    while True:
        prompt("Key name (blank to finish): ")
        line = stdin.readline()
        if not line:
            break
        answer = line.strip()
        if not answer or answer.lower() in {"done", "q", "quit", "cancel"}:
            break
        try:
            key = _coerce_key_name(answer)
        except DotenvError as exc:
            write(f"  {exc.message}")
            continue
        if key in seen:
            write(f"  {key} already entered; skipping")
            continue
        add_value(key)

    return build_collection(entries, template_path=template_path)
