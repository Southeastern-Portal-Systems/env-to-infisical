"""Safe ``.env`` parsing and key normalization.

Design notes
------------
* Secret values live in memory only.  Error messages mention key names and line
  numbers but never the offending text.
* No variable expansion is performed.  Expanding ``$OTHER_KEY`` would silently
  pull values from the process environment and make the migration ambiguous.
* Ambiguous input fails closed: duplicate keys are an error unless the caller
  explicitly opts into last-wins semantics.
* Multi-line values are supported when quoted (single or double quotes).
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

from .errors import DotenvError

DEFAULT_MAX_BYTES = 10 * 1024 * 1024

# Shell-portable environment variable names only: these survive ``export`` and
# can be injected into child processes on every supported platform.
_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

_ESCAPES = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "0": "\0",
    "\\": "\\",
    '"': '"',
    "'": "'",
    "$": "$",
}


@dataclass(frozen=True)
class DotenvEntry:
    """A single parsed assignment.  ``value`` is excluded from ``repr``."""

    key: str
    value: str = field(repr=False, compare=False)
    line: int = 0

    def public(self) -> dict[str, object]:
        return {"key": self.key, "line": self.line}


@dataclass
class DotenvDocument:
    """Parsed key/value pairs plus safe metadata about the source file."""

    entries: list[DotenvEntry]
    source: str
    content_sha256: str
    byte_size: int
    warnings: list[str] = field(default_factory=list)

    @property
    def keys(self) -> list[str]:
        return [entry.key for entry in self.entries]

    @property
    def key_count(self) -> int:
        return len(self.entries)

    @property
    def values(self) -> dict[str, str]:
        return {entry.key: entry.value for entry in self.entries}

    @property
    def secret_values(self) -> list[str]:
        return [entry.value for entry in self.entries if entry.value]

    @property
    def empty_value_keys(self) -> list[str]:
        """Keys whose value is the empty string.

        The Infisical CLI rejects empty secret values, so callers must decide
        explicitly whether to block, skip or otherwise handle these keys.
        """
        return [entry.key for entry in self.entries if entry.value == ""]

    @property
    def non_empty_values(self) -> dict[str, str]:
        """Values suitable for a vault import, excluding empty-valued keys."""
        return {
            entry.key: entry.value for entry in self.entries if entry.value != ""
        }

    def public_summary(self) -> dict[str, object]:
        """Return a report-safe summary containing key names and counts only."""
        return {
            "source": self.source,
            "byte_size": self.byte_size,
            "content_sha256": self.content_sha256,
            "key_count": self.key_count,
            "keys": self.keys,
            "empty_value_keys": self.empty_value_keys,
            "warnings": list(self.warnings),
        }


def normalize_key(key: str) -> str:
    """Trim a key and validate it; raise :class:`DotenvError` when invalid."""
    normalized = key.strip()
    if not normalized:
        raise DotenvError("empty key name")
    if not _KEY_RE.match(normalized):
        raise DotenvError(
            f"invalid key name {normalized!r}; expected [A-Za-z_][A-Za-z0-9_]*"
        )
    return normalized


def _strip_inline_comment(value: str) -> str:
    for index, char in enumerate(value):
        if char == "#" and (index == 0 or value[index - 1] in " \t"):
            return value[:index]
    return value


def _find_closing_double(text: str) -> int | None:
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == '"':
            return index
        index += 1
    return None


def _unescape_double(text: str) -> str:
    out: list[str] = []
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\\" and index + 1 < len(text):
            nxt = text[index + 1]
            if nxt in _ESCAPES:
                out.append(_ESCAPES[nxt])
                index += 2
                continue
            # Unknown escape: keep it verbatim rather than dropping data.
            out.append(char)
            index += 1
            continue
        out.append(char)
        index += 1
    return "".join(out)


def _consume_single_quoted(
    fragment: str, lines: list[str], next_index: int, line_number: int
) -> tuple[str, int]:
    body = fragment[1:]
    while True:
        closing = body.find("'")
        if closing != -1:
            value = body[:closing]
            rest = body[closing + 1 :].strip()
            if rest and not rest.startswith("#"):
                raise DotenvError(
                    f"line {line_number}: unexpected characters after quoted value"
                )
            return value, next_index
        if next_index >= len(lines):
            raise DotenvError(f"line {line_number}: unterminated single-quoted value")
        body += "\n" + lines[next_index]
        next_index += 1


def _consume_double_quoted(
    fragment: str, lines: list[str], next_index: int, line_number: int
) -> tuple[str, int]:
    body = fragment[1:]
    while True:
        closing = _find_closing_double(body)
        if closing is not None:
            value = _unescape_double(body[:closing])
            rest = body[closing + 1 :].strip()
            if rest and not rest.startswith("#"):
                raise DotenvError(
                    f"line {line_number}: unexpected characters after quoted value"
                )
            return value, next_index
        if next_index >= len(lines):
            raise DotenvError(f"line {line_number}: unterminated double-quoted value")
        body += "\n" + lines[next_index]
        next_index += 1


def _parse_value(
    fragment: str, lines: list[str], next_index: int, line_number: int
) -> tuple[str, int]:
    candidate = fragment.lstrip()
    if candidate.startswith("'"):
        return _consume_single_quoted(candidate, lines, next_index, line_number)
    if candidate.startswith('"'):
        return _consume_double_quoted(candidate, lines, next_index, line_number)
    return _strip_inline_comment(candidate).strip(), next_index


def parse_dotenv_text(
    text: str,
    *,
    source: str = "<memory>",
    allow_duplicates: bool = False,
    content_sha256: str | None = None,
    byte_size: int | None = None,
) -> DotenvDocument:
    """Parse dotenv text into a :class:`DotenvDocument`.

    Raises :class:`DotenvError` on ambiguous or malformed input.  The message
    never includes a value or the raw line content.
    """
    if text.startswith("\ufeff"):
        text = text[1:]

    lines = text.splitlines()
    entries: list[DotenvEntry] = []
    index_by_key: dict[str, int] = {}
    warnings: list[str] = []
    index = 0

    while index < len(lines):
        line_number = index + 1
        raw_line = lines[index]
        index += 1

        stripped = raw_line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue

        body = stripped
        if body.startswith("export") and len(body) > len("export"):
            if body[len("export")] in " \t":
                body = body[len("export") :].lstrip()

        if "=" not in body:
            raise DotenvError(f"line {line_number}: expected KEY=VALUE assignment")

        key_part, _, value_part = body.partition("=")
        key = normalize_key(key_part)

        value, index = _parse_value(value_part, lines, index, line_number)

        if "\x00" in value:
            raise DotenvError(
                f"line {line_number}: value for {key!r} contains a NUL byte, "
                "which cannot be injected as an environment variable"
            )

        if key in index_by_key:
            if not allow_duplicates:
                raise DotenvError(
                    f"line {line_number}: duplicate key {key!r}; "
                    "resolve the duplicate or pass --allow-duplicate-keys"
                )
            warnings.append(
                f"line {line_number}: duplicate key {key!r}; the later value wins"
            )
            entries[index_by_key[key]] = DotenvEntry(key=key, value=value, line=line_number)
            continue

        index_by_key[key] = len(entries)
        entries.append(DotenvEntry(key=key, value=value, line=line_number))

    digest = content_sha256 or hashlib.sha256(text.encode("utf-8")).hexdigest()
    return DotenvDocument(
        entries=entries,
        source=source,
        content_sha256=digest,
        byte_size=byte_size if byte_size is not None else len(text.encode("utf-8")),
        warnings=warnings,
    )


def _permission_warning(path: Path, file_stat: os.stat_result) -> str | None:
    if os.name == "nt":
        return None
    if file_stat.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        return (
            f"{path} is readable or writable by group/other; "
            "consider chmod 600 before migrating"
        )
    return None


def parse_dotenv_file(
    path: str | os.PathLike[str],
    *,
    allow_duplicates: bool = False,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> DotenvDocument:
    """Read and parse a ``.env`` file without logging any of its content."""
    env_path = Path(path).expanduser()
    if not env_path.exists():
        raise DotenvError(f"env file not found: {env_path}")
    if not env_path.is_file():
        raise DotenvError(f"env path is not a regular file: {env_path}")

    try:
        file_stat = env_path.stat()
    except OSError as exc:
        raise DotenvError(
            f"cannot stat env file {env_path}: {exc.strerror or exc.__class__.__name__}"
        ) from None

    if file_stat.st_size > max_bytes:
        raise DotenvError(
            f"env file is larger than the {max_bytes} byte safety limit: {env_path}"
        )

    try:
        raw_bytes = env_path.read_bytes()
    except OSError as exc:
        raise DotenvError(
            f"cannot read env file {env_path}: {exc.strerror or exc.__class__.__name__}"
        ) from None

    if len(raw_bytes) > max_bytes:
        raise DotenvError(
            f"env file grew past the {max_bytes} byte safety limit while reading: "
            f"{env_path}"
        )

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise DotenvError(f"env file is not valid UTF-8: {env_path}") from None

    document = parse_dotenv_text(
        text,
        source=str(env_path),
        allow_duplicates=allow_duplicates,
        content_sha256=hashlib.sha256(raw_bytes).hexdigest(),
        byte_size=len(raw_bytes),
    )

    warning = _permission_warning(env_path, file_stat)
    if warning:
        document.warnings.append(warning)
    return document
