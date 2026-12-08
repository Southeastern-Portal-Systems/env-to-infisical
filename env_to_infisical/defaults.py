"""Non-secret default resolution for the CLI.

This module only resolves identifiers, paths and public age recipients.  It
never reads, stores, logs or exposes secret *values*.

Resolution order (highest precedence first):

1. explicit command-line values passed in by the caller,
2. environment variables (``ENV_TO_INFISICAL_*``, plus legacy names),
3. a non-secret JSON user config file,
4. auto-detection from the project directory or an ancestor
   (``.infisical.json``).

The user config file is optional.  Only an allowlist of non-secret keys is read;
unknown keys (which might contain secrets by mistake) are ignored and never
carried forward.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from .fileops import write_private_text
from .runner import CommandRunner, SubprocessRunner

INFISICAL_CONFIG_NAME = ".infisical.json"
WORKSPACE_ID_KEY = "workspaceId"

ENV_PROJECT_ID = "ENV_TO_INFISICAL_PROJECT_ID"
ENV_PROJECT_ID_LEGACY = "INFISICAL_PROJECT_ID"
ENV_ARCHIVE_BASE = "ENV_TO_INFISICAL_ARCHIVE_BASE"
ENV_ARCHIVE_DIR = "ENV_TO_INFISICAL_ARCHIVE_DIR"
ENV_ARCHIVE_DIR_LEGACY = "ENV2INFISICAL_ARCHIVE_DIR"
ENV_AGE_RECIPIENT = "ENV_TO_INFISICAL_AGE_RECIPIENT"
ENV_AGE_IDENTITY = "ENV_TO_INFISICAL_AGE_IDENTITY"
ENV_AGE_IDENTITY_LEGACY = "ENV2INFISICAL_AGE_IDENTITY"
ENV_USER_CONFIG = "ENV_TO_INFISICAL_CONFIG"

CONFIG_PROJECT_ID = "project_id"
CONFIG_ARCHIVE_DIR = "archive_dir"
CONFIG_ARCHIVE_BASE = "archive_base"
CONFIG_AGE_RECIPIENT = "age_recipient"
CONFIG_AGE_IDENTITY = "age_identity"

ALLOWED_CONFIG_KEYS = frozenset(
    {
        CONFIG_PROJECT_ID,
        CONFIG_ARCHIVE_DIR,
        CONFIG_ARCHIVE_BASE,
        CONFIG_AGE_RECIPIENT,
        CONFIG_AGE_IDENTITY,
    }
)

_RECIPIENT_SPLIT = re.compile(r"[,\s]+")

AGE_KEYGEN_BINARY = "age-keygen"
DERIVED_RECIPIENT_SOURCE = "age_identity (derived public key)"
# Only the public-key comment line is ever extracted from an identity file.
_PUBLIC_KEY_LINE = re.compile(
    r"^\s*#\s*public key:\s*(age1[0-9a-z]+)\s*$", re.IGNORECASE
)
_AGE_PUBLIC_KEY = re.compile(r"^age1[0-9a-z]+$")
_IDENTITY_HEADER_LINES = 32


@dataclass(frozen=True)
class ResolvedDefaults:
    """Non-secret values after default resolution."""

    project_id: str | None = None
    project_id_source: str | None = None
    archive_dir: Path | None = None
    archive_dir_source: str | None = None
    age_recipients: tuple[str, ...] = ()
    age_recipients_source: str | None = None
    age_identity: Path | None = None
    age_identity_source: str | None = None


def _clean(value: object) -> str | None:
    """Return a stripped non-empty string, or ``None``."""
    if isinstance(value, os.PathLike):
        value = os.fspath(value)
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped or None


def _env_value(environ: Mapping[str, str], name: str) -> str | None:
    return _clean(environ.get(name))


def _config_workspace_id(path: Path) -> str | None:
    """Read ``workspaceId`` from one config file without logging its content."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    return _clean(payload.get(WORKSPACE_ID_KEY))


def read_infisical_workspace_id(project_dir: Path) -> str | None:
    """Return ``workspaceId`` from ``<project_dir>/.infisical.json`` if present.

    Malformed, unreadable or shape-invalid files are treated as absent.  The
    file content is never logged; only the extracted, non-secret project id is
    returned.
    """
    path = Path(project_dir) / INFISICAL_CONFIG_NAME
    try:
        if not path.is_file():
            return None
    except OSError:
        return None
    return _config_workspace_id(path)


def _resolve_dir(path: Path) -> Path:
    """Expand ``~`` and resolve a directory, falling back to the literal path."""
    expanded = Path(path).expanduser()
    try:
        return expanded.resolve()
    except OSError:
        return expanded


def _home_boundary() -> Path | None:
    """Return the resolved user home directory used as the search ceiling."""
    try:
        return _resolve_dir(Path.home())
    except (OSError, RuntimeError):
        return None


def _walk_up(start: Path, boundary: Path | None) -> Iterator[Path]:
    """Yield ``start`` and its parents, stopping at ``boundary`` or the root."""
    current = _resolve_dir(start)
    visited: set[Path] = set()
    while current not in visited:
        visited.add(current)
        yield current
        if boundary is not None and current == boundary:
            return
        parent = current.parent
        if parent == current:
            return
        current = parent


def discover_infisical_workspace(
    start: Path | Sequence[Path],
    *,
    boundary: Path | None = None,
) -> tuple[str, Path] | None:
    """Find the nearest valid ``.infisical.json`` at or above ``start``.

    ``infisical init`` may write the workspace config to a repository or
    workspace root instead of the selected subfolder.  ``start`` is one
    directory or an ordered sequence of directories (for example the project
    root and the ``.env`` parent); each chain is walked upward until a file
    containing a non-empty ``workspaceId`` is found.

    The walk stops at ``boundary`` when it is an ancestor, and otherwise at the
    filesystem root.  By default the boundary is the user's home directory so a
    stray file such as ``C:\\.infisical.json`` is never picked up.  Only the
    non-secret workspace id and the config path are returned; file contents are
    never logged.
    """
    ceiling = (
        _home_boundary()
        if boundary is None
        else _resolve_dir(Path(boundary))
    )
    if isinstance(start, (str, os.PathLike)):
        starts: list[Path] = [Path(start)]
    else:
        starts = [Path(item) for item in start]

    visited: set[Path] = set()
    for directory in starts:
        for candidate_dir in _walk_up(directory, ceiling):
            if candidate_dir in visited:
                continue
            visited.add(candidate_dir)
            path = candidate_dir / INFISICAL_CONFIG_NAME
            try:
                if not path.is_file():
                    continue
            except OSError:
                continue
            workspace_id = _config_workspace_id(path)
            if workspace_id:
                return workspace_id, path
    return None


def user_config_path(environ: Mapping[str, str] | None = None) -> Path:
    """Return the optional non-secret user config path for this platform."""
    env = os.environ if environ is None else environ
    override = _clean(env.get(ENV_USER_CONFIG))
    if override:
        return Path(override).expanduser()
    if os.name == "nt":
        appdata = _clean(env.get("APPDATA"))
        base = Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
        return base / "env-to-infisical" / "config.json"
    xdg = _clean(env.get("XDG_CONFIG_HOME"))
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "env-to-infisical" / "config.json"


def load_user_config(
    path: Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Load the allowlisted non-secret keys from the user config file.

    Missing or malformed files yield an empty mapping.  Unknown keys are
    discarded so an accidentally added secret is never propagated or logged.
    """
    target = Path(path).expanduser() if path is not None else user_config_path(environ)
    try:
        if not target.is_file():
            return {}
        payload = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        return {}
    if not isinstance(payload, dict):
        return {}
    return {key: payload[key] for key in ALLOWED_CONFIG_KEYS if key in payload}


def save_user_config(
    settings: Mapping[str, object],
    path: Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> Path:
    """Persist only allowlisted, non-secret keys with private file permissions.

    ``settings`` is filtered through :data:`ALLOWED_CONFIG_KEYS`; anything else
    (including an accidentally supplied secret) is discarded before the file is
    written.  The returned path is the file that was updated.
    """
    target = Path(path).expanduser() if path is not None else user_config_path(environ)
    payload: dict[str, str] = {}
    for key in sorted(ALLOWED_CONFIG_KEYS):
        value = settings.get(key)
        if isinstance(value, os.PathLike):
            value = os.fspath(value)
        cleaned = _clean(value)
        if cleaned:
            payload[key] = cleaned
    write_private_text(
        target, json.dumps(payload, indent=2, sort_keys=True) + "\n"
    )
    return target


def derive_age_recipient(
    identity: str | Path,
    *,
    runner: CommandRunner | None = None,
    age_keygen_binary: str = AGE_KEYGEN_BINARY,
) -> str | None:
    """Return the public ``age1...`` recipient for an age identity file.

    The identity file's ``# public key:`` comment is read first.  When it is
    absent, ``age-keygen -y <identity>`` is used as a fallback.  Only the public
    key is returned; private key material is never stored, logged or exposed.
    """
    path = Path(identity).expanduser()
    try:
        if not path.is_file():
            return None
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for _ in range(_IDENTITY_HEADER_LINES):
                line = handle.readline()
                if not line:
                    break
                match = _PUBLIC_KEY_LINE.match(line)
                if match:
                    candidate = match.group(1).lower()
                    return candidate if _AGE_PUBLIC_KEY.match(candidate) else None
    except OSError:
        return None

    command_runner = runner or SubprocessRunner()
    try:
        result = command_runner.run(
            [age_keygen_binary, "-y", str(path)], timeout=15.0
        )
    except (OSError, ValueError):
        return None
    if not result.ok:
        return None
    for token in result.stdout.split():
        candidate = token.strip().lower()
        if _AGE_PUBLIC_KEY.match(candidate):
            return candidate
    return None


def _recipients(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        return tuple(part for part in _RECIPIENT_SPLIT.split(value) if part)
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        return tuple(
            part for part in (_clean(item) for item in value) if part is not None
        )
    return ()


def _path(value: str) -> Path:
    return Path(value).expanduser()


def _project_folder(project_root: Path) -> str:
    name = Path(project_root).expanduser().resolve().name
    return name or "project"


def resolve_defaults(
    *,
    project_root: Path,
    env_file: Path | None = None,
    project_id: str | None = None,
    archive_dir: str | Path | None = None,
    age_recipients: Sequence[str] | None = None,
    age_identity: str | Path | None = None,
    environ: Mapping[str, str] | None = None,
    config: Mapping[str, object] | None = None,
    age_keygen_runner: CommandRunner | None = None,
    age_keygen_binary: str = AGE_KEYGEN_BINARY,
) -> ResolvedDefaults:
    """Resolve non-secret settings using CLI > env > config > detection order.

    Project-id detection walks upward from ``project_root`` and, when supplied,
    from ``env_file.parent`` so a ``.infisical.json`` written at a repository or
    workspace root is still found.  The resolved config path is reported in
    ``project_id_source`` (never its contents).

    When an age identity is resolved but no recipient was supplied, the public
    recipient is derived from the identity file (see
    :func:`derive_age_recipient`).  That removes the need to copy-paste an
    ``age1...`` key while still never reading a secret value into a report.
    """
    env = os.environ if environ is None else environ
    settings = load_user_config(environ=env) if config is None else dict(config)

    resolved_project_id: str | None = None
    project_id_source: str | None = None
    explicit_project_id = _clean(project_id)
    env_project_id = _env_value(env, ENV_PROJECT_ID) or _env_value(
        env, ENV_PROJECT_ID_LEGACY
    )
    config_project_id = _clean(settings.get(CONFIG_PROJECT_ID))
    search_starts: list[Path] = [Path(project_root)]
    if env_file is not None:
        search_starts.append(Path(env_file).expanduser().parent)
    detected_workspace = discover_infisical_workspace(search_starts)

    if explicit_project_id:
        resolved_project_id = explicit_project_id
        project_id_source = "--project-id"
    elif env_project_id:
        resolved_project_id = env_project_id
        project_id_source = ENV_PROJECT_ID
    elif config_project_id:
        resolved_project_id = config_project_id
        project_id_source = CONFIG_PROJECT_ID
    elif detected_workspace:
        resolved_project_id, detected_path = detected_workspace
        project_id_source = f"{INFISICAL_CONFIG_NAME} at {detected_path}"

    resolved_archive_dir: Path | None = None
    archive_dir_source: str | None = None
    explicit_archive_dir = _clean(archive_dir)
    env_archive_dir = _env_value(env, ENV_ARCHIVE_DIR) or _env_value(
        env, ENV_ARCHIVE_DIR_LEGACY
    )
    config_archive_dir = _clean(settings.get(CONFIG_ARCHIVE_DIR))
    env_archive_base = _env_value(env, ENV_ARCHIVE_BASE)
    config_archive_base = _clean(settings.get(CONFIG_ARCHIVE_BASE))

    if explicit_archive_dir:
        resolved_archive_dir = _path(explicit_archive_dir)
        archive_dir_source = "--archive-dir"
    elif env_archive_dir:
        resolved_archive_dir = _path(env_archive_dir)
        archive_dir_source = ENV_ARCHIVE_DIR
    elif config_archive_dir:
        resolved_archive_dir = _path(config_archive_dir)
        archive_dir_source = CONFIG_ARCHIVE_DIR
    elif env_archive_base:
        resolved_archive_dir = _path(env_archive_base) / _project_folder(project_root)
        archive_dir_source = ENV_ARCHIVE_BASE
    elif config_archive_base:
        resolved_archive_dir = _path(config_archive_base) / _project_folder(project_root)
        archive_dir_source = CONFIG_ARCHIVE_BASE

    explicit_recipients = _recipients(age_recipients)
    env_recipients = _recipients(_env_value(env, ENV_AGE_RECIPIENT))
    config_recipients = _recipients(settings.get(CONFIG_AGE_RECIPIENT))
    if explicit_recipients:
        resolved_recipients = explicit_recipients
        recipients_source = "--age-recipient"
    elif env_recipients:
        resolved_recipients = env_recipients
        recipients_source = ENV_AGE_RECIPIENT
    elif config_recipients:
        resolved_recipients = config_recipients
        recipients_source = CONFIG_AGE_RECIPIENT
    else:
        resolved_recipients = ()
        recipients_source = None

    resolved_identity: Path | None = None
    identity_source: str | None = None
    explicit_identity = _clean(age_identity)
    env_identity = _env_value(env, ENV_AGE_IDENTITY) or _env_value(
        env, ENV_AGE_IDENTITY_LEGACY
    )
    config_identity = _clean(settings.get(CONFIG_AGE_IDENTITY))
    if explicit_identity:
        resolved_identity = _path(explicit_identity)
        identity_source = "--age-identity"
    elif env_identity:
        resolved_identity = _path(env_identity)
        identity_source = ENV_AGE_IDENTITY
    elif config_identity:
        resolved_identity = _path(config_identity)
        identity_source = CONFIG_AGE_IDENTITY

    if not resolved_recipients and resolved_identity is not None:
        derived = derive_age_recipient(
            resolved_identity,
            runner=age_keygen_runner,
            age_keygen_binary=age_keygen_binary,
        )
        if derived:
            resolved_recipients = (derived,)
            recipients_source = DERIVED_RECIPIENT_SOURCE

    return ResolvedDefaults(
        project_id=resolved_project_id,
        project_id_source=project_id_source,
        archive_dir=resolved_archive_dir,
        archive_dir_source=archive_dir_source,
        age_recipients=resolved_recipients,
        age_recipients_source=recipients_source,
        age_identity=resolved_identity,
        age_identity_source=identity_source,
    )
