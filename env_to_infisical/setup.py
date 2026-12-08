"""First-run setup for the two non-secret tool defaults.

The setup flow resolves a cold-storage base directory and an age identity path,
optionally generating ``env-backup.key`` with ``age-keygen``, and persists only
those paths to the user config.  It never stores or prints private key material;
the derived public recipient is the only key material it ever renders.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

from .defaults import (
    AGE_KEYGEN_BINARY,
    CONFIG_AGE_IDENTITY,
    CONFIG_ARCHIVE_BASE,
    ENV_AGE_IDENTITY,
    ENV_AGE_IDENTITY_LEGACY,
    ENV_ARCHIVE_BASE,
    ENV_ARCHIVE_DIR,
    ENV_ARCHIVE_DIR_LEGACY,
    derive_age_recipient,
    load_user_config,
    save_user_config,
    user_config_path,
)
from .errors import PreflightError, SelectionCancelled, UsageError
from .fileops import chmod_private, ensure_private_dir
from .runner import CommandRunner

DEFAULT_ARCHIVE_BASE = Path.home() / "cold-storage"
DEFAULT_IDENTITY_NAME = "env-backup.key"
_IDENTITY_CANDIDATES = (DEFAULT_IDENTITY_NAME, "age.key")


@dataclass(frozen=True)
class SetupPlan:
    """Non-secret description of what ``setup`` will write or generate."""

    config_path: Path
    archive_base: Path
    age_identity: Path
    generate_identity: bool
    age_recipient: str | None
    age_keygen_binary: str = AGE_KEYGEN_BINARY


@dataclass(frozen=True)
class SetupResult:
    """Outcome of an applied setup run."""

    config_path: Path
    archive_base: Path
    age_identity: Path
    generated_identity: bool
    age_recipient: str | None


def _clean(value: object) -> str | None:
    if isinstance(value, os.PathLike):
        value = os.fspath(value)
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned or None


def _absolute(value: str) -> Path:
    return Path(value).expanduser().absolute()


def _ask(
    question: str,
    default: str | None,
    *,
    stdin: TextIO,
    prompt_stream: TextIO,
) -> str | None:
    suffix = f" [{default}]" if default else ""
    prompt_stream.write(f"{question}{suffix}: ")
    try:
        prompt_stream.flush()
    except (AttributeError, ValueError):
        pass
    line = stdin.readline()
    if not line:
        return None
    answer = line.strip()
    if answer:
        return answer
    return default


def _detect_archive_base(
    environ: Mapping[str, str], settings: Mapping[str, object]
) -> Path | None:
    env_value = _clean(environ.get(ENV_ARCHIVE_BASE))
    if env_value:
        return _absolute(env_value)
    config_value = _clean(settings.get(CONFIG_ARCHIVE_BASE))
    if config_value:
        return _absolute(config_value)
    try:
        if DEFAULT_ARCHIVE_BASE.parent.is_dir():
            return DEFAULT_ARCHIVE_BASE
    except OSError:
        pass
    return None


def _detect_age_identity(
    environ: Mapping[str, str],
    settings: Mapping[str, object],
    config_path: Path,
) -> tuple[Path, bool]:
    """Return ``(identity path, exists)`` using flags-free discovery."""
    env_value = _clean(environ.get(ENV_AGE_IDENTITY)) or _clean(
        environ.get(ENV_AGE_IDENTITY_LEGACY)
    )
    if env_value:
        path = _absolute(env_value)
        return path, path.is_file()
    config_value = _clean(settings.get(CONFIG_AGE_IDENTITY))
    if config_value:
        path = _absolute(config_value)
        return path, path.is_file()
    for name in _IDENTITY_CANDIDATES:
        candidate = config_path.parent / name
        if candidate.is_file():
            return candidate, True
    return config_path.parent / DEFAULT_IDENTITY_NAME, False


def is_configured(
    config_path: Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> bool:
    """Return ``True`` when the user config already has both setup paths."""
    env = os.environ if environ is None else environ
    target = Path(config_path).expanduser() if config_path else user_config_path(env)
    settings = load_user_config(target, env)
    has_base = bool(
        _clean(settings.get(CONFIG_ARCHIVE_BASE))
        or _clean(env.get(ENV_ARCHIVE_DIR))
        or _clean(env.get(ENV_ARCHIVE_DIR_LEGACY))
        or _clean(env.get(ENV_ARCHIVE_BASE))
    )
    has_identity = bool(
        _clean(settings.get(CONFIG_AGE_IDENTITY))
        or _clean(env.get(ENV_AGE_IDENTITY))
        or _clean(env.get(ENV_AGE_IDENTITY_LEGACY))
    )
    return has_base and has_identity


def plan_setup(
    *,
    config_path: Path | None = None,
    archive_base: str | Path | None = None,
    age_identity: str | Path | None = None,
    age_keygen_binary: str = AGE_KEYGEN_BINARY,
    environ: Mapping[str, str] | None = None,
    interactive: bool = False,
    stdin: TextIO | None = None,
    prompt_stream: TextIO | None = None,
    runner: CommandRunner | None = None,
) -> SetupPlan:
    """Resolve the setup values, prompting only when interactive.

    Explicit arguments win over environment variables and the existing user
    config.  Missing archive defaults fail with a usage error when there is no
    terminal to prompt on.
    """
    env = os.environ if environ is None else environ
    target = Path(config_path).expanduser() if config_path else user_config_path(env)
    settings = load_user_config(target, env)
    interactive = interactive and stdin is not None and prompt_stream is not None

    explicit_base = _clean(archive_base)
    if explicit_base:
        resolved_base: Path | None = _absolute(explicit_base)
    else:
        resolved_base = _detect_archive_base(env, settings)
    if resolved_base is None:
        if not interactive:
            raise UsageError(
                "archive base is not configured; pass --archive-base "
                "(for example H:\\cold-storage) or run setup in an interactive terminal"
            )
        answer = _ask(
            "Cold-storage base directory (outside projects)",
            None,
            stdin=stdin,
            prompt_stream=prompt_stream,
        )
        if answer is None:
            raise SelectionCancelled("setup cancelled; nothing was written")
        resolved_base = _absolute(answer)

    explicit_identity = _clean(age_identity)
    if explicit_identity:
        resolved_identity = _absolute(explicit_identity)
        identity_exists = resolved_identity.is_file()
    else:
        resolved_identity, identity_exists = _detect_age_identity(
            env, settings, target
        )
        # Prompt only when nothing was previously configured or discovered.
        configured = bool(
            _clean(env.get(ENV_AGE_IDENTITY))
            or _clean(env.get(ENV_AGE_IDENTITY_LEGACY))
            or _clean(settings.get(CONFIG_AGE_IDENTITY))
            or identity_exists
        )
        if interactive and not configured:
            answer = _ask(
                "age identity file",
                str(resolved_identity),
                stdin=stdin,
                prompt_stream=prompt_stream,
            )
            if answer is None:
                raise SelectionCancelled("setup cancelled; nothing was written")
            resolved_identity = _absolute(answer)
            identity_exists = resolved_identity.is_file()

    recipient = (
        derive_age_recipient(
            resolved_identity,
            runner=runner,
            age_keygen_binary=age_keygen_binary,
        )
        if identity_exists
        else None
    )
    return SetupPlan(
        config_path=target,
        archive_base=resolved_base,
        age_identity=resolved_identity,
        generate_identity=not identity_exists,
        age_recipient=recipient,
        age_keygen_binary=age_keygen_binary,
    )


def apply_setup(plan: SetupPlan, runner: CommandRunner) -> SetupResult:
    """Generate a missing identity, then persist the two non-secret paths."""
    generated = False
    identity = plan.age_identity
    if not identity.is_file():
        if not plan.generate_identity:
            raise PreflightError(
                f"age identity file is missing: {identity}; nothing was written"
            )
        try:
            ensure_private_dir(identity.parent)
        except OSError:
            raise PreflightError(
                "could not create the age identity directory; nothing was written"
            ) from None
        result = runner.run(
            [plan.age_keygen_binary, "-o", str(identity)], timeout=30.0
        )
        if not result.ok or not identity.is_file():
            raise PreflightError(
                "age-keygen could not generate the identity file; verify age is "
                "installed and the destination is writable"
            )
        chmod_private(identity)
        generated = True

    settings = load_user_config(plan.config_path)
    settings[CONFIG_ARCHIVE_BASE] = str(plan.archive_base)
    settings[CONFIG_AGE_IDENTITY] = str(identity)
    saved = save_user_config(settings, plan.config_path)
    recipient = derive_age_recipient(identity, runner=runner)
    return SetupResult(
        config_path=saved,
        archive_base=plan.archive_base,
        age_identity=identity,
        generated_identity=generated,
        age_recipient=recipient,
    )
