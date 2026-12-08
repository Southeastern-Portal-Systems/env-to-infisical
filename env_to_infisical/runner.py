"""Subprocess execution that never logs command output.

The runner captures stdout/stderr in memory for in-memory comparison only.  No
method in this module writes to a stream, so secret output cannot leak through
the runner itself.
"""

from __future__ import annotations

import os
import subprocess
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class CommandResult:
    """Captured result of a non-interactive command execution."""

    argv: tuple[str, ...]
    returncode: int
    stdout: str = ""
    stderr: str = ""
    duration_seconds: float = 0.0
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out


class CommandRunner:
    """Protocol-style base class for injectable command execution."""

    def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        stdin: str | None = None,
        timeout: float | None = None,
        cwd: str | os.PathLike[str] | None = None,
    ) -> CommandResult:  # pragma: no cover - interface definition
        raise NotImplementedError


def _as_text(value: bytes | str | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


class SubprocessRunner(CommandRunner):
    """Execute commands with captured output and no shell interpolation."""

    def __init__(self, *, hidden_window: bool = True) -> None:
        self._hidden_window = hidden_window

    def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        stdin: str | None = None,
        timeout: float | None = None,
        cwd: str | os.PathLike[str] | None = None,
    ) -> CommandResult:
        command = [str(part) for part in argv]
        if not command:
            return CommandResult(argv=(), returncode=2, stderr="empty command")

        creationflags = 0
        if self._hidden_window and os.name == "nt":
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

        started = time.monotonic()
        try:
            completed = subprocess.run(
                command,
                input=stdin,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                env=dict(env) if env is not None else None,
                cwd=str(cwd) if cwd is not None else None,
                check=False,
                creationflags=creationflags,
            )
        except FileNotFoundError:
            return CommandResult(
                argv=tuple(command),
                returncode=127,
                stderr=f"executable not found: {command[0]}",
                duration_seconds=time.monotonic() - started,
            )
        except subprocess.TimeoutExpired as exc:
            return CommandResult(
                argv=tuple(command),
                returncode=124,
                stdout=_as_text(exc.stdout),
                stderr=_as_text(exc.stderr),
                duration_seconds=time.monotonic() - started,
                timed_out=True,
            )
        except OSError as exc:
            return CommandResult(
                argv=tuple(command),
                returncode=126,
                stderr=f"failed to execute {command[0]}: {exc.strerror or exc.__class__.__name__}",
                duration_seconds=time.monotonic() - started,
            )

        return CommandResult(
            argv=tuple(command),
            returncode=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
            duration_seconds=time.monotonic() - started,
        )
