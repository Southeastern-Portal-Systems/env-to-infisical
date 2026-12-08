"""Interactive project-folder and project selection.

Only folder paths and non-secret project labels pass through this module.  The
native folder picker is imported lazily so a headless environment (or a test)
can fall back to a numbered terminal list without importing Tk.

The caller owns error handling: :class:`SelectionCancelled` is raised for a
cancelled or invalid selection, and the CLI turns that into a clear, non-zero
exit without a traceback.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TextIO

from .errors import SelectionCancelled
from .models import ProjectOption

_CANCEL_WORDS = frozenset({"q", "quit", "cancel"})
# Project ids are UUIDs and slugs are lowercase words joined by dashes.  The
# accepted set is deliberately narrow so a pasted URL, shell fragment or
# accidentally copied secret is rejected instead of reaching an argv vector.
_PROJECT_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{2,127}$")


class DialogUnavailable(RuntimeError):
    """The native desktop folder dialog could not be opened."""


def stream_is_tty(stream: object) -> bool:
    """Return ``True`` only when ``stream`` is an interactive terminal."""
    try:
        return bool(stream.isatty())  # type: ignore[attr-defined]
    except (AttributeError, OSError, ValueError):
        return False


def is_interactive_session(stdin: object, stdout: object) -> bool:
    """Return ``True`` when both streams look like an interactive terminal."""
    return stream_is_tty(stdin) and stream_is_tty(stdout)


def default_folder_root(environ: dict[str, str] | None = None) -> Path:
    """Return the configured projects root, else the current directory."""
    env = os.environ if environ is None else environ
    override = (env.get("ENV_TO_INFISICAL_PROJECTS_ROOT") or "").strip()
    if override:
        candidate = Path(override).expanduser()
        if candidate.is_dir():
            return candidate
    return Path.cwd()


def _ask_directory_dialog(initial_dir: Path) -> Path | None:
    """Open the native folder picker, returning ``None`` when cancelled.

    Raises :class:`DialogUnavailable` when Tk cannot start (for example on a
    headless session) so the caller can fall back to the terminal list.
    """
    root = None
    try:
        import tkinter as tk
        from tkinter import filedialog

        root = tk.Tk()
        root.withdraw()
        root.update_idletasks()
        selected = filedialog.askdirectory(
            initialdir=str(initial_dir),
            title="Select the project folder containing .env",
            mustexist=True,
        )
    except Exception:  # noqa: BLE001 - Tk raises several platform-specific errors
        raise DialogUnavailable() from None
    finally:
        if root is not None:
            try:
                root.destroy()
            except Exception:  # noqa: BLE001 - best-effort teardown
                pass
    if not selected:
        return None
    return Path(selected)


def _coerce_folder(value: Path) -> Path:
    folder = Path(value).expanduser()
    try:
        resolved = folder.resolve()
    except OSError:
        resolved = folder
    if not resolved.is_dir():
        raise SelectionCancelled(
            f"selected path is not a folder: {resolved}; nothing was changed"
        )
    return resolved


def _subfolders(base: Path) -> list[Path]:
    try:
        children = [
            child
            for child in base.iterdir()
            if child.is_dir() and not child.name.startswith(".")
        ]
    except OSError:
        return []
    return sorted(children, key=lambda item: item.name.lower())


def _prompt_for_subfolder(
    base: Path, stdin: TextIO, prompt_stream: TextIO
) -> Path | None:
    folders = _subfolders(base)
    prompt_stream.write(f"Select a project folder under {base}:\n")
    if not folders:
        prompt_stream.write("  (no subfolders found)\n")
    for index, folder in enumerate(folders, start=1):
        suffix = " [has .env]" if (folder / ".env").is_file() else ""
        prompt_stream.write(f"  [{index}] {folder.name}{suffix}\n")
    prompt_stream.write("  [0] cancel\n")

    while True:
        prompt_stream.write("Choose a number (or enter a folder path): ")
        try:
            prompt_stream.flush()
        except (AttributeError, ValueError):
            pass
        line = stdin.readline()
        if not line:
            return None
        answer = line.strip()
        if not answer:
            continue
        if answer.lower() in _CANCEL_WORDS:
            return None
        if answer.isdigit():
            choice = int(answer)
            if choice == 0:
                return None
            if 1 <= choice <= len(folders):
                return _coerce_folder(folders[choice - 1])
            prompt_stream.write("  invalid selection\n")
            continue
        candidate = Path(answer).expanduser()
        if candidate.is_dir():
            return _coerce_folder(candidate)
        prompt_stream.write("  not a folder\n")


def select_project_folder(
    *,
    initial_dir: Path | None = None,
    force_tui: bool = False,
    stdin: TextIO,
    prompt_stream: TextIO,
    dialog: Callable[[Path], Path | None] | None = None,
) -> Path | None:
    """Pick a project folder with a native dialog or a numbered fallback.

    Returns the resolved folder, or ``None`` when the operator cancels.  A
    non-directory selection raises :class:`SelectionCancelled`.
    """
    base = Path(initial_dir) if initial_dir is not None else default_folder_root()
    if not force_tui:
        ask = dialog or _ask_directory_dialog
        try:
            selected = ask(base)
        except DialogUnavailable:
            pass
        else:
            if selected is None:
                return None
            return _coerce_folder(selected)
    return _prompt_for_subfolder(base, stdin, prompt_stream)


def choose_project(
    projects: Sequence[ProjectOption],
    *,
    stdin: TextIO,
    prompt_stream: TextIO,
) -> ProjectOption | None:
    """Let the operator choose from discovered projects without a UUID paste."""
    if not projects:
        return None
    prompt_stream.write("Infisical projects:\n")
    for index, project in enumerate(projects, start=1):
        prompt_stream.write(f"  [{index}] {project.label}\n")
    prompt_stream.write("  [0] cancel\n")

    while True:
        prompt_stream.write("Choose a project number: ")
        try:
            prompt_stream.flush()
        except (AttributeError, ValueError):
            pass
        line = stdin.readline()
        if not line:
            return None
        answer = line.strip()
        if not answer:
            continue
        if answer.lower() in _CANCEL_WORDS or answer == "0":
            return None
        if answer.isdigit():
            choice = int(answer)
            if 1 <= choice <= len(projects):
                return projects[choice - 1]
        prompt_stream.write("  invalid selection\n")


def normalize_project_id(value: str) -> str | None:
    """Return a safe project id/slug token, or ``None`` when it is invalid.

    The value is only an identifier, but it still reaches an Infisical CLI
    argument vector, so URLs, paths, whitespace and punctuation are rejected
    rather than forwarded.  Nothing entered here is treated as a secret.
    """
    cleaned = value.strip()
    return cleaned if _PROJECT_ID_PATTERN.match(cleaned) else None


def prompt_for_project_id(
    *,
    stdin: TextIO,
    prompt_stream: TextIO,
    reason: str | None = None,
) -> ProjectOption | None:
    """Ask for a project id/slug when CLI project listing is unavailable.

    Only the non-secret identifier is read.  Blank input, EOF and cancel words
    return ``None`` so the caller keeps its normal "missing project id"
    preflight error instead of guessing a project.  Invalid input is re-prompted
    without echoing it.
    """
    if reason:
        prompt_stream.write(reason.rstrip() + "\n")
    prompt_stream.write(
        "Enter the Infisical project id or slug, or leave blank to continue "
        "without one.\n"
    )
    while True:
        prompt_stream.write("Project id: ")
        try:
            prompt_stream.flush()
        except (AttributeError, ValueError):
            pass
        line = stdin.readline()
        if not line:
            return None
        answer = line.strip()
        if not answer or answer.lower() in _CANCEL_WORDS:
            return None
        project_id = normalize_project_id(answer)
        if project_id is None:
            prompt_stream.write(
                "  invalid project id (letters, digits, '-' and '_' only)\n"
            )
            continue
        return ProjectOption(project_id=project_id, name=project_id)


def ask_yes_no(
    question: str,
    *,
    stdin: TextIO,
    prompt_stream: TextIO,
    default: bool = True,
) -> bool:
    """Ask a small yes/no question; EOF or an empty answer uses ``default``."""
    suffix = " [Y/n]: " if default else " [y/N]: "
    prompt_stream.write(question + suffix)
    try:
        prompt_stream.flush()
    except (AttributeError, ValueError):
        pass
    line = stdin.readline()
    if not line or not line.strip():
        return default
    answer = line.strip().lower()
    if answer.startswith("y"):
        return True
    if answer.startswith("n"):
        return False
    return default
