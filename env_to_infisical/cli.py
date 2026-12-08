"""Command-line interface.

Safety model
------------
* Every mutating action requires an explicit ``--apply``.  Without it the tool
  runs a non-mutating dry-run that still performs read-only preflight checks.
* ``.env`` is deleted only by :meth:`ColdStorageArchiver.gated_delete`, after
  vault import, read-back, runtime verification and archive verification have
  all succeeded and the archive lives outside the project.
* Exit codes are stable and documented in the README.

The CLI is a thin orchestrator.  Provider and encryptor construction goes
through injectable factories so alternative or commercial backends can be added
without touching this module.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import TextIO

from . import __version__
from . import infisical_provider as _infisical_provider  # noqa: F401  (registers provider)
from .archiver import (
    ArchiveResult,
    ColdStorageArchiver,
    DeletionEvidence,
)
from .defaults import ResolvedDefaults, resolve_defaults
from .dotenv_parser import DotenvDocument, parse_dotenv_file
from .encryption import (
    ArchiveSettings,
    Encryptor,
    available_encryptors,
    create_encryptor,
)
from .errors import (
    ArchiveError,
    DotenvError,
    EnvToInfisicalError,
    PreflightError,
    SelectionCancelled,
    VerificationError,
    VaultSyncError,
)
from .fileops import is_inside
from .infisical_provider import list_projects
from .models import Check, CheckList, Status
from .project_scan import find_private_key_material
from .redaction import SecretRedactor
from .reporting import RunReport, SafeLogger
from .runner import CommandRunner, SubprocessRunner
from .secret_entry import collect_secrets
from .selection import (
    ask_yes_no,
    choose_project,
    default_folder_root,
    is_interactive_session,
    prompt_for_project_id,
    select_project_folder,
)
from .setup import SetupPlan, apply_setup, is_configured, plan_setup
from .vault_provider import (
    ProviderSettings,
    VaultProvider,
    available_providers,
    create_provider,
    load_provider_plugins,
    plugin_warnings,
)
from .verifier import RuntimeVerifier, find_ambient_conflicts

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_INTERNAL = 10

_COMMANDS = ("migrate", "doctor", "providers", "setup")

ProviderFactory = Callable[[ProviderSettings, CommandRunner, SecretRedactor], VaultProvider]
EncryptorFactory = Callable[[ArchiveSettings, CommandRunner, SecretRedactor], Encryptor]


# --------------------------------------------------------------------- wiring
@dataclass
class Dependencies:
    """Injectable collaborators, used by tests and by future hosts (e.g. TUI)."""

    runner: CommandRunner
    provider_factory: ProviderFactory
    encryptor_factory: EncryptorFactory
    clock: Callable[[], datetime]
    stdout: TextIO
    stderr: TextIO
    stdin: TextIO = sys.stdin
    secret_reader: Callable[[str], str] | None = None


def default_provider_factory(
    settings: ProviderSettings, runner: CommandRunner, redactor: SecretRedactor
) -> VaultProvider:
    return create_provider(settings, runner, redactor)


def default_encryptor_factory(
    settings: ArchiveSettings, runner: CommandRunner, redactor: SecretRedactor
) -> Encryptor:
    return create_encryptor(settings, runner, redactor)


def default_dependencies() -> Dependencies:
    return Dependencies(
        runner=SubprocessRunner(),
        provider_factory=default_provider_factory,
        encryptor_factory=default_encryptor_factory,
        clock=lambda: datetime.now(timezone.utc),
        stdout=sys.stdout,
        stderr=sys.stderr,
        stdin=sys.stdin,
    )


# --------------------------------------------------------------------- parser
def _env(name: str, default: str | None = None) -> str | None:
    value = os.environ.get(name)
    return value if value not in (None, "") else default


def _add_scan_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--env-file",
        default=None,
        help=(
            "path to the .env file (default: .env, or interactive project-folder "
            "selection when omitted in a terminal)"
        ),
    )
    parser.add_argument(
        "--select-folder",
        "--interactive",
        dest="select_folder",
        action="store_true",
        help="choose the project folder (and its .env) interactively",
    )
    parser.add_argument(
        "--tui-select",
        action="store_true",
        help="force the numbered terminal folder list instead of the desktop dialog",
    )
    parser.add_argument(
        "--project-root",
        default=None,
        help="project root used for archive containment (default: env file directory)",
    )
    parser.add_argument(
        "--allow-duplicate-keys",
        action="store_true",
        help="allow duplicate keys in .env, keeping the last value",
    )
    parser.add_argument(
        "--skip-empty-values",
        action="store_true",
        help=(
            "omit keys with empty values from vault sync and runtime verification; "
            "the archive still contains them and .env is retained because those "
            "keys are not in the vault"
        ),
    )
    parser.add_argument(
        "--log-level",
        choices=("debug", "info", "warning", "error"),
        default="info",
        help="stderr log verbosity",
    )
    parser.add_argument(
        "--json", action="store_true", help="write a JSON report to stdout"
    )


def _add_provider_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--provider", default="infisical", help="vault provider name"
    )
    parser.add_argument(
        "--project-id",
        default=None,
        help=(
            "Infisical project id; defaults to ENV_TO_INFISICAL_PROJECT_ID, "
            "INFISICAL_PROJECT_ID, the user config, or .infisical.json"
        ),
    )
    parser.add_argument(
        "--environment",
        default=_env("INFISICAL_ENV", "dev"),
        help="Infisical environment slug (or INFISICAL_ENV)",
    )
    parser.add_argument(
        "--secret-path",
        default=_env("INFISICAL_SECRET_PATH", "/"),
        help="Infisical secret path (or INFISICAL_SECRET_PATH)",
    )
    parser.add_argument(
        "--infisical-binary", default="infisical", help="path to the infisical CLI"
    )
    parser.add_argument(
        "--token-env",
        default="INFISICAL_TOKEN",
        help="environment variable holding the Infisical token",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=20,
        help="keys written per `infisical secrets set` invocation",
    )
    parser.add_argument(
        "--provider-timeout",
        type=float,
        default=120.0,
        help="timeout in seconds for a single provider command",
    )


def _add_archive_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--archive-dir",
        default=None,
        help=(
            "encrypted cold-storage directory (must be outside the project); "
            "defaults to ENV_TO_INFISICAL_ARCHIVE_DIR or "
            "ENV_TO_INFISICAL_ARCHIVE_BASE/<project-folder-name>"
        ),
    )
    parser.add_argument(
        "--encryptor",
        choices=("auto", *available_encryptors()),
        default="auto",
        help="archive encryption backend",
    )
    parser.add_argument(
        "--age-recipient",
        action="append",
        default=None,
        help="age public key (repeatable; or ENV_TO_INFISICAL_AGE_RECIPIENT)",
    )
    parser.add_argument(
        "--age-identity",
        default=None,
        help=(
            "age identity file used to decrypt and verify the archive "
            "(or ENV_TO_INFISICAL_AGE_IDENTITY)"
        ),
    )
    parser.add_argument(
        "--age-binary", default="age", help="path to the age executable"
    )
    parser.add_argument(
        "--gpg-recipient",
        action="append",
        default=[],
        help="GPG recipient (repeatable); omit for symmetric mode",
    )
    parser.add_argument(
        "--gpg-binary", default="gpg", help="path to the gpg executable"
    )
    parser.add_argument(
        "--gpg-passphrase-env",
        default="ENV2INFISICAL_GPG_PASSPHRASE",
        help="environment variable holding the symmetric GPG passphrase",
    )
    parser.add_argument(
        "--gpg-passphrase-file",
        default=_env("ENV2INFISICAL_GPG_PASSPHRASE_FILE"),
        help="private file holding the symmetric GPG passphrase",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="env-to-infisical",
        description=(
            "Migrate .env secrets into Infisical, verify runtime injection, "
            "archive encrypted, then delete .env. Dry-run by default."
        ),
    )
    parser.add_argument(
        "--version", "-V", action="version", version=f"%(prog)s {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command")

    migrate = subparsers.add_parser(
        "migrate", help="migrate an .env file (dry-run unless --apply)"
    )
    _add_scan_options(migrate)
    _add_provider_options(migrate)
    _add_archive_options(migrate)
    mode = migrate.add_mutually_exclusive_group()
    mode.add_argument(
        "--apply",
        action="store_true",
        help="perform mutations; without this flag nothing is written or deleted",
    )
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="explicitly request the default non-mutating mode",
    )
    migrate.add_argument(
        "--keep-dotenv",
        action="store_true",
        help="archive and verify but keep .env (skip the deletion step)",
    )
    migrate.add_argument(
        "--prompt-secrets",
        "--init",
        dest="prompt_secrets",
        action="store_true",
        help=(
            "enter secrets interactively (hidden input) instead of reading a .env "
            "file; no plaintext .env is written"
        ),
    )
    migrate.add_argument(
        "--verify-command",
        action="append",
        default=[],
        help="extra smoke command to run under the vault (repeatable)",
    )
    migrate.add_argument(
        "--verify-timeout",
        type=float,
        default=180.0,
        help="timeout in seconds for the verification probe or smoke command",
    )
    migrate.add_argument(
        "--allow-ambient-env",
        action="store_true",
        help="allow migrated keys to already exist in the parent environment",
    )
    migrate.add_argument(
        "--report",
        default=None,
        help="write a JSON report to this path (key names only, no values)",
    )

    doctor = subparsers.add_parser(
        "doctor", help="read-only readiness check (parse, provider, encryptor, archive)"
    )
    _add_scan_options(doctor)
    _add_provider_options(doctor)
    _add_archive_options(doctor)
    doctor.add_argument(
        "--allow-ambient-env",
        action="store_true",
        help="downgrade ambient-environment conflicts to warnings",
    )

    subparsers.add_parser("providers", help="list vault providers and encryptors")

    setup = subparsers.add_parser(
        "setup",
        help="save non-secret archive and age defaults (dry-run unless --apply)",
    )
    setup.add_argument(
        "--archive-base",
        default=None,
        help="cold-storage base outside projects (for example H:\\cold-storage)",
    )
    setup.add_argument(
        "--age-identity",
        default=None,
        help="age identity file; generated with age-keygen when missing",
    )
    setup.add_argument(
        "--age-keygen-binary",
        default="age-keygen",
        help="path to the age-keygen executable",
    )
    setup.add_argument(
        "--config",
        default=None,
        help="override the user config path (default ENV_TO_INFISICAL_CONFIG or APPDATA)",
    )
    setup.add_argument(
        "--json", action="store_true", help="write a JSON summary to stdout"
    )
    setup.add_argument(
        "--log-level",
        choices=("debug", "info", "warning", "error"),
        default="info",
        help="stderr log verbosity",
    )
    setup_mode = setup.add_mutually_exclusive_group()
    setup_mode.add_argument(
        "--apply",
        action="store_true",
        help="write the config file and generate a missing age identity",
    )
    setup_mode.add_argument(
        "--dry-run",
        action="store_true",
        help="explicitly request the default non-mutating mode",
    )
    return parser


# -------------------------------------------------------------------- helpers
def _is_interactive(deps: Dependencies) -> bool:
    return is_interactive_session(deps.stdin, deps.stdout)


def _prepare_scan_target(
    args: argparse.Namespace, deps: Dependencies
) -> tuple[Path, Path]:
    """Resolve the .env path and project root, including interactive selection.

    An explicit ``--env-file`` always wins.  Otherwise ``--select-folder`` /
    ``--interactive`` (or an omitted ``--env-file`` in an interactive terminal)
    opens the folder picker and then resolves ``<folder>\\.env``.
    """
    explicit_env = getattr(args, "env_file", None)
    explicit_root = getattr(args, "project_root", None)
    if explicit_env:
        env_file = Path(explicit_env).expanduser()
        project_root = (
            Path(explicit_root).expanduser()
            if explicit_root
            else env_file.resolve().parent
        )
        return env_file, project_root.resolve()

    select = bool(
        getattr(args, "select_folder", False) or getattr(args, "tui_select", False)
    )
    if not select and _is_interactive(deps):
        select = True

    if select:
        folder = select_project_folder(
            initial_dir=default_folder_root(),
            force_tui=bool(getattr(args, "tui_select", False)),
            stdin=deps.stdin,
            prompt_stream=deps.stderr,
        )
        if folder is None:
            raise SelectionCancelled(
                "no project folder selected; nothing was changed"
            )
        project_root = (
            Path(explicit_root).expanduser() if explicit_root else folder
        )
        return folder / ".env", project_root.resolve()

    env_file = Path(".env")
    project_root = (
        Path(explicit_root).expanduser()
        if explicit_root
        else env_file.resolve().parent
    )
    return env_file, project_root.resolve()


def _maybe_offer_setup(
    args: argparse.Namespace, deps: Dependencies
) -> None:
    """First-run prompt: offer setup without writing anything by default."""
    if not _is_interactive(deps) or getattr(args, "json", False):
        return
    if getattr(args, "archive_dir", None) and getattr(args, "age_identity", None):
        return
    if is_configured():
        return
    deps.stderr.write(
        "No saved cold-storage/age defaults found. Run "
        "`env-to-infisical setup --apply` to save them. "
    )
    if not ask_yes_no(
        "Continue this run without setup?",
        stdin=deps.stdin,
        prompt_stream=deps.stderr,
        default=True,
    ):
        raise SelectionCancelled(
            "cancelled; run `env-to-infisical setup --apply` first"
        )


def _resolve_defaults(
    args: argparse.Namespace,
    project_root: Path,
    deps: Dependencies | None = None,
    env_file: Path | None = None,
) -> ResolvedDefaults:
    """Apply CLI > env > user config > detection, then optional project choice."""
    resolved = resolve_defaults(
        project_root=project_root,
        env_file=env_file,
        project_id=args.project_id,
        archive_dir=args.archive_dir,
        age_recipients=args.age_recipient,
        age_identity=args.age_identity,
        age_keygen_runner=deps.runner if deps is not None else None,
    )
    if (
        resolved.project_id is None
        and deps is not None
        and getattr(args, "provider", "infisical") == "infisical"
        and _is_interactive(deps)
    ):
        projects = list_projects(
            deps.runner,
            binary=args.infisical_binary,
            token_env=args.token_env,
            timeout=args.provider_timeout,
        )
        if projects:
            choice = choose_project(
                projects, stdin=deps.stdin, prompt_stream=deps.stderr
            )
            source = "infisical secrets-manager projects get"
        else:
            choice = prompt_for_project_id(
                stdin=deps.stdin,
                prompt_stream=deps.stderr,
                reason=(
                    "Could not list Infisical projects with this CLI "
                    "(project listing may live under "
                    "`secrets-manager projects get`)."
                ),
            )
            source = "interactive project id"
        if choice is not None:
            resolved = replace(
                resolved,
                project_id=choice.project_id,
                project_id_source=source,
            )
    return resolved


def _log_resolved_defaults(defaults: ResolvedDefaults, logger: SafeLogger) -> None:
    """Log which non-secret sources were used (never the values themselves)."""
    for label, source in (
        ("project id", defaults.project_id_source),
        ("archive directory", defaults.archive_dir_source),
        ("age recipient", defaults.age_recipients_source),
        ("age identity", defaults.age_identity_source),
    ):
        if source:
            logger.debug(f"{label} resolved from {source}")


def _provider_settings(
    args: argparse.Namespace, defaults: ResolvedDefaults
) -> ProviderSettings:
    return ProviderSettings(
        provider=args.provider,
        project_id=defaults.project_id,
        environment=args.environment,
        secret_path=args.secret_path,
        binary=args.infisical_binary,
        token_env=args.token_env,
        chunk_size=max(1, args.chunk_size),
        timeout=max(1.0, args.provider_timeout),
    )


def _archive_settings(
    args: argparse.Namespace, defaults: ResolvedDefaults
) -> ArchiveSettings:
    return ArchiveSettings(
        encryptor=args.encryptor,
        archive_dir=defaults.archive_dir,
        age_recipients=defaults.age_recipients,
        age_identity=defaults.age_identity,
        age_binary=args.age_binary,
        gpg_recipients=tuple(args.gpg_recipient),
        gpg_binary=args.gpg_binary,
        gpg_passphrase_env=args.gpg_passphrase_env,
        gpg_passphrase_file=(
            Path(args.gpg_passphrase_file).expanduser()
            if args.gpg_passphrase_file
            else None
        ),
    )


def _now_iso(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _emit(
    report: RunReport,
    args: argparse.Namespace,
    deps: Dependencies,
    redactor: SecretRedactor,
    logger: SafeLogger,
    default_report: Path | None = None,
) -> None:
    """Print the report (asserting it is secret-free) and optionally persist it."""
    if args.json:
        payload = json.dumps(report.to_dict(), indent=2, sort_keys=True)
        redactor.assert_clean(payload, context="stdout report")
        deps.stdout.write(payload + "\n")
    else:
        rendered = "\n".join(report.render_lines())
        redactor.assert_clean(rendered, context="stdout report")
        deps.stdout.write(rendered + "\n")
    try:
        deps.stdout.flush()
    except (AttributeError, ValueError):
        pass

    requested = getattr(args, "report", None)
    target = Path(requested).expanduser() if requested else default_report
    if target is None:
        return
    if is_inside(target, Path(report.project_root)):
        logger.warning(
            f"report path {target} is inside the project root; it contains key "
            "names only, but consider storing it with the archive"
        )
    try:
        report.write(target, redactor)
        logger.info(f"report written to {target}")
    except OSError as exc:
        logger.warning(
            f"could not write report to {target}: {exc.__class__.__name__}"
        )


def _warn_about_plugins(logger: SafeLogger) -> None:
    for warning in plugin_warnings():
        logger.warning(warning)


def _smoke_commands(args: argparse.Namespace) -> list[list[str]]:
    commands: list[list[str]] = []
    for raw in getattr(args, "verify_command", []) or []:
        try:
            parsed = shlex.split(raw, posix=os.name != "nt")
        except ValueError as exc:
            raise PreflightError(
                f"could not parse --verify-command: {exc.__class__.__name__}"
            ) from None
        if os.name == "nt":
            parsed = [_strip_outer_quotes(token) for token in parsed]
        if parsed:
            commands.append(parsed)
    return commands


def _strip_outer_quotes(token: str) -> str:
    if len(token) >= 2 and token[0] == token[-1] and token[0] in "\"'":
        return token[1:-1]
    return token


# -------------------------------------------------------------------- migrate
def _status_detail(checks: list[Check]) -> str:
    return "; ".join(f"{check.name}: {check.detail}" for check in checks if check.status is Status.FAIL)


def _safe(redactor: SecretRedactor, text: str) -> str:
    """Redact a detail string before it enters a report."""
    return redactor.redact(text or "")


def _cmd_migrate(
    args: argparse.Namespace,
    deps: Dependencies,
    redactor: SecretRedactor,
    logger: SafeLogger,
) -> int:
    started = deps.clock()
    _maybe_offer_setup(args, deps)
    env_file, project_root = _prepare_scan_target(args, deps)
    env_existed = env_file.is_file()
    resolved = _resolve_defaults(args, project_root, deps, env_file=env_file)
    _log_resolved_defaults(resolved, logger)
    provider_settings = _provider_settings(args, resolved)
    archive_settings = _archive_settings(args, resolved)

    report = RunReport(
        command="migrate",
        mode="apply" if args.apply else "dry-run",
        env_file=str(env_file),
        project_root=str(project_root),
        provider=provider_settings.provider,
        environment=provider_settings.environment,
        secret_path=provider_settings.normalized_path(),
        tool_version=__version__,
        env_file_present=env_existed,
        started_at=_now_iso(started),
    )

    try:
        requested_entry = bool(getattr(args, "prompt_secrets", False))
        if requested_entry and env_existed:
            raise PreflightError(
                f"interactive secret entry requested but {env_file} exists; "
                "remove or move it first, or run a normal migration"
            )
        use_entry = requested_entry or (not env_existed and _is_interactive(deps))
        if use_entry and deps.secret_reader is None and not _is_interactive(deps):
            raise PreflightError(
                "interactive secret entry requires a terminal; pass --env-file "
                "or run this command in an interactive session"
            )

        entry_payload: bytes | None = None
        parse_started = time.monotonic()
        if use_entry:
            if not project_root.is_dir():
                raise PreflightError(
                    f"project folder not found: {project_root}; nothing was changed"
                )
            collected = collect_secrets(
                project_root=project_root,
                stdin=deps.stdin,
                prompt_stream=deps.stderr,
                secret_reader=deps.secret_reader,
            )
            document: DotenvDocument = collected.document
            entry_payload = collected.payload
            redactor.register_many(document.secret_values)
            report.key_count = document.key_count
            report.key_names = document.keys
            report.warnings = list(document.warnings)
            report.env_file_present = False
            report.add_stage(
                "secret_entry",
                Status.OK,
                f"{document.key_count} key(s) entered interactively; "
                "no plaintext .env was written",
                key_count=document.key_count,
                duration_seconds=time.monotonic() - parse_started,
            )
        else:
            document = parse_dotenv_file(
                env_file, allow_duplicates=args.allow_duplicate_keys
            )
            redactor.register_many(document.secret_values)
            report.key_count = document.key_count
            report.key_names = document.keys
            report.warnings = list(document.warnings)
            report.add_stage(
                "parse",
                Status.OK,
                f"{document.key_count} key(s) parsed",
                key_count=document.key_count,
                duration_seconds=time.monotonic() - parse_started,
            )
        for warning in document.warnings:
            logger.warning(warning)

        if document.key_count == 0:
            raise PreflightError("no keys found in the env file; nothing to migrate")

        empty_keys = document.empty_value_keys
        skip_empty = bool(getattr(args, "skip_empty_values", False))
        report.empty_value_keys = list(empty_keys)
        report.empty_values_skipped = bool(empty_keys and skip_empty)
        report.sync_key_count = (
            document.key_count - len(empty_keys) if skip_empty else document.key_count
        )
        sync_values = (
            document.non_empty_values if skip_empty else dict(document.values)
        )
        if empty_keys and skip_empty:
            warning = (
                f"{len(empty_keys)} key(s) have empty values and will be omitted "
                f"from vault sync and runtime verification: {', '.join(empty_keys)}; "
                "the archive still contains the original .env and .env will be "
                "retained"
            )
            report.warnings.append(warning)
            logger.warning(warning)
        if skip_empty and not sync_values:
            raise PreflightError(
                f"all {document.key_count} key(s) have empty values; nothing can "
                "be written to the vault; fill at least one value or remove "
                "--skip-empty-values"
            )

        provider = deps.provider_factory(provider_settings, deps.runner, redactor)
        encryptor = deps.encryptor_factory(archive_settings, deps.runner, redactor)
        archiver = ColdStorageArchiver(
            encryptor,
            archive_settings.archive_dir,
            project_root,
            clock=deps.clock,
        )
        verifier = RuntimeVerifier(
            provider,
            deps.runner,
            redactor,
            timeout=max(1.0, args.verify_timeout),
            smoke_commands=_smoke_commands(args),
            allow_ambient_env=args.allow_ambient_env,
        )

        preflight = CheckList()
        if archive_settings.age_identity is not None:
            identity_path = Path(archive_settings.age_identity).expanduser()
            if is_inside(identity_path, project_root):
                preflight.add(
                    "age_identity_location",
                    Status.FAIL,
                    f"age identity {identity_path} is inside the project; an "
                    "archive cannot protect a key stored beside the secrets; "
                    "move it outside before applying",
                )
            else:
                preflight.add(
                    "age_identity_location",
                    Status.OK,
                    "age identity is outside the project",
                )
        if empty_keys and skip_empty:
            preflight.add(
                "empty_value_policy",
                Status.WARN,
                f"{len(empty_keys)} key(s) have empty values and will be omitted "
                f"from vault sync and runtime verification: {', '.join(empty_keys)}; "
                ".env will be retained",
            )
        preflight.extend(provider.validate_secrets(sync_values).checks)
        preflight.extend(provider.preflight().checks)
        preflight.extend(archiver.preflight().checks)
        report.checks = [
            Check(check.name, check.status, _safe(redactor, check.detail))
            for check in preflight.checks
        ]
        if not preflight.ok:
            detail = _status_detail(preflight.checks)
            empty_failure = any(
                check.name == "empty_secret_values" and check.status is Status.FAIL
                for check in preflight.checks
            )
            if empty_failure and empty_keys and not skip_empty:
                detail += (
                    "; fill or remove those keys, or pass --skip-empty-values to "
                    "sync the rest and retain .env"
                )
            raise PreflightError(f"preflight failed: {detail}")

        plan_steps = provider.plan_import(list(sync_values))
        report.plan = [step.as_dict() for step in plan_steps]
        archive_plan = archiver.plan(document.key_count)
        planned_verification = verifier.verify(
            sync_values, project_dir=project_root, dry_run=True
        )
        if planned_verification.status is Status.FAIL:
            report.verification = redactor.redact_obj(planned_verification.as_dict())
            raise PreflightError(
                f"verification prerequisites not met: {_status_detail(planned_verification.checks)}"
            )

        if not args.apply:
            report.verification = redactor.redact_obj(planned_verification.as_dict())
            report.add_stage(
                "vault_sync",
                Status.PLANNED,
                f"would write {len(sync_values)} key(s)"
                + (
                    f"; {len(empty_keys)} empty-valued key(s) omitted"
                    if empty_keys and skip_empty
                    else ""
                ),
                key_count=len(sync_values),
            )
            report.add_stage(
                "runtime_verification",
                Status.PLANNED,
                f"would verify {len(sync_values)} key(s) under vault injection",
                key_count=len(sync_values),
            )
            report.add_stage(
                "archive",
                Status.PLANNED,
                f"would create and verify {archive_plan.archive_path}",
                key_count=document.key_count,
            )
            if use_entry:
                report.add_stage(
                    "env_deletion",
                    Status.SKIP,
                    "no plaintext .env exists; nothing would be deleted",
                )
                report.deletion = {
                    "status": Status.SKIP.value,
                    "deleted": False,
                    "env_file": str(env_file),
                    "detail": "no plaintext .env on disk; interactive secret entry",
                }
                report.env_deleted = False
            elif empty_keys and skip_empty:
                detail = (
                    f"would retain .env because {len(empty_keys)} empty-valued "
                    "key(s) are not written to the vault"
                )
                report.add_stage("env_deletion", Status.SKIP, detail)
                report.deletion = {
                    "status": Status.SKIP.value,
                    "deleted": False,
                    "env_file": str(env_file),
                    "detail": detail,
                }
                report.env_deleted = False
            else:
                report.add_stage(
                    "env_deletion",
                    Status.PLANNED,
                    "would delete .env only if sync, verification and archive succeed",
                )
            report.archive = {
                "path": str(archive_plan.archive_path),
                "sidecar_path": str(archive_plan.sidecar_path),
                "key_count": document.key_count,
                "verified": False,
                "planned": True,
            }
            report.finalize(Status.PLANNED, EXIT_OK)
            _emit(report, args, deps, redactor, logger)
            return EXIT_OK

        sync_started = time.monotonic()
        sync = provider.import_secrets(sync_values, dry_run=False)
        report.add_stage(
            "vault_sync",
            sync.status if sync.complete else Status.FAIL,
            _safe(redactor, sync.detail),
            key_count=len(sync.written_keys),
            duration_seconds=time.monotonic() - sync_started,
        )
        if not sync.complete:
            raise VaultSyncError(
                "vault import did not complete for every key"
                + (f"; missing: {', '.join(sync.missing_keys)}" if sync.missing_keys else "")
            )

        readback_started = time.monotonic()
        readback = provider.readback(sync_values)
        report.add_stage(
            "vault_readback",
            readback.status,
            _safe(redactor, readback.detail),
            key_count=len(readback.matched_keys),
            duration_seconds=time.monotonic() - readback_started,
        )
        if not readback.complete:
            raise VaultSyncError(f"vault read-back failed: {readback.detail}")

        verification_started = time.monotonic()
        verification = verifier.verify(
            sync_values, project_dir=project_root, dry_run=False
        )
        report.verification = redactor.redact_obj(verification.as_dict())
        report.add_stage(
            "runtime_verification",
            verification.status,
            _safe(redactor, verification.detail),
            key_count=len(sync_values),
            duration_seconds=time.monotonic() - verification_started,
        )
        if not verification.passed:
            raise VerificationError(
                "runtime verification failed; nothing was deleted"
                if use_entry
                else "runtime verification failed; .env was not deleted"
            )

        archive_result: ArchiveResult = archiver.create(
            env_file, document, dry_run=False, payload=entry_payload
        )
        report.archive = redactor.redact_obj(archive_result.as_dict())
        report.add_stage(
            "archive",
            Status.OK if archive_result.verified else Status.FAIL,
            _safe(redactor, archive_result.detail),
            key_count=document.key_count,
            duration_seconds=archive_result.duration_seconds,
        )
        if not archive_result.verified or archive_result.plan is None:
            raise ArchiveError(
                "archive was not verified; nothing was deleted"
                if use_entry
                else "archive was not verified; .env was not deleted"
            )

        if env_existed and empty_keys and skip_empty:
            deletion = archiver.skip_delete(
                env_file,
                reason=(
                    f"{len(empty_keys)} key(s) have empty values and were omitted "
                    "from vault sync; retaining .env (the archive still contains "
                    "the original file)"
                ),
            )
        elif env_existed:
            evidence = DeletionEvidence(
                apply_requested=True,
                expected_keys=len(sync_values),
                synced_keys=len(readback.matched_keys),
                verification_passed=verification.passed,
                archive_verified=archive_result.verified,
                archive_path=archive_result.plan.archive_path,
                archive_outside_project=not is_inside(
                    archive_result.plan.archive_dir, project_root
                ),
                archived_env_sha256=document.content_sha256,
                archive_sha256=archive_result.archive_sha256,
            )
            deletion = archiver.gated_delete(
                env_file, evidence, keep_dotenv=args.keep_dotenv
            )
        else:
            deletion = archiver.skip_delete(
                env_file,
                reason=(
                    "no plaintext .env existed on disk (interactive secret "
                    "entry); nothing to delete"
                ),
            )
        report.deletion = redactor.redact_obj(deletion.as_dict())
        report.env_deleted = deletion.deleted
        report.add_stage(
            "env_deletion",
            deletion.status,
            _safe(redactor, deletion.detail),
            duration_seconds=None,
        )

        report.finalize(Status.OK, EXIT_OK)
        default_report = archive_result.plan.archive_path.with_name(
            archive_result.plan.archive_path.name + ".report.json"
        )
        _emit(report, args, deps, redactor, logger, default_report=default_report)
        return EXIT_OK

    except EnvToInfisicalError as exc:
        message = redactor.redact(exc.message)
        logger.error(f"{exc.stage} stage failed: {message}")
        report.record_failure(exc.stage, message)
        report.finalize(Status.FAIL, exc.exit_code)
        default_report = None
        if report.archive and report.archive.get("path"):
            path = Path(str(report.archive["path"]))
            default_report = path.with_name(path.name + ".report.json")
        _emit(report, args, deps, redactor, logger, default_report=default_report)
        return exc.exit_code


# --------------------------------------------------------------------- doctor
def _cmd_doctor(
    args: argparse.Namespace,
    deps: Dependencies,
    redactor: SecretRedactor,
    logger: SafeLogger,
) -> int:
    _maybe_offer_setup(args, deps)
    env_file, project_root = _prepare_scan_target(args, deps)
    resolved = _resolve_defaults(args, project_root, deps, env_file=env_file)
    _log_resolved_defaults(resolved, logger)
    provider_settings = _provider_settings(args, resolved)
    archive_settings = _archive_settings(args, resolved)
    checks = CheckList()

    document: DotenvDocument | None = None
    try:
        document = parse_dotenv_file(
            env_file, allow_duplicates=args.allow_duplicate_keys
        )
        redactor.register_many(document.secret_values)
        checks.add(
            "env_file", Status.OK, _safe(redactor, f"{document.key_count} key(s) in {env_file}")
        )
        for warning in document.warnings:
            checks.add("env_file_warning", Status.WARN, _safe(redactor, warning))
    except DotenvError as exc:
        checks.add("env_file", Status.FAIL, _safe(redactor, exc.message))

    skip_empty = bool(getattr(args, "skip_empty_values", False))
    empty_keys = document.empty_value_keys if document is not None else []
    if document is not None and empty_keys and skip_empty:
        if not document.non_empty_values:
            checks.add(
                "empty_value_policy",
                Status.FAIL,
                f"all {document.key_count} key(s) have empty values; nothing can "
                "be written to the vault",
            )
        else:
            checks.add(
                "empty_value_policy",
                Status.WARN,
                f"{len(empty_keys)} key(s) have empty values and would be omitted "
                f"from vault sync: {', '.join(empty_keys)}; .env would be retained",
            )

    try:
        provider = deps.provider_factory(provider_settings, deps.runner, redactor)
        if document is not None:
            values_for_validation = (
                document.non_empty_values if skip_empty else document.values
            )
            for check in provider.validate_secrets(values_for_validation).checks:
                detail = check.detail
                if (
                    check.name == "empty_secret_values"
                    and check.status is Status.FAIL
                    and not skip_empty
                ):
                    detail += (
                        "; fill or remove these keys, or pass "
                        "--skip-empty-values to sync the rest and retain .env"
                    )
                checks.add(check.name, check.status, _safe(redactor, detail))
        for check in provider.preflight().checks:
            checks.add(check.name, check.status, _safe(redactor, check.detail))
    except EnvToInfisicalError as exc:
        checks.add("vault_provider", Status.FAIL, _safe(redactor, exc.message))

    try:
        encryptor = deps.encryptor_factory(archive_settings, deps.runner, redactor)
        archiver = ColdStorageArchiver(
            encryptor,
            archive_settings.archive_dir,
            project_root,
            clock=deps.clock,
        )
        for check in archiver.preflight().checks:
            checks.add(check.name, check.status, _safe(redactor, check.detail))
    except EnvToInfisicalError as exc:
        checks.add("archive", Status.FAIL, _safe(redactor, exc.message))

    try:
        key_material = find_private_key_material(project_root)
        if key_material:
            listed = ", ".join(str(path) for path in key_material[:5])
            extra = (
                f" (+{len(key_material) - 5} more)" if len(key_material) > 5 else ""
            )
            checks.add(
                "private_key_material",
                Status.FAIL,
                _safe(
                    redactor,
                    f"private key material inside {project_root}: {listed}{extra}; "
                    "move it outside before publishing or archiving",
                ),
            )
        else:
            checks.add(
                "private_key_material",
                Status.OK,
                "no private key material found in the project",
            )
    except OSError as exc:
        checks.add(
            "private_key_material",
            Status.WARN,
            _safe(redactor, f"scan incomplete: {exc}"),
        )

    if document is not None:
        candidate_keys = (
            list(document.non_empty_values) if skip_empty else document.keys
        )
        if candidate_keys:
            conflicts = find_ambient_conflicts(candidate_keys)
            if conflicts:
                checks.add(
                    "ambient_environment",
                    Status.WARN if args.allow_ambient_env else Status.FAIL,
                    f"{len(conflicts)} key(s) already exported: {', '.join(conflicts)}",
                )
            else:
                checks.add(
                    "ambient_environment",
                    Status.OK,
                    "no migrated key is present in the parent environment",
                )

    if args.json:
        payload = json.dumps(
            {
                "command": "doctor",
                "status": checks.status.value,
                "checks": checks.as_dicts(),
            },
            indent=2,
            sort_keys=True,
        )
        redactor.assert_clean(payload, context="stdout doctor report")
        deps.stdout.write(payload + "\n")
    else:
        lines = [f"env-to-infisical {__version__} - doctor", "checks:"]
        lines.extend(f"  {check.render()}" for check in checks.checks)
        lines.append(f"result: {checks.status.value.upper()}")
        rendered = "\n".join(lines)
        redactor.assert_clean(rendered, context="stdout doctor report")
        deps.stdout.write(rendered + "\n")
    try:
        deps.stdout.flush()
    except (AttributeError, ValueError):
        pass

    for warning in plugin_warnings():
        logger.warning(warning)
    return EXIT_OK if checks.ok else 4


# ---------------------------------------------------------------------- setup
def _setup_lines(
    plan: SetupPlan,
    *,
    applied: bool,
    generated: bool = False,
    age_recipient: str | None = None,
) -> list[str]:
    mode = "apply" if applied else "dry-run"
    identity = str(plan.age_identity)
    if generated:
        identity += " (generated)"
    elif plan.generate_identity and not applied:
        identity += " (would be generated)"
    recipient = age_recipient or plan.age_recipient
    lines = [
        f"env-to-infisical {__version__} - setup ({mode})",
        f"config: {plan.config_path}",
        f"archive base: {plan.archive_base}",
        f"age identity: {identity}",
    ]
    if recipient:
        lines.append(f"age recipient: {recipient}")
    if not applied:
        lines.append(
            "dry-run: config not written; re-run with --apply to persist these paths"
        )
    else:
        lines.append("result: config saved")
    return lines


def _cmd_setup(
    args: argparse.Namespace,
    deps: Dependencies,
    redactor: SecretRedactor,
    logger: SafeLogger,
) -> int:
    config_path = Path(args.config).expanduser() if args.config else None
    plan = plan_setup(
        config_path=config_path,
        archive_base=args.archive_base,
        age_identity=args.age_identity,
        age_keygen_binary=args.age_keygen_binary,
        interactive=_is_interactive(deps),
        stdin=deps.stdin,
        prompt_stream=deps.stderr,
        runner=deps.runner,
    )
    applied = bool(args.apply)
    generated = False
    recipient = plan.age_recipient
    if applied:
        result = apply_setup(plan, deps.runner)
        generated = result.generated_identity
        recipient = result.age_recipient
        logger.info(f"setup saved non-secret defaults to {result.config_path}")

    if args.json:
        payload = json.dumps(
            {
                "command": "setup",
                "mode": "apply" if applied else "dry-run",
                "applied": applied,
                "config_path": str(plan.config_path),
                "archive_base": str(plan.archive_base),
                "age_identity": str(plan.age_identity),
                "generated_identity": generated,
                "age_recipient": recipient,
            },
            indent=2,
            sort_keys=True,
        )
        redactor.assert_clean(payload, context="setup report")
        deps.stdout.write(payload + "\n")
    else:
        rendered = "\n".join(
            _setup_lines(
                plan,
                applied=applied,
                generated=generated,
                age_recipient=recipient,
            )
        )
        redactor.assert_clean(rendered, context="setup output")
        deps.stdout.write(rendered + "\n")
    try:
        deps.stdout.flush()
    except (AttributeError, ValueError):
        pass
    return EXIT_OK


# ------------------------------------------------------------------ providers
def _cmd_providers(
    args: argparse.Namespace, deps: Dependencies, redactor: SecretRedactor
) -> int:
    load_provider_plugins()
    providers = available_providers()
    lines = ["vault providers:"]
    for name in sorted(providers):
        lines.append(f"  - {name}")
    lines.append("archive encryptors:")
    for name in available_encryptors():
        lines.append(f"  - {name}")
    rendered = "\n".join(lines)
    redactor.assert_clean(rendered, context="providers output")
    deps.stdout.write(rendered + "\n")
    try:
        deps.stdout.flush()
    except (AttributeError, ValueError):
        pass
    return EXIT_OK


# ------------------------------------------------------------------------ run
def run(argv: Sequence[str] | None = None, *, deps: Dependencies | None = None) -> int:
    """Run the CLI and return a process exit code (never raises SystemExit)."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    if not arguments:
        arguments = ["migrate"]
    elif arguments[0] not in _COMMANDS and arguments[0] not in (
        "-h",
        "--help",
        "--version",
        "-V",
    ):
        arguments = ["migrate", *arguments]

    parser = _build_parser()
    try:
        args = parser.parse_args(arguments)
    except SystemExit as exc:
        return int(exc.code or 0)

    dependencies = deps or default_dependencies()
    redactor = SecretRedactor()
    logger = SafeLogger(
        dependencies.stderr, redactor, getattr(args, "log_level", "info")
    )

    try:
        if args.command == "providers":
            return _cmd_providers(args, dependencies, redactor)
        if args.command == "setup":
            return _cmd_setup(args, dependencies, redactor, logger)
        if args.command == "doctor":
            return _cmd_doctor(args, dependencies, redactor, logger)
        if args.command == "migrate":
            return _cmd_migrate(args, dependencies, redactor, logger)
        parser.print_help(dependencies.stdout)
        return EXIT_USAGE
    except EnvToInfisicalError as exc:
        logger.error(f"{exc.stage} stage failed: {exc.message}")
        return exc.exit_code
    except KeyboardInterrupt:
        logger.error("interrupted")
        return 130
    except Exception as exc:  # pragma: no cover - defensive boundary
        logger.error(
            f"unexpected error ({exc.__class__.__name__}): {redactor.redact(str(exc))}"
        )
        return EXIT_INTERNAL


def main(argv: Sequence[str] | None = None) -> None:
    """Console-script entry point."""
    raise SystemExit(run(argv))


if __name__ == "__main__":  # pragma: no cover
    main()
