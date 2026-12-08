"""Exception hierarchy with stable, documented process exit codes.

Messages raised from this package must never contain secret values.  Callers are
expected to pass the message through :class:`env_to_infisical.redaction.SecretRedactor`
before writing it anywhere, as a defence-in-depth measure for third-party text
(such as sanitised CLI stderr).
"""

from __future__ import annotations


class EnvToInfisicalError(Exception):
    """Base class for expected, operator-facing failures."""

    exit_code: int = 1
    stage: str = "internal"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class UsageError(EnvToInfisicalError):
    """Invalid command-line usage."""

    exit_code = 2
    stage = "usage"


class SelectionCancelled(EnvToInfisicalError):
    """The operator cancelled an interactive folder or project selection."""

    exit_code = 2
    stage = "selection"

    def __init__(self, message: str = "no project folder selected; nothing was changed") -> None:
        super().__init__(message)


class DotenvError(EnvToInfisicalError):
    """The .env file could not be read or parsed unambiguously."""

    exit_code = 3
    stage = "parse"


class PreflightError(EnvToInfisicalError):
    """A required capability or configuration value is missing."""

    exit_code = 4
    stage = "preflight"


class VaultSyncError(EnvToInfisicalError):
    """Vault import or read-back did not succeed for every expected key."""

    exit_code = 5
    stage = "vault_sync"


class VerificationError(EnvToInfisicalError):
    """Runtime injection verification under ``infisical run`` failed."""

    exit_code = 6
    stage = "runtime_verification"


class ArchiveError(EnvToInfisicalError):
    """Cold-storage archive creation or verification failed."""

    exit_code = 7
    stage = "archive"


class DeletionBlocked(EnvToInfisicalError):
    """One or more deletion prerequisites were not satisfied."""

    exit_code = 8
    stage = "env_deletion"

    def __init__(self, failed_prerequisites: tuple[str, ...]) -> None:
        self.failed_prerequisites = failed_prerequisites
        detail = ", ".join(failed_prerequisites) if failed_prerequisites else "unknown"
        super().__init__(f"refusing to delete .env; unmet prerequisite(s): {detail}")


class RedactionError(EnvToInfisicalError):
    """Secret material was detected at an output boundary; output is suppressed."""

    exit_code = 9
    stage = "redaction"


class InternalError(EnvToInfisicalError):
    """Unexpected internal failure."""

    exit_code = 10
    stage = "internal"
