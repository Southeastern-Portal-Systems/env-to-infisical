"""Encrypted archive backends.

Encryption is mandatory: there is deliberately no plaintext fallback.  Two
battle-tested external tools are supported, and the interface is small enough
that a commercial build can add an HSM/KMS backend without touching the
archiver.

``age`` is the preferred backend.  ``gpg`` supports either symmetric encryption
with a passphrase (read from an environment variable or a private file, never
from argv) or public-key recipients.
"""

from __future__ import annotations

import os
import shutil
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import ArchiveError
from .models import CheckList, Status
from .redaction import SecretRedactor
from .runner import CommandRunner

_DETAIL_LIMIT = 300


class EncryptionError(ArchiveError):
    """An encryption backend is missing, misconfigured, or failed."""


@dataclass(frozen=True)
class ArchiveSettings:
    """Operator configuration for the cold-storage encryptor."""

    encryptor: str = "auto"
    archive_dir: Path | None = None
    age_recipients: tuple[str, ...] = ()
    age_identity: Path | None = None
    age_binary: str = "age"
    gpg_recipients: tuple[str, ...] = ()
    gpg_binary: str = "gpg"
    gpg_passphrase_env: str = "ENV2INFISICAL_GPG_PASSPHRASE"
    gpg_passphrase_file: Path | None = None


class Encryptor(ABC):
    """Encrypt and decrypt a single archive file."""

    name: str = "base"
    extension: str = ".enc"

    @abstractmethod
    def preflight(self) -> CheckList:
        """Return readiness checks; FAIL blocks an apply run."""

    @abstractmethod
    def encrypt(self, source: Path, destination: Path) -> None:
        """Encrypt ``source`` into ``destination``."""

    @abstractmethod
    def decrypt(self, source: Path, destination: Path) -> None:
        """Decrypt ``source`` into ``destination`` (used for verification)."""

    def describe(self) -> dict[str, Any]:
        return {"name": self.name, "extension": self.extension}


def _resolve_binary(configured: str) -> str | None:
    found = shutil.which(configured)
    if found:
        return found
    candidate = Path(configured).expanduser()
    if candidate.is_file():
        return str(candidate)
    return None


class AgeEncryptor(Encryptor):
    """Encrypt to one or more ``age`` recipients."""

    name = "age"
    extension = ".age"

    def __init__(
        self,
        settings: ArchiveSettings,
        runner: CommandRunner,
        redactor: SecretRedactor,
    ) -> None:
        self.settings = settings
        self.runner = runner
        self.redactor = redactor

    def _binary(self) -> str | None:
        return _resolve_binary(self.settings.age_binary)

    def _scrub(self, text: str) -> str:
        return self.redactor.redact((text or "").strip())[:_DETAIL_LIMIT]

    def preflight(self) -> CheckList:
        checks = CheckList()
        binary = self._binary()
        if binary:
            checks.add("age_binary", Status.OK, binary)
        else:
            checks.add(
                "age_binary",
                Status.FAIL,
                f"`{self.settings.age_binary}` was not found on PATH",
            )

        if self.settings.age_recipients:
            checks.add(
                "age_recipients",
                Status.OK,
                f"{len(self.settings.age_recipients)} recipient(s) configured",
            )
        else:
            checks.add(
                "age_recipients",
                Status.FAIL,
                "no age recipient configured; pass --age-recipient",
            )

        identity = self.settings.age_identity
        if identity and Path(identity).expanduser().is_file():
            checks.add("age_identity", Status.OK, str(Path(identity).expanduser()))
        else:
            checks.add(
                "age_identity",
                Status.FAIL,
                "no readable age identity file; pass --age-identity so the "
                "archive can be decrypted and verified before .env deletion",
            )
        return checks

    def encrypt(self, source: Path, destination: Path) -> None:
        binary = self._binary()
        if not binary:
            raise EncryptionError("age executable not found")
        argv = [binary, "--encrypt"]
        for recipient in self.settings.age_recipients:
            argv.extend(["--recipient", recipient])
        argv.extend(["--output", str(destination), str(source)])
        result = self.runner.run(argv, timeout=600.0)
        if not result.ok:
            reason = self._scrub(result.stderr) or f"exit code {result.returncode}"
            raise EncryptionError(f"age encryption failed: {reason}")

    def decrypt(self, source: Path, destination: Path) -> None:
        binary = self._binary()
        if not binary:
            raise EncryptionError("age executable not found")
        identity = self.settings.age_identity
        if identity is None:
            raise EncryptionError("age identity is required for archive verification")
        argv = [
            binary,
            "--decrypt",
            "--identity",
            str(Path(identity).expanduser()),
            "--output",
            str(destination),
            str(source),
        ]
        result = self.runner.run(argv, timeout=600.0)
        if not result.ok:
            reason = self._scrub(result.stderr) or f"exit code {result.returncode}"
            raise EncryptionError(f"age decryption failed: {reason}")


class GpgEncryptor(Encryptor):
    """Encrypt with GnuPG: symmetric passphrase or public-key recipients."""

    name = "gpg"
    extension = ".gpg"

    def __init__(
        self,
        settings: ArchiveSettings,
        runner: CommandRunner,
        redactor: SecretRedactor,
    ) -> None:
        self.settings = settings
        self.runner = runner
        self.redactor = redactor

    def _binary(self) -> str | None:
        return _resolve_binary(self.settings.gpg_binary)

    def _scrub(self, text: str) -> str:
        return self.redactor.redact((text or "").strip())[:_DETAIL_LIMIT]

    @property
    def symmetric(self) -> bool:
        return not self.settings.gpg_recipients

    def _passphrase(self) -> str | None:
        env_name = self.settings.gpg_passphrase_env
        if env_name and os.environ.get(env_name):
            return os.environ[env_name]
        if self.settings.gpg_passphrase_file:
            path = Path(self.settings.gpg_passphrase_file).expanduser()
            if path.is_file():
                try:
                    value = path.read_text(encoding="utf-8")
                except OSError:
                    return None
                return value.rstrip("\r\n") or None
        return None

    def preflight(self) -> CheckList:
        checks = CheckList()
        binary = self._binary()
        if binary:
            checks.add("gpg_binary", Status.OK, binary)
        else:
            checks.add(
                "gpg_binary",
                Status.FAIL,
                f"`{self.settings.gpg_binary}` was not found on PATH",
            )

        if self.symmetric:
            if self._passphrase():
                checks.add(
                    "gpg_passphrase",
                    Status.OK,
                    f"passphrase supplied via ${self.settings.gpg_passphrase_env} "
                    "or the configured file",
                )
            else:
                checks.add(
                    "gpg_passphrase",
                    Status.FAIL,
                    "symmetric gpg mode needs a passphrase via "
                    f"${self.settings.gpg_passphrase_env} or --gpg-passphrase-file",
                )
            checks.add(
                "gpg_mode", Status.OK, "symmetric AES256 (passphrase from stdin)"
            )
        else:
            checks.add(
                "gpg_mode",
                Status.OK,
                f"public-key mode with {len(self.settings.gpg_recipients)} recipient(s)",
            )
            checks.add(
                "gpg_secret_key",
                Status.WARN,
                "decryption verification needs the matching secret key in the keyring",
            )
        return checks

    def encrypt(self, source: Path, destination: Path) -> None:
        binary = self._binary()
        if not binary:
            raise EncryptionError("gpg executable not found")
        argv = [
            binary,
            "--batch",
            "--yes",
            "--quiet",
            "--output",
            str(destination),
        ]
        stdin: str | None = None
        if self.symmetric:
            passphrase = self._passphrase()
            if not passphrase:
                raise EncryptionError("gpg passphrase is not configured")
            argv.extend(
                [
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase-fd",
                    "0",
                    "--symmetric",
                    "--cipher-algo",
                    "AES256",
                ]
            )
            stdin = passphrase + "\n"
        else:
            argv.extend(["--trust-model", "always", "--encrypt"])
            for recipient in self.settings.gpg_recipients:
                argv.extend(["--recipient", recipient])
        argv.append(str(source))
        result = self.runner.run(argv, stdin=stdin, timeout=600.0)
        if not result.ok:
            reason = self._scrub(result.stderr) or f"exit code {result.returncode}"
            raise EncryptionError(f"gpg encryption failed: {reason}")

    def decrypt(self, source: Path, destination: Path) -> None:
        binary = self._binary()
        if not binary:
            raise EncryptionError("gpg executable not found")
        argv = [
            binary,
            "--batch",
            "--yes",
            "--quiet",
            "--output",
            str(destination),
        ]
        stdin: str | None = None
        if self.symmetric:
            passphrase = self._passphrase()
            if not passphrase:
                raise EncryptionError("gpg passphrase is not configured")
            argv.extend(
                [
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase-fd",
                    "0",
                    "--decrypt",
                ]
            )
            stdin = passphrase + "\n"
        else:
            argv.extend(["--decrypt"])
        argv.append(str(source))
        result = self.runner.run(argv, stdin=stdin, timeout=600.0)
        if not result.ok:
            reason = self._scrub(result.stderr) or f"exit code {result.returncode}"
            raise EncryptionError(f"gpg decryption failed: {reason}")


class UnconfiguredEncryptor(Encryptor):
    """Placeholder that fails closed when no backend has been selected."""

    name = "unconfigured"
    extension = ".enc"

    def __init__(self, reason: str) -> None:
        self.reason = reason

    def preflight(self) -> CheckList:
        checks = CheckList()
        checks.add("archive_encryptor", Status.FAIL, self.reason)
        return checks

    def encrypt(self, source: Path, destination: Path) -> None:
        raise EncryptionError(self.reason)

    def decrypt(self, source: Path, destination: Path) -> None:
        raise EncryptionError(self.reason)


def available_encryptors() -> tuple[str, ...]:
    """Return the built-in encryptor kinds."""
    return ("age", "gpg")


def create_encryptor(
    settings: ArchiveSettings,
    runner: CommandRunner,
    redactor: SecretRedactor,
) -> Encryptor:
    """Build the configured encryptor, or a fail-closed placeholder."""
    kind = (settings.encryptor or "auto").strip().lower()
    if kind == "age":
        return AgeEncryptor(settings, runner, redactor)
    if kind == "gpg":
        return GpgEncryptor(settings, runner, redactor)
    if kind != "auto":
        return UnconfiguredEncryptor(f"unknown encryptor {kind!r}")

    if settings.age_recipients or settings.age_identity:
        return AgeEncryptor(settings, runner, redactor)
    if (
        settings.gpg_recipients
        or settings.gpg_passphrase_file
        or os.environ.get(settings.gpg_passphrase_env)
    ):
        return GpgEncryptor(settings, runner, redactor)
    return UnconfiguredEncryptor(
        "no archive encryption configured; pass --age-recipient and "
        "--age-identity, or configure gpg"
    )
