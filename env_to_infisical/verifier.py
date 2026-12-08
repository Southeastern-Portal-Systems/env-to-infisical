"""Runtime injection verification without relying on ``.env``.

Verification has three layers:

1. The child process environment is built from the parent environment with every
   migrated key removed, so a value already exported by the shell cannot be
   mistaken for vault injection.
2. A stdlib-only probe runs under the provider's runtime wrapper
   (``infisical run``) and reports, for each expected key, whether the key is
   present and whether its value matches.  The probe writes only booleans; it
   never prints a value.
3. Optional smoke commands supplied by the operator run under the same wrapper
   and must exit zero.

If a migrated key is already present in the parent environment, verification
cannot attribute the value to the vault, so the run fails closed unless the
operator explicitly allows ambient values.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .fileops import secure_cleanup
from .models import Check, CheckList, Status
from .redaction import SecretRedactor
from .runner import CommandRunner
from .vault_provider import VaultProvider

_PROBE_RESULT_FILE = "probe.json"
_PROBE_ENV_EXPECTED = "ENV2INFISICAL_PROBE_EXPECTED"
_PROBE_ENV_OUT = "ENV2INFISICAL_PROBE_OUT"
_DETAIL_LIMIT = 300

PROBE_SCRIPT = r"""
import base64, json, os, sys

def main():
    encoded = os.environ.get("ENV2INFISICAL_PROBE_EXPECTED", "")
    out_path = os.environ.get("ENV2INFISICAL_PROBE_OUT", "")
    try:
        expected = json.loads(base64.b64decode(encoded).decode("utf-8"))
    except Exception:
        return 3
    if not isinstance(expected, dict) or not out_path:
        return 4
    result = {"present": {}, "match": {}}
    for key, value in expected.items():
        actual = os.environ.get(key)
        result["present"][key] = actual is not None
        result["match"][key] = actual == value
    try:
        with open(out_path, "w", encoding="utf-8") as handle:
            json.dump(result, handle)
    except Exception:
        return 5
    return 0

if __name__ == "__main__":
    sys.exit(main())
"""


@dataclass
class VerificationResult:
    """Aggregate outcome of runtime verification."""

    status: Status
    checks: list[Check] = field(default_factory=list)
    missing_keys: list[str] = field(default_factory=list)
    mismatched_keys: list[str] = field(default_factory=list)
    ambient_conflicts: list[str] = field(default_factory=list)
    scrubbed_keys: int = 0
    smoke_exit_codes: list[int] = field(default_factory=list)
    detail: str = ""
    duration_seconds: float = 0.0

    @property
    def passed(self) -> bool:
        return self.status is not Status.FAIL

    def as_dict(self) -> dict[str, object]:
        return {
            "status": self.status.value,
            "checks": [check.as_dict() for check in self.checks],
            "missing_keys": list(self.missing_keys),
            "mismatched_keys": list(self.mismatched_keys),
            "ambient_conflicts": list(self.ambient_conflicts),
            "scrubbed_key_count": self.scrubbed_keys,
            "smoke_exit_codes": list(self.smoke_exit_codes),
            "detail": self.detail,
            "duration_seconds": round(self.duration_seconds, 3),
        }


def _environment_lookup(keys: Sequence[str]) -> dict[str, str]:
    """Map each requested key to its current parent-environment name (exact match)."""
    if os.name != "nt":
        return {key: key for key in keys if key in os.environ}
    upper = {existing.upper(): existing for existing in os.environ}
    return {
        key: upper[key.upper()]
        for key in keys
        if key.upper() in upper
    }


def find_ambient_conflicts(keys: Sequence[str]) -> list[str]:
    """Return keys already exported in the parent environment."""
    found = _environment_lookup(keys)
    return [key for key in keys if key in found]


def build_isolated_env(secrets: Mapping[str, str]) -> tuple[dict[str, str], int]:
    """Copy the parent environment while removing every migrated key.

    Returns the new environment and the number of removed entries.
    """
    if os.name == "nt":
        blocked = {key.upper() for key in secrets}
        env: dict[str, str] = {}
        removed = 0
        for name, value in os.environ.items():
            if name.upper() in blocked or name.startswith("ENV2INFISICAL_PROBE"):
                removed += 1
                continue
            env[name] = value
    else:
        env = {}
        removed = 0
        for name, value in os.environ.items():
            if name in secrets or name.startswith("ENV2INFISICAL_PROBE"):
                removed += 1
                continue
            env[name] = value
    env["ENV2INFISICAL_VERIFY"] = "1"
    return env, removed


def _safe_cleanup(directory: Path) -> None:
    """Remove a temporary directory, overwriting files first as a best effort."""
    secure_cleanup(directory)


class RuntimeVerifier:
    """Prove that secrets are injected at runtime by the vault, not by ``.env``."""

    def __init__(
        self,
        provider: VaultProvider,
        runner: CommandRunner,
        redactor: SecretRedactor,
        *,
        timeout: float = 180.0,
        smoke_commands: Sequence[Sequence[str]] = (),
        allow_ambient_env: bool = False,
    ) -> None:
        self.provider = provider
        self.runner = runner
        self.redactor = redactor
        self.timeout = timeout
        self.smoke_commands = [list(command) for command in smoke_commands]
        self.allow_ambient_env = allow_ambient_env

    # ---------------------------------------------------------------- helpers
    def _scrub(self, text: str) -> str:
        return self.redactor.redact((text or "").strip())[:_DETAIL_LIMIT]

    def _wrap(self, argv: Sequence[str]) -> list[str]:
        return self.provider.runtime_argv(argv)

    def _run_probe(
        self,
        secrets: Mapping[str, str],
        env: dict[str, str],
        project_dir: Path,
    ) -> tuple[dict[str, object] | None, str]:
        """Run the probe and return ``(parsed_result, detail)``."""
        workdir = Path(tempfile.mkdtemp(prefix="env2infisical-verify-"))
        try:
            out_path = workdir / _PROBE_RESULT_FILE
            payload = base64.b64encode(
                json.dumps(dict(secrets), ensure_ascii=True).encode("utf-8")
            ).decode("ascii")
            probe_env = dict(env)
            probe_env[_PROBE_ENV_EXPECTED] = payload
            probe_env[_PROBE_ENV_OUT] = str(out_path)

            result = self.runner.run(
                self._wrap([sys.executable, "-c", PROBE_SCRIPT]),
                env=probe_env,
                timeout=self.timeout,
                cwd=project_dir,
            )
            if result.timed_out:
                return None, f"probe timed out after {self.timeout:g}s"
            if not result.ok:
                reason = self._scrub(result.stderr) or f"exit code {result.returncode}"
                return None, f"probe exited with {result.returncode}: {reason}"
            try:
                parsed = json.loads(out_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None, "probe produced no readable result"
            if not isinstance(parsed, dict):
                return None, "probe result had an unexpected shape"
            return parsed, ""
        finally:
            _safe_cleanup(workdir)

    # ----------------------------------------------------------------- verify
    def verify(
        self,
        secrets: Mapping[str, str],
        *,
        project_dir: Path,
        dry_run: bool = False,
    ) -> VerificationResult:
        started = time.monotonic()
        checks = CheckList()
        keys = list(secrets)

        if not keys:
            checks.add("expected_keys", Status.FAIL, "no expected keys supplied")
            return VerificationResult(
                status=Status.FAIL,
                checks=checks.checks,
                detail="nothing to verify",
                duration_seconds=time.monotonic() - started,
            )

        if not Path(project_dir).is_dir():
            checks.add(
                "project_directory", Status.FAIL, f"not a directory: {project_dir}"
            )
            return VerificationResult(
                status=Status.FAIL,
                checks=checks.checks,
                detail="project directory is unavailable",
                duration_seconds=time.monotonic() - started,
            )
        checks.add("project_directory", Status.OK, str(project_dir))

        conflicts = find_ambient_conflicts(keys)
        if conflicts:
            if self.allow_ambient_env:
                checks.add(
                    "ambient_environment",
                    Status.WARN,
                    f"{len(conflicts)} key(s) already set in the parent environment "
                    f"({', '.join(conflicts)}); allowed by --allow-ambient-env",
                )
            else:
                checks.add(
                    "ambient_environment",
                    Status.FAIL,
                    f"{len(conflicts)} key(s) already set in the parent environment "
                    f"({', '.join(conflicts)}); unset them or pass "
                    "--allow-ambient-env",
                )
        else:
            checks.add(
                "ambient_environment",
                Status.OK,
                "no migrated key is present in the parent environment",
            )

        env, scrubbed = build_isolated_env(secrets)
        checks.add(
            "verification_environment",
            Status.OK,
            f"removed {scrubbed} parent environment entr"
            f"{'y' if scrubbed == 1 else 'ies'} before launching the wrapped command",
        )

        if dry_run:
            checks.add(
                "infisical_run",
                Status.PLANNED,
                f"would run a presence/value probe for {len(keys)} key(s)",
            )
            for index, _command in enumerate(self.smoke_commands, start=1):
                checks.add(
                    f"smoke_command_{index}", Status.PLANNED, "would run under the vault"
                )
            status = Status.FAIL if checks.failures else Status.PLANNED
            return VerificationResult(
                status=status,
                checks=checks.checks,
                ambient_conflicts=conflicts,
                scrubbed_keys=scrubbed,
                detail="dry-run: verification not executed"
                if status is not Status.FAIL
                else "dry-run: verification would fail",
                duration_seconds=time.monotonic() - started,
            )

        parsed, probe_detail = self._run_probe(secrets, env, Path(project_dir))
        missing: list[str] = []
        mismatched: list[str] = []

        if parsed is None:
            checks.add("infisical_run", Status.FAIL, probe_detail)
            checks.add("injected_presence", Status.FAIL, "probe did not complete")
            checks.add("injected_values", Status.FAIL, "probe did not complete")
        else:
            checks.add("infisical_run", Status.OK, "probe completed under vault injection")
            present = parsed.get("present", {})
            match = parsed.get("match", {})
            if not isinstance(present, dict) or not isinstance(match, dict):
                checks.add("injected_presence", Status.FAIL, "malformed probe result")
                checks.add("injected_values", Status.FAIL, "malformed probe result")
            else:
                missing = [key for key in keys if not present.get(key)]
                mismatched = [
                    key for key in keys if present.get(key) and not match.get(key)
                ]
                if missing:
                    checks.add(
                        "injected_presence",
                        Status.FAIL,
                        f"{len(missing)} key(s) not injected: {', '.join(missing)}",
                    )
                else:
                    checks.add(
                        "injected_presence",
                        Status.OK,
                        f"all {len(keys)} key(s) injected",
                    )
                if mismatched:
                    checks.add(
                        "injected_values",
                        Status.FAIL,
                        f"{len(mismatched)} key(s) differ from the source: "
                        f"{', '.join(mismatched)}",
                    )
                else:
                    checks.add(
                        "injected_values",
                        Status.OK,
                        f"all {len(keys)} value(s) match the source",
                    )

        smoke_codes: list[int] = []
        for index, command in enumerate(self.smoke_commands, start=1):
            result = self.runner.run(
                self._wrap(command),
                env=dict(env),
                timeout=self.timeout,
                cwd=Path(project_dir),
            )
            smoke_codes.append(result.returncode)
            if result.timed_out:
                checks.add(
                    f"smoke_command_{index}",
                    Status.FAIL,
                    f"timed out after {self.timeout:g}s",
                )
            elif result.ok:
                checks.add(f"smoke_command_{index}", Status.OK, "exit code 0")
            else:
                reason = self._scrub(result.stderr or result.stdout)
                detail = f"exit code {result.returncode}"
                if reason:
                    detail = f"{detail}: {reason}"
                checks.add(f"smoke_command_{index}", Status.FAIL, detail)

        failures = checks.failures
        status = Status.FAIL if failures else Status.OK
        detail = (
            f"verified {len(keys)} key(s) under vault injection"
            if status is Status.OK
            else f"verification failed: {len(failures)} check(s) did not pass"
        )
        return VerificationResult(
            status=status,
            checks=checks.checks,
            missing_keys=missing,
            mismatched_keys=mismatched,
            ambient_conflicts=conflicts,
            scrubbed_keys=scrubbed,
            smoke_exit_codes=smoke_codes,
            detail=detail,
            duration_seconds=time.monotonic() - started,
        )
