"""Vault provider interface, shared result models and the provider registry.

The core workflow only depends on this module.  Adding a new vault (1Password,
Vault, AWS Secrets Manager, ...) means implementing :class:`VaultProvider` and
registering a factory - no changes to the CLI, verifier or archiver.

Optional/commercial providers can also ship a package that advertises the
``env_to_infisical.vault_providers`` entry-point group; discovery happens through
:func:`load_provider_plugins` and failures are isolated from the core.
"""

from __future__ import annotations

import importlib.metadata
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from .errors import PreflightError
from .models import CheckList, Status

ENTRY_POINT_GROUP = "env_to_infisical.vault_providers"
_DEFAULT_CHUNK_SIZE = 20


def find_empty_values(secrets: Mapping[str, str]) -> list[str]:
    """Return key names whose value is the empty string."""
    return [key for key, value in secrets.items() if value == ""]


@dataclass(frozen=True)
class ProviderSettings:
    """Serializable settings handed to a provider factory."""

    provider: str = "infisical"
    project_id: str | None = None
    environment: str = "dev"
    secret_path: str = "/"
    binary: str = "infisical"
    token_env: str = "INFISICAL_TOKEN"
    chunk_size: int = _DEFAULT_CHUNK_SIZE
    timeout: float = 120.0

    def normalized_path(self) -> str:
        path = (self.secret_path or "/").strip()
        if not path.startswith("/"):
            path = "/" + path
        return path or "/"


@dataclass(frozen=True)
class PlanStep:
    """One non-mutating, operator-visible step in a migration plan."""

    action: str
    keys: tuple[str, ...] = ()
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "key_count": len(self.keys),
            "keys": list(self.keys),
            "detail": self.detail,
        }


@dataclass
class SyncResult:
    """Outcome of writing secrets to the vault."""

    provider: str
    status: Status
    dry_run: bool
    requested_keys: list[str] = field(default_factory=list)
    written_keys: list[str] = field(default_factory=list)
    missing_keys: list[str] = field(default_factory=list)
    steps: list[PlanStep] = field(default_factory=list)
    detail: str = ""
    duration_seconds: float = 0.0

    @property
    def complete(self) -> bool:
        if self.dry_run or self.status is not Status.OK:
            return False
        return set(self.written_keys) >= set(self.requested_keys)

    def as_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "status": self.status.value,
            "dry_run": self.dry_run,
            "requested_key_count": len(self.requested_keys),
            "written_key_count": len(self.written_keys),
            "missing_keys": list(self.missing_keys),
            "steps": [step.as_dict() for step in self.steps],
            "detail": self.detail,
            "duration_seconds": round(self.duration_seconds, 3),
        }


@dataclass
class ReadbackResult:
    """Outcome of re-reading written keys from the vault for comparison."""

    provider: str
    status: Status
    matched_keys: list[str] = field(default_factory=list)
    missing_keys: list[str] = field(default_factory=list)
    mismatched_keys: list[str] = field(default_factory=list)
    detail: str = ""
    duration_seconds: float = 0.0

    @property
    def complete(self) -> bool:
        return (
            self.status is Status.OK
            and not self.missing_keys
            and not self.mismatched_keys
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "status": self.status.value,
            "matched_key_count": len(self.matched_keys),
            "missing_keys": list(self.missing_keys),
            "mismatched_keys": list(self.mismatched_keys),
            "detail": self.detail,
            "duration_seconds": round(self.duration_seconds, 3),
        }


class VaultProvider(ABC):
    """Contract implemented by every vault backend."""

    name: str = "base"
    capabilities: frozenset[str] = frozenset()
    #: Whether the backend can store an empty string as a secret value.  The
    #: Infisical CLI cannot, so the conservative default is ``False``; a plugin
    #: that supports blank values can opt in explicitly.
    supports_empty_values: bool = False

    def validate_secrets(self, secrets: Mapping[str, str]) -> CheckList:
        """Validate parsed values before any write.

        The default fails closed for backends that do not support empty values
        (the common case, including the Infisical CLI).  Details contain key
        names and counts only.
        """
        checks = CheckList()
        if self.supports_empty_values:
            return checks
        empty = find_empty_values(secrets)
        if empty:
            checks.add(
                "empty_secret_values",
                Status.FAIL,
                f"{len(empty)} key(s) have empty values, which the "
                f"{self.name} provider does not support: {', '.join(empty)}",
            )
        else:
            checks.add(
                "empty_secret_values",
                Status.OK,
                "no empty secret values in the vault sync set",
            )
        return checks

    @abstractmethod
    def preflight(self) -> CheckList:
        """Return non-mutating readiness checks.  FAIL blocks migration."""

    @abstractmethod
    def plan_import(self, keys: Sequence[str]) -> list[PlanStep]:
        """Describe import steps using key names only."""

    @abstractmethod
    def import_secrets(
        self, secrets: Mapping[str, str], *, dry_run: bool
    ) -> SyncResult:
        """Write secrets (or plan to) and report which keys were written."""

    @abstractmethod
    def readback(self, secrets: Mapping[str, str]) -> ReadbackResult:
        """Re-read keys and compare values in memory; report names only."""

    @abstractmethod
    def runtime_argv(self, argv: Sequence[str]) -> list[str]:
        """Wrap ``argv`` so it runs with vault-injected environment variables."""

    def describe(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "capabilities": sorted(self.capabilities),
            "supports_empty_values": self.supports_empty_values,
        }


ProviderFactory = Callable[[ProviderSettings, Any, Any], VaultProvider]

_REGISTRY: dict[str, ProviderFactory] = {}
_PLUGIN_WARNINGS: list[str] = []


def register_provider(name: str, factory: ProviderFactory) -> None:
    """Register (or replace) a provider factory under ``name``."""
    normalized = name.strip().lower()
    if not normalized:
        raise ValueError("provider name must not be empty")
    _REGISTRY[normalized] = factory


def available_providers() -> dict[str, ProviderFactory]:
    """Return a copy of the currently registered provider factories."""
    return dict(_REGISTRY)


def plugin_warnings() -> list[str]:
    """Return non-secret warnings collected while loading entry-point plugins."""
    return list(_PLUGIN_WARNINGS)


def load_provider_plugins(group: str = ENTRY_POINT_GROUP) -> None:
    """Discover third-party providers without letting one break the core."""
    try:
        entry_points = importlib.metadata.entry_points()
    except Exception as exc:  # pragma: no cover - importlib environment specific
        _PLUGIN_WARNINGS.append(
            f"provider plugin discovery unavailable: {exc.__class__.__name__}"
        )
        return

    selected = []
    if hasattr(entry_points, "select"):
        selected = list(entry_points.select(group=group))
    else:  # pragma: no cover - Python < 3.10 compatibility path
        selected = list(entry_points.get(group, []))  # type: ignore[attr-defined]

    for entry_point in selected:
        try:
            factory = entry_point.load()
            register_provider(entry_point.name, factory)
        except Exception as exc:
            _PLUGIN_WARNINGS.append(
                f"provider plugin {entry_point.name!r} failed to load: "
                f"{exc.__class__.__name__}"
            )


def create_provider(settings: ProviderSettings, runner: Any, redactor: Any) -> VaultProvider:
    """Instantiate the configured provider or raise :class:`PreflightError`."""
    load_provider_plugins()
    factory = _REGISTRY.get(settings.provider.strip().lower())
    if factory is None:
        known = ", ".join(sorted(_REGISTRY)) or "none"
        raise PreflightError(
            f"unknown vault provider {settings.provider!r} (registered: {known})"
        )
    return factory(settings, runner, redactor)
