"""Shared status and check models.

Every operator-facing message built from these models is assembled from status
names, key names, counts and paths - never from secret values.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Status(str, Enum):
    """Outcome of a single check or stage."""

    OK = "ok"
    WARN = "warn"
    FAIL = "fail"
    SKIP = "skip"
    PLANNED = "planned"

    @property
    def is_failure(self) -> bool:
        return self is Status.FAIL

    @property
    def is_success(self) -> bool:
        return self in (Status.OK, Status.WARN, Status.SKIP)


@dataclass(frozen=True)
class ProjectOption:
    """A non-secret Infisical project the operator can choose from."""

    project_id: str
    name: str = ""
    slug: str = ""

    @property
    def label(self) -> str:
        if self.slug and self.slug != self.name:
            return f"{self.name} ({self.slug})"
        return self.name or self.project_id


@dataclass(frozen=True)
class Check:
    """One named, non-secret diagnostic result."""

    name: str
    status: Status
    detail: str = ""

    def as_dict(self) -> dict[str, str]:
        return {"name": self.name, "status": self.status.value, "detail": self.detail}

    def render(self) -> str:
        suffix = f" - {self.detail}" if self.detail else ""
        return f"[{self.status.value}] {self.name}{suffix}"


@dataclass
class CheckList:
    """A small ordered collection of checks with aggregate helpers."""

    checks: list[Check] = field(default_factory=list)

    def add(self, name: str, status: Status, detail: str = "") -> Check:
        check = Check(name=name, status=status, detail=detail)
        self.checks.append(check)
        return check

    def extend(self, checks: list[Check]) -> None:
        self.checks.extend(checks)

    @property
    def failures(self) -> list[Check]:
        return [check for check in self.checks if check.status is Status.FAIL]

    @property
    def ok(self) -> bool:
        return not self.failures

    @property
    def status(self) -> Status:
        if self.failures:
            return Status.FAIL
        if any(check.status is Status.WARN for check in self.checks):
            return Status.WARN
        if any(check.status is Status.PLANNED for check in self.checks):
            return Status.PLANNED
        return Status.OK

    def as_dicts(self) -> list[dict[str, str]]:
        return [check.as_dict() for check in self.checks]

    def render_lines(self) -> list[str]:
        return [check.render() for check in self.checks]
