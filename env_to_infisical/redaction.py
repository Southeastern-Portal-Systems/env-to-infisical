"""Secret redaction helpers used by every output boundary.

The rule for this project is simple: secret *values* never reach stdout, stderr,
log files, reports or exception messages.  Code that renders operator-visible
text must pass it through :class:`SecretRedactor`.

The redactor keeps secret values in memory only.  It never writes them anywhere
and it never includes them in its own error messages.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import quote

from .errors import RedactionError

REDACTED = "[REDACTED]"

# Values shorter than this are only redacted on token boundaries, otherwise the
# output becomes unreadable for common two/three character values.
_SHORT_SECRET_LIMIT = 4

# Free-form pattern redaction for third-party text (CLI stderr, tracebacks).
_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        REDACTED,
    ),
    (
        re.compile(
            r"(?i)\b(authorization\s*:\s*(?:bearer|basic|token)\s+)([^\s,;\"']+)"
        ),
        r"\1" + REDACTED,
    ),
    (
        re.compile(
            r"(?i)\b((?:[A-Za-z0-9]+[_-])*(?:api[_-]?key|access[_-]?key|"
            r"client[_-]?secret|secret|token|password|passwd|pwd|auth)\s*[=:]\s*)"
            r"(?!\[REDACTED\])([^\s,;\"']+)"
        ),
        r"\1" + REDACTED,
    ),
    (
        re.compile(r"(?i)([a-z][a-z0-9+.-]*://[^/\s:@]+:)([^@\s/]+)(@)"),
        r"\1" + REDACTED + r"\3",
    ),
    (
        re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._~+/=-]{8,})"),
        r"\1" + REDACTED,
    ),
)


class SecretRedactor:
    """Replace registered secret values and credential-shaped text with a marker."""

    def __init__(self, *, short_secret_limit: int = _SHORT_SECRET_LIMIT) -> None:
        self._long: set[str] = set()
        self._short: set[str] = set()
        self._short_secret_limit = max(1, short_secret_limit)

    # ------------------------------------------------------------------ register
    def register(self, value: str) -> None:
        """Register one secret value (and common encoded variants)."""
        if not isinstance(value, str) or value == "":
            return
        self._register_exact(value)
        if len(value) >= self._short_secret_limit:
            escaped = json.dumps(value)[1:-1]
            if escaped and escaped != value:
                self._register_exact(escaped)
            url_encoded = quote(value, safe="")
            if url_encoded and url_encoded != value:
                self._register_exact(url_encoded)

    def register_many(self, values: Iterable[str]) -> None:
        """Register several secret values."""
        for value in values:
            self.register(value)

    def register_mapping(self, values: Mapping[str, str]) -> None:
        """Register the values of a key/value mapping, never the keys."""
        self.register_many(values.values())

    def _register_exact(self, value: str) -> None:
        if not value:
            return
        if len(value) < self._short_secret_limit:
            self._short.add(value)
        else:
            self._long.add(value)

    # -------------------------------------------------------------------- redact
    def redact(self, text: Any) -> str:
        """Return ``text`` with registered secrets and credential patterns removed."""
        if text is None:
            return ""
        rendered = text if isinstance(text, str) else str(text)
        if not rendered:
            return rendered

        for secret in sorted(self._long, key=len, reverse=True):
            if secret in rendered:
                rendered = rendered.replace(secret, REDACTED)

        for secret in sorted(self._short, key=len, reverse=True):
            rendered = re.sub(
                rf"(?<![A-Za-z0-9]){re.escape(secret)}(?![A-Za-z0-9])",
                REDACTED,
                rendered,
            )

        for pattern, replacement in _PATTERNS:
            rendered = pattern.sub(replacement, rendered)
        return rendered

    def redact_obj(self, value: Any) -> Any:
        """Recursively redact strings inside lists, tuples and mappings."""
        if isinstance(value, str):
            return self.redact(value)
        if isinstance(value, Mapping):
            return {key: self.redact_obj(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            redacted = [self.redact_obj(item) for item in value]
            return tuple(redacted) if isinstance(value, tuple) else redacted
        return value

    # ------------------------------------------------------------------- checks
    def contains_secret(self, text: str, *, min_length: int = 8) -> bool:
        """Return ``True`` when ``text`` contains a registered secret.

        ``min_length`` guards structural output (JSON booleans, status words)
        against false positives from very short values such as ``true``.  All
        registered values are still redacted from free-form text by
        :meth:`redact`; the tripwire is reserved for values with enough length
        to be unmistakably secret.
        """
        if not isinstance(text, str) or not text:
            return False
        return any(
            len(secret) >= min_length and secret in text for secret in self._long
        )

    def assert_clean(
        self, text: str, *, context: str = "output", min_length: int = 8
    ) -> None:
        """Raise :class:`RedactionError` if ``text`` contains a registered secret.

        The raised message names the context only; it never echoes the value.
        """
        if self.contains_secret(text, min_length=min_length):
            raise RedactionError(
                f"refusing to emit {context}: secret material was detected"
            )
