"""Unit tests for secret redaction at output boundaries."""

from __future__ import annotations

import io
import json

import pytest

from env_to_infisical.errors import RedactionError
from env_to_infisical.redaction import REDACTED, SecretRedactor
from env_to_infisical.reporting import SafeLogger


def test_exact_value_redaction() -> None:
    redactor = SecretRedactor()
    redactor.register("synthetic-value-alpha")
    assert redactor.redact("before synthetic-value-alpha after") == (
        f"before {REDACTED} after"
    )


def test_registers_json_and_url_encoded_variants() -> None:
    value = 'syn"thetic value'
    redactor = SecretRedactor()
    redactor.register(value)
    json_escaped = json.dumps(value)[1:-1]
    url_encoded = "syn%22thetic%20value"
    assert redactor.redact(json_escaped) == REDACTED
    assert redactor.redact(url_encoded) == REDACTED


def test_short_secret_only_redacted_on_token_boundaries() -> None:
    redactor = SecretRedactor()
    redactor.register("ab")
    assert redactor.redact("ab") == REDACTED
    assert redactor.redact("x ab y") == f"x {REDACTED} y"
    assert redactor.redact("abc") == "abc"


def test_credential_patterns_are_redacted() -> None:
    redactor = SecretRedactor()
    cases = [
        "API_TOKEN=synthetic-token",
        "password: synthetic-password",
        "Authorization: Bearer synthetic-bearer-value",
        "https://user:synthetic-password@example.invalid/path",
    ]
    for case in cases:
        redacted = redactor.redact(case)
        assert "synthetic-token" not in redacted
        assert "synthetic-password" not in redacted
        assert "synthetic-bearer-value" not in redacted
        assert REDACTED in redacted


def test_private_key_block_is_redacted() -> None:
    redactor = SecretRedactor()
    text = (
        "-----BEGIN PRIVATE KEY-----\n"  # gitleaks:allow - synthetic fixture, not a real key
        "synthetic-key-material\n"
        "-----END PRIVATE KEY-----"
    )
    assert redactor.redact(text) == REDACTED


def test_redact_obj_recurses() -> None:
    redactor = SecretRedactor()
    redactor.register("synthetic-alpha")
    payload = {
        "status": "ok",
        "nested": ["synthetic-alpha", {"detail": "prefix synthetic-alpha suffix"}],
    }
    cleaned = redactor.redact_obj(payload)
    assert "synthetic-alpha" not in json.dumps(cleaned)
    assert cleaned["status"] == "ok"


def test_assert_clean_raises_without_echoing_value() -> None:
    redactor = SecretRedactor()
    redactor.register("synthetic-alpha")
    with pytest.raises(RedactionError) as excinfo:
        redactor.assert_clean("leaked synthetic-alpha", context="stdout")
    message = str(excinfo.value)
    assert "synthetic-alpha" not in message
    assert "stdout" in message


def test_safe_logger_redacts_every_level() -> None:
    stream = io.StringIO()
    redactor = SecretRedactor()
    redactor.register("synthetic-alpha")
    logger = SafeLogger(stream, redactor, level="debug")
    logger.debug("debug synthetic-alpha")
    logger.info("info synthetic-alpha")
    logger.warning("warning synthetic-alpha")
    logger.error("error synthetic-alpha")
    output = stream.getvalue()
    assert "synthetic-alpha" not in output
    assert output.count(REDACTED) == 4


def test_safe_logger_respects_level() -> None:
    stream = io.StringIO()
    logger = SafeLogger(stream, SecretRedactor(), level="warning")
    logger.info("hidden")
    logger.warning("shown")
    assert "hidden" not in stream.getvalue()
    assert "shown" in stream.getvalue()


def test_assert_clean_ignores_short_structural_values() -> None:
    redactor = SecretRedactor()
    redactor.register("true")
    redactor.register("ok")
    # Structural output such as JSON booleans must not trip the report guard.
    redactor.assert_clean('{"verified": true, "status": "ok"}')
    # The same short value is still removed from free-form text.
    assert redactor.redact("flag true") == f"flag {REDACTED}"


def test_empty_and_none_values_are_safe() -> None:
    redactor = SecretRedactor()
    redactor.register("")
    assert redactor.redact(None) == ""
    assert redactor.redact("plain text") == "plain text"
