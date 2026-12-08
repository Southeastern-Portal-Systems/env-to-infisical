"""Unit tests for safe .env parsing."""

from __future__ import annotations

import hashlib

import pytest

from env_to_infisical.dotenv_parser import (
    parse_dotenv_file,
    parse_dotenv_text,
)
from env_to_infisical.errors import DotenvError


def test_parses_basic_assignments_comments_and_export() -> None:
    document = parse_dotenv_text(
        "# leading comment\n"
        "\n"
        "export ALPHA=one\n"
        "BETA = two\n"
        "EMPTY=\n"
        "GAMMA=three # trailing comment\n"
    )
    assert document.keys == ["ALPHA", "BETA", "EMPTY", "GAMMA"]
    assert document.values == {
        "ALPHA": "one",
        "BETA": "two",
        "EMPTY": "",
        "GAMMA": "three",
    }
    assert document.secret_values == ["one", "two", "three"]


def test_quotes_preserve_spaces_and_hashes() -> None:
    document = parse_dotenv_text(
        "SINGLE='hash # inside quotes'\n"
        'DOUBLE="  padded  "\n'
        "UNQUOTED=  trimmed  \n"
        "HASH=value#notacomment\n"
        "SPACED_HASH=value # comment\n"
    )
    assert document.values["SINGLE"] == "hash # inside quotes"
    assert document.values["DOUBLE"] == "  padded  "
    assert document.values["UNQUOTED"] == "trimmed"
    assert document.values["HASH"] == "value#notacomment"
    assert document.values["SPACED_HASH"] == "value"


def test_double_quote_escapes() -> None:
    document = parse_dotenv_text(
        'ESCAPED="line1\\nline2\\tindented\\\\slash\\"quote"\n'
    )
    assert document.values["ESCAPED"] == 'line1\nline2\tindented\\slash"quote'


def test_multiline_double_quoted_value() -> None:
    document = parse_dotenv_text(
        'MULTI="first line\nsecond line\nthird line"\nNEXT=value\n'
    )
    assert document.values["MULTI"] == "first line\nsecond line\nthird line"
    assert document.values["NEXT"] == "value"


def test_multiline_single_quoted_value_is_literal() -> None:
    document = parse_dotenv_text("MULTI='first\\nsecond'\n")
    assert document.values["MULTI"] == "first\\nsecond"


def test_duplicate_keys_fail_closed_without_value_in_message() -> None:
    with pytest.raises(DotenvError) as excinfo:
        parse_dotenv_text("ALPHA=first-secret\nALPHA=second-secret\n")
    message = str(excinfo.value)
    assert "ALPHA" in message
    assert "first-secret" not in message
    assert "second-secret" not in message


def test_duplicate_keys_allowed_explicitly_last_wins() -> None:
    document = parse_dotenv_text(
        "ALPHA=first\nALPHA=second\n", allow_duplicates=True
    )
    assert document.values == {"ALPHA": "second"}
    assert any("duplicate key" in warning for warning in document.warnings)


@pytest.mark.parametrize(
    "text",
    [
        "1INVALID=value",
        "BAD-NAME=value",
        "BAD NAME=value",
        "=value",
        "NO_EQUALS",
    ],
)
def test_invalid_syntax_fails_without_echoing_content(text: str) -> None:
    with pytest.raises(DotenvError) as excinfo:
        parse_dotenv_text(text)
    assert "value" not in str(excinfo.value).replace("KEY=VALUE", "")


def test_nul_byte_values_are_rejected() -> None:
    with pytest.raises(DotenvError, match="NUL"):
        parse_dotenv_text('ALPHA="before\\0after"\n')


def test_unterminated_quote_fails() -> None:
    with pytest.raises(DotenvError) as excinfo:
        parse_dotenv_text('BROKEN="unterminated\n')
    assert "BROKEN" not in str(excinfo.value)
    assert "unterminated" in str(excinfo.value)


def test_quoted_value_with_trailing_garbage_fails() -> None:
    with pytest.raises(DotenvError):
        parse_dotenv_text('ALPHA="value" trailing\n')


def test_bom_and_crlf_are_tolerated(tmp_path) -> None:
    path = tmp_path / ".env"
    raw = "\ufeffALPHA=one\r\nBETA=two\r\n".encode("utf-8")
    path.write_bytes(raw)
    document = parse_dotenv_file(path)
    assert document.values == {"ALPHA": "one", "BETA": "two"}
    assert document.content_sha256 == hashlib.sha256(raw).hexdigest()
    assert document.byte_size == len(raw)


def test_missing_file_raises(tmp_path) -> None:
    with pytest.raises(DotenvError, match="not found"):
        parse_dotenv_file(tmp_path / "absent.env")


def test_directory_is_not_a_file(tmp_path) -> None:
    with pytest.raises(DotenvError, match="not a regular file"):
        parse_dotenv_file(tmp_path)


def test_empty_value_keys_and_non_empty_values_are_reported() -> None:
    document = parse_dotenv_text(
        "ALPHA=one\n"
        "EMPTY=\n"
        'QUOTED=""\n'
        "BETA=two # comment\n"
        "COMMENTED= # only a comment\n"
    )
    assert document.empty_value_keys == ["EMPTY", "QUOTED", "COMMENTED"]
    assert document.non_empty_values == {"ALPHA": "one", "BETA": "two"}
    summary = document.public_summary()
    assert summary["empty_value_keys"] == ["EMPTY", "QUOTED", "COMMENTED"]
    assert "one" not in repr(summary)
    assert "two" not in repr(summary)


def test_public_summary_never_contains_values() -> None:
    document = parse_dotenv_text("ALPHA=synthetic-alpha\nBETA=synthetic-beta\n")
    summary = document.public_summary()
    rendered = repr(summary)
    assert "synthetic-alpha" not in rendered
    assert "synthetic-beta" not in rendered
    assert summary["keys"] == ["ALPHA", "BETA"]
    assert summary["key_count"] == 2


def test_entry_repr_hides_value() -> None:
    document = parse_dotenv_text("ALPHA=synthetic-alpha\n")
    assert "synthetic-alpha" not in repr(document.entries[0])
