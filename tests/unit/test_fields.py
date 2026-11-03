from __future__ import annotations

import pytest

from unix_pass_mcp import fields


def test_parse_password_only() -> None:
    entry = fields.parse("hunter2\n")
    assert entry.password == "hunter2"
    assert entry.lines == []
    assert entry.fields == {}


def test_parse_canonical_multiline() -> None:
    text = (
        "YwrZSNH35z164ym9pI\n"
        "URL: *.amazon.com/*\n"
        "Username: AmazonianChicken@example.com\n"
        "Phone Support PIN #: 84719\n"  # not a field — has space in key
    )
    entry = fields.parse(text)
    assert entry.password == "YwrZSNH35z164ym9pI"
    assert entry.fields == {
        "URL": "*.amazon.com/*",
        "Username": "AmazonianChicken@example.com",
    }
    # The non-field line is preserved as a raw line.
    assert "Phone Support PIN #: 84719" in entry.lines


def test_parse_empty_password_allowed() -> None:
    entry = fields.parse("\nURL: x\n")
    assert entry.password == ""
    assert entry.fields == {"URL": "x"}


def test_parse_empty_text() -> None:
    entry = fields.parse("")
    assert entry.password == ""
    assert entry.lines == []


def test_serialize_round_trip() -> None:
    text = "hunter2\nURL: x\nUsername: alice\nfree text\n\notpauth://totp/foo\n"
    entry = fields.parse(text)
    assert fields.serialize(entry) == text


def test_serialize_adds_trailing_newline() -> None:
    entry = fields.parse("just-a-pass")  # no trailing \n
    assert fields.serialize(entry) == "just-a-pass\n"


def test_set_field_updates_in_place_preserving_case() -> None:
    entry = fields.parse("pw\nURL: old\nUsername: alice\n")
    entry.set_field("url", "new")  # lowercase key
    assert entry.lines[0] == "URL: new"  # original case preserved
    assert entry.get_field("URL") == "new"


def test_set_field_appends_when_missing() -> None:
    entry = fields.parse("pw\nURL: x\n")
    entry.set_field("Username", "alice")
    assert entry.lines[-1] == "Username: alice"


def test_set_field_rejects_newline_in_value() -> None:
    entry = fields.parse("pw\n")
    with pytest.raises(ValueError):
        entry.set_field("URL", "line1\nline2")


def test_unset_field_removes_all_matches() -> None:
    entry = fields.parse("pw\nURL: a\nurl: b\nUsername: alice\n")
    assert entry.unset_field("URL") is True
    assert entry.fields == {"Username": "alice"}


def test_unset_field_returns_false_when_absent() -> None:
    entry = fields.parse("pw\nURL: x\n")
    assert entry.unset_field("Email") is False


def test_metadata_view_omits_password() -> None:
    entry = fields.parse("hunter2\nURL: x\n")
    view = fields.metadata_view(entry)
    assert view == {"password_present": True, "field_names": ["URL"], "raw_lines": 2}
    assert "hunter2" not in str(view)


def test_field_value_with_colon_in_value() -> None:
    entry = fields.parse("pw\nURL: https://example.com:8443/path\n")
    assert entry.fields["URL"] == "https://example.com:8443/path"


def test_field_with_no_space_after_colon() -> None:
    entry = fields.parse("pw\nURL:nospace\n")
    assert entry.fields["URL"] == "nospace"


@pytest.mark.parametrize(
    "text",
    [
        "p\n",
        "p\nURL: x\n",
        "p\nURL: x\nUsername: u\n",
        "p\n\nfree\nlines\nURL: x\n",
        "\n",
        "\nURL: x\n",
    ],
)
def test_round_trip_property(text: str) -> None:
    once = fields.parse(text)
    twice = fields.parse(fields.serialize(once))
    assert once.password == twice.password
    assert once.lines == twice.lines


def test_metadata_never_returns_arbitrary_field_secrets() -> None:
    entry = fields.parse("password\nPassword: recovery-secret\nToken: api-secret\n")
    assert fields.metadata_view(entry) == {
        "password_present": True,
        "field_names": ["Password", "Token"],
        "raw_lines": 3,
    }


def test_set_field_updates_all_case_insensitive_duplicates() -> None:
    entry = fields.parse("password\nUsername: first\nusername: last\nNote: keep\n")
    entry.set_field("USERNAME", "new")
    assert entry.get_field("Username") == "new"
    assert entry.lines == ["Username: new", "username: new", "Note: keep"]


@pytest.mark.parametrize("key", ["URL: injected\nToken", "URL: injected", "Token\r", "Bad Key", ""])
def test_set_field_rejects_injected_or_invalid_keys(key: str) -> None:
    entry = fields.parse("password\nNote: keep\n")
    with pytest.raises(ValueError, match="invalid field key"):
        entry.set_field(key, "synthetic")
    assert fields.serialize(entry) == "password\nNote: keep\n"


def test_otp_only_entry_rotates_effective_uri_and_removes_stale_duplicates() -> None:
    old = "otpauth://totp/demo?secret=JBSWY3DPEHPK3PXP"
    new = "otpauth://totp/demo?secret=GEZDGNBVGY3TQOJQ"
    entry = fields.parse(f"{old}\nNote: keep\n{old}\n")
    assert entry.set_otpauth_uri(new) is True
    assert entry.password == new
    assert entry.get_otpauth_uri() == new
    assert entry.lines == ["Note: keep"]
    assert entry.unset_otpauth_uri() is True
    assert entry.get_otpauth_uri() is None


def test_otp_metadata_update_removes_duplicate_uris() -> None:
    entry = fields.parse("password\notpauth://old\nNote: keep\notpauth://stale\n")
    assert entry.set_otpauth_uri("otpauth://new") is True
    assert entry.lines == ["otpauth://new", "Note: keep"]
    assert entry.password == "password"
