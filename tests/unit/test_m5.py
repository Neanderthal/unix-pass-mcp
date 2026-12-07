"""M5 hardening + ergonomics: grep, simulate, strict startup."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from unix_pass_mcp import pass_cli, server
from unix_pass_mcp.errors import PassError, WritesDisabled


@pytest.fixture(autouse=True)
def _common_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PASS_MCP_REQUIRE_AGENT", "0")
    monkeypatch.setenv("PASS_MCP_AUDIT_LOG", "")
    monkeypatch.delenv("PASS_MCP_ALLOWED_PATHS", raising=False)


@pytest.fixture
def writes_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PASS_MCP_ALLOW_WRITES", "1")


@pytest.fixture
def stub_pass(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    state: dict[str, Any] = {"calls": [], "responses": {}, "errors": {}}

    def fake(args: list[str], *, stdin: str | None = None, timeout: float = 15.0):
        state["calls"].append({"args": list(args), "stdin": stdin, "timeout": timeout})
        key = tuple(args)
        if key in state["errors"]:
            raise state["errors"][key]
        return pass_cli.CommandResult(
            args=("/bin/pass", *args),
            returncode=0,
            stdout=state["responses"].get(key, ""),
            stderr="",
        )

    monkeypatch.setattr(pass_cli, "run_or_raise", fake)
    return state


# ── grep ─────────────────────────────────────────────────────────────────────


def test_grep_refuses_without_confirmation(stub_pass: dict[str, Any]) -> None:
    with pytest.raises(PassError) as exc:
        server.grep("alice")
    assert exc.value.code == "confirmation_required"
    assert stub_pass["calls"] == []


def test_grep_searches_entries_without_parsing_content_headers(
    initialized_store: Path, stub_pass: dict[str, Any]
) -> None:
    (initialized_store / "site.gpg").write_bytes(b"x")
    stub_pass["responses"][("show", "site")] = "other/name:\nsecret\n"
    result = server.grep("^", confirm_decrypt_all=True)
    assert result["matches"] == [
        {"name": "site", "line": "other/name:"},
        {"name": "site", "line": "secret"},
    ]


def test_grep_never_decrypts_excluded_entries(
    initialized_store: Path, stub_pass: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("web/site", "personal/bank"):
        path = initialized_store / f"{name}.gpg"
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(b"x")
    monkeypatch.setenv("PASS_MCP_ALLOWED_PATHS", "web/*")
    stub_pass["responses"][("show", "web/site")] = "allowed\n"
    stub_pass["responses"][("show", "personal/bank")] = "web/site:\nexcluded_secret\n"
    result = server.grep("^", confirm_decrypt_all=True)
    assert result["matches"] == [{"name": "web/site", "line": "allowed"}]
    assert [c["args"] for c in stub_pass["calls"]] == [["show", "web/site"]]


def test_grep_case_insensitive(initialized_store: Path, stub_pass: dict[str, Any]) -> None:
    (initialized_store / "site.gpg").write_bytes(b"x")
    stub_pass["responses"][("show", "site")] = "ALICE\nbob\n"
    assert server.grep("alice", True, True)["matches"] == [{"name": "site", "line": "ALICE"}]


@pytest.mark.parametrize("pattern", ["", "x" * 300, "["])
def test_grep_validates_pattern_before_decryption(stub_pass: dict[str, Any], pattern: str) -> None:
    with pytest.raises(PassError):
        server.grep(pattern, confirm_decrypt_all=True)
    assert stub_pass["calls"] == []


def test_grep_pattern_is_never_an_option(
    initialized_store: Path, stub_pass: dict[str, Any]
) -> None:
    (initialized_store / "site.gpg").write_bytes(b"x")
    stub_pass["responses"][("show", "site")] = "--help\nsecret\n"
    assert server.grep("--help", True)["matches"] == [{"name": "site", "line": "--help"}]


def test_grep_empty_result(initialized_store: Path, stub_pass: dict[str, Any]) -> None:
    assert server.grep("missing", True)["matches"] == []
    assert stub_pass["calls"] == []


@pytest.mark.parametrize("timeout", ["0", "-1", "nan", "inf", "bad"])
def test_grep_rejects_invalid_timeout(monkeypatch: pytest.MonkeyPatch, timeout: str) -> None:
    monkeypatch.setenv("PASS_MCP_GREP_TIMEOUT_SECONDS", timeout)
    with pytest.raises(PassError):
        server.grep("x", True)


def _make_entries(store_dir: Path, names: list[str], stub: dict[str, Any]) -> None:
    for name in names:
        path = store_dir / f"{name}.gpg"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x")
        stub["responses"][("show", name)] = f"pw-{name}\n"


def test_grep_refuses_over_entry_cap(
    initialized_store: Path, stub_pass: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    _make_entries(initialized_store, ["a", "b", "c"], stub_pass)
    monkeypatch.setenv("PASS_MCP_GREP_MAX_ENTRIES", "2")
    with pytest.raises(PassError) as exc:
        server.grep("^", confirm_decrypt_all=True)
    assert exc.value.code == "too_many_entries"
    assert stub_pass["calls"] == []  # refused before any decryption


def test_grep_cap_disabled_with_zero(
    initialized_store: Path, stub_pass: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    _make_entries(initialized_store, ["a", "b", "c"], stub_pass)
    monkeypatch.setenv("PASS_MCP_GREP_MAX_ENTRIES", "0")
    result = server.grep("^", confirm_decrypt_all=True)
    assert result["count"] == 3


def test_grep_cap_counts_only_in_scope_entries(
    initialized_store: Path, stub_pass: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    _make_entries(initialized_store, ["web/a", "web/b", "personal/c"], stub_pass)
    monkeypatch.setenv("PASS_MCP_ALLOWED_PATHS", "web/*")
    monkeypatch.setenv("PASS_MCP_GREP_MAX_ENTRIES", "2")
    # Only the two web/* entries count; personal/c is out of scope.
    result = server.grep("^", confirm_decrypt_all=True)
    assert result["count"] == 2


@pytest.mark.parametrize("value", ["bad", "1.5", "abc"])
def test_grep_rejects_invalid_cap(
    initialized_store: Path, stub_pass: dict[str, Any], monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    _make_entries(initialized_store, ["a"], stub_pass)
    monkeypatch.setenv("PASS_MCP_GREP_MAX_ENTRIES", value)
    with pytest.raises(PassError):
        server.grep("^", confirm_decrypt_all=True)
    assert stub_pass["calls"] == []


# ── simulate on set_field ────────────────────────────────────────────────────


def test_set_field_simulate_does_not_call_pass_to_write(
    writes_on: None, stub_pass: dict[str, Any], initialized_store: Path
) -> None:
    (initialized_store / "site.gpg").write_bytes(b"x")
    stub_pass["responses"][("show", "site")] = "pw\nURL: old\n"
    result = server.set_field("site", field="URL", value="new", simulate=True)
    assert result["simulated"] is True
    assert result["changed"] is True
    assert "URL: new" in result["after"]
    assert "URL: old" in result["before"]
    # Only one call: the show. No insert.
    assert [c["args"][0] for c in stub_pass["calls"]] == ["show"]


def test_set_field_simulate_idempotent_change_marked_unchanged(
    writes_on: None, stub_pass: dict[str, Any], initialized_store: Path
) -> None:
    (initialized_store / "site.gpg").write_bytes(b"x")
    stub_pass["responses"][("show", "site")] = "pw\nURL: keep\n"
    result = server.set_field("site", field="URL", value="keep", simulate=True)
    assert result["changed"] is False
    assert result["before"] == result["after"]


def test_set_field_simulate_still_requires_writes_gate(
    stub_pass: dict[str, Any], initialized_store: Path
) -> None:
    (initialized_store / "site.gpg").write_bytes(b"x")
    with pytest.raises(WritesDisabled):
        server.set_field("site", field="URL", value="x", simulate=True)


# ── simulate on unset_field ──────────────────────────────────────────────────


def test_unset_field_simulate_shows_diff(
    writes_on: None, stub_pass: dict[str, Any], initialized_store: Path
) -> None:
    (initialized_store / "site.gpg").write_bytes(b"x")
    stub_pass["responses"][("show", "site")] = "pw\nURL: x\nUsername: alice\n"
    result = server.unset_field("site", field="URL", simulate=True)
    assert result["simulated"] is True
    assert result["removed"] is True
    assert result["changed"] is True
    assert "URL" not in result["after"]
    assert "Username: alice" in result["after"]
    assert [c["args"][0] for c in stub_pass["calls"]] == ["show"]


def test_unset_field_simulate_noop_when_absent(
    writes_on: None, stub_pass: dict[str, Any], initialized_store: Path
) -> None:
    (initialized_store / "site.gpg").write_bytes(b"x")
    stub_pass["responses"][("show", "site")] = "pw\nURL: x\n"
    result = server.unset_field("site", field="Email", simulate=True)
    assert result["removed"] is False
    assert result["changed"] is False
    assert result["before"] == result["after"]


# ── tool registration ───────────────────────────────────────────────────────


def test_grep_registered() -> None:
    names = {t.name for t in server.mcp._tool_manager.list_tools()}
    assert "grep" in names


# ── strict startup ──────────────────────────────────────────────────────────


def test_strict_startup_passes_under_safe_conditions(
    initialized_store: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    os.chmod(initialized_store, 0o700)
    monkeypatch.delenv("PASS_MCP_ALLOW_UNSAFE", raising=False)
    monkeypatch.setenv("PASSWORD_STORE_UMASK", "077")
    server._strict_startup_checks()  # must not raise / exit


def test_strict_startup_refuses_world_readable_store(
    initialized_store: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    os.chmod(initialized_store, 0o755)  # noqa: S103 — intentional: testing the world-readable detection
    monkeypatch.delenv("PASS_MCP_ALLOW_UNSAFE", raising=False)
    with pytest.raises(SystemExit) as exc:
        server._strict_startup_checks()
    assert exc.value.code == 2


def test_strict_startup_refuses_weak_umask(
    initialized_store: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    os.chmod(initialized_store, 0o700)
    monkeypatch.delenv("PASS_MCP_ALLOW_UNSAFE", raising=False)
    monkeypatch.setenv("PASSWORD_STORE_UMASK", "022")
    with pytest.raises(SystemExit) as exc:
        server._strict_startup_checks()
    assert exc.value.code == 2


def test_strict_startup_bypassable(
    initialized_store: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    os.chmod(initialized_store, 0o755)  # noqa: S103 — intentional: testing the world-readable detection
    monkeypatch.setenv("PASS_MCP_ALLOW_UNSAFE", "1")
    server._strict_startup_checks()  # bypass active → no exit
