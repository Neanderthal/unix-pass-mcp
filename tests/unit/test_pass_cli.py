from __future__ import annotations

import pytest

from unix_pass_mcp import pass_cli


def test_build_env_filters_unrelated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PASSWORD_STORE_DIR", "/x")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "leak-me")
    env = pass_cli.build_env()
    assert env["PASSWORD_STORE_DIR"] == "/x"
    assert "AWS_SECRET_ACCESS_KEY" not in env


def test_build_env_pins_default_umask(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PASSWORD_STORE_UMASK", raising=False)
    env = pass_cli.build_env()
    assert env["PASSWORD_STORE_UMASK"] == "077"


def test_build_env_respects_caller_umask(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PASSWORD_STORE_UMASK", "027")
    env = pass_cli.build_env()
    assert env["PASSWORD_STORE_UMASK"] == "027"


def test_sanitize_stderr_strips_armored_blocks() -> None:
    raw = (
        "gpg: decryption ok\n"
        "-----BEGIN PGP MESSAGE-----\n"
        "hQEMAxxx...secret...\n"
        "-----END PGP MESSAGE-----\n"
        "gpg: WARNING: trailing\n"
    )
    cleaned = pass_cli._sanitize_stderr(raw)
    assert "secret" not in cleaned
    assert "BEGIN" not in cleaned
    assert "decryption ok" in cleaned
    assert "trailing" in cleaned


def test_sanitize_stderr_truncates() -> None:
    huge = "a" * 5000
    assert len(pass_cli._sanitize_stderr(huge)) <= 2000


def test_version_regex_matches_pass_banner() -> None:
    banner = "=" * 44 + "\n=" + " " * 18 + "v1.7.4" + " " * 18 + "=\n"
    match = pass_cli._VERSION_RE.search(banner)
    assert match is not None
    assert match.group(0) == "v1.7.4"


def test_default_subprocess_timeout_honors_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess
    from unittest.mock import Mock

    monkeypatch.setenv("PASS_MCP_TIMEOUT_SECONDS", "2.5")
    monkeypatch.setattr(pass_cli, "find_pass_binary", lambda: "/bin/pass")
    runner = Mock(return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""))
    monkeypatch.setattr(pass_cli.subprocess, "run", runner)
    pass_cli.run_or_raise(["show", "site"])
    assert runner.call_args.kwargs["timeout"] == 2.5
    pass_cli.run_or_raise(["show", "site"], timeout=7)
    assert runner.call_args.kwargs["timeout"] == 7


@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf", "bad"])
def test_invalid_default_timeout_fails_before_subprocess(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    from unix_pass_mcp.errors import StoreMisconfigured

    monkeypatch.setenv("PASS_MCP_TIMEOUT_SECONDS", value)
    with pytest.raises(StoreMisconfigured):
        pass_cli.run(["show", "site"])
