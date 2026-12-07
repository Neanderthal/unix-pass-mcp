"""Unit tests for the `passref run` launcher.

These mock `pass_cli.run_or_raise` so no real `pass`/gpg is needed; they
exercise reference parsing, the path allowlist boundary, env/stdin injection,
and output redaction.
"""

from __future__ import annotations

import sys
from typing import Any

import pytest

from unix_pass_mcp import pass_cli, passref
from unix_pass_mcp.errors import NotFound, PathNotAllowed
from unix_pass_mcp.passref import UsageError


@pytest.fixture
def stub_pass(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Map pass-name → decrypted body. Unknown names raise NotFound."""
    bodies: dict[str, str] = {}

    def fake(args: list[str], *, stdin: str | None = None, timeout: float = 15.0):
        assert args[0] == "show"
        name = args[1]
        if name not in bodies:
            raise NotFound(f"{name} is not in the password store")
        return pass_cli.CommandResult(
            args=("/bin/pass", *args), returncode=0, stdout=bodies[name], stderr=""
        )

    monkeypatch.setattr(pass_cli, "run_or_raise", fake)
    return bodies


# ── reference parsing ─────────────────────────────────────────────────────────


def test_parse_ref_password_only() -> None:
    assert passref.parse_ref("passref:web/github.com/alice") == ("web/github.com/alice", None)


def test_parse_ref_with_field() -> None:
    assert passref.parse_ref("passref:web/foo#Username") == ("web/foo", "Username")


def test_parse_ref_rejects_missing_prefix() -> None:
    with pytest.raises(UsageError):
        passref.parse_ref("web/foo")


def test_parse_ref_rejects_empty_name() -> None:
    with pytest.raises(UsageError):
        passref.parse_ref("passref:#Username")


# ── resolution + allowlist boundary ───────────────────────────────────────────


def test_resolve_ref_returns_password(stub_pass: dict[str, str]) -> None:
    stub_pass["web/github.com/alice"] = "s3cr3t-pw\nURL: https://github.com\nUsername: alice\n"
    assert passref.resolve_ref("passref:web/github.com/alice") == "s3cr3t-pw"


def test_resolve_ref_returns_field(stub_pass: dict[str, str]) -> None:
    stub_pass["web/github.com/alice"] = "s3cr3t-pw\nUsername: alice\n"
    assert passref.resolve_ref("passref:web/github.com/alice#Username") == "alice"


def test_resolve_ref_missing_field_raises(stub_pass: dict[str, str]) -> None:
    stub_pass["web/foo"] = "pw\nURL: https://x\n"
    with pytest.raises(NotFound):
        passref.resolve_ref("passref:web/foo#Nope")


def test_resolve_ref_enforces_allowlist(
    stub_pass: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    stub_pass["personal/banking/chase"] = "pw\n"
    monkeypatch.setenv("PASS_MCP_ALLOWED_PATHS", "web/*")
    with pytest.raises(PathNotAllowed):
        passref.resolve_ref("passref:personal/banking/chase")


def test_resolve_ref_rejects_invalid_name(stub_pass: dict[str, str]) -> None:
    from unix_pass_mcp.errors import InvalidPassName

    with pytest.raises(InvalidPassName):
        passref.resolve_ref("passref:../../etc/passwd")


# ── argument parsing ──────────────────────────────────────────────────────────


def test_parse_args_requires_run_subcommand() -> None:
    with pytest.raises(UsageError):
        passref._parse_args(["--env", "X=passref:a", "--", "echo"])


def test_parse_args_requires_separator() -> None:
    with pytest.raises(UsageError):
        passref._parse_args(["run", "--env", "X=passref:a", "echo"])


def test_parse_args_requires_injection() -> None:
    with pytest.raises(UsageError):
        passref._parse_args(["run", "--", "echo", "hi"])


def test_parse_args_happy_path() -> None:
    parsed = passref._parse_args(
        ["run", "--env", "GH=passref:ci/token", "--stdin", "passref:ci/pw", "--", "sh", "-c", "x"]
    )
    assert parsed.env_refs[0].name == "GH"
    assert parsed.env_refs[0].ref == "passref:ci/token"
    assert parsed.stdin_ref == "passref:ci/pw"
    assert parsed.command == ("sh", "-c", "x")


def test_parse_args_rejects_bad_env_spec() -> None:
    with pytest.raises(UsageError):
        passref._parse_args(["run", "--env", "noequalssign", "--", "echo"])


# ── end-to-end via a real child process (no pass/gpg needed) ──────────────────


def test_run_injects_env_and_redacts_output(
    stub_pass: dict[str, str], capfd: pytest.CaptureFixture[str]
) -> None:
    stub_pass["ci/token"] = "TOP-SECRET-VALUE-1234\n"
    # The command deliberately echoes the secret; redaction must mask it.
    code = passref.main(
        [
            "run",
            "--env",
            "GH_TOKEN=passref:ci/token",
            "--",
            sys.executable,
            "-c",
            "import os; print('token is', os.environ['GH_TOKEN'])",
        ]
    )
    out, _ = capfd.readouterr()
    assert code == 0
    assert "TOP-SECRET-VALUE-1234" not in out
    assert "«GH_TOKEN»" in out


def test_run_without_redact_passes_value_through(
    stub_pass: dict[str, str], capfd: pytest.CaptureFixture[str]
) -> None:
    stub_pass["ci/token"] = "PLAINTEXT-VALUE-5678\n"
    code = passref.main(
        [
            "run",
            "--no-redact",
            "--env",
            "T=passref:ci/token",
            "--",
            sys.executable,
            "-c",
            "import os; print(os.environ['T'])",
        ]
    )
    out, _ = capfd.readouterr()
    assert code == 0
    assert "PLAINTEXT-VALUE-5678" in out


def test_run_feeds_stdin(stub_pass: dict[str, str], capfd: pytest.CaptureFixture[str]) -> None:
    stub_pass["ci/pw"] = "fed-via-stdin-secret\n"
    code = passref.main(
        [
            "run",
            "--no-redact",
            "--stdin",
            "passref:ci/pw",
            "--",
            sys.executable,
            "-c",
            "import sys; sys.stdout.write('got:' + sys.stdin.read())",
        ]
    )
    out, _ = capfd.readouterr()
    assert code == 0
    assert "got:fed-via-stdin-secret" in out


def test_run_propagates_exit_code(stub_pass: dict[str, str]) -> None:
    stub_pass["ci/token"] = "whatever-1234\n"
    code = passref.main(
        ["run", "--env", "T=passref:ci/token", "--", sys.executable, "-c", "raise SystemExit(3)"]
    )
    assert code == 3


def test_run_command_not_found(
    stub_pass: dict[str, str], capfd: pytest.CaptureFixture[str]
) -> None:
    stub_pass["ci/token"] = "whatever-1234\n"
    code = passref.main(
        ["run", "--env", "T=passref:ci/token", "--", "this-binary-does-not-exist-xyz"]
    )
    _, err = capfd.readouterr()
    assert code == 127
    assert "command not found" in err


def test_main_usage_error_exit_2(capfd: pytest.CaptureFixture[str]) -> None:
    code = passref.main(["run", "--", "echo"])  # nothing to inject
    _, err = capfd.readouterr()
    assert code == 2
    assert "passref:" in err


def test_main_resolution_error_exit_1(
    stub_pass: dict[str, str], capfd: pytest.CaptureFixture[str]
) -> None:
    code = passref.main(["run", "--env", "T=passref:does/not/exist", "--", "echo"])
    _, err = capfd.readouterr()
    assert code == 1
    assert "not_found" in err


def test_short_value_not_redacted_but_warns(
    stub_pass: dict[str, str], capfd: pytest.CaptureFixture[str]
) -> None:
    stub_pass["ci/pin"] = "42\n"  # shorter than _MIN_REDACT_LEN
    code = passref.main(
        [
            "run",
            "--env",
            "PIN=passref:ci/pin",
            "--",
            sys.executable,
            "-c",
            "import os; print(os.environ['PIN'])",
        ]
    )
    out, err = capfd.readouterr()
    assert code == 0
    assert "42" in out  # not redacted
    assert "not redacting" in err
