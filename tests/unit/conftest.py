"""Unit tests must never discover the operator's password store or keyring."""

import pytest


@pytest.fixture(autouse=True)
def isolated_environment(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    tmp_path = tmp_path_factory.mktemp("unit-environment")
    gnupg = tmp_path / "gnupg"
    gnupg.mkdir(mode=0o700)
    monkeypatch.setenv("GNUPGHOME", str(gnupg))
    monkeypatch.setenv("PASSWORD_STORE_DIR", str(tmp_path / "store"))
    monkeypatch.setenv("PASS_MCP_AUDIT_LOG", "")
    for variable in (
        "PASS_MCP_ALLOWED_PATHS",
        "PASS_MCP_ALLOW_WRITES",
        "PASS_MCP_ALLOW_DESTRUCTIVE",
        "PASS_MCP_ALLOW_NETWORK",
        "PASS_MCP_ALLOW_UNSAFE",
        "PASS_MCP_TIMEOUT_SECONDS",
        "PASS_MCP_GREP_TIMEOUT_SECONDS",
        "PASS_MCP_GREP_MAX_ENTRIES",
        "PASSWORD_STORE_KEY",
        "PASSWORD_STORE_SIGNING_KEY",
    ):
        monkeypatch.delenv(variable, raising=False)
