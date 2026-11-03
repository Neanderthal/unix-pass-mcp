from pathlib import Path
from unittest.mock import Mock

import pytest

from unix_pass_mcp import agent, pass_cli, security, server, store
from unix_pass_mcp.errors import PathNotAllowed


@pytest.mark.parametrize("directory", [False, True])
def test_symlinks_cannot_escape_allowlist(
    initialized_store: Path, monkeypatch: pytest.MonkeyPatch, directory: bool
) -> None:
    web = initialized_store / "web"
    web.mkdir()
    personal = initialized_store / "personal"
    personal.mkdir()
    (personal / "bank.gpg").write_bytes(b"synthetic")
    if directory:
        (web / "alias").symlink_to(personal, target_is_directory=True)
        name = "web/alias/bank"
    else:
        (web / "alias.gpg").symlink_to(personal / "bank.gpg")
        name = "web/alias"
    monkeypatch.setenv("PASS_MCP_ALLOWED_PATHS", "web/*")
    monkeypatch.setenv("PASS_MCP_ALLOW_WRITES", "1")
    run = Mock()
    monkeypatch.setattr(pass_cli, "run_or_raise", run)
    for operation in (
        lambda: server.show(name),
        lambda: server.insert(name, "synthetic", force=True),
        lambda: server.unlock_agent(target=name),
    ):
        with pytest.raises(PathNotAllowed):
            operation()
    run.assert_not_called()


def test_dangling_symlink_cannot_be_write_destination(
    initialized_store: Path, tmp_path: Path
) -> None:
    (initialized_store / "entry.gpg").symlink_to(tmp_path / "outside.gpg")
    with pytest.raises(PathNotAllowed):
        security.assert_path_allowed("entry")


def test_discovery_and_warmup_skip_symlink_entries(initialized_store: Path) -> None:
    (initialized_store / "entry.gpg").symlink_to(initialized_store / "absent.gpg")
    assert store.list_names() == []
    assert agent.find_warmup_target() is None


def test_listing_explicit_symlink_directory_is_rejected(
    initialized_store: Path, tmp_path: Path
) -> None:
    (initialized_store / "alias").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(PathNotAllowed):
        store.list_names("alias")
