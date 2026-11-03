from unittest.mock import Mock

import pytest
from mcp import Client

from unix_pass_mcp import git_cmd, server


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
async def test_write_gate_error_preserves_code_on_wire(mode: str) -> None:
    async with Client(server.mcp, mode=mode) as client:
        result = await client.call_tool("insert", {"name": "web/site", "password": "synthetic"})
        assert result.is_error is True
        assert result.structured_content["error"]["code"] == "writes_disabled"


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
async def test_failed_git_operation_is_a_tool_error(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    monkeypatch.setenv("PASS_MCP_ALLOW_NETWORK", "1")
    monkeypatch.setattr(
        git_cmd, "pull", Mock(return_value=git_cmd.NetworkResult(False, "", "failed"))
    )
    async with Client(server.mcp, mode=mode) as client:
        result = await client.call_tool("git_pull", {})
        assert result.is_error is True
        assert result.structured_content["error"]["code"] == "operation_failed"


async def test_schema_errors_do_not_echo_credentials() -> None:
    result = await server.mcp.call_tool("insert", {"name": [], "password": "synthetic-secret"})
    assert result.is_error is True
    assert result.structured_content["error"]["code"] == "invalid_argument"
    assert "synthetic-secret" not in str(result)


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
async def test_stdio_server_supports_both_protocol_eras(
    initialized_store,
    tmp_path,
    mode: str,
) -> None:
    import sys
    from pathlib import Path

    from mcp import StdioServerParameters

    for folder in ("web", "personal"):
        target = initialized_store / folder
        target.mkdir()
        (target / "site.gpg").write_bytes(b"synthetic")
    parameters = StdioServerParameters(
        command=sys.executable,
        args=["-m", "unix_pass_mcp.server"],
        env={
            "PASSWORD_STORE_DIR": str(initialized_store),
            "GNUPGHOME": str(tmp_path / "isolated-gnupg"),
            "PASS_MCP_AUDIT_LOG": "",
            "PASS_MCP_ALLOWED_PATHS": "web/*",
            "PYTHONPATH": str(Path(__file__).resolve().parents[2] / "src"),
        },
    )
    async with Client(parameters, mode=mode, read_timeout_seconds=10) as client:
        tools = await client.list_tools()
        assert len(tools.tools) == 24
        result = await client.call_tool("list", {})
        assert not result.is_error
        assert result.structured_content["names"] == ["web/site"]


async def test_all_tools_publish_explicit_output_schemas_and_safety_hints() -> None:
    tools = {tool.name: tool for tool in await server.mcp.list_tools()}
    assert len(tools) == 24
    assert all(tool.output_schema.get("properties") for tool in tools.values())
    assert tools["show"].output_schema["properties"]["value"]["type"] == "string"
    assert tools["insert"].annotations.destructive_hint is True
    assert tools["show"].annotations.open_world_hint is False
    assert tools["git_push"].annotations.open_world_hint is True
    assert tools["set_field"].meta["sensitive"] is True
    assert tools["unset_field"].meta["sensitive"] is True


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
async def test_metadata_wire_contract_never_contains_values(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    from unix_pass_mcp import fields

    monkeypatch.setattr(
        server, "_decrypt", Mock(return_value=fields.parse("password\nToken: synthetic-secret\n"))
    )
    async with Client(server.mcp, mode=mode) as client:
        result = await client.call_tool("show_metadata", {"name": "site"})
        assert not result.is_error
        assert result.structured_content["field_names"] == ["Token"]
        assert "synthetic-secret" not in str(result)
