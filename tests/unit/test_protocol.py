from unittest.mock import Mock

import pytest
from mcp.shared.memory import create_connected_server_and_client_session

from unix_pass_mcp import git_cmd, server


async def test_write_gate_error_preserves_code_on_wire() -> None:
    async with create_connected_server_and_client_session(server.mcp) as client:
        result = await client.call_tool("insert", {"name": "web/site", "password": "synthetic"})
        assert result.isError is True
        assert result.structuredContent["error"]["code"] == "writes_disabled"


async def test_failed_git_operation_is_a_tool_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PASS_MCP_ALLOW_NETWORK", "1")
    monkeypatch.setattr(
        git_cmd, "pull", Mock(return_value=git_cmd.NetworkResult(False, "", "failed"))
    )
    async with create_connected_server_and_client_session(server.mcp) as client:
        result = await client.call_tool("git_pull", {})
        assert result.isError is True
        assert result.structuredContent["error"]["code"] == "operation_failed"


async def test_schema_errors_do_not_echo_credentials() -> None:
    result = await server.mcp.call_tool("insert", {"name": [], "password": "synthetic-secret"})
    assert result.isError is True
    assert result.structuredContent["error"]["code"] == "invalid_argument"
    assert "synthetic-secret" not in str(result)
