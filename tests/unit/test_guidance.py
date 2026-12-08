"""The usage prompt + resource and the playbook content they serve."""

from __future__ import annotations

import anyio

from unix_pass_mcp import guidance, server

# ── content ────────────────────────────────────────────────────────────────


def test_playbook_covers_the_hard_rules() -> None:
    text = guidance.AGENT_PLAYBOOK
    for needle in (
        "store_info",
        "path_not_allowed",
        "writes_disabled",
        "find before generate",
        "passref run",
        "passref:<name>",
        "confirm_decrypt_all",
        "PASS_MCP_GREP_MAX_ENTRIES",
        "web/<bare-domain>",
    ):
        assert needle in text, f"playbook is missing {needle!r}"


def test_playbook_steers_terminal_use_to_passref_not_show() -> None:
    text = guidance.AGENT_PLAYBOOK.lower()
    # It must tell the agent not to show+paste into a command.
    assert "do not" in text and "passref run" in text
    # The honest boundary must be stated (words may wrap across lines).
    assert "handoff" in text and "sandbox" in text


# ── registration on the server ───────────────────────────────────────────────


def test_prompt_is_registered_and_returns_the_playbook() -> None:
    async def go() -> None:
        names = [p.name for p in await server.mcp.list_prompts()]
        assert "pass_usage" in names
        result = await server.mcp.get_prompt("pass_usage")
        text = result.messages[0].content.text
        assert text == guidance.AGENT_PLAYBOOK

    anyio.run(go)


def test_resource_is_registered_and_readable() -> None:
    async def go() -> None:
        uris = [str(r.uri) for r in await server.mcp.list_resources()]
        assert "passmcp://agent-workflow" in uris
        contents = list(await server.mcp.read_resource("passmcp://agent-workflow"))
        blob = "".join(getattr(c, "content", "") for c in contents)
        assert "passref run" in blob

    anyio.run(go)
