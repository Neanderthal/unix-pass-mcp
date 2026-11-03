import asyncio
import sys
import threading
from pathlib import Path

import pytest

from unix_pass_mcp import fields, pass_cli, server


async def test_slow_handler_does_not_block_mcp_processing(monkeypatch: pytest.MonkeyPatch) -> None:
    started = threading.Event()
    release = threading.Event()

    def slow_decrypt(name: str) -> fields.ParsedEntry:
        started.set()
        if not release.wait(timeout=2):
            raise AssertionError("event loop could not release the worker")
        return fields.parse("synthetic\n")

    monkeypatch.setattr(server, "_decrypt", slow_decrypt)
    task = asyncio.create_task(server.mcp.call_tool("show", {"name": "site"}))
    try:
        assert await asyncio.wait_for(asyncio.to_thread(started.wait, 1), timeout=1.5)
        assert not task.done()
        release.set()
        await task
    finally:
        release.set()
        await task


async def test_cancellation_terminates_subprocess_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started = tmp_path / "started"
    escaped = tmp_path / "escaped"
    executable = tmp_path / "fake-pass"
    child = (
        f"import time; from pathlib import Path; time.sleep(0.7); Path({str(escaped)!r}).touch()"
    )
    executable.write_text(
        f"#!{sys.executable}\n"
        "import subprocess, sys, time\n"
        "from pathlib import Path\n"
        f"subprocess.Popen([sys.executable, '-c', {child!r}])\n"
        f"Path({str(started)!r}).touch()\n"
        "time.sleep(10)\n"
    )
    executable.chmod(0o700)
    monkeypatch.setattr(pass_cli, "find_pass_binary", lambda: str(executable))
    monkeypatch.setenv("PASS_MCP_REQUIRE_AGENT", "0")
    task = asyncio.create_task(server.mcp.call_tool("show", {"name": "site"}))
    try:
        async with asyncio.timeout(2):
            while not started.exists():
                await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0.9)
        assert not escaped.exists()
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
