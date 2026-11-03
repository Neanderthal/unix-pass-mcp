"""Record real MCP calls against a disposable synthetic store as asciicast v2."""

import argparse
import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from mcp import Client, StdioServerParameters


async def record(output: Path) -> None:
    events: list[list] = []
    elapsed = 0.0

    def scene(text: str, seconds: float = 6.0) -> None:
        nonlocal elapsed
        header = "unix-pass-mcp 0.2.0 | synthetic credentials | local stdio\r\n\r\n"
        events.append([elapsed, "o", "\x1b[2J\x1b[H" + header + text.replace("\n", "\r\n")])
        elapsed += seconds

    with tempfile.TemporaryDirectory(prefix="unix-pass-mcp-demo-") as temporary:
        root = Path(temporary)
        keyring = root / "gnupg"
        keyring.mkdir(mode=0o700)
        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(root),
            "GNUPGHOME": str(keyring),
            "PASSWORD_STORE_DIR": str(root / "store"),
            "PASSWORD_STORE_UMASK": "077",
            "PASS_MCP_AUDIT_LOG": "",
            "PASS_MCP_ALLOWED_PATHS": "web/*",
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
        }

        def run(binary: str, *arguments: str, body: str | None = None) -> str:
            executable = shutil.which(binary)
            if executable is None:
                raise RuntimeError(f"{binary} is required")
            return subprocess.run(
                [executable, *arguments],
                input=body,
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
                check=True,
            ).stdout

        try:
            run(
                "gpg",
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--quick-generate-key",
                "MCP Demo <demo@example.invalid>",
                "rsa2048",
                "encr",
                "1d",
            )
            listing = run("gpg", "--list-secret-keys", "--with-colons")
            fingerprint = next(
                line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:")
            )
            run("pass", "init", fingerprint)
            run(
                "pass",
                "insert",
                "--multiline",
                "--force",
                "web/demo.example/alice",
                body=(
                    "DEMO-password-not-a-real-account\nUsername: alice\n"
                    "URL: https://demo.example\n"
                    "otpauth://totp/Demo:alice?secret=JBSWY3DPEHPK3PXP&issuer=Demo\n"
                ),
            )
            scene(
                "A real MCP session using a temporary GPG key and store.\n"
                "Every account, password, and TOTP secret shown is synthetic.\n"
                "Your real password store and keyring are untouched.",
                7,
            )
            scene(
                "Install from the release source (run once):\n\n"
                "uvx --from git+https://github.com/Neanderthal/\n"
                "unix-pass-mcp@v0.2.0 unix-pass-mcp\n\n"
                "Prerequisites: Python 3.11+, uv, pass, GnuPG.",
                7,
            )
            parameters = StdioServerParameters(
                command=sys.executable,
                args=["-m", "unix_pass_mcp.server"],
                env=env,
            )
            async with Client(parameters, mode="2026-07-28", read_timeout_seconds=20) as client:
                tools = await client.list_tools()
                if len(tools.tools) != 24:
                    raise RuntimeError("unexpected tool count")
                scene(
                    "Connected over stdio using the July 2026 MCP protocol.\n"
                    "24 tools discovered. Writes and network operations are disabled.\n"
                    'Entry scope: PASS_MCP_ALLOWED_PATHS="web/*"',
                    6,
                )

                async def call(
                    name: str, arguments: dict, *, expected_error: str | None = None
                ) -> None:
                    result = await client.call_tool(name, arguments)
                    data = result.structured_content
                    if expected_error:
                        if not result.is_error or data["error"]["code"] != expected_error:
                            raise RuntimeError(f"{name}: expected {expected_error}")
                    elif result.is_error:
                        raise RuntimeError(f"{name} unexpectedly failed")
                    if name == "store_info":
                        data = {
                            key: data[key]
                            for key in ("exists", "gpg_agent_available", "is_git_repo")
                        }
                    scene(f"> {name} {json.dumps(arguments)}\n\n{json.dumps(data, indent=2)}")

                await call("store_info", {})
                await call("find", {"query": "alice", "subfolder": "web"})
                await call("show_metadata", {"name": "web/demo.example/alice"})
                await call("show", {"name": "web/demo.example/alice"})
                await call("otp", {"name": "web/demo.example/alice"})
                await call("show", {"name": "personal/bank"}, expected_error="path_not_allowed")
                await call(
                    "insert",
                    {"name": "web/new", "password": "demo"},
                    expected_error="writes_disabled",
                )
            scene(
                "GPG unlock in your real setup:\n\n"
                "Use your configured pinentry, or unlock_agent with zenity/kdialog.\n"
                "Enter the passphrase in the local dialog, never in chat.\n\n"
                "This demo used a disposable, unprotected GPG key.",
                7,
            )
            scene(
                "Try it with a throwaway store first.\n\n"
                "github.com/Neanderthal/unix-pass-mcp\n\n"
                "Returned secrets become available to your AI host/model.\n"
                "Local storage does not prevent disclosure by the host.",
                7,
            )
        finally:
            run("gpgconf", "--kill", "gpg-agent")
    output.parent.mkdir(parents=True, exist_ok=True)
    header = {
        "version": 2,
        "width": 100,
        "height": 27,
        "title": "unix-pass-mcp: synthetic store demo",
    }
    events.append([elapsed, "o", "\r\n"])
    output.write_text("\n".join(json.dumps(item) for item in [header, *events]) + "\n")
    print(f"Recorded real MCP calls to {output}; playback duration {elapsed:.0f}s")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("docs/assets/demo.cast"))
    asyncio.run(record(parser.parse_args().output))
