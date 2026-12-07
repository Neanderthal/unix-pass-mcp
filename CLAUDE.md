# unix-pass-mcp

MCP server wrapping the Unix `pass` password manager. Python 3.11+, MCP SDK v2. Single chokepoint over `subprocess`; nothing else may shell out.

## Commands

```bash
uv sync --locked --extra dev                                         # install
uv run unix-pass-mcp                                        # run (stdio)
uv run passref run --env T=passref:ci/token -- cmd …        # secret → child, not model
uv run ruff check && uv run ruff format --check             # lint
uv run pytest -q tests/unit                                 # fast
PASS_MCP_INTEGRATION=1 uv run pytest -q tests/integration   # real gpg
```

## Rules

- [Architecture & security](./.claude/rules/architecture.md) — components, tool surface, error model, security model. Update when adding/changing tools or env vars.
- [API reference](./.claude/rules/api.md) — every tool, every error code, every env var. Keep in sync when adding tools or codes.
- [Agent workflow](./.claude/rules/agent-workflow.md) — how to drive this MCP from an LLM agent (Claude Desktop / Code / Agent SDK / any MCP host) together with a browser MCP for autonomous account creation and profile filling. Load into the agent's system prompt.
- Global rules live in `~/.claude/rules/`: refactoring, debugging, git-workflow, code-style, testing.

## Status

See [`ROADMAP.md`](./ROADMAP.md). M0 + M1 + M2 + M3a + M3b(init/reencrypt) + M4 + M5 done. M6 (distribution) next.

## Conventions specific to this repo

- Every `pass` invocation goes through `pass_cli.run` / `run_or_raise`. Inside the MCP server, launch subprocesses only through `pass_cli.execute`. The one deliberate exception is `passref.py`, the standalone `passref run` launcher: it resolves references via `pass_cli` but then execs the *user's* command with a direct `subprocess.Popen` (that is its entire purpose, and it is not part of the server process).
- Every tool handler validates with `security.validate_pass_name` and `security.assert_path_allowed` *before* any subprocess call.
- Mutating tools call `security.require_writes()`; destructive ones call `security.require_destructive()`. Never bypass.
- Audit log records action + pass-name + outcome only — never values, never field contents.
- Integration tests must mint their own throwaway GPG key in an ephemeral `GNUPGHOME`. Never touch the user's real `~/.gnupg` or `~/.password-store`.

### MCP SDK compatibility

The server uses the official SDK v2 `MCPServer` API and requires `mcp>=2.3,<3`.
Its stdio transport supports both legacy initialization and July 2026 per-request
metadata/discovery. Tests launch real stdio clients in both modes. The lockfile
records the tested dependency set; use `uv sync --locked --extra dev` to reproduce it.
