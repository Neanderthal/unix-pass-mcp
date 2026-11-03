# Installation

Requires Python 3.11+, `uv`, `pass`, GnuPG, and an initialized password store.
Linux is the tested platform. Store files remain local, but secrets returned by
MCP tools become available to your AI host and model. Start with a throwaway store.

## Install from GitHub

The client examples pin the GitHub release source so they work independently of
PyPI publication:

```bash
uvx --from git+https://github.com/Neanderthal/unix-pass-mcp@v0.2.0 unix-pass-mcp
```

The process speaks MCP over stdio; running it directly waits for an MCP client.

## Codex

Merge [codex.toml](../examples/clients/codex.toml) into `~/.codex/config.toml`.
The example forwards desktop environment variables so GPG dialogs can appear.
Refresh MCP connections after changing configuration. Confirm that `store_info`
has no pinentry warnings before attempting a sensitive read.

## Claude Code

Run [claude-code.sh](../examples/clients/claude-code.sh) from the project where you
want the connection configured. Inspect the resulting configuration with:

```bash
claude mcp get unix-pass
```

## Claude Desktop

Merge the `mcpServers` entry from
[claude-desktop.json](../examples/clients/claude-desktop.json) into your existing
Desktop configuration, then restart Desktop. If it cannot find `uvx`, replace
`command` with the absolute path printed by `command -v uvx`.

## PyPI package

PyPI publishing is configured through the release workflow. Confirm that
[version 0.2.0 exists on PyPI](https://pypi.org/project/unix-pass-mcp/0.2.0/)
before using the package command:

```bash
uvx --from unix-pass-mcp==0.2.0 unix-pass-mcp
```

Once published, replace the GitHub URL in each example's `--from` argument with
`unix-pass-mcp==0.2.0`. The executable argument stays `unix-pass-mcp`.

## Scope and GPG unlock

Examples grant only `web/*` and leave write, destructive, and network operations
disabled. Adjust that scope to the entries you intentionally want exposed.
`PASS_MCP_ALLOWED_PATHS` limits names; it does not prevent the host from forwarding
returned secrets elsewhere.

Call `store_info`, then `list` or `find`. GPG may open its configured pinentry
window during decryption. If the tool reports `agent_unavailable`, `unlock_agent`
can open a local desktop password dialog using `zenity` or `kdialog`. Enter the
passphrase in that window, never in chat. A cancelled prompt should not be retried
automatically. Keep `DISPLAY`/Wayland and desktop-session variables available to
the server; use their actual session values rather than copying somebody else's.

## Develop from a checkout

```bash
git clone https://github.com/Neanderthal/unix-pass-mcp
cd unix-pass-mcp
uv sync --locked --extra dev
uv run unix-pass-mcp
```
