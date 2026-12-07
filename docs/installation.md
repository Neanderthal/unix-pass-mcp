# Installation

Requires Python 3.11+, `uv`, `pass`, GnuPG, and an initialized password store.
Linux is the tested platform. Store files remain local, but secrets returned by
MCP tools become available to your AI host and model. Start with a throwaway store.

## Install the PyPI release

The versioned PyPI package is the recommended install:

```bash
uvx --from unix-pass-mcp==0.3.0 unix-pass-mcp
```

The process speaks MCP over stdio; running it directly waits for an MCP client.

## Install from GitHub source

Use the tagged source when testing the repository release directly:

```bash
uvx --from git+https://github.com/Neanderthal/unix-pass-mcp@v0.3.0 unix-pass-mcp
```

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

## Secret delivery to applications

This server currently returns secret values through MCP tools such as `show`;
the host and model can therefore receive them. It has no server-side application
handoff tool yet. Do not work around this by asking an agent to run `pass show`
in a shell: that bypasses this server's path scope and audit policy. A universal
handoff needs a local client/broker channel that keeps the secret out of the
assistant transcript, or an explicit user-mediated transfer. Tool instructions
and sensitive-result metadata do not create such a channel.

## Develop from a checkout

```bash
git clone https://github.com/Neanderthal/unix-pass-mcp
cd unix-pass-mcp
uv sync --locked --extra dev
uv run unix-pass-mcp
```
