# Installation

Requires Python 3.11+, `uv`, `pass`, GnuPG, and an initialized password store.
Linux is the tested platform. Store files remain local, but secrets returned by
MCP tools become available to your AI host and model. Start with a throwaway store.

## Install the PyPI release

The versioned PyPI package is the recommended install:

```bash
uvx --from unix-pass-mcp==0.2.1 unix-pass-mcp
```

The process speaks MCP over stdio; running it directly waits for an MCP client.

## Install from GitHub source

Use the tagged source when testing the repository release directly:

```bash
uvx --from git+https://github.com/Neanderthal/unix-pass-mcp@v0.2.1 unix-pass-mcp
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

## Pass a secret directly to a local application

For a trusted local CLI that accepts a credential through an environment
variable, read it from `pass` and start the application in the same command:

```sh
bash +x -o pipefail -c 'API_TOKEN="$(pass show services/example | sed -n "1p")" || exit 1; test -n "$API_TOKEN" || exit 1; export API_TOKEN; exec my-app'
```

The shell filters the decrypted record to its first line, checks that `pass`
succeeded and the value is nonempty, then exports only that value to the app.
`+x` disables tracing in the helper shell, and `exec` replaces it with the app.
The command text, not the expanded value, is normally what shell history records.
The app and its child processes inherit the variable. Process inspection by the
same user, crash reports, or app logs may expose it. Prefer stdin, a file
descriptor, or native secret-store support when available. Do not call MCP
`show` and forward its result to another tool: the model has already received it.
Run this from a trusted terminal, or use a fixed, reviewed launcher. Do not let
a model choose the executable or arguments for a secret-bearing command.

## Develop from a checkout

```bash
git clone https://github.com/Neanderthal/unix-pass-mcp
cd unix-pass-mcp
uv sync --locked --extra dev
uv run unix-pass-mcp
```
