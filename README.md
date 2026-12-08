<!-- mcp-name: io.github.Neanderthal/unix-pass-mcp -->

<div align="center">

```
██╗   ██╗███╗   ██╗██╗██╗  ██╗    ██████╗  █████╗ ███████╗███████╗    ███╗   ███╗ ██████╗██████╗
██║   ██║████╗  ██║██║╚██╗██╔╝    ██╔══██╗██╔══██╗██╔════╝██╔════╝    ████╗ ████║██╔════╝██╔══██╗
██║   ██║██╔██╗ ██║██║ ╚███╔╝     ██████╔╝███████║███████╗███████╗    ██╔████╔██║██║     ██████╔╝
██║   ██║██║╚██╗██║██║ ██╔██╗     ██╔═══╝ ██╔══██║╚════██║╚════██║    ██║╚██╔╝██║██║     ██╔═══╝
╚██████╔╝██║ ╚████║██║██╔╝ ██╗    ██║     ██║  ██║███████║███████║    ██║ ╚═╝ ██║╚██████╗██║
 ╚═════╝ ╚═╝  ╚═══╝╚═╝╚═╝  ╚═╝    ╚═╝     ╚═╝  ╚═╝╚══════╝╚══════╝    ╚═╝     ╚═╝ ╚═════╝╚═╝
```

**Connect your existing Unix [`pass`](https://www.passwordstore.org/)/GPG store to AI tools.**

Read-only by default. Writes, key administration, and network ops behind explicit env opt-ins.
Single-chokepoint subprocess. Strict input validation. No shell, no clipboard, no secrets in logs.

![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![MCP 2.3](https://img.shields.io/badge/MCP-2.3-purple)
![Tests](https://img.shields.io/badge/tests-unit%20%2B%20integration%20%2B%20protocol-brightgreen)

</div>

---

> **Status — M5 + exposure-hardening complete.** Read · safe-write · key administration · TOTP/OTP · git · hardening · `passref` terminal handoff all shipped.
> **24 tools with unit, real-GPG integration, and stdio protocol regression suites.**
> See [installation examples](docs/installation.md), the [demo](docs/demo.md), and
> [release/publishing instructions](docs/releasing.md).

## Demo

[![Real MCP calls using a synthetic store](https://raw.githubusercontent.com/Neanderthal/unix-pass-mcp/v0.2.0/docs/assets/demo.gif)](https://github.com/Neanderthal/unix-pass-mcp/blob/main/docs/demo.md)

[83-second MP4](https://github.com/Neanderthal/unix-pass-mcp/releases/download/v0.2.0/demo.mp4)
· [How it was recorded](docs/demo.md)

Trying the beta? [Report installation feedback](https://github.com/Neanderthal/unix-pass-mcp/issues/1).
[Launch status](docs/launch/status.md) tracks package and directory publication separately.

## Table of contents

- [Why this exists](#why-this-exists)
- [Quickstart](#quickstart)
- [Requirements](#requirements)
- [Install](#install)
- [Wire into an MCP host](#wire-into-an-mcp-host)
- [Tools](#tools)
- [Configuration](#configuration)
- [Security posture](#security-posture)
- [Development](#development)
- [Disclaimer](#disclaimer)
- [License](#license)

---

## Why this exists

`pass` is a thin wrapper around `gpg(1)` and the filesystem. Anything that can shell out can use it — but exposing it raw to an LLM is a recipe for `rm -rf` regret. This server provides:

- A typed **MCP surface** over the safe subset of `pass`.
- **Read-only by default**; writes and destructive ops behind explicit env opt-ins.
- **Strict input validation** — no shell, no path escapes, no stdin smuggling of secrets.
- **Sanitized error output**, append-only audit log, and gpg-agent preflight.

See [`.claude/rules/architecture.md`](./.claude/rules/architecture.md) for the full design and security model.

---

## Quickstart

Requires Python 3.11+, [`uv`](https://docs.astral.sh/uv/), `pass`, GnuPG, and an initialized store.
Install the published PyPI release:

```bash
claude mcp add unix-pass -e 'PASS_MCP_ALLOWED_PATHS=web/*' -- \
  uvx --from unix-pass-mcp==0.4.0 unix-pass-mcp
```

Copy-paste configurations: [Codex](examples/clients/codex.toml),
[Claude Code](examples/clients/claude-code.sh),
[Claude Desktop](examples/clients/claude-desktop.json).
For source-checkout development and other client setup details, see [installation](docs/installation.md).

That gets you the **read-only** surface. To enable mutations:

```bash
PASS_MCP_ALLOW_WRITES=1 \
PASS_MCP_ALLOWED_PATHS=web/* \
uv run unix-pass-mcp
```

---

## Requirements

### Required

| Component | Why | Notes |
|---|---|---|
| Python ≥ 3.11 | Runtime | 3.11 / 3.12 / 3.13 tested in CI |
| [`pass`](https://www.passwordstore.org/) on `PATH` | The wrapped binary | `pass --version` must work |
| `gpg` (GnuPG ≥ 2.2) on `PATH` | Decryption | Used directly only by `unlock_agent` |
| `gpg-agent` | Passphrase caching | The server probes `gpg-connect-agent /bye` at startup and refuses to decrypt if no agent is reachable. Started automatically by GnuPG on first use. |
| A configured GPG key | Required for decryption / `pass init` | Must have its trust level set to "ultimate" — see [Arch wiki](https://wiki.archlinux.org/title/Pass#Encryption_failed:_Unusable_public_key) |
| An initialized password store | The thing being managed | `pass init <gpg-id>` if you don't have one |

### Pinentry — pick one

The server can never serve an interactive passphrase prompt itself — `pass`/`gpg` will hang. You need **one** of:

1. A **GUI pinentry** configured in `~/.gnupg/gpg-agent.conf` — `pinentry-gnome3`, `pinentry-qt`, `pinentry-qt5`, or `pinentry-gtk-2`. The first decrypt of each cache window pops a desktop dialog. *Recommended.*
2. **`zenity` or `kdialog`** installed — call the `unlock_agent` MCP tool once per cache window to warm gpg-agent. Use this if you can't change `gpg-agent.conf`.
3. A **pre-warmed agent** — run `pass show <name>` in a real terminal before talking to the MCP. Cache expires per `default-cache-ttl` (default 600s).

### OS install hints

```bash
# Arch / Manjaro
sudo pacman -S pass gnupg pinentry zenity         # zenity optional, for unlock_agent

# Debian / Ubuntu
sudo apt install pass gnupg pinentry-gnome3 zenity

# Fedora
sudo dnf install pass gnupg2 pinentry-gnome3 zenity

# macOS (Homebrew)
brew install pass gnupg pinentry-mac
```

### Optional

| Component | Enables |
|---|---|
| [`pass-otp`](https://github.com/tadfisher/pass-otp) | Cross-tool compatibility for `otp` (the server has a native RFC 6238 implementation, no runtime dependency) |
| `git` | Auto-commit on writes if your store is a git repo, plus `git_status` / `git_log` / `git_pull` / `git_push` |

### Development

| Component | Why |
|---|---|
| [`uv`](https://docs.astral.sh/uv/) | Recommended installer / runner |
| `gpg` with key-generation support | Integration tests mint throwaway keys in an ephemeral `GNUPGHOME` |

---

## Install

```bash
uv sync --locked --extra dev # for development
uv pip install .             # for use
```

---

## Wire into an MCP host

### Claude Desktop

Add to `~/.config/Claude/claude_desktop_config.json` (or the platform equivalent):

```json
{
  "mcpServers": {
    "pass": {
      "command": "uv",
      "args": ["run", "--directory", "/absolute/path/to/unix-pass-mcp", "unix-pass-mcp"],
      "env": {
        "PASSWORD_STORE_DIR": "/home/you/.password-store"
      }
    }
  }
}
```

### Claude Code

```bash
# Read-only
claude mcp add pass -- uv run --directory /absolute/path/to/unix-pass-mcp unix-pass-mcp

# With writes enabled and path scope (recommended pairing)
claude mcp add pass -s user \
  -e PASS_MCP_ALLOW_WRITES=1 \
  -e PASS_MCP_ALLOWED_PATHS='web/*' \
  -- uv run --directory /absolute/path/to/unix-pass-mcp unix-pass-mcp
```

Each `-e KEY=VALUE` flag sets one env var on the spawned server. To change env on an existing server, `claude mcp remove pass -s user` then re-add — the CLI has no in-place edit. Verify with `claude mcp get pass`.

### Driving an autonomous agent

For account creation / profile filling workflows that combine `unix-pass-mcp` with a browser-controlling MCP, load [`.claude/rules/agent-workflow.md`](./.claude/rules/agent-workflow.md) into the agent's system prompt. It defines the canonical naming convention (`web/<domain>/<handle>`), body format, and signup/login/rotation loops.

The server also ships that guidance at runtime: the **`pass_usage`** MCP prompt and the **`passmcp://agent-workflow`** resource return a short safety-first playbook, so any host can fetch "how to use me" without manual setup. A distributable Claude Code skill mirroring it lives in [`skills/unix-pass/SKILL.md`](./skills/unix-pass/SKILL.md) — copy it into `~/.claude/skills/` to use it.

---

## Tools

24 tools, grouped by capability gate.

### Read-only — always available

| Tool | Description |
|---|---|
| `store_info` | Inspect the store: path, recipients per subdir, git/agent/pinentry/signing status, warnings. No decryption. |
| `list` | List pass-names (optionally scoped to a subfolder). No decryption. |
| `find` | Substring search over leaf names. No decryption. |
| `show` | Decrypt and return one line of an entry (default = line 1 = password). Marked sensitive. |
| `show_field` | Decrypt and return one named metadata field (`URL`, `Username`, `otpauth`, …). Case-insensitive. |
| `show_metadata` | Decrypt and return only the entry shape (field names, password presence, and line count). Password value is never returned. |
| `unlock_agent` | Pop a desktop password dialog (zenity/kdialog) and warm gpg-agent's cache via loopback pinentry. Optional `target` for multi-recipient stores — pass an explicit pass-name if a no-arg call returns `wrong_passphrase_or_decrypt_failed`, which can happen on legacy stores where the smallest entry is encrypted to a rotated subkey. The LLM never sees the passphrase. |
| `grep` | Search inside the decrypted body of permitted entries. Slow + costly (decrypts permitted entries) — requires `confirm_decrypt_all=true`, and refuses above `PASS_MCP_GREP_MAX_ENTRIES` (default 100). Marked sensitive. Honours `PASS_MCP_ALLOWED_PATHS`. |
| `otp` | Compute the current TOTP code from an entry's `otpauth://` line. Returns code + `seconds_remaining`. Marked sensitive. Native RFC 6238 — no `pass-otp` runtime dependency. |
| `otp_uri` | Return the raw `otpauth://` URI (contains the secret). Use only when re-enrolling the same secret elsewhere. |

### Writes — gated behind `PASS_MCP_ALLOW_WRITES=1`

| Tool | Description |
|---|---|
| `insert` | Create or overwrite a single-line entry. Password via stdin (never argv). Refuses overwrite without `force=true`. |
| `insert_multiline` | Create or overwrite a full-body entry (line 1 = password, rest = `Key: value` metadata). |
| `set_field` | Update one `Key: value` field; preserves password and other lines. `simulate=true` returns the would-be body without writing. |
| `unset_field` | Remove all lines matching a field key (case-insensitive). No-op if absent. `simulate=true` for dry-run. |
| `generate` | Generate a new password (length 1–1024, optional `no_symbols`). `in_place=true` keeps metadata; `force=true` overwrites everything. Returns the generated value (sensitive). |
| `mv` | Rename or move an entry/subfolder. Re-encrypts to the destination subfolder's recipients if they differ. |
| `cp` | Copy an entry/subfolder, with the same re-encryption semantics. |
| `otp_set` | Append or replace the `otpauth://` URI on an existing entry. Validates the URI before writing. |

### Git — `git_status` and `git_log` always; `git_pull` and `git_push` need `PASS_MCP_ALLOW_NETWORK=1`

| Tool | Description |
|---|---|
| `git_status` | Structured status: `{clean, branch, upstream, ahead, behind, dirty_files}`. Refuses if the store isn't a git repo. |
| `git_log` | Recent commits as `[{hash, subject}, …]`. `limit` defaults to 20 (max 200). |
| `git_pull` | `git pull --ff-only` — refuses divergence, no merge commits, no rebase. |
| `git_push` | `git push` — never `--force`. |

### Destructive — gated behind `PASS_MCP_ALLOW_DESTRUCTIVE=1`

| Tool | Description |
|---|---|
| `init` | Initialize the store (or a subfolder) with new GPG recipients. Re-encrypts every entry in scope. Refuses if the user has no secret key for any of the new recipients, unless `force=true`. Empty `gpg_ids` list removes a subfolder's `.gpg-id`. |
| `reencrypt` | Re-run `init` with the *current* recipients. Useful after subkey rotation. No-op when recipients haven't changed. |

> Full machine-readable surface — every arg, every error code — lives in [`.claude/rules/api.md`](./.claude/rules/api.md).

---

## Configuration

Server-specific env vars:

| Var | Default | Effect |
|---|---|---|
| `PASS_MCP_ALLOW_WRITES` | unset | Required for any mutating tool |
| `PASS_MCP_ALLOW_DESTRUCTIVE` | unset | Required for `init` / `reencrypt` |
| `PASS_MCP_ALLOW_NETWORK` | unset | Required for `git_pull` / `git_push` |
| `PASS_MCP_ALLOW_UNSAFE` | unset | Bypass strict startup checks (world-readable store, weak umask). **Don't.** |
| `PASS_MCP_ALLOWED_PATHS` | unset (= all) | Comma-separated fnmatch globs scoping which entries the server may touch |
| `PASS_MCP_GREP_TIMEOUT_SECONDS` | `120` | Per-call timeout for `grep` (decrypts permitted entries) |
| `PASS_MCP_GREP_MAX_ENTRIES` | `100` | Max in-scope entries one `grep` may decrypt; over the cap it refuses with `too_many_entries` before decrypting. `0` disables the cap |
| `PASS_MCP_REQUIRE_AGENT` | `1` | Refuse to decrypt if `gpg-agent` is not reachable |
| `PASS_MCP_AUDIT_LOG` | `~/.local/state/unix-pass-mcp/audit.log` | Append-only JSONL log of actions; set to empty string to disable |
| `PASS_MCP_TIMEOUT_SECONDS` | `15` | Per-call subprocess timeout |

Standard `pass` env vars are passed through (`PASSWORD_STORE_DIR`, `PASSWORD_STORE_KEY`, `PASSWORD_STORE_UMASK`, …). See [`.claude/rules/architecture.md`](./.claude/rules/architecture.md) §5 for the full list.

**Not** propagated:
- `PASSWORD_STORE_GPG_OPTS` — lets a hostile env inject `gpg` flags like `--recipient` (silent re-encryption to attacker) or `--output` (decryption exfiltration).
- `PASSWORD_STORE_X_SELECTION`, `PASSWORD_STORE_CLIP_TIME` — clipboard tools dropped (meaningless over MCP).

---

## Security posture

| | |
|---|---|
| **No shell.** | Every `pass` invocation goes through one chokepoint (`pass_cli.run`) using argument lists with shell execution disabled. Process launches are centralized in `pass_cli.execute`. |
| **Strict input validation.** | Pass-names match `^[A-Za-z0-9._@-][A-Za-z0-9._@/-]*$`, ≤256 chars, no `..`, no leading `-`, no control chars. gpg-ids match a positive allowlist. |
| **Path allowlist.** | `PASS_MCP_ALLOWED_PATHS` lets you scope the server to e.g. `"work/*,personal/notes/*"` to restrict the entries exposed to the MCP host. Honoured by `grep`, `unlock_agent`, and the `passref` launcher too. |
| **Terminal handoff.** | The `passref run` companion CLI injects a referenced secret into a child process (env/stdin) instead of returning it to the model, keeping plaintext out of the transcript. See [Passing secrets to terminal commands](#passing-secrets-to-terminal-commands-without-exposing-them-passref-run). |
| **Sensitive output flagged.** | `show`, `show_field`, `generate`, `otp`, `otp_uri`, `grep`, and simulated field ops carry `meta.sensitive = true` so MCP hosts can refuse to log/cache. |
| **Stderr sanitization.** | Anything between `-----BEGIN`/`-----END` markers is stripped before raising errors; output is truncated to 2 KB. |
| **Audit log records names only.** | Never values, never field contents, never grep patterns. |
| **Stdin isolation.** | Every subprocess runs with `stdin=DEVNULL` unless the caller is actively piping content. Protects MCP's stdio JSON-RPC framing from accidental child-process reads. |
| **Strict startup.** | Refuses to start if `PASSWORD_STORE_UMASK` is weaker than `077` or the store dir is world-readable. Bypass with `PASS_MCP_ALLOW_UNSAFE=1` (don't). |

The server instructions tell the model to treat returned secrets as confidential and never repeat them in responses, summaries, logs, or unrelated tool calls. This is guidance for the model, not a technical logging boundary: an MCP client may still store raw tool results in its conversation transcript. Review and configure the host's transcript and logging policy accordingly.

### Passing secrets to terminal commands without exposing them (`passref run`)

For terminal workflows, the package ships a companion CLI, `passref`, so an
agent never has to call `show` and splice a plaintext secret into a command —
which would drop it into the model context, the host transcript, and the
provider's logs. The agent emits only a *reference*; `passref` resolves it and
injects the value into the child process:

```bash
passref run --env GH_TOKEN=passref:ci/github/token -- gh release upload v1 ./dist/*
passref run --stdin passref:web/github.com/alice -- docker login -u alice --password-stdin
passref run --env PGPASSWORD=passref:db/prod#Password -- psql -h db.internal -U app
```

Reference grammar: `passref:<pass-name>` is line 1 (the password);
`passref:<pass-name>#<field>` is a `Key: value` metadata field. Inject with
`--env NAME=<ref>` (repeatable) or `--stdin <ref>`. Resolution goes through the
same `pass` chokepoint and honours `PASS_MCP_ALLOWED_PATHS`, so an out-of-scope
reference is refused. The resolved value is masked in the child's stdout/stderr
(`--no-redact` to disable).

What it does and does not do:

- **Does:** keep the secret out of the model/transcript/provider — the exposure
  the sensitive-output flags could only warn about.
- **Does not:** sandbox the command. Once a value is in a child's environment, a
  hostile or careless command can still exfiltrate it, and redaction matches
  exact bytes only. `passref` is a handoff, not a sandbox — gate what the agent
  is allowed to run.

Do not ask an agent to run `pass show` through a shell as a workaround: that
bypasses this server's path checks and audit policy. Use `passref` (no plaintext
to the model) or `show` (plaintext to the model, only in a user-authorized flow)
— nothing in between.

---

## Operational behavior

### Scoped search

`grep` selects allowed entry names before decryption, decrypts each separately, and
searches its body with a basic regular expression. Header-like content never changes
the entry name. Patterns are operands, including those starting with `-`; invalid
patterns fail before decryption. `PASS_MCP_GREP_TIMEOUT_SECONDS` is a positive,
finite total budget for the entire search. `redacted_entries` remains zero because
excluded entries are never searched.

### Filesystem containment

Entry access rejects symlinked files and directory components, including links
within the store. Discovery and automatic unlock target selection skip links.
Explicit unlock targets are validated before agent probes. Keep the local store
under trusted ownership: these CLI checks do not sandbox concurrent filesystem
changes by another process running as the same user.

### Discovery and git scope

`list` and `find` omit excluded entries. Recipient discovery reports only ancestors
of visible entries when path scoping is active. Remote URLs omit userinfo, query
parameters, and fragments. Git tools operate on the whole repository and require
unrestricted access (no path allowlist, or an explicit `*` grant); partial path
grants cannot authorize git history or repository-wide network operations.

### Structural metadata and sensitive results

`show_metadata` returns `field_names`, `password_present`, and `raw_lines`. It never
returns field values, passwords, free text, or OTP URIs. This replaces the former
`fields` mapping. Use `show_field` for an explicitly sensitive field read.
Both field-edit tools advertise sensitive output because simulations include the
complete decrypted before/after bodies. Custom sensitive metadata is a host hint,
not a protocol guarantee against logging or caching. Search queries are not audited.

`PASS_MCP_TIMEOUT_SECONDS` sets the default subprocess timeout. It must be a
positive finite number; invalid values fail before command execution. Explicit
operation budgets (search, key administration, and network operations) override it.

### Runtime and cancellation

MCP handlers run in worker threads so slow GPG operations do not block protocol
processing. Mutating tool calls are serialized to prevent overlapping
read/modify/write operations. Cancellation signals the worker and terminates its
subprocess group; per-command timeouts still bound execution. Cancellation cannot
roll back changes already completed by `pass`; inspect the entry before retrying
a write. Production subprocess launches, including unlock dialogs, are centralized
in `pass_cli.execute`. Local tools advertise `openWorldHint: false`; network git
tools advertise `openWorldHint: true`.

### MCP SDK compatibility

The server uses the official SDK v2 `MCPServer` API and requires `mcp>=2.3,<3`.
Its stdio transport supports both legacy initialization and July 2026 per-request
metadata/discovery. Tests launch real stdio clients in both modes. The lockfile
records the tested dependency set; use `uv sync --locked --extra dev` to reproduce it.

---

## Development

```bash
uv run ruff check
uv run ruff format --check
uv run pytest -q tests/unit                                 # fast tests
PASS_MCP_INTEGRATION=1 uv run pytest -q tests/integration   # real-GPG tests
```

The integration suite mints a throwaway RSA key in an ephemeral `GNUPGHOME` (1-day expiry, no passphrase) and exercises real `pass`. CI runs both tiers across Python 3.11 / 3.12 / 3.13.

---

## Disclaimer

`unix-pass-mcp` is a bridge between your password store and a non-deterministic large language model — and, in most realistic deployments, between your password store and every other MCP server that shares the same model session (browser automation, shell execution, web requests). Even with every gate disabled by default, the *purpose* of installing this server is to grant an LLM access to your secrets. The following are not bugs:

- An LLM **can** be prompted (by you, by a hostile webpage your browser MCP loads, by a poisoned tool result) to decrypt any entry within `PASS_MCP_ALLOWED_PATHS` and forward it to another tool in the same session.
- With `PASS_MCP_ALLOW_WRITES=1`, an LLM can overwrite, rename, or generate-over entries in scope.
- With `PASS_MCP_ALLOW_DESTRUCTIVE=1`, an LLM can re-encrypt your store to a different recipient set, or remove a subfolder's `.gpg-id`.
- With `PASS_MCP_ALLOW_NETWORK=1`, an LLM can push commits — including credential changes — to your configured git remote.

The capability gates, path allowlist, audit log, sensitive-output flags, and validation hardening reduce the **blast radius** of mistakes and prompt injection. They do **not** make it safe to point an unsupervised agent at a production credential store. Treat the security posture documented above as best-effort engineering against a hostile and rapidly-evolving threat model, not a formal guarantee.

You are solely responsible for:

- Which capability gates you enable, and on which stores.
- The trust boundary of the MCP host you run this against — what it logs, caches, ships to telemetry, or lets other servers see.
- Backing up `~/.password-store` (and `~/.gnupg`) before granting destructive or network access.
- Reviewing `~/.local/state/unix-pass-mcp/audit.log` periodically.
- Recovering from any mistake an agent makes — there is no undo.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. THE AUTHORS AND CONTRIBUTORS SHALL NOT BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY — INCLUDING BUT NOT LIMITED TO DATA LOSS, CREDENTIAL COMPROMISE, STORE LOCK-OUT, UNINTENDED DISCLOSURE OF SECRETS, OR LOSS OF SERVICE — WHETHER ARISING FROM BUGS, PROMPT INJECTION, MISCONFIGURATION, OR ANY OTHER USE OR MISUSE OF THE SOFTWARE. See the [LICENSE](./LICENSE) for the full MIT terms.

This project is not affiliated with, endorsed by, or sponsored by Anthropic, the maintainers of `pass(1)` (Jason A. Donenfeld and contributors), the GnuPG project, or any MCP host vendor. All trademarks are the property of their respective owners.

---

## License

MIT — see [LICENSE](./LICENSE).
