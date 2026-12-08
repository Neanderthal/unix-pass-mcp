# API reference: tools, error codes, env vars

Complete machine-readable surface of `unix-pass-mcp`. Source of truth for
agents that branch on result shapes.

---

## Tools (24 total)

### Read-only

| Tool | Args | Notes |
|---|---|---|
| `store_info` | – | Inspect store: path, recipients, git/agent/pinentry status, remotes, warnings. Never decrypts. |
| `list` | `subfolder?` | Sorted flat list of pass-names. |
| `find` | `query`, `subfolder?` | Substring match on leaf names (case-insensitive). |
| `show` | `name`, `line=1` | Decrypt one line (default = password). **sensitive**. |
| `show_field` | `name`, `field` | Decrypt one `Key: value` field (case-insensitive). **sensitive**. |
| `show_metadata` | `name` | Entry shape only — never returns the password value. |
| `grep` | `pattern`, `confirm_decrypt_all=false`, `case_insensitive=false` | Decrypts permitted entries. **sensitive**. Refuses without confirm flag. |
| `unlock_agent` | `target?` | Pop desktop dialog → loopback gpg → warm agent cache. Optional `target` is a pass-name to decrypt against (validated + path-allowlist-checked); without it, picks the smallest in-scope entry. |
| `otp` | `name` | Compute current TOTP code + `seconds_remaining`. **sensitive**. |
| `otp_uri` | `name` | Return raw `otpauth://` URI. **sensitive**. |
| `git_status` | – | Porcelain v2 → `{clean, branch, upstream, ahead, behind, dirty_files}`. |
| `git_log` | `limit=20` | `[{hash, subject}, …]`, max 200. |

### Write (require `PASS_MCP_ALLOW_WRITES=1`)

| Tool | Args | Notes |
|---|---|---|
| `insert` | `name`, `password`, `force=false` | Single-line entry. Stdin transport. |
| `insert_multiline` | `name`, `body`, `force=false` | Full body (line 1 = password). |
| `set_field` | `name`, `field`, `value`, `simulate=false` | Update one metadata field. `simulate=true` returns diff without writing. |
| `unset_field` | `name`, `field`, `simulate=false` | Remove a metadata field. `simulate=true` returns diff without writing. |
| `generate` | `name`, `length=25`, `no_symbols=false`, `in_place=false`, `force=false` | Generate password. **sensitive** return. |
| `mv` | `src`, `dst`, `force=false` | Rename (re-encrypts on subdir change). |
| `cp` | `src`, `dst`, `force=false` | Copy (re-encrypts on subdir change). |
| `otp_set` | `name`, `uri` | Append/replace otpauth URI on existing entry. |

### Network (require `PASS_MCP_ALLOW_NETWORK=1`)

| Tool | Args | Notes |
|---|---|---|
| `git_pull` | – | `git pull --ff-only` (refuses divergence). |
| `git_push` | – | `git push` (never `--force`). |

### Destructive (require `PASS_MCP_ALLOW_DESTRUCTIVE=1` *and* writes)

| Tool | Args | Notes |
|---|---|---|
| `init` | `gpg_ids`, `subfolder?`, `force=false` | Re-encrypts every entry in scope. Lock-out pre-flight refuses unless `force=true`. Empty `gpg_ids` list removes a subfolder's `.gpg-id`. |
| `reencrypt` | `subfolder?` | Convenience wrapper: re-runs `init` with current `.gpg-id`. No-op when recipients are unchanged. |

`rm` is intentionally not shipped yet.

### Companion CLI: `passref run` (not an MCP tool)

For terminal workflows where a secret feeds a shell command, use the `passref`
launcher instead of `show` so the plaintext never reaches the model. It
resolves `passref:<name>[#field]` references through the same `pass_cli`
chokepoint and `PASS_MCP_ALLOWED_PATHS` allowlist, injects the value into the
child via `--env NAME=<ref>` or `--stdin <ref>`, and masks it in the child's
output (`--no-redact` to disable).

```
passref run --env GH_TOKEN=passref:ci/github/token -- gh release upload v1 ./dist/*
passref run --stdin passref:web/github.com/alice -- docker login -u alice --password-stdin
```

Exit codes: `0`+ propagate the child's status; `2` argument/usage error; `1`
reference resolution failure (bad name, out of scope, decrypt error); `127`
command not found. It keeps secrets out of the transcript but does not sandbox
the command — gate what the agent may run.

---

## Prompts and resources

The server ships its own usage guidance so a host can fetch "how to use me"
instead of relying on an operator pasting it into a system prompt.

| Kind | Name / URI | Returns |
|---|---|---|
| Prompt | `pass_usage` | A short, safety-first playbook: scope/capability errors to stop on, naming, find-before-generate, and how to hand a secret to a browser field or terminal command (`passref run`) without leaking it. |
| Resource | `passmcp://agent-workflow` (`text/markdown`) | The same playbook as a readable markdown resource. |

Both are sourced from `src/unix_pass_mcp/guidance.py`. A distributable Claude Code
skill mirroring this guidance lives in `skills/unix-pass/SKILL.md`.

---

## Error codes

Every `PassError` subclass carries a stable `code` field. Branch on this, not on the message.

| `code` | Class | When |
|---|---|---|
| `pass_error` | `PassError` | Generic — catch-all for anything not classified below. |
| `invalid_pass_name` | `InvalidPassName` | Pass-name fails the regex / length / `..` / leading-`-` checks. |
| `invalid_argument` | `PassError` (custom code) | Other argument validation failure (bad `field`, bad `length`, NUL in body, newline in single-line value, …). |
| `invalid_otpauth` | `PassError` | otpauth URI is malformed: wrong scheme/type, missing/bad secret, unsupported algorithm, out-of-range digits/period. |
| `path_not_allowed` | `PathNotAllowed` | `name` is outside `PASS_MCP_ALLOWED_PATHS`. Stop — out of scope. |
| `writes_disabled` | `WritesDisabled` | A write tool was called without `PASS_MCP_ALLOW_WRITES=1`. Stop — capability not granted. |
| `destructive_disabled` | `DestructiveDisabled` | A destructive tool was called without `PASS_MCP_ALLOW_DESTRUCTIVE=1`. |
| `network_disabled` | `NetworkDisabled` | `git_pull`/`git_push` called without `PASS_MCP_ALLOW_NETWORK=1`. |
| `confirmation_required` | `PassError` | `grep` called without `confirm_decrypt_all=true`. Re-call with the flag if intended. |
| `too_many_entries` | `PassError` | `grep` would decrypt more in-scope entries than `PASS_MCP_GREP_MAX_ENTRIES` (default 100). Narrow scope with `PASS_MCP_ALLOWED_PATHS`, or raise/disable the ceiling. |
| `not_found` | `NotFound` | Pass-name doesn't exist (or `mv`/`cp` source missing). |
| `already_exists` | `AlreadyExists` | Destination/target exists; pass `force=true` only on explicit user confirmation. |
| `no_otpauth` | `PassError` | Entry has no `otpauth://` line. Use `otp_set` to add one. |
| `not_a_git_repo` | `NotAGitRepo` | git tool called against a store that isn't a git repo. Run `pass git init` in a real terminal. |
| `would_lock_out` | `PassError` | `init` called with recipients for which the user has no secret key on this machine. Pass `force=true` if delegating access. |
| `agent_unavailable` | `AgentUnavailable` | gpg-agent isn't running or pinentry can't prompt. Try `unlock_agent`, or fix `gpg-agent.conf`. |
| `gpg_error` | `GpgError` | Decryption failed — usually wrong key or expired secret. Stderr (sanitized) included in message. |
| `gpg_missing` | `PassError` | `gpg` binary missing on PATH. |
| `no_dialog` | `PassError` | `unlock_agent` couldn't find zenity/kdialog. Install one or switch pinentry-program. |
| `no_display` | `PassError` | `unlock_agent` has no DISPLAY/WAYLAND_DISPLAY. Run host inside a desktop session. |
| `empty_store` | `PassError` | `unlock_agent` has nothing to decrypt against. Insert one entry first. |
| `timeout` | `Timeout` | Subprocess exceeded its timeout. |
| `store_misconfigured` | `StoreMisconfigured` | `pass` binary missing, or `PASSWORD_STORE_UMASK` not parseable. |

### Triage shorthand

- **Stop and ask the user** for: `path_not_allowed`, `writes_disabled`, `destructive_disabled`, `network_disabled`, `agent_unavailable`, `no_dialog`, `no_display`, `store_misconfigured`. These mean the user has not granted the capability — don't try to work around them.
- **Branch logic** for: `not_found` (try `find` to suggest alternatives), `already_exists` (only retry with `force=true` on explicit user OK), `no_otpauth` (offer `otp_set`).
- **Inspect before retrying** mutations after `timeout` or cancellation: changes may
  already have completed. Read-only failures may be retried once after resolving
  the reported condition. For `gpg_error`, unlock the agent first.
- **Recover with another tool** for: `confirmation_required` (re-call with the flag), `not_a_git_repo` (use FS-only tools instead), `too_many_entries` (narrow with `PASS_MCP_ALLOWED_PATHS`, or ask the operator to raise `PASS_MCP_GREP_MAX_ENTRIES`).

---

## Environment variables

### Server-specific

| Var | Default | Effect |
|---|---|---|
| `PASS_MCP_ALLOW_WRITES` | unset | Required for any mutating tool. |
| `PASS_MCP_ALLOW_DESTRUCTIVE` | unset | Required for `init`/`reencrypt`. |
| `PASS_MCP_ALLOW_NETWORK` | unset | Required for `git_pull`/`git_push`. |
| `PASS_MCP_ALLOW_UNSAFE` | unset | Bypass strict startup checks (world-readable store, weak umask). Don't. |
| `PASS_MCP_ALLOWED_PATHS` | unset (= all) | Comma-separated fnmatch globs scoping accessible pass-names. |
| `PASS_MCP_REQUIRE_AGENT` | `1` | Refuse to decrypt if gpg-agent unreachable. Set to `0` for batch ops after `unlock_agent`. |
| `PASS_MCP_AUDIT_LOG` | `~/.local/state/unix-pass-mcp/audit.log` | JSONL action log. Empty string = disable. |
| `PASS_MCP_GREP_TIMEOUT_SECONDS` | `120` | Per-call timeout for `grep` (decrypts permitted entries). |
| `PASS_MCP_GREP_MAX_ENTRIES` | `100` | Max in-scope entries a single `grep` may decrypt. Over the cap it refuses with `too_many_entries` before decrypting anything. `0` (or negative) disables the cap. |

### Pass-through (read by `pass` itself)

`PASSWORD_STORE_DIR`, `PASSWORD_STORE_KEY`, `PASSWORD_STORE_UMASK` (default `077`; never overridden), `PASSWORD_STORE_GENERATED_LENGTH`, `PASSWORD_STORE_CHARACTER_SET`, `PASSWORD_STORE_CHARACTER_SET_NO_SYMBOLS`, `PASSWORD_STORE_SIGNING_KEY`, `PASSWORD_STORE_ENABLE_EXTENSIONS`, `PASSWORD_STORE_EXTENSIONS_DIR`.

Explicitly **not** propagated:
- `PASSWORD_STORE_GPG_OPTS` — interpolated raw into every `gpg` call by `pass`; flags like `--recipient`, `--output`, or `--keyring` are enough for a hostile env to redirect decryption or re-encrypt to an attacker. Wrap `gpg` with a PATH shim if you need custom flags.
- `PASSWORD_STORE_X_SELECTION`, `PASSWORD_STORE_CLIP_TIME` — clipboard tools dropped (meaningless over MCP).

---

## Sensitive-output convention

Tools whose return values contain decrypted secrets carry `meta.sensitive = true` in their MCP tool annotation **and** include `"sensitive": true` in the result body. MCP hosts that respect annotations should refuse to log/cache these. Agent rule: don't include sensitive return values in tool calls or responses other than the immediate consumer (e.g. the browser fill).

Sensitive tools: `show`, `show_field`, `generate`, `otp`, `otp_uri`, `grep`, plus `set_field`/`unset_field` when `simulate=true` (the `before`/`after` body fields contain the password line).

### Scoped search

`grep` selects allowed entry names before decryption, decrypts each separately, and
searches its body with a basic regular expression. Header-like content never changes
the entry name. Patterns are operands, including those starting with `-`; invalid
patterns fail before decryption. `PASS_MCP_GREP_TIMEOUT_SECONDS` is a positive,
finite total budget for the entire search. `redacted_entries` remains zero because
excluded entries are never searched.

### Recipient administration scope

`init` and `reencrypt` require permission for the entire affected subtree, including
future entries whose recipients would change. With path scoping enabled, grant a
literal subtree such as `web/*` (or an ancestor subtree). Root administration
requires an unrestricted store or `*`. Empty-list recipient removal follows the
same checks. Symlinked descendants are rejected before any mutation. A nonempty
allowlist containing only separators denies all paths.

### Recursive moves and copies

Directory `cp`/`mv` require complete subtree grants for the source and effective
destination. Granting a directory name alone does not grant its descendants.
When the destination already exists as a directory, authorization checks the
resulting child path. Existing overwrite protection still requires `force=true`.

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

### MCP execution errors

Tool failures return `isError: true` with structured content
`{"error": {"code": "...", "message": "..."}}` and matching JSON text. Stable
`PassError.code` values survive the MCP boundary. Failed git operations and
cancelled/failed unlock attempts are errors at that boundary. Schema errors
return `invalid_argument` without echoing submitted values. Tools that can
overwrite or remove data advertise `destructiveHint: true`, including force modes.

`PASS_MCP_TIMEOUT_SECONDS` sets the default subprocess timeout. It must be a
positive finite number; invalid values fail before command execution. Explicit
operation budgets (search, key administration, and network operations) override it.

Git status uses NUL-delimited porcelain v2 records. Rename records include
`original_path`; rename scores and merge-stage metadata are not included in
`path`. Filenames containing spaces, tabs, or newlines remain intact.

### Output schemas

All tools publish explicit structured output schemas from
`src/unix_pass_mcp/schemas.py`. Successful responses are validated by the SDK and
include matching JSON text for older hosts. Errors use the separate structured
error envelope and `isError: true`. Protocol tests cover schemas, sensitive result
classification, error codes, and legacy/modern stdio behavior.
