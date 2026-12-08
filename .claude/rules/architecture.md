# Architecture & Security

`unix-pass-mcp` exposes Unix `pass` through the official MCP SDK v2 over stdio.
It delegates encryption and storage to `pass` and GnuPG. The API reference is
[api.md](api.md); successful output contracts live in
[`schemas.py`](../../src/unix_pass_mcp/schemas.py).

## Components

- `server.py`: tool registration, capability checks, structured errors, worker
  dispatch, and serialization of mutating MCP calls.
- `pass_cli.py`: the only production subprocess launcher, argument-list execution,
  environment filtering, timeouts, cancellation, stderr sanitization, and scoped
  body searches through `grep`.
- `security.py`: name validation, path grants, filesystem containment, subtree
  authorization, and write/destructive/network gates.
- `store.py`: entry discovery, recipients, permissions, and pinentry inspection.
- `agent.py`: desktop passphrase dialogs and loopback GPG cache warming. Arguments
  and environments are assembled here; commands launch through `pass_cli.execute`.
- `fields.py`: multiline parsing and editing; `otp.py`: native RFC 6238 TOTP.
- `git_cmd.py`: fixed git commands, porcelain parsing, and remote URL redaction.
- `passref.py`: the `passref run` launcher — a companion CLI (not an MCP tool)
  that resolves `passref:<name>[#field]` references through `pass_cli` and the
  path allowlist, injects them into a child process via env/stdin, and redacts
  the value from the child's output. Keeps secrets out of the model transcript
  for terminal workflows; it is a handoff, not a sandbox.
- `guidance.py`: the embedded agent playbook served by the `pass_usage` MCP prompt
  and the `passmcp://agent-workflow` resource (both registered in `server.py`), so a
  host can fetch usage guidance at runtime. A matching Claude Code skill lives in
  `skills/unix-pass/SKILL.md`.
- `errors.py`, `audit.py`, `schemas.py`: error codes, action logs, result schemas.

## Tool capabilities

The 24 tools are documented in [api.md](api.md). Reads are enabled by default.
Writes require `PASS_MCP_ALLOW_WRITES`; recipient changes additionally require
`PASS_MCP_ALLOW_DESTRUCTIVE`. Git pull/push require `PASS_MCP_ALLOW_NETWORK`.

Git tools operate on the entire repository and require unrestricted store access
(no path allowlist or an explicit `*` grant). There is no free-form git tool,
clipboard API, editor invocation, or deletion tool. TOTP has no `pass-otp` runtime
dependency. `generate` defaults to 25 characters.

Annotations describe the strongest permitted invocation: tools that can overwrite
or remove data advertise `destructiveHint: true`, including `force` modes. Local
tools advertise `openWorldHint: false`; git network tools advertise it as true.
These annotations and custom sensitive metadata are hints, not authorization.

## Path security

Names use `[A-Za-z0-9._@/-]`, are limited to 256 characters, and cannot contain
control characters, empty/dot/traversal segments, leading flags, or leading/trailing
slashes. Validate before subprocess calls.

`PASS_MCP_ALLOWED_PATHS` contains comma-separated fnmatch globs. Empty/unset means
unrestricted. A nonempty separator-only setting denies access. Discovery omits
excluded names; scoped recipient discovery includes only ancestors of visible
entries. Remote URLs omit userinfo, query strings, and fragments.

Entry operations reject symlinked files and directory components, including links
within the store. Discovery and automatic unlock selection skip links. Explicit
unlock targets are validated before agent probes. Keep the store under trusted
local ownership: CLI checks cannot sandbox concurrent filesystem replacement by
another process running as the same user.

`init`, `reencrypt`, and directory moves/copies require complete subtree grants,
including future entries. A literal `web/*` grant covers `web` and its descendants;
a directory name alone does not. Root recipient administration requires unrestricted
access. Recursive operations inspect descendants before execution. Copy/move checks
the effective child path when the destination is an existing directory.

## Scoped search

`grep` requires `confirm_decrypt_all=true` and selects permitted names before any
decryption. Each body is searched separately with a basic regular expression;
header-like content cannot change its originating filename. Patterns are operands,
including leading-dash patterns. Invalid expressions fail before decryption.
`redacted_entries` stays zero because excluded entries are not searched.

`PASS_MCP_GREP_TIMEOUT_SECONDS` is a positive finite total search budget (default
120 seconds). `PASS_MCP_TIMEOUT_SECONDS` controls ordinary subprocesses (default
15 seconds). Explicit operation budgets override that default.

`PASS_MCP_GREP_MAX_ENTRIES` caps how many in-scope entries one `grep` may decrypt
(default 100). The count is taken after path filtering; over the cap, `grep`
refuses with `too_many_entries` before decrypting anything, so `confirm_decrypt_all`
acknowledges the cost while the cap bounds the blast radius. A value of 0 or less
disables it; a non-integer fails before execution.

## Secret handling and editing

Passwords, bodies, and desktop passphrases travel through stdin, never command
arguments. Child stdin is detached from MCP streams unless explicitly supplied.
`PASSWORD_STORE_GPG_OPTS` is not propagated; accepted environment variables are
listed in `pass_cli.py`. Passphrases are never returned to the model.

Sensitive reads and simulated edits advertise custom sensitive metadata. Clients
must implement their own logging/caching policy. `show_metadata` returns only
`field_names`, `password_present`, and `raw_lines`; use `show_field` for values.

Line one is the opaque password, except OTP-only entries whose URI is on line one.
Unknown lines survive edits. Field keys must match the full field-name grammar;
updates replace every case-insensitive duplicate. OTP replacement handles line one
and removes stale duplicate URI lines. The audit log records action/name/outcome
and operational metadata, never secret values or search query text.

## Runtime, errors, and lifecycle

The SDK supports legacy initialization and July 2026 discovery/per-request metadata.
All tools publish typed output schemas. Successful results include structured data
and JSON text. Failures return `isError: true` with
`{"error": {"code": "...", "message": "..."}}`. Argument schema errors do not echo
submitted values. Failed git/unlock results are errors at the MCP boundary.

Synchronous handlers run in worker threads. Mutating MCP calls are serialized to
avoid overlapping read/modify/write sequences. Cancellation signals the worker and
kills/reaps its subprocess group. Cancellation and timeout cannot roll back a
completed write; inspect state before retrying. External CLI writes remain outside
this process's lock.

The CLI checks store permissions and umask before starting. It can start against a
missing store so `store_info` and initialization remain available. Agent reachability
is checked before decryption; reachability does not prove a key is cached. Health
information is collected on demand. There is no password cache or file watcher.

## Validation and dependencies

`uv.lock` records the tested SDK/dependency set; CI uses
`uv sync --locked --extra dev`. The package bounds its SDK dependency to v2.

Unit tests use isolated stores/keyrings and cover malformed inputs, capability
and scope boundaries, parsing, MCP errors, and subprocess cancellation. Protocol
tests launch real stdio servers in legacy and July 2026 modes. Integration tests
are opt-in with `PASS_MCP_INTEGRATION=1`, require `pass`/GPG, and generate temporary
2048-bit RSA keys with one-day expiry. Temporary GPG agents are stopped at teardown.
Never use the operator's real password store or keyring in tests.
