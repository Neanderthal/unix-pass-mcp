# Changelog

## 0.4.0

- Ship usage guidance at runtime: a `pass_usage` MCP prompt and a
  `passmcp://agent-workflow` resource return a short, safety-first playbook
  (scope/capability errors to stop on, naming, find-before-generate, and how to
  hand a secret to a browser field or terminal command via `passref run` without
  leaking it). Both are sourced from `src/unix_pass_mcp/guidance.py`.
- Add a distributable Claude Code skill `skills/unix-pass/SKILL.md` mirroring the
  same guidance for Claude Code users.

## 0.3.0

- Add the `passref` companion CLI (`passref run`) for terminal secret handoff:
  resolve `passref:<name>[#field]` references through the existing `pass` chokepoint
  and `PASS_MCP_ALLOWED_PATHS` allowlist, inject the value into a child process via
  `--env`/`--stdin`, and mask it in the child's output. The agent emits only the
  reference, so plaintext never enters the model context, host transcript, or
  provider logs. A handoff, not a sandbox — gate the commands an agent may run.
- Cap how many in-scope entries a single `grep` may decrypt via
  `PASS_MCP_GREP_MAX_ENTRIES` (default 100). Over the cap, `grep` refuses with
  `too_many_entries` before decrypting anything; `0` disables the cap.

## 0.2.1

- Add model instructions to keep secret tool results out of assistant messages,
  summaries, logs, and unrelated tool calls. MCP hosts may still retain raw tool
  results in their transcripts; review host logging settings.

## 0.2.0

- Migrate to official MCP SDK v2 with legacy and July 2026 stdio compatibility.
- Publish explicit result schemas for all 24 tools and preserve structured error
  codes across the MCP boundary.
- Scope search before decryption, reject symlink paths, and enforce subtree grants
  for recipient changes and recursive copy/move operations.
- Return field names without values from `show_metadata`; callers using the former
  `fields` mapping must switch to `field_names` or an explicit `show_field` read.
- Require unrestricted store access for repository-wide git operations and redact
  credentials from remote URLs.
- Fix duplicate-field updates, OTP-only rotation, git rename/conflict parsing,
  configured timeouts, and subprocess cancellation.
- Add versioned installation examples, registry metadata, release automation, and
  a reproducible demonstration using only synthetic credentials.

This is a beta release. Linux is the tested platform. Local storage does not keep
returned credentials out of the AI host/model; review scope and logging policy.
