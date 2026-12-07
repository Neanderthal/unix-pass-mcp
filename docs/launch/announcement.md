# Announcement draft

Title: unix-pass-mcp: connect an existing pass/GPG store to MCP clients

I built unix-pass-mcp for people who already use the Unix `pass` password manager
and want to connect that store to an MCP client.

It runs locally over stdio and starts read-only. Entry globs control the exposed
scope; writes, recipient changes, and git network operations require separate
opt-ins. A bulk body search is capped, so one call can't silently decrypt the
whole store. Tools cover account lookup, credential fields, TOTP, and store health.

The release includes versioned examples for Codex, Claude Code, and Claude
Desktop, plus a short demo using only synthetic credentials. Linux is the tested
platform.

Reading a secret through the MCP still hands it to the AI host and model, and
local storage doesn't stop them from forwarding it elsewhere. For terminal
workflows there's now a companion command, `passref run`, that injects a secret
into a child process instead of returning it to the model, so the plaintext stays
out of the chat transcript and host logs. It resolves a reference like
`passref:web/example.com/alice`, honours the same path scope, and masks the value
in the command's output. It doesn't sandbox the command, though: anything you run
can still do what it likes with the secret it's handed, so gate what the agent is
allowed to execute. Start with a throwaway store and review the documented
boundaries before exposing real accounts.

I'm looking for five early users to try installation and report setup friction,
GPG/pinentry problems, and which tools they actually use. Please keep credentials
and real store contents out of public feedback.

Repository: https://github.com/Neanderthal/unix-pass-mcp
Demo: https://github.com/Neanderthal/unix-pass-mcp/blob/main/docs/demo.md

## Before posting

Use this as a draft for a community whose announcement rules have been checked.
Confirm the release/install links and publication status. Do not claim an
independent security audit or add usage numbers that have not been measured.
