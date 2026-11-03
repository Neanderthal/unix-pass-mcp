# Announcement draft

Title: unix-pass-mcp: connect an existing pass/GPG store to MCP clients

I built unix-pass-mcp for people who already use the Unix `pass` password manager
and want to connect that store to an MCP client.

It runs locally over stdio and starts read-only. Entry globs control the exposed
scope; writes, recipient changes, and git network operations require separate
opt-ins. Tools cover account lookup, credential fields, TOTP, and store health.

The release includes versioned examples for Codex, Claude Code, and Claude
Desktop, plus a short demo using only synthetic credentials. Linux is the tested
platform.

This grants the AI host access to returned secrets. Local storage does not stop
the host/model from forwarding them elsewhere. Start with a throwaway store and
review the documented boundaries before exposing real accounts.

I'm looking for five early users to try installation and report setup friction,
GPG/pinentry problems, and which tools they actually use. Please keep credentials
and real store contents out of public feedback.

Repository: https://github.com/Neanderthal/unix-pass-mcp
Demo: https://github.com/Neanderthal/unix-pass-mcp/blob/main/docs/demo.md

## Before posting

Use this as a draft for a community whose announcement rules have been checked.
Confirm the release/install links and publication status. Do not claim an
independent security audit or add usage numbers that have not been measured.
