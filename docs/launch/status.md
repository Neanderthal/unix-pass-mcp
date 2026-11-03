# Launch status — 2026-11-04

| Deliverable | Verified state |
|---|---|
| GitHub beta | [v0.2.0 published](https://github.com/Neanderthal/unix-pass-mcp/releases/tag/v0.2.0) with wheel, source archive, checksums, manifest, and demo assets |
| Source installation | Clean `uvx --from git+https://github.com/Neanderthal/unix-pass-mcp@v0.2.0 unix-pass-mcp` connection discovered 24 tools and completed a scoped read-only listing |
| CI | [Release and publication workflow passed](https://github.com/Neanderthal/unix-pass-mcp/actions/runs/41740564427); build and tests passed on Python 3.11–3.13 |
| Installation examples | Codex, Claude Code, and Claude Desktop examples use the pinned PyPI package |
| Demo | 83-second MP4/GIF, rendered from real calls against synthetic credentials; recording script and asciicast included |
| PyPI | [Version 0.2.0 published](https://pypi.org/project/unix-pass-mcp/0.2.0/) through GitHub OIDC and verified in the public API |
| Official MCP Registry | `io.github.Neanderthal/unix-pass-mcp` version 0.2.0 published and verified in the public API |
| Curated directory | [awesome-mcp-servers PR #18526](https://github.com/punkpeye/awesome-mcp-servers/pull/18526) submitted; awaiting maintainers |
| Glama | `glama.json` prepared; repository submission requires account sign-in. No live listing verified |
| Early-user pilot | [Feedback issue #1](https://github.com/Neanderthal/unix-pass-mcp/issues/1) open; five installations and return visits remain targets |
| Community announcement | Draft prepared; no posts to third-party communities have been published |

The PyPI Trusted Publisher and repository Actions variable are configured.
Both PyPI and MCP Registry publication completed in the release workflow linked
above. Future releases use the same OIDC publishing path described in
[releasing](../releasing.md).

The public release tag is immutable. Follow-up documentation on `main` may report
new publication status without rewriting the released package.
