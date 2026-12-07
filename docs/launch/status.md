# Launch status — 2026-12-08

| Deliverable | Verified state |
|---|---|
| GitHub release | [v0.3.0 published](https://github.com/Neanderthal/unix-pass-mcp/releases/tag/v0.3.0) with wheel, source archive, `SHA256SUMS.txt`, and `server.json` manifest (initial beta: [v0.2.0](https://github.com/Neanderthal/unix-pass-mcp/releases/tag/v0.2.0)) |
| Clean install | `uvx --from unix-pass-mcp==0.3.0 passref …` installed the published 0.3.0 from PyPI and ran the shipped `passref` launcher. v0.2.0 source install previously discovered 24 tools and completed a scoped read-only listing |
| CI | [v0.3.0 release workflow passed](https://github.com/Neanderthal/unix-pass-mcp/actions/runs/47945169825): build, tests, PyPI publish, and MCP Registry publish all succeeded |
| Installation examples | Codex, Claude Code, and Claude Desktop examples pin `unix-pass-mcp==0.3.0` |
| Demo | 83-second MP4/GIF, rendered from real calls against synthetic credentials; recording script and asciicast included |
| PyPI | [Version 0.3.0 published](https://pypi.org/project/unix-pass-mcp/0.3.0/) through GitHub OIDC and verified live in the public API |
| Official MCP Registry | `io.github.Neanderthal/unix-pass-mcp` version 0.3.0 published and verified in the public API |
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
