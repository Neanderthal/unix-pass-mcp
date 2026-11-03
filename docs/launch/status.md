# Launch status — 2026-11-04

| Deliverable | Verified state |
|---|---|
| GitHub beta | [v0.2.0 published](https://github.com/Neanderthal/unix-pass-mcp/releases/tag/v0.2.0) with wheel, source archive, checksums, manifest, and demo assets |
| Source installation | Clean `uvx --from git+https://github.com/Neanderthal/unix-pass-mcp@v0.2.0 unix-pass-mcp` connection discovered 24 tools and completed a scoped read-only listing |
| CI | [Release build passed](https://github.com/Neanderthal/unix-pass-mcp/actions/runs/41732367010); main CI passed on Python 3.11–3.13 |
| Installation examples | Codex, Claude Code, and Claude Desktop examples committed and syntax-checked |
| Demo | 83-second MP4/GIF, rendered from real calls against synthetic credentials; recording script and asciicast included |
| PyPI | Not published; account authorization pending. Release publication job was skipped, not completed |
| Official MCP Registry | Manifest validated by the official publisher; publication waits for PyPI |
| Curated directory | [awesome-mcp-servers PR #18526](https://github.com/punkpeye/awesome-mcp-servers/pull/18526) submitted; awaiting maintainers |
| Glama | `glama.json` prepared; repository submission requires account sign-in. No live listing verified |
| Early-user pilot | [Feedback issue #1](https://github.com/Neanderthal/unix-pass-mcp/issues/1) open; five installations and return visits remain targets |
| Community announcement | Draft prepared; no posts to third-party communities have been published |

The repository Actions environment `pypi` is prepared. Finish the matching PyPI
Trusted Publisher setup documented in [releasing](../releasing.md), then enable
`PYPI_PUBLISH_ENABLED` and dispatch the workflow for the existing tag. Verify
both live records before changing the pending rows above.

The public release tag is immutable. Follow-up documentation on `main` may report
new publication status without rewriting the released package.
