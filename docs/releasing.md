# Release and registry publishing

Version 0.2.0 has a PyPI package definition, MCP Registry manifest, and release
workflow. Their presence is not proof of publication. Check the live PyPI and
registry records before announcing availability.

## One-time PyPI authorization

Configure a pending GitHub Trusted Publisher at
<https://pypi.org/manage/account/publishing/> using:

| Field | Value |
|---|---|
| PyPI project | `unix-pass-mcp` |
| GitHub owner | `Neanderthal` |
| Repository | `unix-pass-mcp` |
| Workflow filename | `release.yml` |
| Environment | `pypi` |

Use the matching `pypi` GitHub environment. After the publisher is configured,
set the repository Actions variable `PYPI_PUBLISH_ENABLED=true`. Until then,
release builds run but PyPI/registry publication jobs are deliberately skipped.
This keeps a GitHub source release possible before the account setup is complete.
Never store a PyPI password or API token in the repository.

## Prepare a release

1. Align `pyproject.toml`, `src/unix_pass_mcp/__init__.py`, `server.json`, and the
   version-pinned client examples. Retain the README `mcp-name` comment required
   for PyPI package ownership verification by the MCP Registry.
2. Run `uv run python scripts/check_release.py --tag v0.2.0`, lint, tests, build,
   and `uvx twine check --strict dist/*`. Confirm GitHub CI passes on the release
   commit across Python 3.11–3.13.
3. Commit and push; publish a GitHub release tagged `v0.2.0`. Attach the wheel,
   source distribution, `server.json`, checksum file, and demonstration assets.

## Automated publication

`.github/workflows/release.yml` checks out the release tag, tests the exact source,
builds distributions, and publishes to PyPI using GitHub OIDC. Registry publication
runs only after PyPI succeeds, using `mcp-publisher login github-oidc`. The publisher
binary version and checksum are pinned.

If GitHub publication preceded PyPI setup, enable the variable after setup and
run the Release workflow manually with the existing tag:

```bash
gh workflow run release.yml -f tag=v0.2.0
```

Registry identity: `io.github.Neanderthal/unix-pass-mcp`.
Verify the published package with a clean `uvx --from unix-pass-mcp==0.2.0`
installation and verify the registry record/version before marking the launch
checklist complete. A successful build with skipped publication is not a PyPI release.

## Local token publishing

If using a PyPI API token instead of Trusted Publishing, provide it to
`UV_PUBLISH_TOKEN` only for the publishing process and run `uv publish dist/*`.
Use a token scoped appropriately to this project; never put it in command-line
arguments or print it. PyPI account passwords cannot upload packages.
