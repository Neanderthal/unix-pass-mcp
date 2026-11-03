#!/usr/bin/env bash
# Run from a project where you want this MCP connection configured.
set -euo pipefail
claude mcp add unix-pass \
  -e 'PASS_MCP_ALLOWED_PATHS=web/*' \
  -- uvx --from unix-pass-mcp==0.2.1 unix-pass-mcp
