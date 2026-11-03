# Repository Guidelines

## Project Structure & Module Organization

`src/unix_pass_mcp/` contains the Python package. `server.py` registers FastMCP tools; `pass_cli.py` centralizes subprocess execution; `security.py` enforces validation and capability gates. Supporting modules handle store inspection, fields, OTP, git, agent interaction, errors, and auditing.

Tests live in `tests/unit/` and `tests/integration/`, with shared fixtures in `conftest.py` files. `pyproject.toml` defines packaging and tooling; `.github/workflows/ci.yml` defines CI. Read `CLAUDE.md` and the relevant `.claude/rules/` documents before changing tool behavior. `ROADMAP.md` tracks milestones.

## Build, Test, and Development Commands

- `uv sync --extra dev` — install runtime and development dependencies.
- `uv run unix-pass-mcp` — start the MCP server over stdio; runtime requires `pass` and GnuPG.
- `uv build` — build source and wheel distributions using Hatchling.
- `uv run ruff check` — run configured lint and import-order checks.
- `uv run ruff format --check` — check formatting; use `uv run ruff format` to apply it.
- `uv run pytest -q tests/unit` — run the fast unit suite.
- `PASS_MCP_INTEGRATION=1 uv run pytest -q tests/integration` — exercise real `pass` and GPG.

## Coding Style & Naming Conventions

Target Python 3.11+. Use four-space indentation, a 100-character line limit, type annotations, and existing module patterns. Use `snake_case` for modules, functions, and variables, and `PascalCase` for classes. Ruff configuration in `pyproject.toml` is authoritative.

## Testing Guidelines

Use pytest and pytest-asyncio; asyncio mode is automatic. Name files `test_*.py` and functions `test_<behavior>`. Add regression coverage for changed behavior, especially validation, capability gates, and sanitized errors. No numeric coverage threshold is configured. CI runs lint and both suites on Python 3.11–3.13.

Integration fixtures must create throwaway keys and isolated `GNUPGHOME` and `PASSWORD_STORE_DIR` directories. Never use contributors' real stores or keyrings.

## Commit & Pull Request Guidelines

Follow existing subjects: `feat: ...`, `fix: ...`, or `docs: ...`, with optional scope such as `docs(tools): ...`. Keep commits focused. PR descriptions should explain the behavior change, relevant security implications, validation commands and results, and related issues. Update architecture and API references when changing tools, error codes, or environment variables.

## Security & Configuration

Route every `pass` invocation through `pass_cli.run` or `run_or_raise`; keep production subprocess execution centralized. Validate names and allowed paths before execution. Preserve write, destructive, and network gates. Never log secret values or field contents; audit only action, entry name, and outcome.
