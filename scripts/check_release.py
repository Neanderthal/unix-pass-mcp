"""Check release versions, registry ownership metadata, and example syntax."""

import argparse
import json
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag")
    args = parser.parse_args()
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    manifest = json.loads((ROOT / "server.json").read_text())
    version = project["version"]
    if args.tag is not None and args.tag != f"v{version}":
        raise SystemExit("release tag does not match pyproject.toml")
    if manifest["version"] != version or manifest["packages"][0]["version"] != version:
        raise SystemExit("registry and package versions differ")
    if f"mcp-name: {manifest['name']}" not in (ROOT / "README.md").read_text():
        raise SystemExit("README lacks registry ownership verification metadata")
    package_version = re.search(
        r'__version__ = "([^"]+)"', (ROOT / "src/unix_pass_mcp/__init__.py").read_text()
    )
    if package_version is None or package_version.group(1) != version:
        raise SystemExit("package __version__ differs")
    tomllib.loads((ROOT / "examples/clients/codex.toml").read_text())
    json.loads((ROOT / "examples/clients/claude-desktop.json").read_text())
    print(f"Release metadata, ownership marker, and client examples agree on {version}")


if __name__ == "__main__":
    main()
