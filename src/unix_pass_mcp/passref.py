"""`passref run` — resolve `passref:` references into a child process, never the model.

The exposure this closes: ordinarily an agent must call `show`, receive the
plaintext, and splice it into a command — so the secret lands in the model's
context, the host transcript, and the provider's logs. `passref run` lets the
agent keep a *reference* in the command it emits:

    passref run --env GH_TOKEN=passref:ci/github/token -- gh release upload …

The agent's shell records only `passref:ci/github/token`. This launcher
resolves the reference locally (through the same `pass_cli` chokepoint and the
same `PASS_MCP_ALLOWED_PATHS` allowlist the MCP server uses), injects the value
into the child's environment (or stdin), execs the command, and streams the
child's output back with the resolved value redacted.

Scope of the guarantee (read this before trusting it):
    * The secret never enters the model transcript — that is the whole point
      and it holds.
    * The secret *does* live in the child's environment, visible via
      /proc/<pid>/environ to other processes of the same user. That is the same
      trust boundary as `pass` itself.
    * Output redaction is best-effort defence against a command that echoes the
      value (an agent captures child stdout and feeds it back to the model). It
      matches the exact bytes we injected; a command that re-encodes the secret
      (base64, URL-escape, …) defeats it. This launcher does not — and cannot —
      stop a hostile command from exfiltrating a secret it was handed. Gate the
      commands you let an agent run; this is not a sandbox.

Reference grammar:
    passref:<pass-name>            → line 1 (the password)
    passref:<pass-name>#<field>    → a `Key: value` metadata field (case-insensitive)
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import TextIO

from . import fields, pass_cli, security
from .errors import NotFound, PassError

_PREFIX = "passref:"
# Don't redact values shorter than this: replacing a 1-3 char string everywhere
# mangles unrelated output more than it protects. Such values are warned about.
_MIN_REDACT_LEN = 4


class UsageError(Exception):
    """Argument-level error. Maps to exit code 2, like argparse."""


@dataclass(frozen=True)
class EnvRef:
    name: str
    ref: str


@dataclass(frozen=True)
class ParsedArgs:
    env_refs: tuple[EnvRef, ...]
    stdin_ref: str | None
    redact: bool
    command: tuple[str, ...]


def parse_ref(ref: str) -> tuple[str, str | None]:
    """Split `passref:<name>[#field]` into (pass-name, field-or-None)."""
    if not ref.startswith(_PREFIX):
        raise UsageError(f"reference must start with {_PREFIX!r}: {ref!r}")
    body = ref[len(_PREFIX) :]
    name, sep, field = body.partition("#")
    if not name:
        raise UsageError(f"reference is missing a pass-name: {ref!r}")
    return name, (field if sep else None)


def resolve_ref(ref: str) -> str:
    """Decrypt the referenced entry and return the requested value.

    Validates the name and enforces PASS_MCP_ALLOWED_PATHS exactly as the MCP
    server does, so an injected `passref:personal/banking` is refused when the
    launcher is scoped — same mechanics, same boundary.
    """
    name, field = parse_ref(ref)
    security.validate_pass_name(name)
    security.assert_path_allowed(name)
    result = pass_cli.run_or_raise(["show", name])
    entry = fields.parse(result.stdout)
    if field is None:
        return entry.password
    value = entry.get_field(field)
    if value is None:
        raise NotFound(f"entry {name!r} has no field {field!r}")
    return value


def _parse_args(argv: list[str]) -> ParsedArgs:
    if not argv or argv[0] != "run":
        raise UsageError("usage: passref run [--env NAME=passref:…] [--stdin passref:…] -- CMD …")
    rest = argv[1:]
    if "--" not in rest:
        raise UsageError("missing '--' separator before the command")
    split = rest.index("--")
    opts, command = rest[:split], rest[split + 1 :]
    if not command:
        raise UsageError("no command given after '--'")

    env_refs: list[EnvRef] = []
    stdin_ref: str | None = None
    redact = True
    i = 0
    while i < len(opts):
        opt = opts[i]
        if opt in ("--env", "-e"):
            if i + 1 >= len(opts):
                raise UsageError(f"{opt} requires NAME=passref:… argument")
            spec = opts[i + 1]
            name, sep, ref = spec.partition("=")
            if not sep or not name:
                raise UsageError(f"--env expects NAME=passref:…, got {spec!r}")
            env_refs.append(EnvRef(name=name, ref=ref))
            i += 2
        elif opt == "--stdin":
            if i + 1 >= len(opts):
                raise UsageError("--stdin requires a passref:… argument")
            stdin_ref = opts[i + 1]
            i += 2
        elif opt == "--no-redact":
            redact = False
            i += 1
        else:
            raise UsageError(f"unknown option {opt!r}")

    if not env_refs and stdin_ref is None:
        raise UsageError("nothing to inject: pass at least one --env or --stdin")
    return ParsedArgs(
        env_refs=tuple(env_refs), stdin_ref=stdin_ref, redact=redact, command=tuple(command)
    )


def _redactor(secrets: dict[str, str]) -> Callable[[str], str]:
    """Build a function that masks each injected value in a line of output."""
    # Longest-first so an overlapping value can't leave a tail behind.
    items = sorted(secrets.items(), key=lambda kv: len(kv[0]), reverse=True)

    def mask(line: str) -> str:
        for value, placeholder in items:
            line = line.replace(value, placeholder)
        return line

    return mask


def _pump(src: Iterable[str], dst: TextIO, mask: Callable[[str], str]) -> None:
    for line in src:
        dst.write(mask(line))
        dst.flush()


def _run_command(args: ParsedArgs) -> int:
    child_env = dict(os.environ)
    redactions: dict[str, str] = {}

    for env_ref in args.env_refs:
        value = resolve_ref(env_ref.ref)
        child_env[env_ref.name] = value
        if args.redact:
            _register_redaction(redactions, value, f"«{env_ref.name}»")

    stdin_data: str | None = None
    if args.stdin_ref is not None:
        stdin_data = resolve_ref(args.stdin_ref)
        if args.redact:
            _register_redaction(redactions, stdin_data, "«stdin»")

    mask = _redactor(redactions) if redactions else (lambda line: line)

    try:
        proc = subprocess.Popen(
            list(args.command),
            env=child_env,
            stdin=subprocess.PIPE if stdin_data is not None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
    except FileNotFoundError:
        sys.stderr.write(f"passref: command not found: {args.command[0]}\n")
        return 127

    out = threading.Thread(target=_pump, args=(proc.stdout, sys.stdout, mask))
    err = threading.Thread(target=_pump, args=(proc.stderr, sys.stderr, mask))
    out.start()
    err.start()
    if stdin_data is not None and proc.stdin is not None:
        proc.stdin.write(stdin_data)
        proc.stdin.close()
    out.join()
    err.join()
    return proc.wait()


def _register_redaction(redactions: dict[str, str], value: str, placeholder: str) -> None:
    if len(value) < _MIN_REDACT_LEN:
        sys.stderr.write(
            f"passref: warning: injected value for {placeholder} is shorter than "
            f"{_MIN_REDACT_LEN} chars; not redacting from output to avoid mangling it.\n"
        )
        return
    redactions[value] = placeholder


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    try:
        parsed = _parse_args(argv)
    except UsageError as exc:
        sys.stderr.write(f"passref: {exc}\n")
        return 2
    try:
        return _run_command(parsed)
    except PassError as exc:
        # Resolution failed (bad name, out of scope, decrypt error, …). The
        # message never contains a secret — see pass_cli stderr sanitization.
        sys.stderr.write(f"passref: {exc.code}: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
