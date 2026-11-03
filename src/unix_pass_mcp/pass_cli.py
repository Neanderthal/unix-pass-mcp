"""Single chokepoint for invoking the `pass` binary.

Nothing else in the package may import `subprocess`. Adding `pass` calls
elsewhere will break the security model documented in
`.claude/rules/architecture.md` §6.2.
"""

from __future__ import annotations

import math
import os
import re
import shutil
import signal
import subprocess
import threading
import time
from collections.abc import Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from .errors import (
    AgentUnavailable,
    AlreadyExists,
    GpgError,
    NotFound,
    PassError,
    StoreMisconfigured,
    Timeout,
)

# Env vars that pass(1) reads. We only ever propagate these from the caller's
# environment — never anything else — so an MCP-host env leak can't affect
# pass behaviour beyond what's explicitly documented.
#
# Deliberately omitted: PASSWORD_STORE_GPG_OPTS. It is interpolated raw into
# every gpg invocation `pass` makes — flags like --output, --recipient, or
# --keyring are enough for an attacker who controls the env to redirect
# decryption output or re-encrypt to themselves. Anyone who genuinely needs
# custom gpg flags can wrap the gpg binary with their own shim on PATH.
_PASS_ENV_PASSTHROUGH = (
    "PASSWORD_STORE_DIR",
    "PASSWORD_STORE_KEY",
    "PASSWORD_STORE_UMASK",
    "PASSWORD_STORE_GENERATED_LENGTH",
    "PASSWORD_STORE_CHARACTER_SET",
    "PASSWORD_STORE_CHARACTER_SET_NO_SYMBOLS",
    "PASSWORD_STORE_SIGNING_KEY",
    "PASSWORD_STORE_ENABLE_EXTENSIONS",
    "PASSWORD_STORE_EXTENSIONS_DIR",
    "GNUPGHOME",
    "HOME",
    "PATH",
    "LANG",
    "LC_ALL",
    "TERM",
    "GPG_TTY",
)


@dataclass(frozen=True)
class CommandResult:
    args: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str


def find_pass_binary() -> str:
    path = shutil.which("pass")
    if path is None:
        raise StoreMisconfigured(
            "`pass` binary not found on PATH; install zx2c4/password-store",
        )
    return path


def build_env(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in _PASS_ENV_PASSTHROUGH}
    # Default umask to 077 if caller hasn't pinned one. Architecture §6.7.
    env.setdefault("PASSWORD_STORE_UMASK", "077")
    if extra:
        env.update(extra)
    return env


def run(
    args: list[str],
    *,
    stdin: str | None = None,
    timeout: float | None = None,
    env_extra: Mapping[str, str] | None = None,
    check: bool = False,
) -> CommandResult:
    """Invoke `pass <args...>` with shell=False and a strict env.

    Never raises on non-zero exit unless `check=True`; callers map exit codes
    to specific PassError subclasses where they have context.
    """
    timeout = configured_timeout() if timeout is None else timeout
    binary = find_pass_binary()
    full = [binary, *args]
    env = build_env(env_extra)
    # Detach the child from our stdin when the caller has nothing to send.
    # FastMCP's stdio transport carries JSON-RPC frames on this fd; if `pass`
    # (or any tool it spawns) ever read a byte, it would corrupt the protocol.
    # When `input` is supplied, subprocess.run sets stdin=PIPE itself.
    extra: dict[str, Any] = {}
    if stdin is None:
        extra["stdin"] = subprocess.DEVNULL
    try:
        proc = execute(
            full,
            input=stdin,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
            check=False,
            **extra,
        )
    except subprocess.TimeoutExpired as exc:
        raise Timeout(f"`pass {args[0] if args else ''}` timed out after {timeout}s") from exc

    result = CommandResult(
        args=tuple(full),
        returncode=proc.returncode,
        stdout=proc.stdout or "",
        stderr=_sanitize_stderr(proc.stderr or ""),
    )
    if check and result.returncode != 0:
        raise GpgError(f"pass exited {result.returncode}: {result.stderr.strip()[:400]}")
    return result


def _sanitize_stderr(text: str) -> str:
    """Drop anything that looks like armored GPG output and truncate.

    Cheap defense against accidental secret echo via stderr.
    """
    safe_lines = []
    in_block = False
    for line in text.splitlines():
        if "-----BEGIN" in line:
            in_block = True
            continue
        if "-----END" in line:
            in_block = False
            continue
        if in_block:
            continue
        safe_lines.append(line)
    out = "\n".join(safe_lines)
    return out[:2000]


def gpg_has_secret_key(gpg_id: str, *, timeout: float = 5.0) -> bool:
    """True iff gpg can find at least one secret key matching `gpg_id`.

    `gpg_id` may be an email, fingerprint, or short key ID — gpg resolves them
    all. Used as a pre-flight check before re-encrypting the store with a new
    key, so we never silently lock the user out.
    """
    binary = shutil.which("gpg")
    if binary is None:
        return False
    try:
        proc = execute(
            [binary, "--list-secret-keys", "--with-colons", gpg_id],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False
    if proc.returncode != 0:
        return False
    # `gpg --list-secret-keys --with-colons` prints `sec:` records when secret
    # keys are found; nothing if not.
    return any(line.startswith("sec:") for line in proc.stdout.splitlines())


def gpg_agent_available(timeout: float = 2.0) -> bool:
    """True iff `gpg-connect-agent /bye` exits 0."""
    binary = shutil.which("gpg-connect-agent")
    if binary is None:
        return False
    try:
        proc = execute(
            [binary, "/bye"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False
    return proc.returncode == 0


def map_error(args: list[str], result: CommandResult) -> PassError:
    """Translate a non-zero `pass` exit into a typed PassError.

    `args` is the argv passed to `run` (excluding the binary). Pattern-matches
    on stderr; falls back to a generic GpgError. Stderr has already been
    sanitized of armored blocks by `_sanitize_stderr`.
    """
    stderr = result.stderr.strip()
    lower = stderr.lower()
    if "is not in the password store" in lower or "no such file" in lower:
        return NotFound(stderr or "entry not found")
    if "already exists" in lower or "would overwrite" in lower:
        return AlreadyExists(stderr or "entry already exists")
    if "no secret key" in lower or "decryption failed" in lower:
        return GpgError(stderr or "decryption failed")
    if "gpg-agent" in lower or "no pinentry" in lower or "inappropriate ioctl" in lower:
        return AgentUnavailable(
            f"{stderr or 'gpg-agent unavailable'} — call the `unlock_agent` tool "
            f"to pop a desktop password dialog (zenity/kdialog) and warm the cache, "
            f"or set PASS_MCP_REQUIRE_AGENT=0 to bypass the check"
        )
    return GpgError(f"pass {' '.join(args[:1])} exited {result.returncode}: {stderr[:400]}")


def run_or_raise(
    args: list[str],
    *,
    stdin: str | None = None,
    timeout: float | None = None,
) -> CommandResult:
    """Run pass and raise the appropriate PassError on non-zero exit."""
    result = run(args, stdin=stdin, timeout=timeout)
    if result.returncode != 0:
        raise map_error(args, result)
    return result


_VERSION_RE = re.compile(r"v\d+\.\d+(?:\.\d+)?")


def pass_version() -> str | None:
    try:
        result = run(["--version"], timeout=3.0)
    except (StoreMisconfigured, Timeout):
        return None
    match = _VERSION_RE.search(result.stdout)
    return match.group(0) if match else None


def configured_timeout(name: str = "PASS_MCP_TIMEOUT_SECONDS", *, default: float = 15.0) -> float:
    try:
        value = float(os.environ.get(name, str(default)))
    except ValueError as exc:
        raise StoreMisconfigured(f"{name} must be a positive finite number") from exc
    if not math.isfinite(value) or value <= 0:
        raise StoreMisconfigured(f"{name} must be a positive finite number")
    return value


def grep_lines(
    body: str, pattern: str, *, case_insensitive: bool = False, timeout: float = 15.0
) -> list[str]:
    binary = shutil.which("grep")
    if binary is None:
        raise StoreMisconfigured("`grep` binary not found on PATH")
    args = [binary, "--color=never"]
    if case_insensitive:
        args.append("-i")
    args.extend(["--", pattern])
    try:
        result = execute(
            args,
            input=body,
            text=True,
            capture_output=True,
            env=build_env(),
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise Timeout("grep exceeded its time budget") from exc
    if result.returncode not in (0, 1):
        raise PassError("invalid grep pattern or search failure", code="invalid_argument")
    return result.stdout.splitlines()


CANCELLATION: ContextVar[threading.Event | None] = ContextVar("pass_mcp_cancellation", default=None)


def check_cancelled() -> None:
    event = CANCELLATION.get()
    if event is not None and event.is_set():
        raise PassError("tool execution cancelled", code="cancelled")


def execute(args: list[str], *, timeout: float, **kwargs: Any) -> subprocess.CompletedProcess:
    """Keep subprocess groups bounded and reap them when an MCP call is cancelled."""
    check_cancelled()
    if CANCELLATION.get() is None:
        return subprocess.run(args, timeout=timeout, **kwargs)
    input_text = kwargs.pop("input", None)
    kwargs.pop("capture_output", None)
    check = kwargs.pop("check", False)
    kwargs["stdin"] = subprocess.PIPE if input_text is not None else subprocess.DEVNULL
    kwargs["stdout"] = subprocess.PIPE
    kwargs["stderr"] = subprocess.PIPE
    kwargs["start_new_session"] = os.name == "posix"
    deadline = time.monotonic() + timeout
    with subprocess.Popen(args, **kwargs) as process:
        try:
            while True:
                check_cancelled()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(args, timeout)
                try:
                    stdout, stderr = process.communicate(
                        input=input_text, timeout=min(0.1, remaining)
                    )
                    break
                except subprocess.TimeoutExpired:
                    input_text = None
        except BaseException:
            if os.name == "posix":
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            else:
                process.kill()
            process.communicate()
            raise
    result = subprocess.CompletedProcess(args, process.returncode, stdout, stderr)
    if check:
        result.check_returncode()
    return result
