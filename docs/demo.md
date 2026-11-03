# Synthetic-store demonstration

![MCP tools operating on synthetic credentials](assets/demo.gif)

[Download the MP4](https://github.com/Neanderthal/unix-pass-mcp/releases/download/v0.2.0/demo.mp4)
· [Replay the asciicast](assets/demo.cast)

The 83-second video renders a transcript of real MCP calls. Readability pauses
are added during replay; this is not a recording of an AI independently completing
a website workflow. All accounts, passwords, and TOTP secrets are synthetic.

The session discovers 24 tools, checks health, finds a demo account, inspects
field names, reads a dummy password, and obtains a TOTP code. It also shows
`path_not_allowed` for an excluded name and `writes_disabled` for a mutation.

The script creates a temporary GPG keyring and store, then stops its temporary
GPG agent and removes those files. It uses an unprotected, disposable key. The
real-store GPG unlock flow is explained in a caption; no passphrase prompt is
simulated or bypassed on your real store.

## Reproduce

Requires the runtime prerequisites, `ffmpeg`, and Fontconfig. Run from a checkout:

```bash
uv sync --locked --extra dev
uv run python scripts/demo.py
uv run --no-project --with pillow python scripts/render_demo.py
```

The first command records real calls to `docs/assets/demo.cast`. The second
renders MP4/GIF files. Re-recording changes the synthetic TOTP code; its shared
secret is public example data and must never be used for a real account.

Returned credentials become available to the MCP host/model. Review scope and
host logging/caching before granting access to a real store.
