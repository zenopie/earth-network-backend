#!/usr/bin/env python3
"""Shared Akash .env loading and response redaction helpers for bin/ tools."""
from __future__ import annotations

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Matches KEY=<value> for mnemonics (multi-word), tokens (TUNNEL_TOKEN,
# CHAIN_EDGE_TOKEN), and API keys, stopping at JSON string boundaries,
# escaped newlines/quotes, brackets, or raw line ends.
_SECRET_RE = re.compile(
    r'([A-Z0-9_]*(?:MNEMONIC|TOKEN|API_KEY|PRIVATE_KEY|SECRET)[A-Z0-9_]*=)'
    r'(?:\\[^nr"]|[^"\\\]\r\n])*'
)


def load_env(repo: str = HERE, required: tuple[str, ...] = ()) -> dict[str, str]:
    """Read KEY=VALUE pairs from <repo>/.env without executing it as shell."""
    path = os.path.join(repo, ".env")
    if not os.path.exists(path):
        sys.exit(f"no {path} — it holds the secrets injected into the submitted SDL")
    env: dict[str, str] = {}
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            if k.startswith("export "):
                k = k[len("export "):].strip()
            v = v.strip()
            # Strip matching outer quotes the way `source .env` would, without
            # executing shell expansions or mangling inner quotes.
            if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
                v = v[1:-1]
            env[k] = v
    for key in required:
        if not env.get(key):
            sys.exit(f"{key} is not set in {path}")
    return env


def _strip_secret_fields(obj):
    if isinstance(obj, dict):
        return {
            k: "<redacted>" if k in ("manifest", "sdl") else _strip_secret_fields(v)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_strip_secret_fields(v) for v in obj]
    return obj


def redact(raw: str | bytes, limit: int | None = 800) -> str:
    """An error body with the secrets cut out (audit-5 L9 / R4-E-4).

    The Console API echoes the SDL and manifest in its errors, and both
    carry the injected GAS_WALLET_MNEMONIC, TUNNEL_TOKEN and CHAIN_EDGE_TOKEN.
    """
    text = raw if isinstance(raw, str) else raw.decode("utf-8", "replace")
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    if isinstance(parsed, (dict, list)):
        text = json.dumps(_strip_secret_fields(parsed))
    text = _SECRET_RE.sub(r"\1<redacted>", text)
    if limit is not None:
        return text[:limit]
    return text


def _cli() -> None:
    if len(sys.argv) < 2:
        sys.exit("usage: _akash.py <get-env KEY | redact [FILE] [LIMIT]>")
    cmd = sys.argv[1]
    if cmd == "get-env":
        if len(sys.argv) != 3:
            sys.exit("usage: _akash.py get-env KEY")
        sys.stdout.write(load_env().get(sys.argv[2], ""))
    elif cmd == "redact":
        path = sys.argv[2] if len(sys.argv) >= 3 else "-"
        limit = int(sys.argv[3]) if len(sys.argv) >= 4 else 800
        raw = sys.stdin.read() if path == "-" else open(path).read()
        sys.stdout.write(redact(raw, limit=limit))
    else:
        sys.exit(f"unknown subcommand: {cmd}")


if __name__ == "__main__":
    _cli()
