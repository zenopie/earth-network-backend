#!/usr/bin/env python3
"""Create a NEW Akash lease for the backend, and point .env's DSEQ at it.

    bin/create.py <tag> --provider <akash1...>

deploy.sh only updates a lease in place. This is for the times one has to be
replaced — a resource change, or a host that cannot run what the image needs.
The second is why it exists: `earthd gas-check` links Barretenberg's prebuilt
verifier, which uses ADX, and a Haswell Xeon (no ADX) dies with "Illegal
instruction" on the first instruction. Akash cannot filter bids by CPU feature,
so the provider is named explicitly, and should be one already seen to run
earthd — the chain's own provider is.

A new lease is a new state volume: the grant history, and with it today's
per-passport and daily limits, starts empty. Close the old lease yourself once
the new one serves (DELETE /v1/deployments/<dseq>); until then both connectors
share the tunnel and Cloudflare splits requests between them.

The Console API facts are the ones earth-network-deploy/bin/create.sh learned:
create answers 201, and POST /v1/leases wants manifest and leases at the top
level.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

_BIN = os.path.dirname(os.path.abspath(__file__))
if _BIN not in sys.path:
    sys.path.insert(0, _BIN)

from _akash import HERE, load_env, redact  # noqa: E402

API = "https://console-api.akash.network/v1"


def call(method: str, path: str, key: str, body=None) -> tuple[int, dict]:
    req = urllib.request.Request(API + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None)
    req.add_header("x-api-key", key)
    req.add_header("content-type", "application/json")
    req.add_header("user-agent", "curl/8.7.1")  # Cloudflare refuses urllib's
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            return resp.status, json.load(resp)
    except urllib.error.HTTPError as exc:
        return exc.code, {"error": redact(exc.read().decode(errors="replace"))}


def dig(o, key):
    if isinstance(o, dict):
        if key in o:
            return o[key]
        o = list(o.values())
    if isinstance(o, list):
        for v in o:
            r = dig(v, key)
            if r is not None:
                return r
    return None


def update_env_dseq(path: str, dseq: str) -> str:
    """Back up .env to .env.bak (0o600), update or append DSEQ, and atomically replace."""
    with open(path) as fh:
        raw = fh.read()
    bak = path + ".bak"
    bak_fd = os.open(bak, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.chmod(bak, 0o600)
        with os.fdopen(bak_fd, "w") as bfh:
            bfh.write(raw)
            bfh.flush()
            os.fsync(bfh.fileno())
    except BaseException:
        raise

    lines = raw.splitlines()
    old = ""
    found = False
    new_lines = []
    for line in lines:
        if line.startswith("DSEQ="):
            if not found:
                old = line.split("=", 1)[1]
                new_lines.append(f"DSEQ={dseq}")
                found = True
            else:
                new_lines.append(line)
        else:
            new_lines.append(line)
    if not found:
        new_lines.append(f"DSEQ={dseq}")

    parent = os.path.dirname(os.path.abspath(path))
    tmp_fd, tmp_path = tempfile.mkstemp(prefix=".env.tmp.", dir=parent)
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(tmp_fd, "w") as tfh:
            tfh.write("\n".join(new_lines) + "\n")
            tfh.flush()
            os.fsync(tfh.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise
    return old


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tag")
    ap.add_argument("--provider", required=True)
    ap.add_argument("--deposit", type=float, default=5)
    a = ap.parse_args()
    e = load_env(HERE, required=("AKASH_API_KEY",))
    key = e["AKASH_API_KEY"]

    digest = subprocess.check_output([os.path.join(HERE, "bin/digest.sh"), a.tag], text=True).strip()
    with tempfile.TemporaryDirectory() as work:
        sdl_path = os.path.join(work, "sdl.yaml")
        subprocess.check_call([sys.executable, os.path.join(HERE, "bin/build-sdl.py"), HERE, sdl_path, digest])
        sdl = open(sdl_path).read()

    code, created = call("POST", "/deployments", key, {"data": {"sdl": sdl, "deposit": a.deposit}})
    if code // 100 != 2:
        sys.exit(f"create failed (http {code}): {created}")
    dseq, manifest, owner = str(dig(created, "dseq")), dig(created, "manifest"), dig(created, "owner")
    print("created deployment", dseq)

    bid = None
    for _ in range(36):
        _, bids = call("GET", f"/bids/{dseq}", key)
        for x in bids.get("data", []) or []:
            b = x.get("bid", x)
            bid_id = b.get("bid_id") or b.get("id") or {}
            if bid_id.get("provider") == a.provider:
                bid = bid_id
        if bid:
            break
        time.sleep(5)
    if not bid:
        sys.exit(f"{a.provider} did not bid on {dseq}; close it (DELETE /v1/deployments/{dseq}) and try another")

    code, lease = call("POST", "/leases", key, {"manifest": manifest, "leases": [{
        "owner": owner, "dseq": dseq, "gseq": bid.get("gseq", 1), "oseq": bid.get("oseq", 1), "provider": a.provider,
    }]})
    if code // 100 != 2:
        sys.exit(f"lease failed (http {code}): {lease}")
    print(f"leased {dseq} on {a.provider}")

    path = os.path.join(HERE, ".env")
    old = update_env_dseq(path, dseq)
    print(f"DSEQ in .env: {old or '(unset)'} -> {dseq}. Close {old} once {dseq} serves.")


if __name__ == "__main__":
    main()
