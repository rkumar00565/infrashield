"""Passwordless SSH connectivity with pinned host keys.

Host keys are never auto-accepted: an operator must verify the fingerprint
and run `trust`. Connections use bounded timeouts and no retry loops.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass

import asyncssh

from .models import Asset

CONNECT_TIMEOUT = 10
COMMAND_TIMEOUT = 30
MAX_OUTPUT = 1_000_000


class HostKeyNotPinned(Exception):
    pass


@dataclass
class CommandResult:
    stdout: str
    stderr: str
    exit_status: int


async def fetch_host_key(host: str, port: int = 22) -> tuple[str, str]:
    """Return (openssh_public_key, sha256_fingerprint) offered by the server.
    Does not authenticate. Caller must have the operator verify it."""
    key = await asyncio.wait_for(asyncssh.get_server_host_key(host, port), CONNECT_TIMEOUT)
    pub = key.export_public_key("openssh").decode().strip()
    return pub, key.get_fingerprint("sha256")


def _client_options(asset: Asset, remediation: bool = False) -> dict:
    if not asset.host_key:
        raise HostKeyNotPinned(f"{asset.id}: host key not pinned; run `infrashield trust {asset.id}`")
    pinned = asyncssh.import_public_key(asset.host_key)
    opts: dict = {
        "host": asset.host,
        "port": asset.port,
        "username": asset.fix_username if remediation else asset.username,
        "known_hosts": ([pinned], [], []),
        "password": None,
        "kbdint_auth": False,
        "login_timeout": CONNECT_TIMEOUT,
    }
    if remediation:
        if not asset.fix_key_path:
            raise ValueError(f"{asset.id}: fix_key_path required for remediation access")
        opts["client_keys"] = [asset.fix_key_path]
        opts["agent_path"] = None
    elif asset.auth in ("key", "cert"):
        if not asset.key_path:
            raise ValueError(f"{asset.id}: key_path required for auth={asset.auth}")
        opts["client_keys"] = [asset.key_path]
        opts["agent_path"] = None
        if asset.auth == "cert":
            if not asset.cert_path:
                raise ValueError(f"{asset.id}: cert_path required for auth=cert")
            opts["client_keys"] = [(asset.key_path, asset.cert_path)]
    else:  # agent
        opts["client_keys"] = None
    return opts


async def connect(asset: Asset, remediation: bool = False) -> asyncssh.SSHClientConnection:
    return await asyncio.wait_for(asyncssh.connect(**_client_options(asset, remediation)), CONNECT_TIMEOUT + 5)


async def run(conn: asyncssh.SSHClientConnection, command: str, timeout: int = COMMAND_TIMEOUT,
              max_output: int = MAX_OUTPUT, input: str | None = None) -> CommandResult:
    """Run a fixed, reviewed command. Never interpolate untrusted values into it."""
    r = await asyncio.wait_for(conn.run(command, check=False, input=input), timeout)
    return CommandResult(
        stdout=str(r.stdout or "")[:max_output],
        stderr=str(r.stderr or "")[:max_output],
        exit_status=r.exit_status if r.exit_status is not None else -1,
    )


@dataclass
class Validation:
    asset_id: str
    ok: bool
    detail: str


async def validate(asset: Asset) -> Validation:
    try:
        conn = await connect(asset)
    except HostKeyNotPinned as e:
        return Validation(asset.id, False, str(e))
    except (asyncssh.Error, OSError, asyncio.TimeoutError, ValueError) as e:
        return Validation(asset.id, False, f"{type(e).__name__}: {e}")
    try:
        r = await run(conn, "id -un")
        return Validation(asset.id, r.exit_status == 0, f"connected as {r.stdout.strip()}")
    finally:
        conn.close()
