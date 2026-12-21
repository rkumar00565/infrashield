"""Managed SSH keypairs (private keys never leave this machine; mode 0600)."""
from __future__ import annotations

import os
from pathlib import Path

import asyncssh


def generate_keypair(path: Path, comment: str = "infrashield") -> str:
    """Create an ed25519 keypair at path / path.pub; refuses to overwrite. Returns the public key line."""
    if path.exists():
        raise FileExistsError(f"{path} exists")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = asyncssh.generate_private_key("ssh-ed25519", comment=comment)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key.export_private_key())
    pub = key.export_public_key().decode().strip()
    Path(f"{path}.pub").write_text(pub + "\n")
    return pub
