"""Inventory import from YAML, CSV and loosely structured TXT.

Passwordless only: any record asking for password authentication is rejected
with a clear message instead of being imported, and password-looking values
are never stored.
"""
from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from pydantic import ValidationError

from .models import Asset, Cluster

MAX_BYTES = 5 * 1024 * 1024

HEADER_ALIASES = {
    "id": "id", "asset_id": "id",
    "name": "name", "server": "name", "hostname_label": "name",
    "host": "host", "ip": "host", "ip_address": "host", "address": "host", "hostname": "host",
    "port": "port", "ssh_port": "port",
    "user": "username", "username": "username", "login": "username",
    "auth": "auth", "authentication": "auth", "auth_method": "auth",
    "key": "key_path", "key_path": "key_path", "identity_file": "key_path",
    "cert": "cert_path", "cert_path": "cert_path",
    "fix_key": "fix_key_path", "fix_key_path": "fix_key_path", "fix_user": "fix_username", "fix_username": "fix_username",
    "jump": "jump_host", "jump_host": "jump_host", "bastion": "jump_host",
    "env": "environment", "environment": "environment",
    "groups": "groups", "group": "groups",
    "roles": "roles", "role": "roles",
}

AUTH_ALIASES = {
    "key": "key", "ssh key": "key", "ssh-key": "key", "sshkey": "key", "private key": "key",
    "cert": "cert", "certificate": "cert", "ssh certificate": "cert",
    "agent": "agent", "ssh agent": "agent", "ssh-agent": "agent",
}
PASSWORD_WORDS = {"password", "pass", "passwd", "pwd"}


@dataclass
class ImportResult:
    assets: list[Asset] = field(default_factory=list)
    rejected: list[tuple[str, str]] = field(default_factory=list)  # (label, reason)
    warnings: list[str] = field(default_factory=list)
    clusters: list[Cluster] = field(default_factory=list)


def _slug(text: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "-", text.strip().lower()).strip("-")
    return s or "asset"


def _listify(v) -> list[str]:
    if v is None or v == "":
        return []
    if isinstance(v, list):
        return [str(x).strip() for x in v if str(x).strip()]
    return [p.strip() for p in re.split(r"[;,|]", str(v)) if p.strip()]


def _build(raw: dict, label: str, res: ImportResult) -> None:
    rec: dict = {}
    for k, v in raw.items():
        key = HEADER_ALIASES.get(str(k).strip().lower().replace(" ", "_"))
        if key is None:
            if str(k).strip().lower() in PASSWORD_WORDS:
                res.warnings.append(f"{label}: password column ignored (never imported)")
            continue
        if v is None or v == "":
            continue
        rec[key] = v
    auth_raw = str(rec.pop("auth", "key")).strip().lower()
    if auth_raw in PASSWORD_WORDS or auth_raw.startswith("password"):
        res.rejected.append((label, "password authentication is not supported; provide key, cert or agent access"))
        return
    if auth_raw not in AUTH_ALIASES:
        res.rejected.append((label, f"unknown authentication method '{auth_raw}'"))
        return
    rec["auth"] = AUTH_ALIASES[auth_raw]
    for lk in ("groups", "roles"):
        if lk in rec:
            rec[lk] = _listify(rec[lk])
    if "host" not in rec:
        res.rejected.append((label, "missing host/IP"))
        return
    if "name" not in rec:
        rec["name"] = label
    rec.setdefault("id", _slug(str(rec["name"])))
    if "port" in rec:
        try:
            rec["port"] = int(rec["port"])
        except ValueError:
            res.rejected.append((label, f"invalid port '{rec['port']}'"))
            return
    try:
        res.assets.append(Asset(**rec))
    except (ValidationError, TypeError) as e:
        res.rejected.append((label, str(e).splitlines()[0] if str(e) else "invalid record"))


def _dedupe(res: ImportResult) -> None:
    seen: dict[str, Asset] = {}
    out: list[Asset] = []
    for a in res.assets:
        if a.id in seen:
            res.warnings.append(f"duplicate id '{a.id}' skipped (host {a.host})")
            continue
        seen[a.id] = a
        out.append(a)
    res.assets = out


def parse_yaml(text: str) -> ImportResult:
    res = ImportResult()
    data = yaml.safe_load(text)
    if isinstance(data, dict):
        for i, c in enumerate(data.get("clusters") or []):
            label = str(c.get("id") or c.get("name") or f"cluster {i}") if isinstance(c, dict) else f"cluster {i}"
            try:
                if not isinstance(c, dict) or "kubeconfig" not in c:
                    raise ValueError("cluster needs an 'id' and a 'kubeconfig' path")
                if any(k in c for k in ("token", "password", "client_key", "certificate_authority_data")):
                    raise ValueError("credentials must live in the kubeconfig file, not the inventory")
                res.clusters.append(Cluster(**{**c, "groups": _listify(c.get("groups"))}))
            except (ValidationError, ValueError, TypeError) as e:
                res.rejected.append((label, str(e).splitlines()[0]))
    items = data.get("assets", []) if isinstance(data, dict) else data
    if items is None and isinstance(data, dict):
        items = []
    if not isinstance(items, list):
        res.rejected.append(("file", "expected a list of assets or an 'assets:' key"))
        return res
    for i, item in enumerate(items):
        if not isinstance(item, dict):
            res.rejected.append((f"item {i}", "not a mapping"))
            continue
        _build(item, str(item.get("name") or item.get("id") or f"item {i}"), res)
    _dedupe(res)
    return res


def parse_csv(text: str) -> ImportResult:
    res = ImportResult()
    for i, row in enumerate(csv.DictReader(io.StringIO(text)), start=1):
        _build(row, str(row.get("name") or row.get("Name") or row.get("host") or f"row {i}"), res)
    _dedupe(res)
    return res


_KV = re.compile(r"^\s*([A-Za-z][A-Za-z _-]*?)\s*[:=]\s*(.+?)\s*$")


def parse_txt(text: str) -> ImportResult:
    """Blocks separated by blank lines; first bare line is the server name,
    other lines are `Label: value`."""
    res = ImportResult()
    for block in re.split(r"\n\s*\n", text.strip()):
        rec: dict = {}
        for line in block.splitlines():
            if not line.strip():
                continue
            m = _KV.match(line)
            if m:
                rec[m.group(1)] = m.group(2)
            elif "name" not in rec:
                rec["name"] = line.strip()
        if rec:
            _build(rec, str(rec.get("name", "unnamed")), res)
    _dedupe(res)
    return res


def load_file(path: str | Path) -> ImportResult:
    p = Path(path)
    if p.stat().st_size > MAX_BYTES:
        raise ValueError("inventory file too large")
    text = p.read_text(encoding="utf-8")
    suffix = p.suffix.lower()
    if suffix in (".yml", ".yaml", ".json"):
        return parse_yaml(text)
    if suffix == ".csv":
        return parse_csv(text)
    if suffix in (".txt", ""):
        return parse_txt(text)
    raise ValueError(f"unsupported inventory type '{suffix}' (xlsx comes later)")
