"""SQLite persistence for assets and findings."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .models import Asset, Cluster, Finding

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY,
  data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS clusters (
  id TEXT PRIMARY KEY,
  data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  profile TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT
);
CREATE TABLE IF NOT EXISTS scan_hosts (
  scan_id INTEGER NOT NULL REFERENCES scans(id),
  asset_id TEXT NOT NULL,
  reachable INTEGER NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, asset_id)
);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER REFERENCES scans(id),
  asset_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  status TEXT NOT NULL,
  severity TEXT NOT NULL,
  state TEXT NOT NULL,
  observed_at TEXT NOT NULL,
  data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_asset ON findings(asset_id, rule_id);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT ''
);
"""


class Store:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        if str(path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path))
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        cols = [r["name"] for r in self.db.execute("PRAGMA table_info(scans)")]
        if "tools" not in cols:  # migrate databases created before scan comparison
            with self.db:
                self.db.execute("ALTER TABLE scans ADD COLUMN tools TEXT NOT NULL DEFAULT ''")

    def close(self) -> None:
        self.db.close()

    # assets
    def upsert_asset(self, asset: Asset) -> None:
        with self.db:
            self.db.execute(
                "INSERT INTO assets(id, data) VALUES(?, ?) "
                "ON CONFLICT(id) DO UPDATE SET data=excluded.data",
                (asset.id, asset.model_dump_json()),
            )

    def get_asset(self, asset_id: str) -> Asset | None:
        row = self.db.execute("SELECT data FROM assets WHERE id=?", (asset_id,)).fetchone()
        return Asset.model_validate_json(row["data"]) if row else None

    def list_assets(self, group: str | None = None) -> list[Asset]:
        rows = self.db.execute("SELECT data FROM assets ORDER BY id").fetchall()
        assets = [Asset.model_validate_json(r["data"]) for r in rows]
        return [a for a in assets if group is None or group in a.groups]

    def upsert_cluster(self, c: Cluster) -> None:
        with self.db:
            self.db.execute("INSERT INTO clusters(id, data) VALUES(?, ?) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
                            (c.id, c.model_dump_json()))

    def list_clusters(self, group: str | None = None) -> list[Cluster]:
        rows = self.db.execute("SELECT data FROM clusters ORDER BY id").fetchall()
        cs = [Cluster.model_validate_json(r["data"]) for r in rows]
        return [c for c in cs if group is None or group in c.groups]

    # findings
    def start_scan(self, profile: str, tools: tuple[str, ...] = ()) -> int:
        with self.db:
            cur = self.db.execute(
                "INSERT INTO scans(profile, started_at, tools) VALUES(?, strftime('%Y-%m-%dT%H:%M:%fZ','now'), ?)",
                (profile, ",".join(tools)),
            )
        return int(cur.lastrowid)

    def add_scan_host(self, scan_id: int, asset_id: str, reachable: bool, detail: str = "") -> None:
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO scan_hosts VALUES(?,?,?,?)",
                            (scan_id, asset_id, int(reachable), detail))

    def scan_hosts(self, scan_id: int) -> list[dict]:
        rows = self.db.execute("SELECT * FROM scan_hosts WHERE scan_id=? ORDER BY asset_id", (scan_id,)).fetchall()
        return [dict(r) for r in rows]

    def list_scans(self) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()]

    def get_scan(self, scan_id: int) -> dict | None:
        row = self.db.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        return dict(row) if row else None

    def add_finding(self, scan_id: int, f: Finding) -> None:
        with self.db:
            self.db.execute(
                "INSERT INTO findings(scan_id, asset_id, rule_id, status, severity, state, observed_at, data) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (scan_id, f.asset_id, f.rule_id, f.status.value, f.severity.value,
                 f.state.value, f.observed_at.isoformat(), f.model_dump_json()),
            )

    def findings(self, scan_id: int) -> list[Finding]:
        rows = self.db.execute("SELECT data FROM findings WHERE scan_id=?", (scan_id,)).fetchall()
        return [Finding.model_validate(json.loads(r["data"])) for r in rows]

    def audit(self, actor: str, action: str, detail: str = "") -> None:
        with self.db:
            self.db.execute(
                "INSERT INTO audit(actor, action, detail) VALUES(?,?,?)", (actor, action, detail)
            )
