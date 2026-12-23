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
CREATE TABLE IF NOT EXISTS k8s_changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cluster_id TEXT NOT NULL,
  actor TEXT NOT NULL,
  proposal_key TEXT NOT NULL,
  title TEXT NOT NULL,
  before TEXT NOT NULL,
  status TEXT NOT NULL,
  ts TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE TABLE IF NOT EXISTS k8s_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cluster_id TEXT NOT NULL,
  mode TEXT NOT NULL,
  body TEXT NOT NULL,
  hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'proposed',
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
  approved_by TEXT,
  approved_at TEXT,
  note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS enroll_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  hash TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL DEFAULT '',
  environment TEXT NOT NULL DEFAULT 'unknown',
  groups TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
  expires_at TEXT NOT NULL,
  used_at TEXT,
  used_for TEXT
);
CREATE TABLE IF NOT EXISTS clusters (
  id TEXT PRIMARY KEY,
  data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS plans (
  id TEXT PRIMARY KEY,
  hash TEXT NOT NULL,
  body TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'proposed',
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  approved_by TEXT,
  approved_at TEXT,
  approved_hash TEXT
);
CREATE TABLE IF NOT EXISTS remediations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  plan_id TEXT NOT NULL,
  asset_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  status TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  job_id TEXT NOT NULL DEFAULT '',
  ts TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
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
CREATE TABLE IF NOT EXISTS inventory (
  scan_id INTEGER NOT NULL,
  asset_id TEXT NOT NULL,
  data TEXT NOT NULL,
  PRIMARY KEY (scan_id, asset_id)
);
CREATE TABLE IF NOT EXISTS skips (
  asset_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  component TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL,
  ts TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
  PRIMARY KEY (asset_id, rule_id, component)
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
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

    def delete_asset(self, asset_id: str) -> bool:
        with self.db:
            return self.db.execute("DELETE FROM assets WHERE id=?", (asset_id,)).rowcount > 0

    def record_k8s_change(self, cluster_id: str, actor: str, key: str, title: str, before: dict, status: str) -> int:
        import json
        with self.db:
            return self.db.execute("INSERT INTO k8s_changes(cluster_id, actor, proposal_key, title, before, status) VALUES(?,?,?,?,?,?)",
                                   (cluster_id, actor, key, title, json.dumps(before), status)).lastrowid

    def set_k8s_change_status(self, change_id: int, status: str) -> None:
        with self.db:
            self.db.execute("UPDATE k8s_changes SET status=? WHERE id=?", (status, change_id))

    def k8s_changes(self, cluster_id: str, limit: int = 50) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT * FROM k8s_changes WHERE cluster_id=? ORDER BY id DESC LIMIT ?", (cluster_id, limit))]

    def get_k8s_change(self, change_id: int) -> dict | None:
        r = self.db.execute("SELECT * FROM k8s_changes WHERE id=?", (change_id,)).fetchone()
        return dict(r) if r else None

    def add_k8s_request(self, cluster_id: str, mode: str, body: str, hash_: str, actor: str) -> int:
        with self.db:
            return self.db.execute("INSERT INTO k8s_requests(cluster_id, mode, body, hash, created_by) VALUES(?,?,?,?,?)",
                                   (cluster_id, mode, body, hash_, actor)).lastrowid

    def get_k8s_request(self, rid: int) -> dict | None:
        r = self.db.execute("SELECT * FROM k8s_requests WHERE id=?", (rid,)).fetchone()
        return dict(r) if r else None

    def k8s_requests(self, cluster_id: str, limit: int = 10) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT * FROM k8s_requests WHERE cluster_id=? ORDER BY id DESC LIMIT ?", (cluster_id, limit))]

    def update_k8s_request(self, rid: int, status: str, approver: str | None = None, note: str = "") -> None:
        with self.db:
            if approver:
                self.db.execute("UPDATE k8s_requests SET status=?, approved_by=?, approved_at=strftime('%Y-%m-%dT%H:%M:%SZ','now'), note=? WHERE id=?",
                                (status, approver, note, rid))
            else:
                self.db.execute("UPDATE k8s_requests SET status=?, note=? WHERE id=?", (status, note, rid))

    def add_enroll_token(self, hash_: str, label: str, env: str, groups: str, actor: str, ttl_minutes: int) -> None:
        with self.db:
            self.db.execute("INSERT INTO enroll_tokens(hash, label, environment, groups, created_by, expires_at) "
                            "VALUES(?,?,?,?,?, strftime('%Y-%m-%dT%H:%M:%SZ','now', ?))",
                            (hash_, label, env, groups, actor, f"+{int(ttl_minutes)} minutes"))

    def find_enroll_token(self, hash_: str) -> dict | None:
        """A token that is unused and unexpired, else None."""
        r = self.db.execute("SELECT * FROM enroll_tokens WHERE hash=? AND used_at IS NULL AND expires_at > strftime('%Y-%m-%dT%H:%M:%SZ','now')",
                            (hash_,)).fetchone()
        return dict(r) if r else None

    def consume_enroll_token(self, hash_: str, used_for: str) -> bool:
        """Atomic: exactly one caller can win."""
        with self.db:
            return self.db.execute("UPDATE enroll_tokens SET used_at=strftime('%Y-%m-%dT%H:%M:%SZ','now'), used_for=? WHERE hash=? AND used_at IS NULL "
                                   "AND expires_at > strftime('%Y-%m-%dT%H:%M:%SZ','now')", (used_for, hash_)).rowcount == 1

    def list_enroll_tokens(self, limit: int = 10) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT id, label, environment, created_by, created_at, expires_at, used_at, used_for FROM enroll_tokens ORDER BY id DESC LIMIT ?", (limit,))]

    def delete_cluster(self, cluster_id: str) -> bool:
        with self.db:
            return self.db.execute("DELETE FROM clusters WHERE id=?", (cluster_id,)).rowcount > 0

    def open_plans_for(self, target_id: str) -> list[str]:
        """Ids of proposed/approved plans that include this host."""
        import json
        out = []
        for r in self.db.execute("SELECT id, body FROM plans WHERE status IN ('proposed','approved')"):
            if any(i.get("asset_id") == target_id for i in json.loads(r["body"]).get("items", [])):
                out.append(r["id"])
        return out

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

    def add_inventory(self, scan_id: int, asset_id: str, data: dict) -> None:
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO inventory(scan_id, asset_id, data) VALUES(?,?,?)",
                            (scan_id, asset_id, json.dumps(data)))

    def get_inventory(self, scan_id: int, asset_id: str) -> dict | None:
        r = self.db.execute("SELECT data FROM inventory WHERE scan_id=? AND asset_id=?", (scan_id, asset_id)).fetchone()
        return json.loads(r["data"]) if r else None

    def get_setting(self, key: str, default=None):
        r = self.db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return json.loads(r["value"]) if r else default

    def set_setting(self, key: str, value) -> None:
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO settings(key, value) VALUES(?,?)", (key, json.dumps(value)))

    def add_skip(self, asset_id: str, rule_id: str, component: str, reason: str, actor: str) -> None:
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO skips(asset_id, rule_id, component, reason, actor) VALUES(?,?,?,?,?)",
                            (asset_id, rule_id, component, reason, actor))

    def remove_skip(self, asset_id: str, rule_id: str, component: str) -> None:
        with self.db:
            self.db.execute("DELETE FROM skips WHERE asset_id=? AND rule_id=? AND component=?", (asset_id, rule_id, component))

    def skips(self) -> dict[tuple[str, str, str], dict]:
        return {(r["asset_id"], r["rule_id"], r["component"]): dict(r) for r in self.db.execute("SELECT * FROM skips")}

    # plans
    def save_plan(self, hash_: str, body: str, actor: str) -> str:
        with self.db:
            n = self.db.execute("SELECT COUNT(*) FROM plans").fetchone()[0] + 1
            pid = f"PLAN-{n:03d}"
            self.db.execute("INSERT INTO plans(id, hash, body, created_by, created_at) VALUES(?,?,?,?,strftime('%Y-%m-%dT%H:%M:%f+00:00','now'))",
                            (pid, hash_, body, actor))
        return pid

    def get_plan(self, plan_id: str) -> dict | None:
        row = self.db.execute("SELECT * FROM plans WHERE id=?", (plan_id,)).fetchone()
        return dict(row) if row else None

    def approve_plan(self, plan_id: str, actor: str, hash_: str) -> None:
        with self.db:
            self.db.execute("UPDATE plans SET status='approved', approved_by=?, approved_hash=?, "
                            "approved_at=strftime('%Y-%m-%dT%H:%M:%f+00:00','now') WHERE id=?", (actor, hash_, plan_id))

    def set_plan_status(self, plan_id: str, status: str) -> None:
        with self.db:
            self.db.execute("UPDATE plans SET status=? WHERE id=?", (status, plan_id))

    def add_remediation(self, plan_id: str, asset_id: str, rule_id: str, status: str, detail: str, job_id: str) -> None:
        with self.db:
            self.db.execute("INSERT INTO remediations(plan_id, asset_id, rule_id, status, detail, job_id) VALUES(?,?,?,?,?,?)",
                            (plan_id, asset_id, rule_id, status, detail, job_id))

    def remediations(self, plan_id: str) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT * FROM remediations WHERE plan_id=? ORDER BY id", (plan_id,)).fetchall()]

    def audit(self, actor: str, action: str, detail: str = "") -> None:
        with self.db:
            self.db.execute(
                "INSERT INTO audit(actor, action, detail) VALUES(?,?,?)", (actor, action, detail)
            )
