"""Scheduled scans, driven by an external timer (cron / systemd) calling `schedule run-due`.

No daemon: the schedule lives in the DB, the timer just asks "what is due?". A schedule is due when
its latest planned slot has passed and it has not run since (a missed slot runs once, not repeatedly).
Each run: scan -> HTML report -> comparison with the schedule's previous scan (HTML + CSV).
"""
from __future__ import annotations

import asyncio
import fcntl
import re
from dataclasses import dataclass
from datetime import datetime, time, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from . import adapters, compare as comparing, engine, export, report, scan as scanner
from .store import Store

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SCHEMA = """
CREATE TABLE IF NOT EXISTS schedules (
  name TEXT PRIMARY KEY, group_name TEXT, profile TEXT NOT NULL, tools TEXT NOT NULL DEFAULT '',
  daily_at TEXT, every_hours INTEGER, tz TEXT NOT NULL DEFAULT 'UTC', out_dir TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1, last_run_at TEXT, last_scan_id INTEGER, last_result TEXT NOT NULL DEFAULT ''
);
"""


def init(store: Store) -> None:
    store.db.executescript(SCHEMA)


@dataclass
class Result:
    name: str
    scan_id: int | None
    exit_code: int          # 0 clean, 1 new failures, 2 incomplete or error
    detail: str


def add(store: Store, name: str, *, group: str | None, profile: str, tools: str, daily_at: str | None,
        every_hours: int | None, tz: str, out_dir: Path, actor: str) -> None:
    init(store)
    if not NAME_RE.match(name):
        raise ValueError("name must be letters, digits, . _ - (max 64)")
    if bool(daily_at) == bool(every_hours):
        raise ValueError("give exactly one of --daily-at HH:MM or --every-hours N")
    if daily_at:
        try:
            time.fromisoformat(daily_at)
        except ValueError:
            raise ValueError("--daily-at must be HH:MM") from None
        if len(daily_at) != 5:
            raise ValueError("--daily-at must be HH:MM")
    if every_hours is not None and not 1 <= every_hours <= 24 * 31:
        raise ValueError("--every-hours must be 1..744")
    try:
        ZoneInfo(tz)
    except Exception:
        raise ValueError(f"unknown timezone {tz}") from None
    bad = [t for t in tools.split(",") if t.strip() and t.strip() not in adapters.ADAPTERS]
    if bad:
        raise ValueError(f"unknown tool(s): {', '.join(bad)}")
    with store.db:
        store.db.execute("INSERT OR REPLACE INTO schedules(name, group_name, profile, tools, daily_at, every_hours, tz, out_dir) "
                         "VALUES(?,?,?,?,?,?,?,?)", (name, group, profile, tools, daily_at, every_hours, tz, str(out_dir)))
    store.audit(actor, "schedule.add", f"{name} group={group} daily_at={daily_at} every_hours={every_hours} tz={tz}")


def list_all(store: Store) -> list[dict]:
    init(store)
    return [dict(r) for r in store.db.execute("SELECT * FROM schedules ORDER BY name")]


def remove(store: Store, name: str, actor: str) -> bool:
    init(store)
    with store.db:
        n = store.db.execute("DELETE FROM schedules WHERE name=?", (name,)).rowcount
    if n:
        store.audit(actor, "schedule.remove", name)
    return bool(n)


def set_enabled(store: Store, name: str, on: bool, actor: str) -> bool:
    init(store)
    with store.db:
        n = store.db.execute("UPDATE schedules SET enabled=? WHERE name=?", (int(on), name)).rowcount
    if n:
        store.audit(actor, "schedule.enable" if on else "schedule.disable", name)
    return bool(n)


def is_due(s: dict, now: datetime) -> bool:
    if not s["enabled"]:
        return False
    last = datetime.fromisoformat(s["last_run_at"]) if s["last_run_at"] else None
    if s["every_hours"]:
        return last is None or now - last >= timedelta(hours=s["every_hours"])
    tz = ZoneInfo(s["tz"])
    local = now.astimezone(tz)
    h, m = map(int, s["daily_at"].split(":"))
    slot = local.replace(hour=h, minute=m, second=0, microsecond=0)
    if slot > local:
        slot -= timedelta(days=1)
    return last is None or last < slot.astimezone(timezone.utc)


def execute_scan(store: Store, group: str | None, profile: str, tools: str, only: str | None = None, on_event=None) -> tuple[int, int]:
    """Run a scan like `infrashield scan`; returns (scan_id, count of unreachable hosts/clusters)."""
    assets, clusters = store.list_assets(group), store.list_clusters(group)
    if only:
        ids = {x.strip() for x in only.split(",") if x.strip()}
        assets, clusters = [a for a in assets if a.id in ids], [c for c in clusters if c.id in ids]
    if not assets and not clusters:
        raise ValueError("no assets or clusters match this schedule")
    tool_list = tuple(t.strip() for t in tools.split(",") if t.strip())
    rules = engine.load_rules()
    if "kube-bench" in tool_list:
        from . import adapters
        pin = store.get_setting("kube_bench")
        adapters.KUBE_BENCH_INPUT = f"{pin['version']} {pin['sha256']['amd64']} {pin['sha256']['arm64']}" if pin else None
    total, done = len(assets) + len(clusters), [0]

    def finished(r) -> None:
        done[0] += 1
        if on_event is None:
            return
        n_fail = sum(f.status.value == "FAIL" for f in r.findings or [])
        problem = getattr(on_event, "problem", on_event.line)   # makes the job end as failed when the log supports it
        if r.reachable:
            on_event.line(f"{r.asset_id}: done, {n_fail} failing checks")
            for f in r.findings or []:
                if f.rule_id == "IMAGE-SCAN-FAILED":
                    problem(f"{r.asset_id}: image {f.component} could not be scanned ({f.actual})")
                elif f.rule_id == "KUBE-BENCH-AVAILABLE":
                    problem(f"{r.asset_id}: CIS benchmark (kube-bench) did not run: {f.actual}")
                elif f.rule_id == "OSCAP-AVAILABLE":
                    problem(f"{r.asset_id}: CIS Linux benchmark (OpenSCAP) did not run: {f.actual}")
                elif f.rule_id == "LYNIS-AVAILABLE":
                    problem(f"{r.asset_id}: Lynis audit did not run: {f.actual}")
                elif f.rule_id == "LYNIS-INDEX":
                    ly = [x for x in r.findings if x.rule_id.startswith("LYNIS-") and x.status.value == "FAIL"]
                    on_event.line(f"{r.asset_id}: {f.tool} hardening index {f.actual}; {sum(x.actual == 'warning' for x in ly)} "
                                  f"warnings, {sum(x.actual == 'suggestion' for x in ly)} suggestions")
            oc = [f for f in r.findings or [] if f.rule_id.startswith("OSCAP-") and f.rule_id != "OSCAP-AVAILABLE"]
            if oc:
                on_event.line(f"{r.asset_id}: CIS Linux {oc[0].tool}: {sum(f.status.value == 'PASS' for f in oc)} pass, "
                              f"{sum(f.status.value == 'FAIL' for f in oc)} fail, {sum(f.status.value == 'NOT_APPLICABLE' for f in oc)} not applicable")
            kb = [f for f in r.findings or [] if f.rule_id.startswith("KB-")]
            if kb:
                on_event.line(f"{r.asset_id}: CIS benchmark {kb[0].tool}: {sum(f.status.value == 'PASS' for f in kb)} pass, "
                              f"{sum(f.status.value == 'FAIL' for f in kb)} fail, {sum(f.status.value == 'NOT_TESTED' for f in kb)} manual")
        else:
            problem(f"{r.asset_id}: UNREACHABLE, not scanned ({r.detail[:120]})")
        on_event.progress(done[0], total, r.asset_id)

    if on_event is not None:
        on_event.line(f"Scanning {len(assets)} host(s) and {len(clusters)} cluster(s)" + (f" with {tools}" if tools else "") + "; read-only")
        on_event.progress(0, total, "connecting")
    results = asyncio.run(scanner.scan_all(assets, rules, tools=tool_list, on_done=finished)) if assets else []
    if clusters:
        results += asyncio.run(scanner.scan_clusters(clusters, rules, on_done=finished))
    return scanner.persist(store, profile, results, tool_list), sum(1 for r in results if not r.reachable)


def run_one(store: Store, s: dict, now: datetime) -> Result:
    name = s["name"]
    try:
        sid, down = execute_scan(store, s["group_name"], s["profile"], s["tools"])
    except Exception as e:  # recorded, never crashes the other schedules
        detail = f"scan failed: {type(e).__name__}: {e}"
        _finish(store, name, now, s["last_scan_id"], detail, keep_last=True)
        return Result(name, None, 2, detail)
    out = Path(s["out_dir"])
    out.mkdir(parents=True, exist_ok=True)
    (out / f"scan-{sid}.html").write_text(report.render(store, sid), encoding="utf-8")
    (out / f"scan-{sid}.csv").write_text(export.findings_csv(store, sid), encoding="utf-8")
    code, detail = (2 if down else 0), (f"{down} host(s) unreachable" if down else "no previous scan to compare")
    prev = s["last_scan_id"]
    if prev:
        c = comparing.compare(store, prev, sid)
        (out / f"compare-{prev}-{sid}.html").write_text(comparing.render_html(store, c), encoding="utf-8")
        (out / f"compare-{prev}-{sid}.csv").write_text(export.comparison_csv(c), encoding="utf-8")
        n = c.counts()
        detail = f"{n['new']} new, {n['resolved']} resolved, {n['persistent']} persistent, {n['unknown']} unknown"
        code = 1 if n["new"] else (2 if (n["unknown"] or n["coverage_lost"] or n["hosts_not_compared"] or down) else 0)
    _finish(store, name, now, sid, detail)
    return Result(name, sid, code, detail)


def _finish(store: Store, name: str, now: datetime, scan_id, detail: str, keep_last: bool = False) -> None:
    with store.db:
        store.db.execute("UPDATE schedules SET last_run_at=?, last_scan_id=?, last_result=? WHERE name=?",
                         (now.astimezone(timezone.utc).isoformat(), scan_id, detail, name))
    store.audit("scheduler", "schedule.run", f"{name} scan={scan_id} {detail}")


def run_due(store: Store, now: datetime | None = None, only: str | None = None) -> list[Result] | None:
    """Run every due schedule. Returns None if another run-due already holds the lock."""
    init(store)
    now = now or datetime.now(timezone.utc)
    lock_path = Path(str(store.path) + ".schedule.lock") if str(store.path) != ":memory:" else None
    lock = None
    if lock_path:
        lock = open(lock_path, "w")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            lock.close()
            return None
    try:
        due = [s for s in list_all(store) if (only is None or s["name"] == only) and is_due(s, now)]
        return [run_one(store, s, now) for s in due]
    finally:
        if lock:
            lock.close()


def crontab_line(db: Path, python: str = "infrashield", every_minutes: int = 15) -> str:
    return f"*/{every_minutes} * * * * cd {db.resolve().parent.parent} && {python} schedule run-due --db {db.resolve()} >> .infrashield/schedule.log 2>&1"
