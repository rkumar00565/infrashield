from datetime import datetime, timedelta, timezone

import pytest
from typer.testing import CliRunner

from infrashield import schedule as sc
from infrashield import scan
from infrashield.cli import app
from infrashield.models import Finding, Severity, Status
from infrashield.store import Store

UTC = timezone.utc


def S(**kw):
    d = dict(name="n", enabled=1, last_run_at=None, every_hours=None, daily_at=None, tz="UTC")
    d.update(kw)
    return d


def test_daily_due_logic_with_timezone_and_catchup():
    now = datetime(2026, 12, 22, 17, 0, tzinfo=UTC)                       # 22:30 IST
    s = S(daily_at="22:00", tz="Asia/Kolkata")                            # slot = 16:30 UTC today
    assert sc.is_due(s, now)                                               # never ran
    s["last_run_at"] = datetime(2026, 12, 22, 16, 31, tzinfo=UTC).isoformat()
    assert not sc.is_due(s, now)                                           # already ran this slot
    s["last_run_at"] = datetime(2026, 12, 22, 16, 29, tzinfo=UTC).isoformat()
    assert sc.is_due(s, now)                                               # ran before the slot
    early = datetime(2026, 12, 22, 16, 0, tzinfo=UTC)                      # 21:30 IST: today's slot not reached
    s["last_run_at"] = datetime(2026, 12, 21, 16, 31, tzinfo=UTC).isoformat()
    assert not sc.is_due(s, early)
    s["last_run_at"] = datetime(2026, 12, 10, tzinfo=UTC).isoformat()      # missed many days: due once
    assert sc.is_due(s, early)


def test_interval_and_disabled():
    now = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
    assert sc.is_due(S(every_hours=6, last_run_at=(now - timedelta(hours=6)).isoformat()), now)
    assert not sc.is_due(S(every_hours=6, last_run_at=(now - timedelta(hours=5)).isoformat()), now)
    assert not sc.is_due(S(every_hours=6, enabled=0), now)


def test_add_validation(tmp_path):
    s = Store(":memory:")
    base = dict(group=None, profile="p", tools="", daily_at="02:00", every_hours=None, tz="UTC", out_dir=tmp_path, actor="a")
    sc.add(s, "nightly", **base)
    for bad in (dict(name="../x"), dict(daily_at="2am"), dict(daily_at="2:00"), dict(every_hours=3), dict(daily_at=None),
                dict(tz="Mars/Base"), dict(tools="nmap")):
        args = {**base, "name": "ok", **bad}
        with pytest.raises(ValueError):
            sc.add(s, **args)
    assert [x["name"] for x in sc.list_all(s)] == ["nightly"]
    assert sc.set_enabled(s, "nightly", False, "a") and sc.list_all(s)[0]["enabled"] == 0
    assert sc.remove(s, "nightly", "a") and not sc.remove(s, "nightly", "a")


def fake_scan(sequence):
    """Replacement for execute_scan that persists one scripted scan per call."""
    it = iter(sequence)

    def run(store, group, profile, tools):
        fs = [Finding(asset_id="h", rule_id=r, status=st, severity=Severity.HIGH, title=r) for r, st in next(it)]
        return scan.persist(store, profile, [scan.HostResult("h", True, "", fs)], ()), 0
    return run


def test_run_due_writes_reports_compares_and_does_not_rerun(tmp_path, monkeypatch):
    s = Store(":memory:")
    sc.add(s, "nightly", group=None, profile="p", tools="", daily_at=None, every_hours=1, tz="UTC", out_dir=tmp_path / "o", actor="a")
    monkeypatch.setattr(sc, "execute_scan", fake_scan([[("R1", Status.FAIL), ("R2", Status.PASS)], [("R1", Status.PASS), ("R2", Status.FAIL)]]))
    t0 = datetime(2026, 12, 22, 0, 0, tzinfo=UTC)
    (r1,) = sc.run_due(s, t0)
    assert r1.exit_code == 0 and "no previous" in r1.detail and (tmp_path / "o" / f"scan-{r1.scan_id}.html").exists()
    assert sc.run_due(s, t0 + timedelta(minutes=30)) == []                 # not due yet
    (r2,) = sc.run_due(s, t0 + timedelta(hours=1))
    assert r2.exit_code == 1 and "1 new, 1 resolved" in r2.detail          # new failure -> exit 1
    assert (tmp_path / "o" / f"compare-{r1.scan_id}-{r2.scan_id}.html").exists()
    assert (tmp_path / "o" / f"compare-{r1.scan_id}-{r2.scan_id}.csv").exists()
    assert s.db.execute("SELECT COUNT(*) FROM audit WHERE action='schedule.run'").fetchone()[0] == 2


def test_failed_scan_is_recorded_and_other_schedules_still_run(tmp_path, monkeypatch):
    s = Store(":memory:")
    for n in ("a", "b"):
        sc.add(s, n, group=None, profile="p", tools="", daily_at=None, every_hours=1, tz="UTC", out_dir=tmp_path / n, actor="x")
    good = fake_scan([[("R1", Status.PASS)]])
    calls = []

    def run(store, group, profile, tools):
        calls.append(1)
        if len(calls) == 1:
            raise ValueError("no assets or clusters match this schedule")
        return good(store, group, profile, tools)
    monkeypatch.setattr(sc, "execute_scan", run)
    rs = sc.run_due(s, datetime(2026, 12, 22, tzinfo=UTC))
    assert [r.exit_code for r in rs] == [2, 0] and "scan failed" in rs[0].detail


def test_lock_prevents_overlap_and_cli(tmp_path, monkeypatch):
    import fcntl
    db = tmp_path / "t.db"
    s = Store(str(db))
    sc.init(s)
    with open(str(db) + ".schedule.lock", "w") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        assert sc.run_due(s) is None
        assert CliRunner().invoke(app, ["schedule", "run-due", "--db", str(db)]).exit_code == 2
    r = CliRunner()
    assert r.invoke(app, ["schedule", "add", "nightly", "--daily-at", "02:00", "--db", str(db)]).exit_code == 0
    assert r.invoke(app, ["schedule", "add", "bad", "--db", str(db)]).exit_code == 2
    assert "nightly" in r.invoke(app, ["schedule", "list", "--db", str(db)]).output
    assert r.invoke(app, ["schedule", "run-due", "--db", str(db)]).exit_code == 2     # due, but no assets -> recorded failure
    out = r.invoke(app, ["schedule", "crontab", "--db", str(db)]).output
    assert "schedule run-due" in out and "*/15" in out
