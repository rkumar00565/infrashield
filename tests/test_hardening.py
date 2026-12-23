import json
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

import pytest

from infrashield import engine, hardening, scan
from infrashield.collectors import Fact
from infrashield.models import Asset, Finding, Severity, Status
from infrashield.store import Store

NOW = datetime(2026, 12, 22, 17, 0, tzinfo=timezone.utc)      # 22:30 in Asia/Kolkata
WINDOW = dict(window="22:00-06:00", tz="Asia/Kolkata")
FIXABLE = ["SSH-005", "NET-002", "FIL-001"]


# ---------- catalog consistency: a fix must actually make its own rule PASS ----------
def test_every_fix_satisfies_its_own_rule():
    rules = {r.id: r for r in engine.load_rules()}
    for rid, fix in hardening.load_fixes().items():
        r = rules[rid]
        parts = fix.line.split()
        if fix.action == "sysctl":
            facts = {"sysctl": Fact(f"{parts[1]} = {parts[2]}\n", ok=True)}
        elif fix.action == "sshd":
            facts = {"sshd_config": Fact(f"{parts[1]} {parts[2]}\n", ok=True)}
        else:
            facts = {"file_perms": Fact(f"{parts[2]} {parts[3]} root {parts[1]}\n", ok=True)}
        facts["roles"] = Fact("nginx\nhaproxy\nkubelet\nk8s-control-plane\netcd\nrke2\n", ok=True)
        out = engine.evaluate(Asset(id="x", host="h"), facts, [r])[0]
        assert out.status == Status.PASS, (rid, fix.line, out.actual)


def test_catalog_excludes_dangerous_rules_and_helper_allowlist_matches():
    ids = hardening.load_fixes().keys()
    for risky in ["SSH-001", "SSH-002", "NET-001", "KUB-001", "APS-001", "CLU-001", "PKG-001", "ACC-001", "SVC-003", "FIL-009"]:
        assert risky not in ids
    assert set(hardening.allowlist()) == {f.line for f in hardening.load_fixes().values()}


# ---------- fixtures ----------
def make_store(hosts=("a", "b", "c"), fixable=FIXABLE, fix_key=True):
    s = Store(":memory:")
    results = []
    for h in hosts:
        s.upsert_asset(Asset(id=h, host=f"10.0.0.{ord(h[0]) % 200}", host_key_fingerprint=f"SHA256:{h}",
                             fix_key_path="/k" if fix_key else None, groups=["prod"]))
        fs = [Finding(asset_id=h, rule_id=r, status=Status.FAIL, severity=Severity.MEDIUM, title=r, actual="bad") for r in fixable]
        fs.append(Finding(asset_id=h, rule_id="ACC-001", status=Status.FAIL, severity=Severity.CRITICAL, title="no fix", actual="x"))
        results.append(scan.HostResult(h, True, findings=fs))
    return s, scan.persist(s, "p", results)


def approved_plan(s, scan_id, **kw):
    body, _ = hardening.build_plan(s, scan_id, **kw)
    p = hardening.create_plan(s, body, "alice")
    return hardening.approve_plan(s, p["id"], "bob")


class FakeHost:
    def __init__(self, rules, **flags):
        self.status = {r: Status.FAIL for r in rules}
        self.flags = flags
        self.calls = []


class FakeSession:
    def __init__(self, asset, host):
        self.asset, self.host = asset, host

    async def fresh_findings(self, rule_ids):
        self.host.calls.append("fresh")
        st = self.host.status
        if self.host.flags.get("verify_fails") and "applied" in self.host.calls and "rollback" not in self.host.calls:
            return {r: Finding(asset_id=self.asset.id, rule_id=r, status=Status.FAIL, severity=Severity.LOW, title=r) for r in rule_ids}
        return {r: Finding(asset_id=self.asset.id, rule_id=r, status=st[r], severity=Severity.LOW, title=r) for r in rule_ids if r in st}

    async def helper(self, sub, stdin=""):
        h = self.host
        h.calls.append(sub)
        if sub == "check":
            return hardening.parse_helper_output(f"CAP version 1\nCAP sshd_include {'no' if h.flags.get('no_include') else 'yes'}\n"
                                                 f"CAP lock {'busy' if h.flags.get('busy') else 'free'}\nDONE check\n", 0)
        if sub == "apply":
            if h.flags.get("apply_error"):
                return hardening.parse_helper_output("ERR boom\nERR failed or interrupted; rolling back job x\n", 1)
            h.calls.append("applied")
            h.stdin = stdin
            for rid, fix in hardening.load_fixes().items():
                if fix.line in stdin:
                    h.status[rid] = Status.PASS
            return hardening.parse_helper_output("OK something\nDONE apply j\n", 0)
        if sub == "rollback":
            for r in h.status:
                h.status[r] = Status.FAIL
            return hardening.parse_helper_output("DONE rollback j\n" if not h.flags.get("rollback_fails") else "ERR nope\n",
                                                 0 if not h.flags.get("rollback_fails") else 1)

    async def new_sessions_ok(self):
        self.host.calls.append("sessions")
        return "fix account cannot open a new session" if self.host.flags.get("lockout") else None


class FakeExecutor:
    def __init__(self, hosts):
        self.hosts, self.opened = hosts, []

    @asynccontextmanager
    async def session(self, asset):
        self.opened.append(asset.id)
        if self.hosts[asset.id].flags.get("unreachable"):
            raise ConnectionError("no route")
        yield FakeSession(asset, self.hosts[asset.id])


def executor(hosts=("a", "b", "c"), flags=None):
    flags = flags or {}
    rules = [r for r in FIXABLE]
    return FakeExecutor({h: FakeHost(rules, **flags.get(h, {})) for h in hosts})


async def run_apply(s, plan, ex, **kw):
    args = dict(actor="carol", expect_hash=plan["hash"][:12], now=NOW, **WINDOW)
    args.update(kw)
    return await hardening.apply_plan(s, plan["id"], ex, **args)


# ---------- plan building ----------
def test_plan_only_contains_fixable_failures_and_ready_hosts():
    s, sid = make_store()
    s.upsert_asset(Asset(id="nokey", host="1.1.1.1", host_key_fingerprint="SHA256:z"))      # no fix key
    body, warns = hardening.build_plan(s, sid)
    assert {i["rule_id"] for i in body["items"]} == set(FIXABLE) and {i["asset_id"] for i in body["items"]} == {"a", "b", "c"}
    s2, sid2 = make_store(fix_key=False)
    body2, warns2 = hardening.build_plan(s2, sid2)
    assert body2["items"] == [] and any("fix_key_path" in w for w in warns2)
    with pytest.raises(ValueError, match="nothing to fix"):
        hardening.create_plan(s2, body2, "alice")


def test_impact_and_filters():
    s, sid = make_store(fixable=["SSH-005", "NET-005"])
    low, _ = hardening.build_plan(s, sid)
    med, _ = hardening.build_plan(s, sid, max_impact="medium")
    assert {i["rule_id"] for i in low["items"]} == {"SSH-005"} and {i["rule_id"] for i in med["items"]} == {"SSH-005", "NET-005"}
    only_a, _ = hardening.build_plan(s, sid, assets=["a"], max_impact="medium")
    assert {i["asset_id"] for i in only_a["items"]} == {"a"}


# ---------- approval, hash, window ----------
def test_four_eyes_and_hash_tamper_and_expiry():
    s, sid = make_store()
    body, _ = hardening.build_plan(s, sid)
    p = hardening.create_plan(s, body, "alice")
    with pytest.raises(ValueError, match="four-eyes"):
        hardening.approve_plan(s, p["id"], "alice")
    hardening.approve_plan(s, p["id"], "bob")
    # tamper with the stored body after approval
    evil = json.loads(p["body"])
    evil["items"][0]["line"] = "file /etc/passwd 777 root"
    s.db.execute("UPDATE plans SET body=? WHERE id=?", (json.dumps(evil, sort_keys=True), p["id"]))
    plan = s.get_plan(p["id"])
    import asyncio
    with pytest.raises(ValueError, match="hash"):
        asyncio.run(run_apply(s, plan, executor()))


async def test_refusals(monkeypatch):
    s, sid = make_store()
    body, _ = hardening.build_plan(s, sid)
    raw = hardening.create_plan(s, body, "alice")
    with pytest.raises(ValueError, match="not approved"):
        await run_apply(s, raw, executor())
    plan = hardening.approve_plan(s, raw["id"], "bob")
    with pytest.raises(ValueError, match="--hash"):
        await run_apply(s, plan, executor(), expect_hash="deadbeefdead")
    with pytest.raises(ValueError, match="--hash"):
        await run_apply(s, plan, executor(), expect_hash=plan["hash"][:4])
    with pytest.raises(ValueError, match="maintenance window"):
        await run_apply(s, plan, executor(), now=NOW.replace(hour=9))
    with pytest.raises(ValueError, match="maintenance window"):
        await run_apply(s, plan, executor(), window=None)
    with pytest.raises(ValueError, match="--reason"):
        await run_apply(s, plan, executor(), now=NOW.replace(hour=9), force_window=True)
    with pytest.raises(ValueError, match="older than 24 hours"):
        await run_apply(s, plan, executor(), now=datetime.now(timezone.utc) + timedelta(days=2))
    s.upsert_asset(Asset(id="a", host="10.0.0.9", host_key_fingerprint="SHA256:CHANGED", fix_key_path="/k"))
    with pytest.raises(ValueError, match="host key changed"):
        await run_apply(s, plan, executor())


def test_window_math():
    w = hardening.parse_window("22:00-06:00")
    assert hardening.in_window(NOW, w, "Asia/Kolkata")                       # 22:30 IST
    assert hardening.in_window(NOW.replace(hour=22), w, "UTC") and hardening.in_window(NOW.replace(hour=3), w, "UTC")
    assert not hardening.in_window(NOW.replace(hour=12), w, "UTC")
    assert hardening.in_window(NOW.replace(hour=10), hardening.parse_window("09:00-17:00"), "UTC")
    with pytest.raises(ValueError):
        hardening.parse_window("late")


# ---------- rollout behaviour ----------
async def test_happy_path_canary_first_and_records_everything():
    s, sid = make_store()
    plan = approved_plan(s, sid)
    ex = executor()
    reports = await run_apply(s, plan, ex, canary="b")
    assert ex.opened[0] == "b" and {r.status for r in reports} == {"verified"}
    assert all(h.calls.count("applied") == 1 and "rollback" not in h.calls for h in ex.hosts.values())
    assert s.get_plan(plan["id"])["status"] == "completed"
    rows = s.remediations(plan["id"])
    assert {r["status"] for r in rows} == {"verified"} and len(rows) == 9
    assert all(r["job_id"].startswith("PLAN-001-") for r in rows)
    assert any(a for a in s.db.execute("SELECT * FROM audit WHERE action='apply.finish'"))


async def test_canary_failure_halts_and_never_touches_other_hosts():
    s, sid = make_store()
    plan = approved_plan(s, sid)
    ex = executor(flags={"a": {"verify_fails": True}})
    reports = {r.asset_id: r for r in await run_apply(s, plan, ex)}
    assert reports["a"].status == "rolled_back" and "verification failed" in reports["a"].detail
    assert reports["b"].status == reports["c"].status == "not_attempted"
    assert ex.opened == ["a"]                                   # nobody else was even connected to
    assert "rollback" in ex.hosts["a"].calls and s.get_plan(plan["id"])["status"] == "halted"


async def test_lockout_check_triggers_rollback_using_the_old_session():
    s, sid = make_store(hosts=("a",))
    plan = approved_plan(s, sid)
    ex = executor(hosts=("a",), flags={"a": {"lockout": True}})
    (r,) = await run_apply(s, plan, ex)
    assert r.status == "rolled_back" and "cannot open a new session" in r.detail
    assert ex.hosts["a"].calls.index("rollback") > ex.hosts["a"].calls.index("sessions")


async def test_failed_rollback_is_loud():
    s, sid = make_store(hosts=("a",))
    plan = approved_plan(s, sid)
    ex = executor(hosts=("a",), flags={"a": {"verify_fails": True, "rollback_fails": True}})
    (r,) = await run_apply(s, plan, ex)
    assert r.status == "failed" and "manual recovery" in r.detail


async def test_helper_apply_error_is_failed_and_halts():
    s, sid = make_store()
    plan = approved_plan(s, sid)
    ex = executor(flags={"a": {"apply_error": True}})
    reports = {r.asset_id: r for r in await run_apply(s, plan, ex)}
    assert reports["a"].status == "failed" and reports["b"].status == "not_attempted"


async def test_stale_finding_is_skipped_not_applied():
    s, sid = make_store(hosts=("a",))
    plan = approved_plan(s, sid)
    ex = executor(hosts=("a",))
    ex.hosts["a"].status.update({r: Status.PASS for r in FIXABLE})       # fixed by someone else since the scan
    (r,) = await run_apply(s, plan, ex)
    assert r.status == "skipped" and all(i.detail == "already compliant" for i in r.items)
    assert "apply" not in ex.hosts["a"].calls


async def test_sshd_fix_skipped_without_include_and_busy_host_not_touched():
    s, sid = make_store(hosts=("a", "b"))
    plan = approved_plan(s, sid)
    ex = executor(hosts=("a", "b"), flags={"a": {"no_include": True}, "b": {"busy": True}})
    reports = {r.asset_id: r for r in await run_apply(s, plan, ex, batch_size=1)}
    assert any(i.rule_id == "SSH-005" and i.status == "skipped" for i in reports["a"].items)
    assert reports["a"].status == "verified" and "SSH-005" not in ex.hosts["a"].stdin
    assert reports["b"].status in ("failed", "not_attempted")


async def test_unreachable_host_is_a_recorded_failure():
    s, sid = make_store(hosts=("a", "b"))
    plan = approved_plan(s, sid)
    ex = executor(hosts=("a", "b"), flags={"a": {"unreachable": True}})
    reports = {r.asset_id: r for r in await run_apply(s, plan, ex)}
    assert reports["a"].status == "failed" and "no route" in reports["a"].detail and reports["b"].status == "not_attempted"


async def test_dry_run_changes_nothing_and_works_before_approval():
    s, sid = make_store()
    body, _ = hardening.build_plan(s, sid)
    plan = hardening.create_plan(s, body, "alice")
    ex = executor()
    reports = await run_apply(s, plan, ex, dry_run=True, window=None, now=NOW.replace(hour=9))
    assert {r.status for r in reports} == {"dry_run"}
    assert all("apply" not in h.calls for h in ex.hosts.values())
    assert s.get_plan(plan["id"])["status"] == "proposed" and s.remediations(plan["id"]) == []


async def test_force_window_is_audited_and_rollback_plan():
    s, sid = make_store(hosts=("a", "b"))
    plan = approved_plan(s, sid)
    ex = executor(hosts=("a", "b"))
    await run_apply(s, plan, ex, now=NOW.replace(hour=9), force_window=True, reason="CHG-123 emergency")
    assert s.db.execute("SELECT detail FROM audit WHERE action='apply.force_window'").fetchone()[0].endswith("CHG-123 emergency")
    reports = await hardening.rollback_plan(s, plan["id"], ex, actor="carol", asset_id="b")
    assert [r.asset_id for r in reports] == ["b"] and reports[0].status == "rolled_back"
    assert "rollback" in ex.hosts["b"].calls and "rollback" not in ex.hosts["a"].calls
    with pytest.raises(ValueError, match="no applied"):
        await hardening.rollback_plan(s, plan["id"], ex, actor="carol", asset_id="zzz")


def test_parse_helper_output():
    r = hardening.parse_helper_output("CAP a b\nOK x\nSKIP y\nDONE apply j\n", 0)
    assert r.success and r.caps == {"a": "b"} and r.skipped == ["y"]
    assert not hardening.parse_helper_output("OK x\n", 0).success                     # no DONE
    assert not hardening.parse_helper_output("OK x\nERR bad\nDONE apply\n", 0).success
    assert not hardening.parse_helper_output("DONE apply\n", 1).success
