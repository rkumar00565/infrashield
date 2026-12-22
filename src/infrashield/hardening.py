"""Hardening engine: fix catalog, plans, approvals, rollout orchestration.

Design points (see README):
  * Fixes are typed actions derived from reviewed rules; the target helper only accepts exactly those.
  * A plan is a hashed snapshot. Approval records the hash; apply refuses if the plan differs,
    the approval is stale, the maintenance window is closed, or a host key changed.
  * Per host: re-check the finding is still failing, apply all-or-nothing, confirm fresh SSH
    sessions still work, re-assess, and roll back on any doubt. One canary host goes first.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta, timezone
from importlib import resources
from zoneinfo import ZoneInfo

import yaml

from . import collectors, connectivity, engine, scan
from .models import Asset, Finding, Rule, Status
from .store import Store

IMPACT_ORDER = {"low": 0, "medium": 1}
APPROVAL_VALID = timedelta(hours=24)
HELPER = "/usr/local/libexec/infrashield/apply"
SEV_ORDER = ["critical", "high", "medium", "low", "info"]


# ---------------------------------------------------------------- fix catalog
@dataclass(frozen=True)
class Fix:
    rule_id: str
    action: str   # sysctl | sshd | file
    line: str     # exact helper protocol line (also the allowlist entry)
    impact: str


def _derive(rule: Rule, action: str, impact: str) -> Fix:
    e = rule.expected
    if action == "sysctl" and rule.check == "sysctl_equals":
        line = f"sysctl {e['key']} {e['allowed'][0]}"
    elif action == "sshd" and rule.check == "sshd_option":
        val = e["allowed"][0] if "allowed" in e else e["max"]
        line = f"sshd {e['option'].lower()} {str(val).lower()}"
    elif action == "file" and rule.check == "file_mode" and "path" in e:
        line = f"file {e['path']} {e['max_mode']} {e.get('owner', 'root')}"
    else:
        raise ValueError(f"rule {rule.id} cannot be turned into a '{action}' fix")
    return Fix(rule.id, action, line, impact)


def load_fixes(rules: list[Rule] | None = None) -> dict[str, Fix]:
    rules = rules if rules is not None else engine.load_rules()
    by_id = {r.id: r for r in rules}
    cat = yaml.safe_load((resources.files("infrashield.policies") / "fixes.yml").read_text(encoding="utf-8"))
    out: dict[str, Fix] = {}
    for action, tiers in cat.items():
        for impact, ids in tiers.items():
            for rid in ids:
                if rid not in by_id:
                    raise ValueError(f"fixes.yml references unknown rule {rid}")
                if rid in out:
                    raise ValueError(f"fixes.yml lists {rid} twice")
                if impact not in IMPACT_ORDER:
                    raise ValueError(f"bad impact '{impact}'")
                out[rid] = _derive(by_id[rid], action, impact)
    return out


def allowlist(fixes: dict[str, Fix] | None = None) -> list[str]:
    return sorted({f.line for f in (fixes or load_fixes()).values()})


# ---------------------------------------------------------------- plans
def canonical_hash(body: dict) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def build_plan(store: Store, scan_id: int, *, group: str | None = None, assets: list[str] | None = None,
               rule_ids: list[str] | None = None, max_impact: str = "low", min_severity: str = "info") -> tuple[dict, list[str]]:
    """Return (plan body, warnings). Only FAIL findings with a fix, on hosts ready for remediation."""
    if not store.get_scan(scan_id):
        raise ValueError(f"unknown scan {scan_id}")
    fixes, warnings = load_fixes(), []
    inv = {a.id: a for a in store.list_assets(group)}
    items, fps = [], {}
    for f in store.findings(scan_id):
        fix = fixes.get(f.rule_id)
        if f.status != Status.FAIL or not fix or f.asset_id not in inv:
            continue
        if assets and f.asset_id not in assets or rule_ids and f.rule_id not in rule_ids:
            continue
        if IMPACT_ORDER[fix.impact] > IMPACT_ORDER[max_impact] or SEV_ORDER.index(f.severity.value) > SEV_ORDER.index(min_severity):
            continue
        a = inv[f.asset_id]
        if not a.host_key_fingerprint or not a.fix_key_path:
            msg = f"{a.id}: skipped (host key not pinned or fix_key_path not set)"
            if msg not in warnings:
                warnings.append(msg)
            continue
        fps[a.id] = a.host_key_fingerprint
        items.append({"asset_id": a.id, "rule_id": f.rule_id, "severity": f.severity.value, "title": f.title,
                      "impact": fix.impact, "line": fix.line, "observed": f.actual})
    items.sort(key=lambda i: (i["asset_id"], i["rule_id"]))
    body = {"version": 1, "scan_id": scan_id, "max_impact": max_impact, "items": items, "host_keys": fps}
    return body, warnings


def _actor_check(store: Store, plan_id: str):
    p = store.get_plan(plan_id)
    if not p:
        raise ValueError(f"unknown plan {plan_id}")
    return p


def create_plan(store: Store, body: dict, actor: str) -> dict:
    if not body["items"]:
        raise ValueError("nothing to fix: no failing findings with an automated fix")
    plan_id = store.save_plan(canonical_hash(body), json.dumps(body, sort_keys=True), actor)
    store.audit(actor, "plan.create", f"{plan_id} {canonical_hash(body)[:12]} {len(body['items'])} items")
    return store.get_plan(plan_id)


def approve_plan(store: Store, plan_id: str, actor: str, allow_self: bool = False) -> dict:
    p = _actor_check(store, plan_id)
    if p["status"] not in ("proposed", "approved"):
        raise ValueError(f"plan is {p['status']}; cannot approve")
    if canonical_hash(json.loads(p["body"])) != p["hash"]:
        raise ValueError("stored plan does not match its hash")
    if actor == p["created_by"] and not allow_self:
        raise ValueError("the person who created a plan cannot approve it (four-eyes rule)")
    store.approve_plan(plan_id, actor, p["hash"])
    store.audit(actor, "plan.approve", f"{plan_id} {p['hash'][:12]}")
    return store.get_plan(plan_id)


def parse_window(text: str) -> tuple[time, time]:
    m = re.fullmatch(r"(\d{2}):(\d{2})-(\d{2}):(\d{2})", text.strip())
    if not m:
        raise ValueError("window must look like 22:00-06:00")
    a, b, c, d = map(int, m.groups())
    return time(a, b), time(c, d)


def in_window(now: datetime, window: tuple[time, time], tz: str) -> bool:
    t = now.astimezone(ZoneInfo(tz)).time()
    start, end = window
    return start <= t < end if start <= end else (t >= start or t < end)


# ---------------------------------------------------------------- results
@dataclass
class ItemResult:
    rule_id: str
    status: str   # planned | skipped | verified | failed | rolled_back
    detail: str = ""


@dataclass
class HostReport:
    asset_id: str
    status: str   # verified | failed | rolled_back | skipped | dry_run | not_attempted
    detail: str = ""
    job_id: str = ""
    items: list[ItemResult] = field(default_factory=list)


@dataclass
class HelperResult:
    exit_status: int
    ok: list[str]
    skipped: list[str]
    errors: list[str]
    caps: dict[str, str]
    done: bool

    @property
    def success(self) -> bool:
        return self.exit_status == 0 and self.done and not self.errors


def parse_helper_output(stdout: str, exit_status: int) -> HelperResult:
    ok, skip, err, caps, done = [], [], [], {}, False
    for line in stdout.splitlines():
        kind, _, rest = line.partition(" ")
        if kind == "OK":
            ok.append(rest)
        elif kind == "SKIP":
            skip.append(rest)
        elif kind == "ERR":
            err.append(rest)
        elif kind == "CAP":
            k, _, v = rest.partition(" ")
            caps[k] = v
        elif kind == "DONE":
            done = True
    return HelperResult(exit_status, ok, skip, err, caps, done)


# ---------------------------------------------------------------- executors
class SSHSession:
    def __init__(self, asset: Asset, rules: list[Rule], read_conn, fix_conn):
        self.asset, self.rules, self.read_conn, self.fix_conn = asset, rules, read_conn, fix_conn

    async def fresh_findings(self, rule_ids: set[str]) -> dict[str, Finding]:
        subset = [r for r in self.rules if r.id in rule_ids]
        facts = await scan.gather_facts(self.read_conn, subset)
        return {f.rule_id: f for f in engine.evaluate(self.asset, facts, subset)}

    async def helper(self, sub: str, stdin: str = "") -> HelperResult:
        if sub not in ("check", "apply", "rollback"):
            raise ValueError(sub)
        r = await connectivity.run(self.fix_conn, f"sudo -n {HELPER} {sub}", timeout=180, input=stdin)
        return parse_helper_output(r.stdout, r.exit_status)

    async def new_sessions_ok(self) -> str | None:
        """Open brand-new sessions for both accounts; None means both work."""
        for remediation in (False, True):
            try:
                conn = await connectivity.connect(self.asset, remediation=remediation)
            except Exception as e:  # noqa: BLE001
                return f"{'fix' if remediation else 'assessment'} account cannot open a new session: {type(e).__name__}: {e}"
            try:
                r = await connectivity.run(conn, "id -un")
                if r.exit_status != 0:
                    return "new session could not run a command"
            finally:
                conn.close()
        return None


class SSHExecutor:
    def __init__(self, rules: list[Rule]):
        self.rules = rules

    @asynccontextmanager
    async def session(self, asset: Asset):
        read_conn = await connectivity.connect(asset)
        try:
            fix_conn = await connectivity.connect(asset, remediation=True)
        except Exception:
            read_conn.close()
            raise
        try:
            yield SSHSession(asset, self.rules, read_conn, fix_conn)
        finally:
            fix_conn.close()
            read_conn.close()


# ---------------------------------------------------------------- orchestration
def job_id_for(plan_id: str, asset_id: str) -> str:
    return f"{re.sub(r'[^A-Za-z0-9-]', '-', plan_id)}-{hashlib.sha256(asset_id.encode()).hexdigest()[:8]}"[:40]


async def _apply_host(store: Store, plan_id: str, asset: Asset, items: list[dict], executor, dry_run: bool) -> HostReport:
    rule_ids = {i["rule_id"] for i in items}
    report = HostReport(asset.id, "skipped")
    job = job_id_for(plan_id, asset.id)
    try:
        async with executor.session(asset) as s:
            fresh = await s.fresh_findings(rule_ids)
            todo = []
            for it in items:
                f = fresh.get(it["rule_id"])
                if f is None or f.status != Status.FAIL:
                    why = "already compliant" if f is not None and f.status == Status.PASS else \
                        f"cannot confirm it still fails ({f.status.value if f else 'no result'})"
                    report.items.append(ItemResult(it["rule_id"], "skipped", why))
                else:
                    todo.append(it)
            if not todo:
                report.detail = "nothing left to fix"
                return report
            caps = await s.helper("check")
            if not caps.success:
                report.status, report.detail = "failed", f"helper check failed: {'; '.join(caps.errors) or caps.exit_status}"
                return report
            if caps.caps.get("lock") == "busy":
                report.status, report.detail = "failed", "another InfraShield job holds the host lock"
                return report
            runnable = []
            for it in todo:
                if it["line"].startswith("sshd ") and caps.caps.get("sshd_include") != "yes":
                    report.items.append(ItemResult(it["rule_id"], "skipped", "sshd_config has no Include for sshd_config.d"))
                else:
                    runnable.append(it)
            if not runnable:
                report.detail = "no runnable fixes"
                return report
            if dry_run:
                report.status = "dry_run"
                report.items += [ItemResult(i["rule_id"], "planned", i["line"]) for i in runnable]
                return report

            report.job_id = job
            stdin = f"job {job}\n" + "\n".join(i["line"] for i in runnable) + "\n"
            res = await s.helper("apply", stdin)
            if not res.success:
                # the helper rolls itself back on failure; confirm the findings are unchanged
                report.status = "failed"
                report.detail = "apply failed: " + ("; ".join(res.errors) or f"exit {res.exit_status}")
                report.items += [ItemResult(i["rule_id"], "failed", "helper error") for i in runnable]
                return report
            skipped_by_helper = " ".join(res.skipped)

            async def roll_back(reason: str) -> HostReport:
                rb = await s.helper("rollback", f"job {job}\n")
                report.status = "rolled_back" if rb.success else "failed"
                report.detail = reason + ("" if rb.success else f" | ROLLBACK FAILED, manual recovery needed: {'; '.join(rb.errors)}")
                report.items += [ItemResult(i["rule_id"], "rolled_back" if rb.success else "failed", reason) for i in runnable]
                return report

            problem = await s.new_sessions_ok()
            if problem:
                return await roll_back(problem)
            after = await s.fresh_findings({i["rule_id"] for i in runnable})
            bad = []
            for i in runnable:
                f = after.get(i["rule_id"])
                helper_skipped = i["line"].split()[1] in skipped_by_helper
                if f is None or f.status != Status.PASS:
                    bad.append(f"{i['rule_id']} ({'skipped by helper' if helper_skipped else f.status.value if f else 'no result'})")
            if bad:
                return await roll_back("verification failed: " + ", ".join(bad))
            report.status = "verified"
            report.items += [ItemResult(i["rule_id"], "verified", i["line"]) for i in runnable]
            return report
    except Exception as e:  # noqa: BLE001 - never leave an exception unrecorded mid-rollout
        report.status, report.detail = "failed", f"{type(e).__name__}: {e}"
        return report


def _record(store: Store, plan_id: str, r: HostReport) -> None:
    if not r.items:
        store.add_remediation(plan_id, r.asset_id, "*", r.status, r.detail, r.job_id)
    for it in r.items:
        store.add_remediation(plan_id, r.asset_id, it.rule_id, it.status, it.detail or r.detail, r.job_id)


async def apply_plan(store: Store, plan_id: str, executor, *, actor: str, expect_hash: str, window: str | None = None,
                     tz: str = "UTC", force_window: bool = False, reason: str = "", dry_run: bool = False,
                     batch_size: int = 3, canary: str | None = None, now: datetime | None = None, on_event=None) -> list[HostReport]:
    now = now or datetime.now(timezone.utc)
    p = _actor_check(store, plan_id)
    body = json.loads(p["body"])
    if canonical_hash(body) != p["hash"]:
        raise ValueError("plan content does not match its recorded hash; refusing")
    if not p["hash"].startswith(expect_hash) or len(expect_hash) < 8:
        raise ValueError("--hash does not match the plan hash (give at least 8 characters)")
    if not dry_run:
        if p["status"] != "approved" or p["approved_hash"] != p["hash"]:
            raise ValueError("plan is not approved for this exact content")
        if now - datetime.fromisoformat(p["approved_at"]) > APPROVAL_VALID:
            raise ValueError("approval is older than 24 hours; approve the plan again")
        if force_window:
            if not reason.strip():
                raise ValueError("--force-window requires --reason")
            store.audit(actor, "apply.force_window", f"{plan_id}: {reason}")
        elif not window or not in_window(now, parse_window(window), tz):
            raise ValueError(f"outside the maintenance window ({window or 'none given'} {tz})")

    inv = {a.id: a for a in store.list_assets()}
    by_asset: dict[str, list[dict]] = {}
    for it in body["items"]:
        by_asset.setdefault(it["asset_id"], []).append(it)
    for aid, fp in body["host_keys"].items():
        if aid not in inv or inv[aid].host_key_fingerprint != fp:
            raise ValueError(f"{aid}: host key changed or asset missing since the plan was made; re-plan")
    order = sorted(by_asset, key=lambda a: (a != canary, a))
    if canary and canary not in by_asset:
        raise ValueError(f"canary {canary} is not in the plan")

    if not dry_run:
        store.set_plan_status(plan_id, "running")
        store.audit(actor, "apply.start", f"{plan_id} hosts={len(order)}")
    reports: list[HostReport] = []
    locks: dict[str, asyncio.Lock] = {a: asyncio.Lock() for a in order}

    if on_event is not None:
        on_event.line(("DRY RUN: " if dry_run else "") + f"{len(body['items'])} change(s) on {len(order)} host(s); canary host first, then batches of {batch_size}")
        on_event.progress(0, len(order), "starting")
    finished = [0]

    async def one(aid: str) -> HostReport:
        if on_event is not None:
            on_event.line(f"{aid}: applying {len(by_asset[aid])} change(s): " + ", ".join(i["rule_id"] for i in by_asset[aid]))
        async with locks[aid]:
            r = await _apply_host(store, plan_id, inv[aid], by_asset[aid], executor, dry_run)
        if not dry_run:
            _record(store, plan_id, r)
        finished[0] += 1
        if on_event is not None:
            on_event.line(f"{aid}: {r.status} {r.detail}")
            on_event.progress(finished[0], len(order), aid)
        return r

    halted = False
    batches = [order[:1]] + [order[i:i + batch_size] for i in range(1, len(order), batch_size)]  # canary alone first
    for n, batch in enumerate(batches):
        if halted:
            for aid in batch:
                reports.append(HostReport(aid, "not_attempted", "rollout halted after an earlier failure"))
            continue
        results = await asyncio.gather(*(one(a) for a in batch))
        reports += results
        if any(r.status in ("failed", "rolled_back") for r in results):
            halted = True
    if not dry_run:
        for r in reports:
            if r.status == "not_attempted":
                store.add_remediation(plan_id, r.asset_id, "*", "not_attempted", r.detail, "")
        final = "halted" if halted else "completed"
        store.set_plan_status(plan_id, final)
        store.audit(actor, "apply.finish", f"{plan_id} {final}")
    return reports


async def rollback_plan(store: Store, plan_id: str, executor, *, actor: str, asset_id: str | None = None, on_event=None) -> list[HostReport]:
    p = _actor_check(store, plan_id)
    inv = {a.id: a for a in store.list_assets()}
    jobs = {}
    for r in store.remediations(plan_id):
        if r["job_id"] and r["status"] == "verified" and (not asset_id or r["asset_id"] == asset_id):
            jobs[r["asset_id"]] = r["job_id"]
    if not jobs:
        raise ValueError("no applied (verified) jobs to roll back for this selection")
    out = []
    if on_event is not None:
        on_event.line(f"Rolling back {len(jobs)} host(s)")
        on_event.progress(0, len(jobs), "starting")
    for n, (aid, job) in enumerate(sorted(jobs.items()), 1):
        if on_event is not None:
            on_event.line(f"{aid}: rolling back job {job}")
        rep = HostReport(aid, "failed", job_id=job)
        try:
            async with executor.session(inv[aid]) as s:
                rb = await s.helper("rollback", f"job {job}\n")
                rep.status = "rolled_back" if rb.success else "failed"
                rep.detail = "rolled back" if rb.success else "; ".join(rb.errors) or f"exit {rb.exit_status}"
        except Exception as e:  # noqa: BLE001
            rep.detail = f"{type(e).__name__}: {e}"
        store.add_remediation(plan_id, aid, "*", "rolled_back" if rep.status == "rolled_back" else "rollback_failed", rep.detail, job)
        store.audit(actor, "rollback", f"{plan_id} {aid} {job} {rep.status}")
        out.append(rep)
        if on_event is not None:
            on_event.line(f"{aid}: {rep.status} {rep.detail}")
            on_event.progress(n, len(jobs), aid)
    return out
