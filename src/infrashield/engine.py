"""Rule engine: YAML rules + registered generic checks, evaluated over Facts."""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from datetime import date
from importlib import resources
from typing import Callable

import yaml

from .collectors import COLLECTORS, Facts
from .models import Asset, Finding, Rule, Severity, Status
from .redact import redact


@dataclass
class Outcome:
    status: Status
    actual: str = ""
    evidence: str = ""


CHECKS: dict[str, tuple[Callable[[Facts, dict], Outcome], list[str] | Callable[[dict], list[str]]]] = {}


def today() -> date:
    return date.today()


def _needs(rule: Rule) -> list[str]:
    n = CHECKS[rule.check][1]
    return n(rule.expected) if callable(n) else n


def check(name: str, needs: list[str]):
    def deco(fn):
        CHECKS[name] = (fn, needs)
        return fn
    return deco


def _norm(v) -> str:
    """YAML 1.1 turns bare yes/no into booleans; map them back."""
    if v is True:
        return "yes"
    if v is False:
        return "no"
    return str(v).lower()


def _err(reason: str) -> Outcome:
    return Outcome(Status.ERROR, actual=reason)


# ---- generic checks -------------------------------------------------------

def _compare(actual: str, exp: dict) -> bool | None:
    """Apply allowed/min/max/not_contains; None if the rule has no comparison."""
    keys = ("allowed", "max", "min", "not_contains")
    if not any(k in exp for k in keys):
        return None
    ok = True
    if "allowed" in exp:
        ok &= actual in [_norm(a) for a in exp["allowed"]]
    if "max" in exp:
        ok &= actual.isdigit() and int(actual) <= int(exp["max"])
    if "min" in exp:
        ok &= actual.isdigit() and int(actual) >= int(exp["min"])
    if "not_contains" in exp:
        ok &= not any(str(t).lower() in actual for t in exp["not_contains"])
    return bool(ok)


@check("sshd_option", ["sshd_config"])
def sshd_option(facts: Facts, exp: dict) -> Outcome:
    f = facts["sshd_config"]
    opt = exp["option"].lower()
    vals = {}
    for line in f.stdout.splitlines():
        k, _, v = line.partition(" ")
        vals.setdefault(k.lower(), v.strip().lower())
    if opt not in vals:
        return Outcome(Status.NOT_TESTED, actual="option not present in effective config")
    good = _compare(vals[opt], exp)
    if good is None:
        return _err("rule has no comparison")
    text = f"{opt} {vals[opt]}"[:300]
    return Outcome(Status.PASS if good else Status.FAIL, actual=text, evidence=text)


@check("kv_file", lambda exp: [exp["fact"]])
def kv_file(facts: Facts, exp: dict) -> Outcome:
    """`KEY value` lines (e.g. /etc/login.defs)."""
    vals = {}
    for line in facts[exp["fact"]].stdout.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            vals[parts[0]] = parts[1].strip().lower()
    if exp["key"] not in vals:
        return Outcome(Status.NOT_TESTED, actual=f"{exp['key']} not set (default unknown)")
    good = _compare(vals[exp["key"]], exp)
    if good is None:
        return _err("rule has no comparison")
    text = f"{exp['key']} {vals[exp['key']]}"
    return Outcome(Status.PASS if good else Status.FAIL, actual=text, evidence=text)


@check("sysctl_equals", ["sysctl"])
def sysctl_equals(facts: Facts, exp: dict) -> Outcome:
    vals = {}
    for line in facts["sysctl"].stdout.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            vals[k.strip()] = v.strip()
    key = exp["key"]
    if key not in vals:
        return Outcome(Status.NOT_TESTED, actual="sysctl key not present")
    allowed = [_norm(x) for x in exp["allowed"]]
    return Outcome(Status.PASS if vals[key] in allowed else Status.FAIL, actual=f"{key}={vals[key]}",
                   evidence=f"{key} = {vals[key]}")


@check("file_mode", ["file_perms"])
def file_mode(facts: Facts, exp: dict) -> Outcome:
    entries = []
    for line in facts["file_perms"].stdout.splitlines():
        parts = line.split(None, 3)
        if len(parts) == 4:
            entries.append((int(parts[0], 8), parts[1], parts[2], parts[3]))
    if "path_glob" in exp:
        hits = [e for e in entries if fnmatch.fnmatch(e[3], exp["path_glob"])]
    else:
        hits = [e for e in entries if e[3] == exp["path"]]
    if not hits:
        return Outcome(Status.NOT_TESTED, actual="path not found in collected data")
    max_mode = int(str(exp["max_mode"]), 8)
    bad, lines = [], []
    for mode, owner, group, path in hits:
        lines.append(f"{path} {mode:o} {owner}:{group}")
        if mode & ~max_mode:
            bad.append(f"{path}: mode {mode:o} exceeds {max_mode:o}")
        if "owner" in exp and owner != exp["owner"]:
            bad.append(f"{path}: owner {owner} != {exp['owner']}")
    return Outcome(Status.FAIL if bad else Status.PASS, actual="; ".join(bad) or lines[0], evidence="\n".join(lines))


@check("fact_empty", lambda exp: [exp["fact"]])
def fact_empty(facts: Facts, exp: dict) -> Outcome:
    lines = [l for l in facts[exp["fact"]].stdout.splitlines() if l.strip()]
    return Outcome(Status.FAIL if lines else Status.PASS, actual=f"{len(lines)} found",
                   evidence="\n".join(lines[:20]))


@check("fact_regex", lambda exp: [exp["fact"]])
def fact_regex(facts: Facts, exp: dict) -> Outcome:
    hits = re.findall(exp["pattern"], facts[exp["fact"]].stdout, re.M)
    found = bool(hits)
    good = found if exp.get("must_match", False) else not found
    return Outcome(Status.PASS if good else Status.FAIL,
                   actual="match found" if found else "no match",
                   evidence="\n".join(h if isinstance(h, str) else "".join(h) for h in hits[:20]))


@check("suid_unexpected", ["suid_files"])
def suid_unexpected(facts: Facts, exp: dict) -> Outcome:
    allowed = exp["allowed"]
    odd = []
    for path in facts["suid_files"].stdout.split():
        base = path.rsplit("/", 1)[-1]
        if not any(fnmatch.fnmatch(base, pat) for pat in allowed):
            odd.append(path)
    return Outcome(Status.FAIL if odd else Status.PASS, actual=f"{len(odd)} unexpected SUID binaries",
                   evidence="\n".join(odd[:30]))


@check("mac_enforced", ["services", "selinux"])
def mac_enforced(facts: Facts, exp: dict) -> Outcome:
    apparmor = _services(facts).get("apparmor") == "active"
    selinux = facts["selinux"].stdout.strip()
    ok = apparmor or selinux == "Enforcing"
    return Outcome(Status.PASS if ok else Status.FAIL, actual=f"apparmor={'active' if apparmor else 'no'}, selinux={selinux}")


@check("mount_option", ["mounts"])
def mount_option(facts: Facts, exp: dict) -> Outcome:
    for line in facts["mounts"].stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == exp["target"]:
            opts = set(parts[1].split(","))
            missing = [o for o in exp["options"] if o not in opts]
            return Outcome(Status.FAIL if missing else Status.PASS,
                           actual=("missing " + ",".join(missing)) if missing else "options present",
                           evidence=line)
    if exp.get("if_mounted"):
        return Outcome(Status.NOT_APPLICABLE, actual="not a separate mount")
    return Outcome(Status.FAIL, actual="not a separate mount")


@check("os_eol", ["os_release"])
def os_eol(facts: Facts, exp: dict) -> Outcome:
    kv = {}
    for line in facts["os_release"].stdout.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            kv[k] = v.strip().strip('"').lower()
    distro, ver = kv.get("ID", ""), kv.get("VERSION_ID", "")
    table = exp["table"].get(distro)
    if not table or not ver:
        return Outcome(Status.NOT_TESTED, actual=f"{distro or '?'} {ver} not in end-of-support table")
    eol = table.get(ver) or table.get(ver.split(".")[0])
    if not eol:
        return Outcome(Status.NOT_TESTED, actual=f"{distro} {ver} not in end-of-support table")
    eol_date = eol if isinstance(eol, date) else date.fromisoformat(str(eol))
    expired = today() > eol_date
    return Outcome(Status.FAIL if expired else Status.PASS,
                   actual=f"{distro} {ver} support {'ended' if expired else 'ends'} {eol_date}")


def _services(facts: Facts) -> dict[str, str]:
    out = {}
    for line in facts["services"].stdout.splitlines():
        unit, _, state = line.partition(" ")
        out[unit] = state.strip() or "unknown"
    return out


@check("service_active_any", ["services"])
def service_active_any(facts: Facts, exp: dict) -> Outcome:
    svc = _services(facts)
    active = [u for u in exp["units"] if svc.get(u) == "active"]
    return Outcome(Status.PASS if active else Status.FAIL,
                   actual="active: " + (",".join(active) or "none"),
                   evidence=", ".join(f"{u}={svc.get(u, 'n/a')}" for u in exp["units"]))


@check("service_not_active", ["services"])
def service_not_active(facts: Facts, exp: dict) -> Outcome:
    svc = _services(facts)
    active = [u for u in exp["units"] if svc.get(u) == "active"]
    return Outcome(Status.FAIL if active else Status.PASS, actual="active: " + (",".join(active) or "none"),
                   evidence=", ".join(f"{u}={svc.get(u, 'n/a')}" for u in exp["units"]))


@check("only_root_uid0", ["uid0_accounts"])
def only_root_uid0(facts: Facts, exp: dict) -> Outcome:
    accts = facts["uid0_accounts"].stdout.split()
    extra = [a for a in accts if a != "root"]
    return Outcome(Status.FAIL if extra else Status.PASS, actual="uid0: " + ",".join(accts))


@check("no_empty_passwords", ["empty_password_accounts"])
def no_empty_passwords(facts: Facts, exp: dict) -> Outcome:
    accts = facts["empty_password_accounts"].stdout.split()
    return Outcome(Status.FAIL if accts else Status.PASS, actual="empty password: " + (",".join(accts) or "none"))


@check("no_public_listener", ["listening"])
def no_public_listener(facts: Facts, exp: dict) -> Outcome:
    """FAIL if any of the given ports listens on a non-loopback address."""
    ports = {str(p) for p in exp["ports"]}
    hits = []
    for line in facts["listening"].stdout.splitlines():
        cols = line.split()
        if len(cols) < 5:
            continue
        local = cols[4]
        addr, _, port = local.rpartition(":")
        if port in ports and addr not in ("127.0.0.1", "[::1]", "::1"):
            hits.append(local)
    return Outcome(Status.FAIL if hits else Status.PASS, actual="exposed: " + (",".join(hits) or "none"),
                   evidence="\n".join(hits))


@check("security_updates_pending", ["pending_security_updates"])
def security_updates_pending(facts: Facts, exp: dict) -> Outcome:
    out = facts["pending_security_updates"].stdout.strip()
    if not out.isdigit():
        return Outcome(Status.NOT_TESTED, actual="package manager not recognised")
    n = int(out)
    return Outcome(Status.FAIL if n > exp.get("max", 0) else Status.PASS, actual=f"{n} pending security updates")


# ---- loading and evaluation ----------------------------------------------

def load_rules(path: str | None = None) -> list[Rule]:
    if path:
        text = open(path, encoding="utf-8").read()
        docs = [yaml.safe_load(text)]
    else:
        docs = [yaml.safe_load(f.read_text(encoding="utf-8"))
                for f in resources.files("infrashield.policies").iterdir() if f.name.endswith(".yml")]
    rules = [Rule(**r) for d in docs for r in d["rules"]]
    for r in rules:
        if r.check not in CHECKS:
            raise ValueError(f"rule {r.id} references unknown check '{r.check}'")
        unknown = [n for n in _needs(r) if n not in COLLECTORS]
        if unknown:
            raise ValueError(f"rule {r.id} needs unknown collector(s): {unknown}")
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate rule ids")
    return rules


def needed_collectors(rules: list[Rule]) -> list[str]:
    return sorted({n for r in rules for n in _needs(r)})


def evaluate(asset: Asset, facts: Facts, rules: list[Rule]) -> list[Finding]:
    findings = []
    for r in rules:
        fn = CHECKS[r.check][0]
        needs = _needs(r)
        missing = [n for n in needs if n not in facts or not facts[n].ok]
        if missing:
            out = Outcome(Status.ERROR, actual=f"collection failed: {', '.join(missing)}")
        else:
            try:
                out = fn(facts, r.expected)
            except Exception as e:  # noqa: BLE001 - one bad rule must not abort the scan
                out = _err(f"{type(e).__name__}: {e}")
        findings.append(Finding(
            asset_id=asset.id, rule_id=r.id, rule_version=r.version, status=out.status,
            severity=r.severity, title=r.title, component=r.category, actual=out.actual,
            expected=str(r.expected), evidence=redact(out.evidence),
        ))
    return findings
