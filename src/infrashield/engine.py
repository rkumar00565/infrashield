"""Rule engine: YAML rules + registered generic checks, evaluated over Facts."""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from datetime import date
from importlib import resources
from typing import Callable

import yaml

import json

from .collectors import CLUSTER_FACTS, COLLECTORS, Facts
from .models import Asset, Finding, Rule, Severity, Status
from .redact import redact
from .webparse import Directive, parse_haproxy, parse_nginx


@dataclass
class Outcome:
    status: Status
    actual: str = ""
    evidence: str = ""


CHECKS: dict[str, tuple[Callable[[Facts, dict], Outcome], list[str] | Callable[[dict], list[str]]]] = {}


def today() -> date:
    return date.today()


OPTIONAL_FACTS = {"firewall"}   # used when present; a check still runs without it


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


def roles_from(facts: Facts) -> set[str] | None:
    """Detected services, or None if detection itself failed."""
    f = facts.get("roles")
    if f is None or not f.ok:
        return None
    roles = {l.strip() for l in f.stdout.splitlines() if l.strip()}
    if roles & {"kubelet", "k3s", "rke2"}:  # any Kubernetes node (k3s / RKE2 run the kubelet inside their own process)
        roles.add("k8s-node")
    return roles


def applicable(rule: Rule, roles: set[str] | None) -> bool | None:
    """True/False, or None when applicability cannot be determined."""
    svc, unless = rule.applies_to.get("service"), rule.applies_to.get("unless_service")
    if not svc and not unless:
        return True
    if roles is None:
        return None
    if unless and unless in roles:
        return False
    return svc in roles if svc else True


def target_of(rule: Rule) -> str:
    return rule.applies_to.get("target", "host")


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


@check("file_mode", lambda exp: [exp.get("fact", "file_perms")])
def file_mode(facts: Facts, exp: dict) -> Outcome:
    entries = []
    for line in facts[exp.get("fact", "file_perms")].stdout.splitlines():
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


LIST_CAP = 50   # keep in step with `head -50` in collectors.py


@check("fact_empty", lambda exp: [exp["fact"]])
def fact_empty(facts: Facts, exp: dict) -> Outcome:
    lines = [l for l in facts[exp["fact"]].stdout.splitlines() if l.strip()]
    # collectors cap their listings (head -50): at the cap the true count is unknown, so say so
    capped = len(lines) >= LIST_CAP
    actual = f"{len(lines)} or more found (listing capped at {LIST_CAP})" if capped else f"{len(lines)} found"
    return Outcome(Status.FAIL if lines else Status.PASS, actual=actual, evidence="\n".join(lines[:20]))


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


def firewall_open(facts: Facts) -> set[str] | None:
    """Ports firewalld lets in from outside ('5432/tcp', '3000-3200/tcp'), or None when firewalld is not
    active, unknown, or a zone lets everything in / has rich rules (then we cannot say a port is blocked)."""
    f = facts.get("firewall")
    if f is None or not f.ok or not f.stdout.startswith("ACTIVE"):
        return None
    out: set[str] = set()
    for line in f.stdout.splitlines()[1:]:
        if line.startswith("ZONE "):
            if line.split()[-1].upper() == "ACCEPT":
                return None
        elif line.startswith("RICH"):
            r = _rich(line[5:])
            if r is None:
                return None
            out.update(r)
        elif not line.startswith("SKIP"):
            out.update(line.split())
    return out


_PRIVATE = re.compile(r'source address="(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)')


def _rich(rule: str) -> set[str] | None:
    """Ports a firewalld rich rule lets in from outside; None if we cannot tell (then nothing counts as blocked)."""
    if " reject" in rule or " drop" in rule:
        return set()
    if not rule.rstrip().endswith("accept"):
        return None
    if _PRIVATE.search(rule):
        return set()                      # only from private networks (pods, LAN)
    m = re.search(r'port port="(\d+(?:-\d+)?)"', rule)
    return {m.group(1)} if m else None    # an accept rule without a port (whole source, service) -> cannot tell


def _fw_allows(open_: set[str], port: str) -> bool:
    for o in open_:
        rng = o.split("/")[0]
        lo, _, hi = rng.partition("-")
        if lo.isdigit() and int(lo) <= int(port) <= int(hi or lo):
            return True
    return False


@check("no_public_listener", ["listening", "firewall"])
def no_public_listener(facts: Facts, exp: dict) -> Outcome:
    """FAIL if any of the given ports listens on a non-loopback address and the firewall lets it in."""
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
    fw = firewall_open(facts) if hits else None
    if fw is not None:
        blocked = [h for h in hits if not _fw_allows(fw, h.rpartition(":")[2])]
        hits = [h for h in hits if h not in blocked]
        if blocked and not hits:
            return Outcome(Status.PASS, actual="listening on " + ",".join(blocked) + " but firewalld does not let it in "
                           "from outside (only from trusted zones, e.g. pods)", evidence="\n".join(blocked))
    return Outcome(Status.FAIL if hits else Status.PASS, actual="exposed: " + (",".join(hits) or "none"),
                   evidence="\n".join(hits))


@check("security_updates_pending", ["pending_security_updates"])
def security_updates_pending(facts: Facts, exp: dict) -> Outcome:
    out = facts["pending_security_updates"].stdout.strip()
    if not out.isdigit():
        return Outcome(Status.NOT_TESTED, actual="package manager not recognised")
    n = int(out)
    return Outcome(Status.FAIL if n > exp.get("max", 0) else Status.PASS, actual=f"{n} pending security updates")


# ---- web server checks ----------------------------------------------------

def _seconds(tok: str) -> int | None:
    m = re.fullmatch(r"(\d+)(s|m|h|d)?", tok)
    if not m:
        return None
    return int(m.group(1)) * {None: 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


_ABSENT = {"pass": Status.PASS, "fail": Status.FAIL, "not_tested": Status.NOT_TESTED}


def _directive_check(dirs: list[Directive], exp: dict) -> Outcome:
    names = [n.lower() for n in ([exp["name"]] if "name" in exp else exp["names"])]
    secs = exp.get("sections")
    if "requires" in exp:
        rq = exp["requires"]
        have = [d for d in dirs if d.name == rq["name"].lower()
                and (not rq.get("arg_equals") or rq["arg_equals"].lower() in [a.lower() for a in d.args])]
        if not have:
            return Outcome(Status.NOT_APPLICABLE, actual=f"precondition not present ({rq['name']})")
    occ = [d for d in dirs if d.name in names and (secs is None or (d.ctx and d.ctx[0] in secs))]
    if "match" in exp:
        idx, vals = exp["match"].get("index", 0), [str(v).lower() for v in exp["match"]["values"]]
        occ = [d for d in occ if len(d.args) > idx and d.args[idx].lower() in vals]
    if not occ:
        return Outcome(_ABSENT[exp.get("if_absent", "fail")], actual="not configured")
    forbidden = {str(x).lower() for x in exp.get("forbidden_args", [])}
    compares = any(k in exp for k in ("allowed", "max", "min", "not_contains"))
    bad = []
    for d in occ:
        args = [a.lower() for a in d.args]
        if forbidden & set(args):
            bad.append(d)
            continue
        if compares:
            idx = exp.get("arg_index")
            val = (args[idx] if len(args) > idx else "") if idx is not None else " ".join(args)
            if exp.get("duration"):
                sec = _seconds(val)
                if sec is None:
                    return Outcome(Status.NOT_TESTED, actual=f"cannot interpret value '{val}'", evidence=d.text())
                val = str(sec)
            if not _compare(val, exp):
                bad.append(d)
    shown = bad or occ
    return Outcome(Status.FAIL if bad else Status.PASS,
                   actual=shown[0].text()[:200], evidence="\n".join(x.text() for x in shown[:10]))


@check("nginx_directive", ["nginx_config"])
def nginx_directive(facts: Facts, exp: dict) -> Outcome:
    return _directive_check(parse_nginx(facts["nginx_config"].stdout), exp)


@check("haproxy_directive", ["haproxy_config"])
def haproxy_directive(facts: Facts, exp: dict) -> Outcome:
    return _directive_check(parse_haproxy(facts["haproxy_config"].stdout), exp)


def _ssl_binds(dirs: list[Directive]) -> list[Directive]:
    return [d for d in dirs if d.name == "bind" and "ssl" in [a.lower() for a in d.args]]


@check("haproxy_min_tls", ["haproxy_config"])
def haproxy_min_tls(facts: Facts, exp: dict) -> Outcome:
    dirs = parse_haproxy(facts["haproxy_config"].stdout)
    binds = _ssl_binds(dirs)
    if not binds:
        return Outcome(Status.NOT_APPLICABLE, actual="no TLS bind lines")
    defaults: list[str] = []
    for d in dirs:
        if d.name == "ssl-default-bind-options":
            defaults += [a.lower() for a in d.args]

    def strong(tokens: list[str]) -> bool:
        for i, t in enumerate(tokens):
            if t == "ssl-min-ver" and i + 1 < len(tokens) and tokens[i + 1] in ("tlsv1.2", "tlsv1.3"):
                return True
        return {"no-sslv3", "no-tlsv10", "no-tlsv11"} <= set(tokens) or bool({"force-tlsv12", "force-tlsv13"} & set(tokens))

    def explicit(tokens: list[str]) -> bool:
        return any(t in ("ssl-min-ver", "no-sslv3", "no-tlsv10", "no-tlsv11", "force-tlsv12", "force-tlsv13",
                         "force-sslv3", "force-tlsv10", "force-tlsv11") for t in tokens)

    weak = []
    undecided = True
    for b in binds:
        toks = [a.lower() for a in b.args]
        eff = toks if "ssl-min-ver" in toks else defaults + toks
        if explicit(eff):
            undecided = False
        if not strong(eff):
            weak.append(b)
    if weak and undecided:
        return Outcome(Status.NOT_TESTED, actual="no explicit minimum TLS version; depends on the HAProxy version default",
                       evidence="\n".join(b.text() for b in weak[:5]))
    return Outcome(Status.FAIL if weak else Status.PASS,
                   actual="TLS below 1.2 may be accepted" if weak else "minimum TLS 1.2 enforced",
                   evidence="\n".join(b.text() for b in (weak or binds)[:5]))


_LOOPBACK = ("127.", "::1", "[::1]", "localhost")


def _is_loopback_bind(d: Directive) -> bool:
    return bool(d.args) and d.args[0].lower().startswith(_LOOPBACK)


@check("haproxy_stats_protected", ["haproxy_config"])
def haproxy_stats_protected(facts: Facts, exp: dict) -> Outcome:
    dirs = parse_haproxy(facts["haproxy_config"].stdout)
    by_section: dict[tuple, list[Directive]] = {}
    for d in dirs:
        by_section.setdefault(d.ctx, []).append(d)
    exposed, weak_creds = [], []
    for ctx, ds in by_section.items():
        if not any(d.name == "stats" and d.args and d.args[0].lower() in ("enable", "uri") for d in ds):
            continue
        for d in ds:
            if d.name == "stats" and len(d.args) > 1 and d.args[0].lower() == "auth" and \
                    d.args[1].lower() in ("admin:admin", "admin:password", "admin:haproxy", "haproxy:haproxy"):
                weak_creds.append(f"{ctx[0]} {ctx[1]}: default credentials")
        protected = any((d.name == "stats" and d.args and d.args[0].lower() == "auth") or
                        (d.name == "http-request" and d.args and d.args[0].lower() in ("auth", "deny")) for d in ds)
        binds = [d for d in ds if d.name == "bind"]
        if not protected and not (binds and all(_is_loopback_bind(b) for b in binds)):
            exposed.append(f"{ctx[0]} {ctx[1]}")
    problems = exposed + weak_creds
    return Outcome(Status.FAIL if problems else Status.PASS,
                   actual="; ".join(problems) or "no unauthenticated stats page", evidence="\n".join(problems))


@check("haproxy_timeouts", ["haproxy_config"])
def haproxy_timeouts(facts: Facts, exp: dict) -> Outcome:
    dirs = parse_haproxy(facts["haproxy_config"].stdout)
    found = {d.args[0].lower() for d in dirs if d.name == "timeout" and d.args
             and d.ctx and d.ctx[0] in ("defaults", "frontend", "backend", "listen")}
    missing = sorted({"client", "server", "connect"} - found)
    return Outcome(Status.FAIL if missing else Status.PASS,
                   actual=("missing timeout " + ", ".join(missing)) if missing else "client, server and connect timeouts set")


@check("haproxy_http_redirect", ["haproxy_config"])
def haproxy_http_redirect(facts: Facts, exp: dict) -> Outcome:
    dirs = parse_haproxy(facts["haproxy_config"].stdout)
    plain80 = [d for d in dirs if d.name == "bind" and d.args and d.args[0].rsplit(":", 1)[-1] == "80"
               and "ssl" not in [a.lower() for a in d.args]]
    if not plain80:
        return Outcome(Status.PASS, actual="no cleartext port 80 listener")
    def redirects(d: Directive) -> bool:
        a = [x.lower() for x in d.args]
        return "redirect" in ([d.name] + a) and any(a[i] == "scheme" and i + 1 < len(a) and a[i + 1] == "https"
                                                    for i in range(len(a)))
    ok = any(redirects(d) for d in dirs)
    return Outcome(Status.PASS if ok else Status.FAIL,
                   actual="port 80 redirects to HTTPS" if ok else "port 80 served without HTTPS redirect",
                   evidence="\n".join(d.text() for d in plain80[:5]))


# ---- Kubernetes node process flags ---------------------------------------

def _proc_flags(text: str, component: str) -> dict | None:
    for line in text.splitlines():
        parts = line.split()
        if not parts or parts[0].rsplit("/", 1)[-1] != component:
            continue
        flags: dict[str, str] = {}
        i = 1
        while i < len(parts):
            t = parts[i]
            if t.startswith("--"):
                k, eq, v = t[2:].partition("=")
                if not eq:
                    if i + 1 < len(parts) and not parts[i + 1].startswith("--"):
                        v, i = parts[i + 1], i + 1
                    else:
                        v = "true"
                flags[k] = v
            i += 1
        return flags
    return None


@check("process_flag", ["k8s_procs"])
def process_flag(facts: Facts, exp: dict) -> Outcome:
    flags = _proc_flags(facts["k8s_procs"].stdout, exp["component"])
    if flags is None:
        return Outcome(Status.NOT_APPLICABLE, actual=f"{exp['component']} not running on this host")
    flag = exp["flag"]
    if flag not in flags:
        if exp.get("must_be_absent"):
            return Outcome(Status.PASS, actual=f"--{flag} not set")
        return Outcome(_ABSENT[exp.get("if_absent", "fail")], actual=f"--{flag} not set (config file or default may apply)")
    val = flags[flag].strip("'\"").lower()
    shown = redact(f"--{flag}={val}")
    if exp.get("must_be_absent"):
        return Outcome(Status.FAIL, actual=shown, evidence=shown)
    toks = {t for t in val.split(",") if t}
    ok = True
    if "forbidden_values" in exp:
        ok &= val not in [str(x).lower() for x in exp["forbidden_values"]]
    if "forbidden_tokens" in exp:
        ok &= not (toks & {str(x).lower() for x in exp["forbidden_tokens"]})
    if "must_contain" in exp:
        ok &= {str(x).lower() for x in exp["must_contain"]} <= toks
    if _compare(val, exp) is False:
        ok = False
    return Outcome(Status.PASS if ok else Status.FAIL, actual=shown, evidence=shown)


# ---- Kubernetes API checks ----------------------------------------------

DEFAULT_EXCLUDE = {"kube-system", "kube-public", "kube-node-lease"}
DANGEROUS_CAPS = {"SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "NET_ADMIN", "ALL"}


def _j(facts: Facts, name: str):
    return json.loads(facts[name].stdout or "[]")


def _excl(exp: dict) -> set[str]:
    return DEFAULT_EXCLUDE | set(exp.get("exclude_namespaces", []))


def _offenders(found: list[str], noun: str) -> Outcome:
    found = sorted(set(found))
    return Outcome(Status.FAIL if found else Status.PASS, actual=f"{len(found)} {noun}" if found else f"no {noun}",
                   evidence="\n".join(found[:25]) + (f"\n... {len(found) - 25} more" if len(found) > 25 else ""))


def _containers(pod: dict):
    spec = pod.get("spec") or {}
    for key in ("containers", "initContainers"):
        for c in spec.get(key) or []:
            yield c


POD_PREDICATES = {
    "privileged": lambda pod, c: (c.get("securityContext") or {}).get("privileged") is True,
    "run_as_root": lambda pod, c: (c.get("securityContext") or {}).get("runAsUser",
                                   (pod["spec"].get("securityContext") or {}).get("runAsUser")) == 0,
    "priv_escalation": lambda pod, c: (c.get("securityContext") or {}).get("allowPrivilegeEscalation") is not False,
    "dangerous_caps": lambda pod, c: bool({str(x).upper() for x in ((c.get("securityContext") or {}).get("capabilities") or {}).get("add") or []}
                                          & DANGEROUS_CAPS),
    "latest_tag": lambda pod, c: "@sha256:" not in c.get("image", "") and
                                 (c.get("image", "").rsplit("/", 1)[-1].endswith(":latest") or ":" not in c.get("image", "").rsplit("/", 1)[-1]),
}
POD_LEVEL = {
    "host_pid_ipc": lambda pod: bool(pod["spec"].get("hostPID") or pod["spec"].get("hostIPC")),
    "host_network": lambda pod: bool(pod["spec"].get("hostNetwork")),
    "host_path": lambda pod: any("hostPath" in v for v in pod["spec"].get("volumes") or []),
    "default_namespace": lambda pod: pod["metadata"].get("namespace") == "default",
}


@check("k8s_pods", ["k8s_pods"])
def k8s_pods(facts: Facts, exp: dict) -> Outcome:
    skip = _excl(exp)
    pred = exp["predicate"]
    bad = []
    for pod in _j(facts, "k8s_pods"):
        ns = pod["metadata"].get("namespace", "")
        if ns in skip or "spec" not in pod:
            continue
        name = f"{ns}/{pod['metadata'].get('name', '?')}"
        if pred in POD_LEVEL:
            if POD_LEVEL[pred](pod):
                bad.append(name)
        else:
            bad += [f"{name} [{c.get('name', '?')}]" for c in _containers(pod) if POD_PREDICATES[pred](pod, c)]
    return _offenders(bad, "offending workloads")


def _is_system(name: str) -> bool:
    return name.startswith("system:")


@check("k8s_cluster_admin", ["k8s_clusterrolebindings"])
def k8s_cluster_admin(facts: Facts, exp: dict) -> Outcome:
    bad = []
    for b in _j(facts, "k8s_clusterrolebindings"):
        if (b.get("roleRef") or {}).get("name") != "cluster-admin":
            continue
        for sub in b.get("subjects") or []:
            if not _is_system(sub.get("name", "")):
                bad.append(f"{b['metadata']['name']} -> {sub.get('kind')}/{sub.get('name')}")
    return _offenders(bad, "non-system cluster-admin grants")


def _roles(facts: Facts, exp: dict):
    skip = set(exp.get("exclude_roles", ["cluster-admin"]))
    for name in ("k8s_clusterroles", "k8s_roles"):
        for r in _j(facts, name):
            n = r["metadata"]["name"]
            if _is_system(n) or n in skip:
                continue
            yield (f"{r['metadata'].get('namespace', 'cluster')}/{n}", r.get("rules") or [])


@check("k8s_wildcard_roles", ["k8s_clusterroles", "k8s_roles"])
def k8s_wildcard_roles(facts: Facts, exp: dict) -> Outcome:
    bad = [n for n, rules in _roles(facts, exp)
           if any("*" in (x.get("verbs") or []) and "*" in (x.get("resources") or []) for x in rules)]
    return _offenders(bad, "roles with wildcard verbs and resources")


@check("k8s_secret_readers", ["k8s_clusterroles", "k8s_roles"])
def k8s_secret_readers(facts: Facts, exp: dict) -> Outcome:
    read = {"get", "list", "watch", "*"}
    bad = [n for n, rules in _roles(facts, {**exp, "exclude_roles": exp.get("exclude_roles", ["cluster-admin", "admin", "edit"])})
           if any(set(x.get("verbs") or []) & read and {"secrets", "*"} & set(x.get("resources") or []) for x in rules)]
    return _offenders(bad, "roles that can read Secrets")


@check("k8s_anonymous_bindings", ["k8s_clusterrolebindings", "k8s_rolebindings"])
def k8s_anonymous_bindings(facts: Facts, exp: dict) -> Outcome:
    bad = []
    for kind in ("k8s_clusterrolebindings", "k8s_rolebindings"):
        for b in _j(facts, kind):
            if (b.get("roleRef") or {}).get("name") == "system:public-info-viewer":
                continue
            for sub in b.get("subjects") or []:
                if sub.get("name") in ("system:anonymous", "system:unauthenticated"):
                    bad.append(f"{b['metadata'].get('namespace', 'cluster')}/{b['metadata']['name']} -> {sub['name']}")
    return _offenders(bad, "bindings granting access to anonymous users")


@check("k8s_default_sa_bindings", ["k8s_clusterrolebindings", "k8s_rolebindings"])
def k8s_default_sa_bindings(facts: Facts, exp: dict) -> Outcome:
    skip, bad = _excl(exp), []
    for kind in ("k8s_clusterrolebindings", "k8s_rolebindings"):
        for b in _j(facts, kind):
            for sub in b.get("subjects") or []:
                if sub.get("kind") == "ServiceAccount" and sub.get("name") == "default" and sub.get("namespace") not in skip:
                    bad.append(f"{b['metadata']['name']} ({sub.get('namespace')}) -> {(b.get('roleRef') or {}).get('name')}")
    return _offenders(bad, "roles granted to default service accounts")


@check("k8s_default_sa_automount", ["k8s_serviceaccounts"])
def k8s_default_sa_automount(facts: Facts, exp: dict) -> Outcome:
    skip = _excl(exp)
    bad = [f"{sa['metadata']['namespace']}/default" for sa in _j(facts, "k8s_serviceaccounts")
           if sa["metadata"]["name"] == "default" and sa["metadata"]["namespace"] not in skip
           and sa.get("automountServiceAccountToken") is not False]
    return _offenders(bad, "default service accounts that auto-mount API tokens")


@check("k8s_ns_without_netpol", ["k8s_namespaces", "k8s_networkpolicies"])
def k8s_ns_without_netpol(facts: Facts, exp: dict) -> Outcome:
    skip = _excl(exp)
    covered = {np["metadata"]["namespace"] for np in _j(facts, "k8s_networkpolicies")}
    bad = [ns["metadata"]["name"] for ns in _j(facts, "k8s_namespaces")
           if ns["metadata"]["name"] not in skip and ns["metadata"]["name"] not in covered]
    return _offenders(bad, "namespaces without any NetworkPolicy")


@check("k8s_ns_without_psa", ["k8s_namespaces", "k8s_pods"])
def k8s_ns_without_psa(facts: Facts, exp: dict) -> Outcome:
    for pod in _j(facts, "k8s_pods"):
        if (pod["metadata"].get("labels") or {}).get("component") == "kube-apiserver":
            cmd = " ".join(c for ctr in _containers(pod) for c in (ctr.get("command") or []) + (ctr.get("args") or []))
            if "--admission-control-config-file" in cmd:
                return Outcome(Status.PASS, actual="cluster-wide admission configuration present (verify it sets PodSecurity defaults)")
    skip = _excl(exp)
    bad = [ns["metadata"]["name"] for ns in _j(facts, "k8s_namespaces")
           if ns["metadata"]["name"] not in skip
           and "pod-security.kubernetes.io/enforce" not in (ns["metadata"].get("labels") or {})]
    return _offenders(bad, "namespaces without Pod Security enforcement labels")


@check("k8s_ingress_tls", ["k8s_ingresses"])
def k8s_ingress_tls(facts: Facts, exp: dict) -> Outcome:
    skip = _excl(exp)
    bad = [f"{i['metadata']['namespace']}/{i['metadata']['name']}" for i in _j(facts, "k8s_ingresses")
           if i["metadata"]["namespace"] not in skip and not (i.get("spec") or {}).get("tls")]
    return _offenders(bad, "ingresses without TLS")


@check("k8s_nodeport", ["k8s_services"])
def k8s_nodeport(facts: Facts, exp: dict) -> Outcome:
    skip = _excl(exp)
    bad = [f"{s['metadata']['namespace']}/{s['metadata']['name']}" for s in _j(facts, "k8s_services")
           if s["metadata"]["namespace"] not in skip and (s.get("spec") or {}).get("type") == "NodePort"]
    return _offenders(bad, "NodePort services")


@check("k8s_version_support", ["k8s_version"])
def k8s_version_support(facts: Facts, exp: dict) -> Outcome:
    ver = json.loads(facts["k8s_version"].stdout or "{}").get("gitVersion", "")
    m = re.match(r"v?(\d+)\.(\d+)", ver)
    if not m:
        return Outcome(Status.NOT_TESTED, actual=f"cannot parse version '{ver}'")
    minor = f"{m.group(1)}.{m.group(2)}"
    table = {k: (v if isinstance(v, date) else date.fromisoformat(str(v))) for k, v in exp["table"].items()}
    key = lambda k: tuple(int(x) for x in k.split("."))  # noqa: E731
    if key(minor) < min(key(k) for k in table):
        return Outcome(Status.FAIL, actual=f"{ver}: older than every tracked supported release")
    if minor in table:
        expired = today() > table[minor]
        return Outcome(Status.FAIL if expired else Status.PASS,
                       actual=f"{ver}: upstream support {'ended' if expired else 'ends'} {table[minor]}")
    return Outcome(Status.PASS, actual=f"{ver}: newer than the end-of-support table (update the table)")


# ---- loading and evaluation ----------------------------------------------

def load_rules(path: str | None = None) -> list[Rule]:
    if path:
        text = open(path, encoding="utf-8").read()
        docs = [yaml.safe_load(text)]
    else:
        docs = [yaml.safe_load(f.read_text(encoding="utf-8"))
                for f in resources.files("infrashield.policies").iterdir() if f.name.endswith(".yml")]
    rules = [Rule(**r) for d in docs if "rules" in d for r in d["rules"]]  # fixes.yml has no rules
    for r in rules:
        if r.check not in CHECKS:
            raise ValueError(f"rule {r.id} references unknown check '{r.check}'")
        unknown = [n for n in _needs(r) if n not in COLLECTORS and n not in CLUSTER_FACTS]
        if unknown:
            raise ValueError(f"rule {r.id} needs unknown collector(s): {unknown}")
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate rule ids")
    return rules


def needed_collectors(rules: list[Rule]) -> list[str]:
    return sorted({n for r in rules for n in _needs(r)})


def evaluate(asset, facts: Facts, rules: list[Rule], target: str = "host") -> list[Finding]:
    findings = []
    roles = roles_from(facts)
    for r in rules:
        if target_of(r) != target:
            continue
        fn = CHECKS[r.check][0]
        needs = _needs(r)
        missing = [n for n in needs if n not in OPTIONAL_FACTS and (n not in facts or not facts[n].ok)]
        app = applicable(r, roles)
        if app is False:
            out = Outcome(Status.NOT_APPLICABLE, actual=(f"{r.applies_to['service']} not detected" if "service" in r.applies_to
                                                         else f"not applicable on {r.applies_to['unless_service']} hosts"))
        elif app is None:
            out = Outcome(Status.ERROR, actual="collection failed: roles (cannot tell if rule applies)")
        elif missing:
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
