"""Compare two scans.

Rules of evidence (a finding is never called "resolved" without proof):
  * resolved   = FAIL in the first scan, PASS in the second (or an adapter finding that is
                 absent although the same tool demonstrably ran in the second scan).
  * new        = FAIL in the second scan, with a baseline in the first (PASS, unknown or
                 reported by a tool that ran in the first scan).
  * persistent = FAIL in both.
  * unknown    = was FAIL, but the second scan could not tell (error, not tested, rule or
                 tool missing, host unreachable). Never counted as fixed.
Only hosts reachable in both scans are compared.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .models import Finding, Status
from .store import Store

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
ADAPTER_TOOLS = {"lynis", "trivy"}
UNKNOWN_STATES = {Status.ERROR, Status.NOT_TESTED, Status.NOT_APPLICABLE}


def _key(f: Finding) -> tuple[str, str, str]:
    return (f.asset_id, f.rule_id, f.component)


def _family(f: Finding) -> str:
    return f.tool.split()[0] if f.tool else ""


@dataclass
class Item:
    finding: Finding
    note: str = ""


@dataclass
class Comparison:
    a_id: int
    b_id: int
    new: list[Item] = field(default_factory=list)
    resolved: list[Item] = field(default_factory=list)
    persistent: list[Item] = field(default_factory=list)
    unknown: list[Item] = field(default_factory=list)
    coverage_lost: list[Item] = field(default_factory=list)
    not_compared: list[tuple[str, str]] = field(default_factory=list)  # (asset, reason)

    def counts(self) -> dict[str, int]:
        return {k: len(getattr(self, k)) for k in ("new", "resolved", "persistent", "unknown", "coverage_lost")} | {
            "hosts_not_compared": len(self.not_compared)}

    def to_dict(self) -> dict:
        d = {k: [{"asset": i.finding.asset_id, "rule": i.finding.rule_id, "severity": i.finding.severity.value,
                  "title": i.finding.title, "component": i.finding.component, "note": i.note}
                 for i in getattr(self, k)]
             for k in ("new", "resolved", "persistent", "unknown", "coverage_lost")}
        d["not_compared"] = [{"asset": a, "reason": r} for a, r in self.not_compared]
        d["counts"] = self.counts()
        d["from_scan"], d["to_scan"] = self.a_id, self.b_id
        return d


@dataclass
class _Side:
    findings: dict
    reachable: dict[str, bool]
    tools: set[str]
    gaps: set[tuple[str, str]]  # (asset, tool) where an adapter reported "unavailable"


def _load(store: Store, scan_id: int) -> _Side:
    scan = store.get_scan(scan_id)
    if not scan:
        raise ValueError(f"unknown scan {scan_id}")
    fs = store.findings(scan_id)
    gaps = {(f.asset_id, f.rule_id.split("-")[0].lower()) for f in fs if f.rule_id.endswith("-AVAILABLE")}
    return _Side({_key(f): f for f in fs}, {h["asset_id"]: bool(h["reachable"]) for h in store.scan_hosts(scan_id)},
                 {t for t in (scan.get("tools") or "").split(",") if t}, gaps)


def _tool_ran(side: _Side, asset: str, tool: str) -> bool:
    return tool in side.tools and (asset, tool) not in side.gaps


def compare(store: Store, a_id: int, b_id: int) -> Comparison:
    a, b = _load(store, a_id), _load(store, b_id)
    out = Comparison(a_id, b_id)
    assets = sorted(set(a.reachable) | set(b.reachable))
    comparable = set()
    for asset in assets:
        if asset not in a.reachable:
            out.not_compared.append((asset, f"not in scan {a_id}"))
        elif asset not in b.reachable:
            out.not_compared.append((asset, f"not in scan {b_id}"))
        elif not a.reachable[asset] or not b.reachable[asset]:
            which = a_id if not a.reachable[asset] else b_id
            out.not_compared.append((asset, f"unreachable in scan {which}"))
        else:
            comparable.add(asset)

    for key, fb in b.findings.items():
        if key[0] not in comparable or fb.status != Status.FAIL:
            continue
        fa = a.findings.get(key)
        if fa is not None and fa.status == Status.FAIL:
            out.persistent.append(Item(fb))
        elif fa is not None:
            out.new.append(Item(fb, "was PASS" if fa.status == Status.PASS else f"was {fa.status.value}"))
        elif _family(fb) in ADAPTER_TOOLS:
            if _tool_ran(a, key[0], _family(fb)):
                out.new.append(Item(fb))
            else:
                out.unknown.append(Item(fb, f"no baseline: {_family(fb)} did not run in scan {a_id}"))
        else:
            out.unknown.append(Item(fb, f"no baseline: rule not evaluated in scan {a_id}"))

    for key, fa in a.findings.items():
        if key[0] not in comparable:
            continue
        fb = b.findings.get(key)
        if fa.status == Status.FAIL:
            if fb is not None and fb.status == Status.FAIL:
                continue
            if fb is not None and fb.status == Status.PASS:
                out.resolved.append(Item(fa, "verified PASS"))
            elif fb is not None:
                out.unknown.append(Item(fa, f"now {fb.status.value}"))
            elif _family(fa) in ADAPTER_TOOLS:
                if _tool_ran(b, key[0], _family(fa)):
                    out.resolved.append(Item(fa, f"no longer reported by {_family(fa)}"))
                else:
                    out.unknown.append(Item(fa, f"{_family(fa)} did not run in scan {b_id}"))
            else:
                out.unknown.append(Item(fa, f"rule not evaluated in scan {b_id}"))
        elif fa.status == Status.PASS and fb is not None and fb.status in (Status.ERROR, Status.NOT_TESTED):
            out.coverage_lost.append(Item(fb, f"was PASS, now {fb.status.value}"))

    for lst in (out.new, out.resolved, out.persistent, out.unknown, out.coverage_lost):
        lst.sort(key=lambda i: (SEV_ORDER.index(i.finding.severity.value), i.finding.asset_id, i.finding.rule_id))
    return out


def render_html(store: Store, c: Comparison) -> str:
    """Standalone HTML view of a comparison (autoescaped)."""
    from datetime import datetime, timezone

    from .report import env
    sections = [
        ("New failures", "Failing now; passing or untested before.", c.new),
        ("Resolved (verified)", "Failed before, positively passing now.", c.resolved),
        ("Persistent", "Failing in both scans.", c.persistent),
        ("Unknown (not proven fixed)", "Failed before; the second scan could not tell.", c.unknown),
        ("Coverage lost", "Passed before; could not be checked now.", c.coverage_lost),
    ]
    return env.get_template("compare.html").render(
        c=c, n=c.counts(), sections=sections, a=store.get_scan(c.a_id), b=store.get_scan(c.b_id),
        generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
