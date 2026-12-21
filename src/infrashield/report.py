"""Standalone HTML report. All scanner/inventory data is autoescaped by Jinja2."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from jinja2 import Environment, PackageLoader, select_autoescape

from .models import Finding, Status
from .store import Store

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
env = Environment(loader=PackageLoader("infrashield", "templates"), autoescape=select_autoescape(["html"]))


def build_context(store: Store, scan_id: int) -> dict:
    scan = store.get_scan(scan_id)
    if not scan:
        raise ValueError(f"unknown scan {scan_id}")
    findings = [f for f in store.findings(scan_id) if f.status != Status.NOT_APPLICABLE]   # reports show applicable checks only
    hosts = store.scan_hosts(scan_id)
    status_counts = Counter(f.status.value for f in findings)
    assessed = status_counts["PASS"] + status_counts["FAIL"]
    total = len(findings)
    sev_counts = Counter(f.severity.value for f in findings if f.status == Status.FAIL)
    by_asset: dict[str, list[Finding]] = {}
    for f in findings:
        by_asset.setdefault(f.asset_id, []).append(f)
    for fl in by_asset.values():
        fl.sort(key=lambda f: (f.status != Status.FAIL, SEV_ORDER.index(f.severity.value), f.rule_id))
    asset_rows = []
    for h in hosts:
        fl = by_asset.get(h["asset_id"], [])
        c = Counter(f.status.value for f in fl)
        asset_rows.append({**h, "reachable": bool(h["reachable"]), "findings": fl, "counts": c,
                           "worst": next((f.severity.value for f in fl if f.status == Status.FAIL), None)})
    maxsev = max(sev_counts.values(), default=1)
    return {
        "scan": scan, "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "assets": asset_rows, "host_count": len(hosts),
        "unreachable": [h for h in asset_rows if not h["reachable"]],
        "sev_order": SEV_ORDER, "sev_counts": sev_counts, "maxsev": maxsev,
        "status_counts": status_counts, "total": total,
        "coverage": round(100 * assessed / total) if total else 0,
        "top": [f for f in sorted((f for f in findings if f.status == Status.FAIL),
                                  key=lambda f: (SEV_ORDER.index(f.severity.value), f.asset_id, f.rule_id))
                if f.severity.value in ("critical", "high")][:25],
    }


def render(store: Store, scan_id: int) -> str:
    return env.get_template("report.html").render(**build_context(store, scan_id))
