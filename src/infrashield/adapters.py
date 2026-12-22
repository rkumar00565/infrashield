"""Adapters that run established tools already installed on the target and
normalise their output into Findings.

Nothing is installed on the target. If a tool is missing, the adapter emits a
NOT_TESTED coverage-gap finding instead of silently reporting nothing.
Parsers are pure functions so they can be tested against recorded output.
"""
from __future__ import annotations

import json

from . import connectivity
from .models import Asset, Finding, Severity, Status
from .redact import redact

LYNIS_CMD = "sudo -n /usr/local/libexec/infrashield/run-lynis 2>/dev/null"
TRIVY_CMD = "sudo -n /usr/local/libexec/infrashield/run-trivy"
ADAPTER_TIMEOUT = {"lynis": 600, "trivy": 900}
ADAPTER_MAX_OUTPUT = 60_000_000

_TRIVY_SEV = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM,
              "LOW": Severity.LOW, "UNKNOWN": Severity.INFO}


def _gap(asset: Asset, tool: str, why: str) -> Finding:
    return Finding(asset_id=asset.id, rule_id=f"{tool.upper()}-AVAILABLE", status=Status.NOT_TESTED,
                   severity=Severity.INFO, title=f"{tool} coverage unavailable", component=tool,
                   actual=why, tool=tool)


def parse_lynis_report(text: str, asset: Asset) -> list[Finding]:
    """Parse Lynis report.dat style key=value output (warning[]=, suggestion[]=)."""
    version = ""
    out: list[Finding] = []
    for line in text.splitlines():
        key, sep, val = line.partition("=")
        if not sep:
            continue
        if key == "lynis_version":
            version = val.strip()
        elif key in ("warning[]", "suggestion[]"):
            parts = val.split("|")
            test_id = parts[0].strip()
            if not test_id:
                continue
            desc = parts[1].strip() if len(parts) > 1 else test_id
            detail = parts[2].strip() if len(parts) > 2 and parts[2].strip() != "-" else ""
            warn = key == "warning[]"
            out.append(Finding(
                asset_id=asset.id, rule_id=f"LYNIS-{test_id}", status=Status.FAIL,
                severity=Severity.MEDIUM if warn else Severity.LOW,
                title=desc, component="lynis", actual="warning" if warn else "suggestion",
                evidence=redact(detail), tool="lynis",
            ))
    for f in out:
        f.tool = f"lynis {version}".strip()
    return out


def parse_trivy_lines(text: str, asset: Asset) -> list[Finding]:
    """Parse the compact template output of the run-trivy helper: one TAB-separated line per vulnerability.

    The same CVE in the same package version found in many places (e.g. several container layers) becomes one
    finding that says where it was first seen and in how many places.
    """
    found: dict[tuple, dict] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 9 or parts[0] != "TRIVY" or not parts[1]:
            continue
        _, vid, pkg, ver, fixed, sev, target, url, title = parts[:9]
        key = (vid, pkg, ver)
        d = found.get(key)
        if d:
            d["places"] += 1
            continue
        found[key] = {"vid": vid, "pkg": pkg, "ver": ver, "fixed": fixed, "sev": sev, "target": target, "url": url,
                      "title": title, "places": 1}
    if not found and text.strip():
        raise ValueError("unrecognised Trivy output (expected the compact helper format)")
    out = []
    for d in found.values():
        where = d["target"] + (f" (+{d['places'] - 1} more places)" if d["places"] > 1 else "")
        out.append(Finding(
            asset_id=asset.id, rule_id=d["vid"], status=Status.FAIL,
            severity=_TRIVY_SEV.get(d["sev"].upper(), Severity.INFO),
            title=(d["title"] or d["vid"])[:200], component=f"{d['pkg']} {d['ver']}".strip(),
            actual=(f"fixed in {d['fixed']}" if d["fixed"] else "no fix available yet") + f" · found in {where}"[:300],
            expected="package at a non-vulnerable version", evidence=redact(d["url"]), tool="trivy",
        ))
    return out


def parse_trivy(text: str, asset: Asset) -> list[Finding]:
    """Compact helper output, or a full JSON report from an older helper."""
    return parse_trivy_json(text, asset) if text.lstrip().startswith("{") else parse_trivy_lines(text, asset)


def parse_trivy_json(text: str, asset: Asset) -> list[Finding]:
    data = json.loads(text)
    out: list[Finding] = []
    seen = set()
    for res in data.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            key = (v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion"))
            if key in seen or not key[0]:
                continue
            seen.add(key)
            fixed = v.get("FixedVersion") or ""
            out.append(Finding(
                asset_id=asset.id, rule_id=v["VulnerabilityID"], status=Status.FAIL,
                severity=_TRIVY_SEV.get(str(v.get("Severity", "")).upper(), Severity.INFO),
                title=(v.get("Title") or v["VulnerabilityID"])[:200],
                component=f"{v.get('PkgName', '?')} {v.get('InstalledVersion', '')}".strip(),
                actual=f"fixed in {fixed}" if fixed else "no fix available yet",
                expected="package at a non-vulnerable version",
                evidence=redact(v.get("PrimaryURL") or ""), tool="trivy",
            ))
    return out


async def _available(conn, tool: str) -> bool:
    r = await connectivity.run(conn, f"command -v {tool}")  # tool is a fixed literal
    return r.exit_status == 0 and bool(r.stdout.strip())


async def run_adapter(conn, asset: Asset, tool: str) -> list[Finding]:
    if tool not in ADAPTERS:
        raise ValueError(f"unknown tool '{tool}'")
    try:
        if not await _available(conn, tool):
            return [_gap(asset, tool, "not installed on host")]
        cmd, parser = ADAPTERS[tool]
        r = await connectivity.run(conn, cmd, timeout=ADAPTER_TIMEOUT[tool], max_output=ADAPTER_MAX_OUTPUT)
        if tool == "trivy" and r.exit_status == 0 and not r.stdout.strip():
            return [Finding(asset_id=asset.id, rule_id="TRIVY-SCAN", status=Status.PASS, severity=Severity.INFO,
                            title="Application vulnerability scan", component="trivy",
                            actual="no known CRITICAL/HIGH/MEDIUM vulnerabilities", tool="trivy")]
        if r.exit_status != 0 or not r.stdout.strip():
            lines = [ln.strip() for ln in (r.stderr or "").splitlines() if ln.strip()]
            key = [ln for ln in lines if "FATAL" in ln or "ERROR" in ln] or [ln for ln in lines if not ln.startswith("<") and "{" not in ln]
            why = (key[-1] if key else "")[:300]
            return [_gap(asset, tool, f"run failed (exit {r.exit_status})" + (f": {redact(why)}" if why else ""))]
        return parser(r.stdout, asset)
    except Exception as e:  # noqa: BLE001 - adapter failure must not abort the scan
        return [_gap(asset, tool, f"{type(e).__name__}: {e}")]


ADAPTERS = {"lynis": (LYNIS_CMD, parse_lynis_report), "trivy": (TRIVY_CMD, parse_trivy)}
