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
TRIVY_CMD = "sudo -n /usr/local/libexec/infrashield/run-trivy 2>/dev/null"
ADAPTER_TIMEOUT = {"lynis": 600, "trivy": 900}
ADAPTER_MAX_OUTPUT = 20_000_000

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
        if r.exit_status != 0 or not r.stdout.strip():
            return [_gap(asset, tool, f"run failed (exit {r.exit_status})")]
        return parser(r.stdout, asset)
    except Exception as e:  # noqa: BLE001 - adapter failure must not abort the scan
        return [_gap(asset, tool, f"{type(e).__name__}: {e}")]


ADAPTERS = {"lynis": (LYNIS_CMD, parse_lynis_report), "trivy": (TRIVY_CMD, parse_trivy_json)}
