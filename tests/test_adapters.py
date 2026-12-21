import json

import pytest

from infrashield import adapters
from infrashield.models import Asset, Severity, Status

A = Asset(id="web-01", host="1.2.3.4")

LYNIS = """lynis_version=3.1.1
hardening_index=61
warning[]=AUTH-9308|No password set for single mode|-|-|
suggestion[]=AUTH-9286|Configure minimum password age|password=hunter2|-|
suggestion[]=|empty id ignored|-|-|
other_key=ignored
"""

TRIVY = json.dumps({"Results": [{"Target": "ubuntu 22.04", "Vulnerabilities": [
    {"VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "InstalledVersion": "3.0.2",
     "FixedVersion": "3.0.2-0ubuntu1.15", "Severity": "HIGH", "Title": "openssl issue",
     "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2024-0001"},
    {"VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "InstalledVersion": "3.0.2", "Severity": "HIGH"},
    {"VulnerabilityID": "CVE-2024-0002", "PkgName": "curl", "InstalledVersion": "7.8", "Severity": "CRITICAL"},
]}, {"Target": "nothing"}]})


def test_lynis_parse():
    fs = adapters.parse_lynis_report(LYNIS, A)
    assert [f.rule_id for f in fs] == ["LYNIS-AUTH-9308", "LYNIS-AUTH-9286"]
    assert fs[0].severity == Severity.MEDIUM and fs[1].severity == Severity.LOW
    assert all(f.tool == "lynis 3.1.1" and f.status == Status.FAIL for f in fs)
    assert "hunter2" not in fs[1].evidence


def test_trivy_parse_dedupes_and_maps():
    fs = adapters.parse_trivy_json(TRIVY, A)
    assert [f.rule_id for f in fs] == ["CVE-2024-0001", "CVE-2024-0002"]
    assert fs[0].component == "openssl 3.0.2" and "fixed in" in fs[0].actual
    assert fs[1].severity == Severity.CRITICAL and "no fix" in fs[1].actual


def test_trivy_empty_results():
    assert adapters.parse_trivy_json("{}", A) == []


class FakeConn:
    def __init__(self, available, out="", status=0):
        self.available, self.out, self.status = available, out, status


async def test_missing_tool_is_coverage_gap(monkeypatch):
    async def fake_run(conn, cmd, **kw):
        r = adapters.connectivity.CommandResult
        if cmd.startswith("command -v"):
            return r("", "", 1)
        raise AssertionError("tool must not run when missing")
    monkeypatch.setattr(adapters.connectivity, "run", fake_run)
    fs = await adapters.run_adapter(None, A, "trivy")
    assert len(fs) == 1 and fs[0].status == Status.NOT_TESTED


async def test_failed_run_is_coverage_gap_and_bad_json_never_crashes(monkeypatch):
    async def fake_run(conn, cmd, **kw):
        r = adapters.connectivity.CommandResult
        return r("/usr/bin/trivy\n", "", 0) if cmd.startswith("command -v") else r("not json", "", 0)
    monkeypatch.setattr(adapters.connectivity, "run", fake_run)
    fs = await adapters.run_adapter(None, A, "trivy")
    assert fs[0].status == Status.NOT_TESTED


async def test_unknown_tool_rejected():
    with pytest.raises(ValueError):
        await adapters.run_adapter(None, A, "nmap")
