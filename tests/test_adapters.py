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
    fs = [f for f in fs if f.rule_id != "LYNIS-INDEX"]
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


def test_trivy_compact_lines_dedupe_and_places():
    from infrashield import adapters
    from infrashield.models import Asset
    a = Asset(id="h", host="1.2.3.4")
    text = ("TRIVY\tCVE-2024-1\topenssl\t1.0\t1.1\tHIGH\trocky 9.7\thttps://x/1\tbad\tthing\n"
            "TRIVY\tCVE-2024-1\topenssl\t1.0\t1.1\tHIGH\t/var/lib/containerd/x\thttps://x/1\tbad thing\n"
            "TRIVY\tCVE-2024-2\tlodash\t4.0\t\tMEDIUM\tapp/package-lock.json\t\tproto\n"
            "noise line\n")
    out = adapters.parse_trivy(text, a)
    assert [f.rule_id for f in out] == ["CVE-2024-1", "CVE-2024-2"]
    assert out[0].severity.value == "high" and "fixed in 1.1" in out[0].actual and "+1 more places" in out[0].actual
    assert out[1].actual.startswith("no fix available yet") and "package-lock.json" in out[1].actual
    assert adapters.parse_trivy('{"Results": []}', a) == []


def test_trivy_template_is_shell_safe():
    import subprocess
    from infrashield import onboarding
    cmd = onboarding.HELPERS["run-trivy"]
    assert "'" not in onboarding.TRIVY_TEMPLATE                       # it sits inside single quotes in the helper
    assert subprocess.run(["sh", "-n", "-c", cmd], capture_output=True).returncode == 0


def test_lynis_index_and_temporary_script():
    import subprocess
    from infrashield import onboarding
    fs = adapters.parse_lynis_report(LYNIS + "hardening_index=67\nlynis_tests_done=250\n", A)
    idx = next(f for f in fs if f.rule_id == "LYNIS-INDEX")
    assert idx.actual == "67/100 (250 tests)" and idx.status == Status.NOT_APPLICABLE
    sc = onboarding.LYNIS_SCRIPT
    assert subprocess.run(["sh", "-n", "-c", sc]).returncode == 0
    assert onboarding.LYNIS_SHA256 in sc and "sha256sum -c" in sc and "rm -rf" in sc and "downloads.cisofy.com" in sc
    assert onboarding.HELPERS["run-lynis"] == sc
