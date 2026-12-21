import sqlite3

import pytest

from infrashield import compare, scan
from infrashield.models import Asset, Finding, Severity, Status
from infrashield.store import Store


def F(asset, rule, status, comp="", tool="infrashield", sev=Severity.HIGH):
    return Finding(asset_id=asset, rule_id=rule, status=status, severity=sev, title=rule, component=comp, tool=tool)


def make(store, hosts, tools=()):
    """hosts: {asset: (reachable, [findings])}"""
    res = [scan.HostResult(a, r, "" if r else "down", fs if r else None) for a, (r, fs) in hosts.items()]
    return scan.persist(store, "t", res, tuple(tools))


def ids(items):
    return sorted((i.finding.asset_id, i.finding.rule_id) for i in items)


def test_basic_categories():
    s = Store(":memory:")
    a = make(s, {"h": (True, [F("h", "R1", Status.FAIL), F("h", "R2", Status.FAIL), F("h", "R3", Status.PASS),
                              F("h", "R4", Status.FAIL), F("h", "R5", Status.PASS)])})
    b = make(s, {"h": (True, [F("h", "R1", Status.PASS), F("h", "R2", Status.FAIL), F("h", "R3", Status.FAIL),
                              F("h", "R4", Status.ERROR), F("h", "R5", Status.NOT_TESTED)])})
    c = compare.compare(s, a, b)
    assert ids(c.resolved) == [("h", "R1")]
    assert ids(c.persistent) == [("h", "R2")]
    assert ids(c.new) == [("h", "R3")]
    assert ids(c.unknown) == [("h", "R4")]           # error is not "fixed"
    assert ids(c.coverage_lost) == [("h", "R5")]


def test_unreachable_and_new_hosts_not_compared():
    s = Store(":memory:")
    a = make(s, {"up": (True, [F("up", "R1", Status.FAIL)]), "down": (True, [F("down", "R1", Status.FAIL)]),
                 "gone": (True, [F("gone", "R1", Status.FAIL)])})
    b = make(s, {"up": (True, [F("up", "R1", Status.FAIL)]), "down": (False, []),
                 "fresh": (True, [F("fresh", "R1", Status.FAIL)])})
    c = compare.compare(s, a, b)
    assert ids(c.persistent) == [("up", "R1")] and not c.resolved and not c.new
    assert dict(c.not_compared).keys() == {"down", "gone", "fresh"}


def test_missing_rule_in_second_scan_is_unknown_not_resolved():
    s = Store(":memory:")
    a = make(s, {"h": (True, [F("h", "R1", Status.FAIL)])})
    b = make(s, {"h": (True, [F("h", "R9", Status.PASS)])})
    c = compare.compare(s, a, b)
    assert not c.resolved and ids(c.unknown) == [("h", "R1")]


def test_adapter_findings_need_proof_tool_ran():
    s = Store(":memory:")
    cve = F("h", "CVE-1", Status.FAIL, "openssl 3.0", "trivy 0.50")
    a = make(s, {"h": (True, [cve])}, tools=["trivy"])
    b_ran = make(s, {"h": (True, [])}, tools=["trivy"])
    b_not = make(s, {"h": (True, [])}, tools=[])
    b_gap = make(s, {"h": (True, [F("h", "TRIVY-AVAILABLE", Status.NOT_TESTED, "trivy", "trivy", Severity.INFO)])}, tools=["trivy"])
    assert ids(compare.compare(s, a, b_ran).resolved) == [("h", "CVE-1")]
    assert ids(compare.compare(s, a, b_not).unknown) == [("h", "CVE-1")]
    assert ids(compare.compare(s, a, b_gap).unknown) == [("h", "CVE-1")]


def test_new_adapter_finding_without_baseline_is_unknown():
    s = Store(":memory:")
    a = make(s, {"h": (True, [])}, tools=[])
    b = make(s, {"h": (True, [F("h", "CVE-2", Status.FAIL, "curl 7", "trivy 0.50")])}, tools=["trivy"])
    c = compare.compare(s, a, b)
    assert not c.new and ids(c.unknown) == [("h", "CVE-2")]
    a2 = make(s, {"h": (True, [])}, tools=["trivy"])
    assert ids(compare.compare(s, a2, b).new) == [("h", "CVE-2")]


def test_unknown_scan_and_json():
    s = Store(":memory:")
    with pytest.raises(ValueError):
        compare.compare(s, 1, 2)
    a = make(s, {"h": (True, [F("h", "R1", Status.FAIL)])})
    d = compare.compare(s, a, a).to_dict()
    assert d["counts"]["persistent"] == 1


def test_migrates_old_database(tmp_path):
    p = tmp_path / "old.db"
    con = sqlite3.connect(p)
    con.executescript("CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, profile TEXT NOT NULL, "
                      "started_at TEXT NOT NULL, finished_at TEXT);")
    con.close()
    s = Store(p)
    assert s.start_scan("x", ("trivy",)) == 1
    assert s.get_scan(1)["tools"] == "trivy"


def test_html_view_escapes_and_shows_sections():
    s = Store(":memory:")
    a = make(s, {"h": (True, [F("h", "R1", Status.FAIL), F("h", "R4", Status.FAIL)])})
    f = F("h", "R3", Status.FAIL)
    f.title = "<script>alert(1)</script>"
    b = make(s, {"h": (True, [F("h", "R1", Status.PASS), f, F("h", "R4", Status.ERROR)])})
    html = compare.render_html(s, compare.compare(s, a, b))
    assert "<script>alert(1)" not in html and "&lt;script&gt;" in html
    assert "Resolved (verified)" in html and "never counted as fixed" in html and "not proven fixed" in html


def test_cli_html_option(tmp_path):
    from typer.testing import CliRunner

    from infrashield.cli import app
    db = tmp_path / "t.db"
    s = Store(str(db))
    a = make(s, {"h": (True, [F("h", "R1", Status.FAIL)])})
    b = make(s, {"h": (True, [F("h", "R1", Status.PASS)])})
    out = tmp_path / "c.html"
    r = CliRunner().invoke(app, ["compare", "--from", str(a), "--to", str(b), "--html", str(out), "--db", str(db)])
    assert r.exit_code == 0 and "Scan comparison" in out.read_text()
