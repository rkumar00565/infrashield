import csv
import io

from typer.testing import CliRunner

from infrashield import compare, export, scan
from infrashield.cli import app
from infrashield.models import Finding, Severity, Status
from infrashield.store import Store


def F(rule, status, title="t", sev=Severity.HIGH):
    return Finding(asset_id="h", rule_id=rule, status=status, severity=sev, title=title, actual="x")


def make(s, fs):
    return scan.persist(s, "t", [scan.HostResult("h", True, "", fs)], ())


def test_csv_neutralises_formulas_and_roundtrips():
    s = Store(":memory:")
    sid = make(s, [F("R1", Status.FAIL, '=HYPERLINK("http://evil","x")'), F("R2", Status.PASS, "+cmd|calc"), F("R3", Status.FAIL, "a,b\n\"c\"")])
    rows = list(csv.reader(io.StringIO(export.findings_csv(s, sid))))
    assert rows[0][:3] == ["asset", "rule", "severity"] and len(rows) == 4
    titles = [r[4] for r in rows[1:]]
    assert all(not t.startswith(("=", "+")) for t in titles) and "a,b\n\"c\"" in titles
    assert rows[1][3] == "FAIL" and rows[-1][3] == "PASS"          # failures first


def test_comparison_csv_has_category():
    s = Store(":memory:")
    a = make(s, [F("R1", Status.FAIL)])
    b = make(s, [F("R1", Status.PASS)])
    rows = list(csv.reader(io.StringIO(export.comparison_csv(compare.compare(s, a, b)))))
    assert rows[1][-2] == "resolved"


def test_pdf_and_cli(tmp_path):
    db = tmp_path / "t.db"
    s = Store(str(db))
    sid = make(s, [F("R1", Status.FAIL, "<b>bold & </para> title")])
    assert export.scan_pdf(s, sid)[:5] == b"%PDF-"
    r = CliRunner()
    for fmt in ("csv", "pdf"):
        o = tmp_path / f"o.{fmt}"
        res = r.invoke(app, ["export", "--scan", str(sid), "--format", fmt, "--out", str(o), "--db", str(db)])
        assert res.exit_code == 0 and o.stat().st_size > 50
    assert r.invoke(app, ["export", "--scan", "99", "--format", "csv", "--out", str(tmp_path / "x"), "--db", str(db)]).exit_code == 2
    assert r.invoke(app, ["export", "--scan", str(sid), "--format", "xls", "--out", str(tmp_path / "x"), "--db", str(db)]).exit_code == 2


def test_not_applicable_checks_never_appear_in_reports_or_exports(tmp_path):
    from infrashield import report
    s = Store(":memory:")
    fs = [F("APP1", Status.PASS), F("NA1", Status.NOT_APPLICABLE, "nginx rule on a host without nginx"), F("BAD1", Status.FAIL)]
    sid = make(s, fs)
    assert "NA1" not in export.findings_csv(s, sid) and "APP1" in export.findings_csv(s, sid)
    html = report.render(s, sid)
    assert "NA1" not in html and "nginx rule on a host" not in html and "not applicable" not in html.lower().replace("not applicable. ", "")
    ctx = report.build_context(s, sid)
    assert ctx["total"] == 2 and ctx["coverage"] == 100 and "NOT_APPLICABLE" not in ctx["status_counts"]
    assert export.scan_pdf(s, sid)[:5] == b"%PDF-"


def test_ui_scan_page_hides_not_applicable(tmp_path):
    from fastapi.testclient import TestClient
    import re
    from infrashield import ui
    db = tmp_path / "s" / "t.db"
    s = Store(db)
    tok = ui.add_user(s, "al")
    sid = make(s, [F("APP1", Status.PASS), F("NA1", Status.NOT_APPLICABLE)])
    c = TestClient(ui.create_app(db), base_url="http://localhost", follow_redirects=False)
    c.post("/login", data={"token": tok})
    t = c.get(f"/scans/{sid}?status=ALL").text
    assert "APP1" in t and "NA1" not in t and "— 1 shown" in t
    assert "NA1" not in c.get(f"/scans/{sid}?status=NOT_APPLICABLE").text
