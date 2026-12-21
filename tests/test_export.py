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
