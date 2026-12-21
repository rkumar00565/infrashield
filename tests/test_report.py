from infrashield import engine, report, scan
from infrashield.models import Asset
from infrashield.store import Store
from test_engine import BAD, facts


def _store():
    s = Store(":memory:")
    a = Asset(id="web-01", host="1.2.3.4")
    f = engine.evaluate(a, facts(BAD), engine.load_rules())
    f[0].actual = "<img src=x onerror=alert(1)>"
    f[0].title = "<script>alert(1)</script>"
    f[0].status = engine.Status.FAIL
    f[0].severity = engine.Severity.CRITICAL
    f[0].evidence = "<b>x</b>"
    res = [scan.HostResult(a.id, True, findings=f), scan.HostResult("down-01", False, "TimeoutError: <i>boom</i>")]
    return s, scan.persist(s, "production-safe", res)


def test_report_renders_and_escapes():
    s, sid = _store()
    html = report.render(s, sid)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<img src=x" not in html and "<i>boom</i>" not in html and "<b>x</b>" not in html
    assert "down-01" in html and "unreachable" in html.lower()
    assert "Results are incomplete" in html


def test_unknown_scan():
    import pytest
    with pytest.raises(ValueError):
        report.render(Store(":memory:"), 99)
