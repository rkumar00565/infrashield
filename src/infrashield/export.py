"""CSV and PDF exports. CSV cells are neutralised against spreadsheet formula injection;
PDF text is escaped for reportlab's mini-markup. Evidence text is not exported (already redacted
in the DB, but exports leave the tool, so they carry only the summary fields)."""
from __future__ import annotations

import csv
import io
from xml.sax.saxutils import escape

from .compare import Comparison
from .models import Status
from .store import Store

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
FINDING_COLS = ["asset", "rule", "severity", "status", "title", "component", "actual", "expected", "tool"]


def safe_cell(v) -> str:
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def _csv(header: list[str], rows) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(header)
    for r in rows:
        w.writerow([safe_cell(c) for c in r])
    return buf.getvalue()


def _frow(f, *extra):
    return [f.asset_id, f.rule_id, f.severity.value, f.status.value, f.title, f.component, f.actual, f.expected, f.tool, *extra]


def _sorted(findings):
    return sorted(findings, key=lambda f: (f.status != Status.FAIL, SEV_ORDER.index(f.severity.value), f.asset_id, f.rule_id))


def _applicable(findings):
    """Exports list only checks that apply to the host; not-applicable ones are omitted."""
    return [f for f in findings if f.status != Status.NOT_APPLICABLE]


def findings_csv(store: Store, scan_id: int) -> str:
    if not store.get_scan(scan_id):
        raise ValueError(f"unknown scan {scan_id}")
    return _csv(FINDING_COLS, (_frow(f) for f in _sorted(_applicable(store.findings(scan_id)))))


def comparison_csv(c: Comparison) -> str:
    rows = []
    for cat in ("new", "resolved", "persistent", "unknown", "coverage_lost"):
        rows += [_frow(i.finding, cat, i.note) for i in getattr(c, cat)]
    return _csv(FINDING_COLS + ["category", "note"], rows)


def scan_pdf(store: Store, scan_id: int) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    scan = store.get_scan(scan_id)
    if not scan:
        raise ValueError(f"unknown scan {scan_id}")
    findings = _applicable(store.findings(scan_id))
    hosts = store.scan_hosts(scan_id)
    st = getSampleStyleSheet()
    cell = st["BodyText"].clone("cell", fontSize=8, leading=10)
    p = lambda t, s=cell: Paragraph(escape(str(t)), s)  # noqa: E731
    counts = {k: sum(1 for f in findings if f.status.value == k) for k in ("PASS", "FAIL", "ERROR", "NOT_TESTED")}
    sev = {s: sum(1 for f in findings if f.status == Status.FAIL and f.severity.value == s) for s in SEV_ORDER}
    story = [p(f"InfraShield report - scan {scan_id}", st["Title"]),
             p(f"Started {scan.get('started_at', '')} | profile {scan.get('profile', '')} | hosts {len(hosts)} "
               f"({sum(1 for h in hosts if not h['reachable'])} unreachable)", st["Normal"]), Spacer(1, 10),
             p("Failures by severity: " + ", ".join(f"{k} {v}" for k, v in sev.items()) + " | "
               + ", ".join(f"{k} {v}" for k, v in counts.items()), st["Normal"]), Spacer(1, 12)]
    fails = _sorted(f for f in findings if f.status == Status.FAIL)
    story.append(p("Failed checks", st["Heading2"]))
    if fails:
        data = [[p(h) for h in ("Asset", "Rule", "Severity", "Title", "Actual")]] + \
               [[p(f.asset_id), p(f.rule_id), p(f.severity.value), p(f.title), p(f.actual[:200])] for f in fails]
        t = Table(data, repeatRows=1, colWidths=[80, 55, 50, 320, 230])
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
                               ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story.append(t)
    else:
        story.append(p("No failed checks."))
    down = [h for h in hosts if not h["reachable"]]
    if down:
        story += [Spacer(1, 12), p("Unreachable hosts (not assessed)", st["Heading2"])]
        story += [p(f"{h['asset_id']}: {h.get('error', '')}") for h in down]
    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=landscape(A4), title=f"InfraShield scan {scan_id}").build(story)
    return buf.getvalue()
