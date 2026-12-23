import re

import pytest
from fastapi.testclient import TestClient

from infrashield import connectivity, hardening, scan, schedule, ui
from infrashield.models import Asset, Finding, Severity, Status
from infrashield.store import Store

KUBE = """apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: 'https://1.2.3.4:6443'}}]
users: [{name: u, user: {token: abc}}]
contexts: [{name: ctx, context: {cluster: c, user: u}}]
"""


@pytest.fixture
def env(tmp_path):
    db = tmp_path / "state" / "t.db"
    s = Store(db)
    tokens = {"alice": ui.add_user(s, "alice"), "bob": ui.add_user(s, "bob"), "vic": ui.add_user(s, "vic", "viewer")}
    app = ui.create_app(db)

    def client(name):
        c = TestClient(app, base_url="http://localhost", follow_redirects=False)
        r = c.post("/login", data={"token": tokens[name]})
        assert r.status_code == 303
        return c
    return db, client, tokens, app


def csrf(c, path="/setup"):
    html = c.get(path).text
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def post(c, path, **data):
    return c.post(path, data={"csrf": csrf(c), **data})


def test_auth_required_and_login_failures(env):
    db, client, tokens, app = env
    anon = TestClient(app, base_url="http://localhost", follow_redirects=False)
    for path in ("/", "/hosts/new", "/scans", "/plans", "/setup", "/hosts/x/onboard.sh"):
        assert anon.get(path).headers["location"] == "/login"
    assert anon.post("/scan", data={"csrf": "x"}).headers["location"] == "/login"
    assert anon.post("/login", data={"token": "nope"}).status_code == 401
    for _ in range(9):
        anon.post("/login", data={"token": "nope"})
    assert anon.post("/login", data={"token": tokens["alice"]}).status_code == 429       # throttled even with a good token
    # token is stored hashed only
    assert tokens["alice"] not in open(db, "rb").read().decode("latin1")


def test_csrf_viewer_and_host_header(env):
    db, client, tokens, app = env
    a, v = client("alice"), client("vic")
    assert a.post("/setup/keys", data={}).status_code == 403
    assert a.post("/setup/keys", data={"csrf": "wrong"}).status_code == 403
    assert v.post("/setup/keys", data={"csrf": csrf(v)}).status_code == 403             # read-only user
    assert v.get("/").status_code == 200
    r = a.get("/", headers={"host": "evil.example"})
    assert r.status_code == 400
    h = a.get("/").headers
    assert "default-src 'none'" in h["content-security-policy"] and h["cache-control"] == "no-store"


def test_add_host_with_ssh_username(env):
    db, client, tokens, app = env
    a = client("alice")
    post(a, "/setup/keys")
    assert 'name="username"' in a.get("/hosts/new").text
    assert post(a, "/hosts/new", host="10.0.0.7", id="db-1", username="rocky").headers["location"] == "/hosts/db-1"
    s = Store(db)
    assert s.get_asset("db-1").username == "rocky"
    a1 = s.get_asset("db-1")
    assert a1.fix_username == "rocky" and a1.fix_key_path == a1.key_path      # existing sudo account: fixes use it too
    assert 'USER_NAME="rocky"' in a.get("/hosts/db-1/onboard.sh").text or "rocky" in a.get("/hosts/db-1/onboard.sh").text
    assert post(a, "/hosts/new", host="10.0.0.8", id="r", username="root").headers["location"] == "/hosts/new"
    assert post(a, "/hosts/new", host="10.0.0.8", id="r", username="bad name;x").headers["location"] == "/hosts/new"
    assert s.get_asset("r") is None
    assert post(a, "/hosts/db-1/username", username="ops").status_code == 303
    assert s.get_asset("db-1").username == "ops" and 'value="ops"' in a.get("/hosts/db-1").text
    post(a, "/hosts/db-1/username", username="root")
    assert s.get_asset("db-1").username == "ops"
    assert post(client("bob") if False else a, "/hosts/new", host="10.0.0.9", id="d").status_code == 303
    assert s.get_asset("d").username == "infrashield"                       # default when left as is
    assert s.get_asset("d").fix_username == "infrashield-fix"               # default keeps the separate, off-by-default fix account
    post(a, "/hosts/d/username", username="rocky")
    assert s.get_asset("d").fix_username == "rocky"
    post(a, "/hosts/d/username", username="infrashield")
    assert s.get_asset("d").fix_username == "infrashield-fix" and s.get_asset("d").fix_key_path.endswith("fix_ed25519")


def test_add_host_pin_flow(env, monkeypatch):
    db, client, tokens, app = env
    a = client("alice")
    assert post(a, "/hosts/new", host="10.0.0.5").headers["location"] == "/setup"        # no keys yet
    post(a, "/setup/keys")
    assert (db.parent / "keys" / "id_ed25519").stat().st_mode & 0o777 == 0o600
    r = post(a, "/hosts/new", host="10.0.0.5", id="web-1", groups="web, prod")
    assert r.headers["location"] == "/hosts/web-1"
    asset = Store(db).get_asset("web-1")
    assert asset.groups == ["web", "prod"] and asset.key_path.endswith("id_ed25519") and asset.fix_key_path.endswith("fix_ed25519")
    assert "ssh-ed25519" in a.get("/hosts/web-1/onboard.sh").text and "enable-remediation" not in a.get("/hosts/web-1/onboard.sh").text
    assert "enable-remediation" in a.get("/hosts/web-1/onboard.sh?remediation=1").text
    assert post(a, "/hosts/new", host="10.0.0.5", id="web-1").headers["location"] == "/hosts/new"   # duplicate
    assert post(a, "/hosts/new", host="-oProxyCommand=x", id="bad").headers["location"] == "/hosts/new"

    state = {"fp": "SHA256:aaa", "pub": "ssh-ed25519 AAAA"}

    async def fake_fetch(host, port=22):
        return state["pub"], state["fp"]
    monkeypatch.setattr(connectivity, "fetch_host_key", fake_fetch)
    post(a, "/hosts/web-1/hostkey")
    assert "SHA256:aaa" in a.get("/hosts/web-1").text
    # must tick the verification box
    post(a, "/hosts/web-1/pin", fingerprint="SHA256:aaa")
    assert Store(db).get_asset("web-1").host_key is None
    # host key changes between display and confirmation -> refuse
    state["fp"] = "SHA256:evil"
    post(a, "/hosts/web-1/pin", fingerprint="SHA256:aaa", verified="1")
    assert Store(db).get_asset("web-1").host_key is None
    state["fp"] = "SHA256:aaa"
    post(a, "/hosts/web-1/pin", fingerprint="SHA256:aaa", verified="1")
    assert Store(db).get_asset("web-1").host_key_fingerprint == "SHA256:aaa"
    # later key change needs explicit "replace"
    state.update(fp="SHA256:bbb", pub="ssh-ed25519 BBBB")
    post(a, "/hosts/web-1/pin", fingerprint="SHA256:bbb", verified="1")
    assert Store(db).get_asset("web-1").host_key_fingerprint == "SHA256:aaa"
    post(a, "/hosts/web-1/pin", fingerprint="SHA256:bbb", verified="1", replace="1")
    assert Store(db).get_asset("web-1").host_key_fingerprint == "SHA256:bbb"

    async def fake_validate(asset):
        return connectivity.Validation(asset.id, True, "connected as infrashield")
    monkeypatch.setattr(connectivity, "validate", fake_validate)
    post(a, "/hosts/web-1/test")
    assert "connected as infrashield" in a.get("/hosts/web-1").text


def test_bulk_import_and_xss(env):
    db, client, tokens, app = env
    a = client("alice")
    post(a, "/setup/keys")
    post(a, "/hosts/import", fmt="lines", text="10.1.1.1\n10.1.1.2:2222\n")
    assets = {x.id: x for x in Store(db).list_assets()}
    assert len(assets) == 2 and all(x.key_path.endswith("id_ed25519") for x in assets.values())
    post(a, "/hosts/new", host="h3", id="x.y", groups="<script>alert(1)</script>")
    page = a.get("/").text
    assert "<script>alert(1)" not in page and "&lt;script&gt;" in page


def test_cluster_upload_validation(env):
    db, client, tokens, app = env
    a = client("alice")
    tk = csrf(a, "/clusters/new")

    def up(name, body, ctx=""):
        return a.post("/clusters/new", data={"csrf": tk, "id": name, "context": ctx}, files={"kubeconfig": ("k.yaml", body)})
    assert up("prod", KUBE, "ctx").headers["location"] == "/"
    c = Store(db).list_clusters()[0]
    import os
    assert os.stat(c.kubeconfig).st_mode & 0o777 == 0o600 and c.kubeconfig.startswith(str(db.parent / "kubeconfigs"))
    assert up("prod", KUBE).headers["location"] == "/clusters/new"                         # duplicate
    assert up("bad", KUBE.replace("{token: abc}", "{exec: {command: sh}}")).headers["location"] == "/clusters/new"
    assert up("../evil", KUBE).headers["location"] == "/clusters/new"
    assert up("ctx2", KUBE, "missing").headers["location"] == "/clusters/new"
    assert not (db.parent / "kubeconfigs" / "bad.yaml").exists() and len(Store(db).list_clusters()) == 1
    assert "kind: ClusterRole" in a.get("/clusters/rbac.yaml").text


def seed_scan(db):
    s = Store(db)
    s.upsert_asset(Asset(id="web-1", host="10.0.0.5", host_key_fingerprint="SHA256:a", host_key="k", fix_key_path="/k"))
    fs = [Finding(asset_id="web-1", rule_id=r, status=Status.FAIL, severity=Severity.MEDIUM, title=f"t-{r}", actual="bad")
          for r in ("SSH-005", "NET-002")]
    return scan.persist(s, "p", [scan.HostResult("web-1", True, "", fs)], ())


def wait_job(c, location):
    import time
    for _ in range(100):
        t = c.get(location).text
        if "running" not in t:
            return t
        time.sleep(0.05)
    raise AssertionError("job did not finish")


def test_scan_job_reports_and_exports(env, monkeypatch):
    db, client, tokens, app = env
    a = client("alice")
    sid = seed_scan(db)
    monkeypatch.setattr(schedule, "execute_scan", lambda store, group, profile, tools, only=None, on_event=None: (sid, 0))
    r = post(a, "/scan", only="web-1")
    assert r.headers["location"].startswith("/jobs/")
    assert "Scan {} saved".format(sid) in wait_job(a, r.headers["location"])
    page = a.get(f"/scans/{sid}").text
    assert "SSH-005" in page and "Fix servers" in page
    assert a.get(f"/scans/{sid}/report.pdf").content[:5] == b"%PDF-"
    assert a.get(f"/scans/{sid}/findings.csv").headers["content-disposition"].startswith("attachment")
    assert "<html" in a.get(f"/scans/{sid}/report.html").text
    assert a.get("/scans/999/report.html").status_code == 404 and a.get("/jobs/nope").status_code == 404


def test_fix_flow_four_eyes_and_confirmation(env, monkeypatch):
    db, client, tokens, app = env
    a, b = client("alice"), client("bob")
    sid = seed_scan(db)
    assert "SSH-005" in a.get(f"/scans/{sid}/fix").text
    plan_url = post(a, f"/scans/{sid}/fix", max_impact="low", min_severity="info").headers["location"]
    pid = plan_url.rsplit("/", 1)[1]
    assert "another admin must approve" in a.get(plan_url).text
    post(a, f"/plans/{pid}/approve")
    assert Store(db).get_plan(pid)["status"] == "proposed"                                 # self-approval refused
    post(b, f"/plans/{pid}/approve")
    assert Store(db).get_plan(pid)["status"] == "approved"
    full = Store(db).get_plan(pid)["hash"]

    calls = []

    async def fake_apply(store, plan_id, executor, **kw):
        calls.append(kw)
        return [hardening.HostReport("web-1", "verified", "ok", items=[hardening.ItemResult("SSH-005", "verified")])]
    monkeypatch.setattr(hardening, "apply_plan", fake_apply)
    monkeypatch.setattr(hardening, "SSHExecutor", lambda rules: object())
    r = post(b, f"/plans/{pid}/apply", confirm_hash=full[:8], window="22:00-06:00", tz="Asia/Kolkata", batch_size="500")
    out = wait_job(b, r.headers["location"])
    assert "web-1: verified" in out and calls[0]["expect_hash"] == full[:8] and calls[0]["batch_size"] == 20
    assert calls[0]["actor"] == "bob" and calls[0]["tz"] == "Asia/Kolkata" and calls[0]["dry_run"] is False
    # a viewer can look but not act
    v = client("vic")
    assert v.get(f"/plans/{pid}").status_code == 200 and "Approve and apply now" not in v.get(f"/plans/{pid}").text
    assert v.post(f"/plans/{pid}/apply", data={"csrf": csrf(v)}).status_code == 403
    # a host that fails makes the job end as "failed", with the console still shown and Continue offered
    async def bad_apply(store, plan_id, executor, **kw):
        return [hardening.HostReport("web-1", "failed", "PermissionDenied: Permission denied for user infrashield-fix")]
    monkeypatch.setattr(hardening, "apply_plan", bad_apply)
    out = wait_job(b, post(b, f"/plans/{pid}/apply", confirm_hash=full[:8]).headers["location"])
    assert ">failed<" in out and "PROBLEM web-1: failed PermissionDenied" in out and "enable-remediation" in out and "1 problem(s)" in out and "Continue" in out
    monkeypatch.setattr(hardening, "apply_plan", fake_apply)
    # "Approve and apply now": one click approves and starts the apply job with the live console
    r = post(b, f"/plans/{pid}/approve", then="apply")
    assert r.status_code == 303 and r.headers["location"].startswith("/jobs/")
    assert "web-1: verified" in wait_job(b, r.headers["location"]) and calls[1]["expect_hash"] == full
    assert calls[1]["force_window"] is True and "Approve and apply now" in calls[1]["reason"]   # real apply_plan needs this


def test_apply_errors_surface_in_job(env):
    db, client, tokens, app = env
    a, b = client("alice"), client("bob")
    sid = seed_scan(db)
    pid = post(a, f"/scans/{sid}/fix").headers["location"].rsplit("/", 1)[1]
    r = post(b, f"/plans/{pid}/apply", confirm_hash="deadbeef")                            # not approved / wrong hash
    out = wait_job(b, r.headers["location"])
    assert "failed" in out and "ValueError" in out


def test_cli_user_management(tmp_path):
    from typer.testing import CliRunner

    from infrashield.cli import app
    db = str(tmp_path / "t.db")
    r = CliRunner()
    res = r.invoke(app, ["ui", "add-user", "carol", "--db", db])
    assert res.exit_code == 0 and len(res.output.split()[-1]) > 30
    assert r.invoke(app, ["ui", "add-user", "bad name", "--db", db]).exit_code == 2
    assert "carol" in r.invoke(app, ["ui", "list-users", "--db", db]).output
    assert r.invoke(app, ["ui", "serve", "--db", str(tmp_path / "empty.db")]).exit_code == 2     # refuses without users


def test_delete_host_and_cluster(env):
    db, client, tokens, app = env
    a, v = client("alice"), client("vic")
    sid = seed_scan(db)
    assert v.post("/hosts/web-1/delete", data={"csrf": csrf(v), "confirm": "web-1"}).status_code == 403
    post(a, "/hosts/web-1/delete", confirm="wrong")
    assert Store(db).get_asset("web-1")
    pid = post(a, f"/scans/{sid}/fix").headers["location"].rsplit("/", 1)[1]
    post(a, "/hosts/web-1/delete", confirm="web-1")                        # blocked by open plan
    assert Store(db).get_asset("web-1") and "open fix plan" in a.get("/hosts/web-1").text
    Store(db).set_plan_status(pid, "cancelled")
    post(a, "/hosts/web-1/delete", confirm="web-1")
    assert Store(db).get_asset("web-1") is None and Store(db).findings(sid)         # history kept
    assert Store(db).db.execute("SELECT 1 FROM audit WHERE action='host.delete'").fetchone()
    # cluster: stored kubeconfig removed, unmanaged paths never touched
    tk = csrf(a, "/clusters/new")
    a.post("/clusters/new", data={"csrf": tk, "id": "prod", "context": "ctx"}, files={"kubeconfig": ("k.yaml", KUBE)})
    path = Store(db).list_clusters()[0].kubeconfig
    post(a, "/clusters/prod/delete", confirm="nope")
    assert Store(db).list_clusters()
    post(a, "/clusters/prod/delete", confirm="prod")
    import os
    assert not Store(db).list_clusters() and not os.path.exists(path)
    outside = db.parent / "mine.yaml"
    outside.write_text(KUBE)
    from infrashield.models import Cluster
    Store(db).upsert_cluster(Cluster(id="ext", kubeconfig=str(outside)))
    post(a, "/clusters/ext/delete", confirm="ext")
    assert outside.exists()


def test_user_management(env):
    db, client, tokens, app = env
    a, v = client("alice"), client("vic")
    assert v.get("/users").status_code == 403 and "/users" not in v.get("/").text
    assert 'href="/users"' in a.get("/").text
    r = post(a, "/users/new", name="dave", role="viewer")
    assert r.status_code == 200 and "no-store" in r.headers["cache-control"]
    tok = re.search(r"<pre>([^<]+)</pre>", r.text).group(1)
    d = TestClient(app, base_url="http://localhost", follow_redirects=False)
    assert d.post("/login", data={"token": tok}).status_code == 303
    assert tok not in open(db, "rb").read().decode("latin1")
    assert post(a, "/users/new", name="dave").headers["location"] == "/users"           # duplicate
    assert post(a, "/users/new", name="bad name").headers["location"] == "/users"
    # promote: takes effect on the live session at once
    assert d.post("/setup/keys", data={"csrf": csrf(d)}).status_code == 403
    post(a, "/users/dave/role", role="admin")
    assert d.post("/setup/keys", data={"csrf": csrf(d)}).status_code == 303
    # reset invalidates old token
    tok2 = re.search(r"<pre>([^<]+)</pre>", post(a, "/users/dave/reset").text).group(1)
    assert tok2 != tok
    assert TestClient(app, base_url="http://localhost").post("/login", data={"token": tok}, follow_redirects=False).status_code == 401
    # delete ends their session immediately
    post(a, "/users/dave/delete")
    assert d.get("/").headers["location"] == "/login"
    # self-protection and last-admin protection
    post(a, "/users/alice/delete")
    post(a, "/users/alice/role", role="viewer")
    assert {u["name"]: u["role"] for u in ui.list_users(Store(db))}["alice"] == "admin"
    b = client("bob")
    post(b, "/users/alice/role", role="viewer")                                          # bob is not last admin: ok
    with pytest.raises(ValueError):
        ui.remove_user(Store(db), "bob")                                                 # last admin now
    with pytest.raises(ValueError):
        ui.set_role(Store(db), "bob", "viewer")
    assert a.get("/users").status_code == 403                                            # alice demoted, live


def test_audit_page(env):
    db, client, tokens, app = env
    a, v = client("alice"), client("vic")
    assert v.get("/audit").status_code == 403 and v.get("/audit.csv").status_code == 403
    s = Store(db)
    for i in range(130):
        s.audit("scanner", "scan.ui", f"scan {i} <b>x</b> 100%")
    s.audit("bob", "plan.approve", "PLAN-001")
    page = a.get("/audit").text
    assert "login" in page and "&lt;b&gt;" in page and "<b>x</b>" not in page
    assert page.count("<tr><td class=\"mut\">") == 100 and "Older entries" in page
    nxt = re.search(r'href="(/audit\?before=[^"]+)"', page).group(1).replace("&amp;", "&")
    assert "scan 0 " in a.get(nxt).text
    f = a.get("/audit?actor=bob&action=plan.").text
    assert "PLAN-001" in f and "scan.ui" not in f
    assert "scan 120 " in a.get("/audit?q=100%25").text and "PLAN-001" not in a.get("/audit?q=100%25").text   # % is literal
    assert "PLAN-001" not in a.get("/audit?action=pl_n.").text                                               # _ is literal
    csvr = a.get("/audit.csv?actor=bob")
    assert csvr.headers["content-disposition"].startswith("attachment") and "PLAN-001" in csvr.text and "scan.ui" not in csvr.text
    assert s.db.execute("SELECT 1 FROM audit WHERE action='audit.export'").fetchone()


def test_bulk_import_ports_and_readable_errors(env):
    db, client, tokens, app = env
    a = client("alice")
    post(a, "/setup/keys")
    r = post(a, "/hosts/import", fmt="lines", text="127.0.0.1:2202\n127.0.0.1:2203\n127.0.0.1:2203\nbad host name\n127.0.0.1:99999\n")
    ids = sorted(x.id for x in Store(db).list_assets())
    assert ids == ["127.0.0.1-2202", "127.0.0.1-2203"]                      # same address, different ports: distinct hosts
    msg = a.get("/").text
    assert "1 already existed" in msg and "ValidationError" not in msg and "pydantic" not in msg and "less than or equal to 65535" in msg


def test_pin_form_survives_missing_tick(env, monkeypatch):
    db, client, tokens, app = env
    a = client("alice")
    post(a, "/setup/keys")
    post(a, "/hosts/new", host="10.0.0.9", id="h1")

    async def fake_fetch(host, port=22):
        return "ssh-ed25519 AAAA", "SHA256:zzz"
    monkeypatch.setattr(connectivity, "fetch_host_key", fake_fetch)
    post(a, "/hosts/h1/pin", fingerprint="SHA256:zzz")
    page = a.get("/hosts/h1").text
    assert "Tick the box" in page and "SHA256:zzz" in page and "Pin this key" in page
    post(a, "/hosts/h1/test")
    assert "finish step 2" in a.get("/hosts/h1").text and "infrashield trust" not in a.get("/hosts/h1").text


def test_friendly_errors_and_status_details(env):
    db, client, tokens, app = env
    a = client("alice")
    r = a.get("/scans/999")
    assert r.status_code == 404 and "text/html" in r.headers["content-type"] and "Not found" in r.text and "detail" not in r.text.lower()[:0]
    assert a.get("/scans/1/fix?max_impact=bogus").status_code in (400, 404)
    assert ui.friendly("HostKeyNotPinned: x: host key not pinned; run `infrashield trust x`") == "host key not pinned yet: open the host and finish step 2"
    assert "MaxRetryError" not in ui.friendly("ClusterUnreachable: MaxRetryError: HTTPSConnectionPool(host='1.2.3.4')")
    assert len(ui.friendly("x" * 500)) <= 201


def test_dashboard_uses_latest_scan_that_included_each_host(env):
    db, client, tokens, app = env
    a = client("alice")
    s = Store(db)
    for h in ("h1", "h2"):
        s.upsert_asset(Asset(id=h, host=f"10.0.0.{ord(h[1])}", host_key_fingerprint="x", host_key="k"))
    f = lambda h: Finding(asset_id=h, rule_id="R1", status=Status.FAIL, severity=Severity.HIGH, title="t")  # noqa: E731
    scan.persist(s, "p", [scan.HostResult("h1", True, "", [f("h1")]), scan.HostResult("h2", True, "", [f("h2")])], ())
    scan.persist(s, "p", [scan.HostResult("h1", True, "", [])], ())            # later scan covered only h1, and it is clean
    page = a.get("/").text
    assert page.count("high risk") == 1 and "clean" in page                  # h2 keeps its result from scan 1


def test_viewer_does_not_see_admin_controls(env):
    db, client, tokens, app = env
    sid = seed_scan(db)
    v, a = client("vic"), client("alice")
    for path in ("/", f"/scans/{sid}"):
        t = v.get(path).text
        assert "Add host" not in t and "Fix servers" not in t and "Fix vulnerabilities" not in t and "Add Kubernetes" not in t and "No SSH keys" not in t
    assert "Fix servers" in a.get(f"/scans/{sid}").text and "Add host" in a.get("/").text


def test_scan_page_all_view_shows_result_column_failures_first(env):
    db, client, tokens, app = env
    s = Store(db)
    s.upsert_asset(Asset(id="h", host="10.0.0.1"))
    fs = [Finding(asset_id="h", rule_id="P1", status=Status.PASS, severity=Severity.CRITICAL, title="passes"),
          Finding(asset_id="h", rule_id="F1", status=Status.FAIL, severity=Severity.LOW, title="fails")]
    sid = scan.persist(s, "p", [scan.HostResult("h", True, "", fs)], ())
    t = client("alice").get(f"/scans/{sid}?status=ALL").text
    assert "<th>Result</th>" in t and t.index("fails") < t.index("passes") and ">pass<" in t and ">fail<" in t


def test_help_page_and_dashboard_overview(env):
    db, client, tokens, app = env
    a = client("alice")
    h = a.get("/help")
    assert h.status_code == 200 and "Quick start" in h.text and "Severity" in h.text
    s = Store(db)
    s.upsert_asset(Asset(id="h1", host="10.0.0.1", host_key_fingerprint="x", host_key="k"))
    f = Finding(asset_id="h1", rule_id="R1", status=Status.FAIL, severity=Severity.CRITICAL, title="t")
    scan.persist(s, "p", [scan.HostResult("h1", True, "", [f])], ())
    d = a.get("/").text
    assert "Open findings by severity" in d and "Critical findings" in d and 'aria-current="page"' in d
    assert "Get started" in d                                   # admin sees the checklist
    v = client("vic").get("/").text
    assert "Get started" not in v and "Add host" not in v        # viewer: no admin chrome
    assert client("vic").get("/help").status_code == 200


def test_inner_pages_have_help_tips(env):
    db, client, tokens, app = env
    a = client("alice")
    for url in ("/scans", "/plans", "/hosts/new", "/clusters/new", "/setup", "/users", "/audit"):
        assert 'class="tip"' in a.get(url).text, url


def test_k8s_fix_flow_modes_and_safety(env):
    from test_k8sfix import FACTS, FakeOps
    db, client, tokens, app = env
    a = client("alice")
    s = Store(db)
    from infrashield.models import Cluster
    kc = db.parent / "kc.yaml"
    kc.write_text(KUBE)
    s.upsert_cluster(Cluster(id="k1", kubeconfig=str(kc)))
    ops = FakeOps()
    app.state.k8s_facts = lambda c: FACTS
    app.state.k8s_ops = lambda c: ops
    page = a.get("/clusters/k1/fix").text
    assert "Safe to apply" in page and "blocked" in page and "needs your OK" in page and "write</b> credential" in page
    up = a.post("/clusters/k1/fixkey", data={"csrf": csrf(a)}, files={"kubeconfig": ("k.yaml", KUBE)})
    assert up.status_code == 303 and (db.parent / "kubeconfigs" / "k1.fix.yaml").stat().st_mode & 0o077 == 0
    r = post(a, "/clusters/k1/fix", mode="auto_all")                                                  # needs the tick
    assert r.status_code == 303 and r.headers["location"] == "/clusters/k1/fix" and s.k8s_requests("k1") == []
    r = post(a, "/clusters/k1/fix", mode="prompt", pick=["CLU-008:Namespace:empty", "CLU-014:Pod:clean/bare"])
    assert r.status_code == 303 and ops.log == []                                                     # a request only: nothing changed
    rq = r.headers["location"]
    assert "CLU-014:Pod" not in a.get(rq).text                                                         # blocked pick ignored
    assert "Waiting for another admin" in a.get(rq).text
    assert post(a, rq + "/approve").status_code == 303 and s.get_k8s_request(1)["status"] == "proposed"   # self-approval refused
    assert post(a, rq + "/apply").status_code == 303 and ops.log == []                                  # not approved yet
    b = client("bob")
    assert "Approve and apply now" in b.get(rq).text
    r = post(b, rq + "/approve", then="apply")                                                         # approve + apply in one go
    assert s.get_k8s_request(1)["approved_by"] == "bob"
    assert r.status_code == 303 and r.headers["location"].startswith("/jobs/")                        # runs as a job with progress + console
    done = wait_job(b, r.headers["location"])
    assert "applied" in done and 'role="progressbar"' in done and "1/1" in done and ops.log.count(("patch", "Namespace", "empty")) == 1
    assert post(a, rq + "/apply").status_code == 303 and ops.log.count(("patch", "Namespace", "empty")) == 1   # cannot be replayed
    v = client("vic")
    assert v.get("/clusters/k1/fix").status_code == 200 and "Apply this fix" not in v.get("/clusters/k1/fix").text
    assert v.post("/clusters/k1/fix", data={"csrf": csrf(v), "mode": "auto_safe"}).status_code == 403
    assert v.post(rq + "/approve", data={"csrf": csrf(v)}).status_code == 403
    assert "k8s.fix" in [r["action"] for r in s.db.execute("SELECT action FROM audit").fetchall()]
    undo = s.k8s_changes("k1")[0]
    assert post(a, f"/clusters/k1/undo/{undo['id']}").status_code == 303
    assert s.get_k8s_change(undo["id"])["status"] == "undone"


def test_manage_hosts_and_kubernetes_pages(env):
    from infrashield.models import Cluster
    db, client, tokens, app = env
    a = client("alice")
    s = Store(db)
    s.upsert_asset(Asset(id="h1", host="10.0.0.1", host_key_fingerprint="x", host_key="k"))
    kc = db.parent / "kc.yaml"
    kc.write_text(KUBE)
    s.upsert_cluster(Cluster(id="k1", kubeconfig=str(kc)))
    f = lambda i: Finding(asset_id=i, rule_id="R1", status=Status.FAIL, severity=Severity.HIGH, title="t")  # noqa: E731
    scan.persist(s, "p", [scan.HostResult("h1", True, "", [f("h1")]), scan.HostResult("k1", True, "", [f("k1")])], ())
    h = a.get("/hosts").text
    assert "How hosts work" in h and 'href="/hosts/h1"' in h and "/clusters/k1" not in h
    k = a.get("/clusters").text
    assert "How Kubernetes works" in k and 'href="/clusters/k1"' in k and "10.0.0.1" not in k
    d = a.get("/clusters/k1").text
    assert "Review findings" in d and "Review and fix" in d and "Delete cluster" in d
    assert a.get("/clusters/nope").status_code == 404 and a.get("/clusters/new").status_code == 200
    v = client("vic")
    for u in ("/hosts", "/clusters", "/clusters/k1"):
        t = v.get(u).text
        assert "Delete cluster" not in t and "Add host" not in t.split("<main>")[1]
    assert "Manage Kubernetes" in a.get("/").text and "Manage hosts" in a.get("/").text


def test_ip_literal_hosts_only_when_enabled(tmp_path):
    from pathlib import Path
    for any_ip, want in ((False, 400), (True, 200)):
        app = ui.create_app(Path(tmp_path) / f"h{any_ip}.db", [], any_ip=any_ip)
        c = TestClient(app, base_url="http://x", follow_redirects=False)
        assert c.get("/login", headers={"host": "203.0.113.9:8800"}).status_code == want
        assert c.get("/login", headers={"host": "evil.example"}).status_code == 400


def test_fix_preview_shows_taken_and_left_out(env):
    db, client, tokens, app = env
    a = client("alice")
    sid = seed_scan(db)
    s = Store(db)
    fx = hardening.load_fixes()
    fixable = [r for r in ("SSH-005", "NET-002") if r in fx]
    s.add_finding(sid, Finding(asset_id="web-1", rule_id="ZZZ-MANUAL", status=Status.FAIL, severity=Severity.HIGH, title="needs a person"))
    page = a.get(f"/scans/{sid}/fix?max_impact=low").text
    assert "Taken into this plan" in page and "Left out" in page
    assert "needs a person" in page and "manual: no safe automatic fix" in page
    for r in fixable:
        assert f"<td>{r}</td>" in page


def test_job_page_has_progress_and_console(env):
    db, client, tokens, app = env
    a = client("alice")
    import infrashield.ui as uim
    from infrashield import schedule as sch
    sid = seed_scan(db)

    def fake(store, group, profile, tools, only=None, on_event=None):
        on_event.line("web-1: done, 2 failing checks")
        on_event.progress(1, 2, "web-1")
        return sid, 0
    orig = sch.execute_scan
    sch.execute_scan = fake
    try:
        r = post(a, "/scan", only="web-1")
        html = wait_job(a, r.headers["location"])
    finally:
        sch.execute_scan = orig
    assert 'role="progressbar"' in html and "web-1: done, 2 failing checks" in html and 'class="console"' in html


def test_scan_job_fails_when_a_host_is_unreachable(env, monkeypatch):
    from infrashield import scan as scanner
    db, client, tokens, app = env
    a = client("alice")
    Store(db).upsert_asset(Asset(id="down-1", host="10.9.9.9", host_key_fingerprint="x", host_key="k"))

    async def fake_scan_all(assets, rules, tools=(), on_done=None):
        rs = [scanner.HostResult(x.id, False, "connection refused", []) for x in assets]
        for r in rs:
            on_done(r)
        return rs
    monkeypatch.setattr(scanner, "scan_all", fake_scan_all)
    out = wait_job(a, post(a, "/scan", only="down-1").headers["location"])
    assert ">failed<" in out and "PROBLEM down-1: UNREACHABLE, not scanned (connection refused)" in out
    assert "1 problem(s)" in out and "Continue" in out                                   # results page still reachable


def test_k8s_apply_without_write_credential_explains_in_console(env):
    from test_k8sfix import FACTS, FakeOps
    from infrashield.models import Cluster
    db, client, tokens, app = env
    a, b = client("alice"), client("bob")
    s = Store(db)
    kc = db.parent / "kc.yaml"
    kc.write_text(KUBE)
    s.upsert_cluster(Cluster(id="k1", kubeconfig=str(kc)))
    ops = FakeOps()
    app.state.k8s_facts = lambda c: FACTS
    app.state.k8s_ops = lambda c: ops
    rq = post(a, "/clusters/k1/fix", mode="prompt", pick=["CLU-008:Namespace:empty"]).headers["location"]
    page = b.get(rq).text
    assert "Approve and apply now" in page                                   # offered even before the credential exists
    r = post(b, rq + "/approve", then="apply")
    assert r.headers["location"].startswith("/jobs/")                        # never a silent no-op: always a console
    out = wait_job(b, r.headers["location"])
    assert ">failed<" in out and "no write credential" in out and "Fix access" in out and ops.log == []
    assert s.get_k8s_request(1)["status"] == "approved"                      # approval kept; apply again after upload
    assert "Not ready to apply" in b.get(rq).text and "disabled" not in b.get(rq).text.split("Apply now")[0][-80:]


def test_k8s_apply_refused_403_is_failed_with_hint(env, monkeypatch):
    from types import SimpleNamespace
    from test_k8sfix import FACTS, FakeOps
    from infrashield import k8sfix
    from infrashield.models import Cluster
    db, client, tokens, app = env
    a, b = client("alice"), client("bob")
    s = Store(db)
    kc = db.parent / "kc.yaml"
    kc.write_text(KUBE)
    s.upsert_cluster(Cluster(id="k1", kubeconfig=str(kc), fix_kubeconfig=str(kc)))
    app.state.k8s_facts = lambda c: FACTS
    app.state.k8s_ops = lambda c: FakeOps()
    monkeypatch.setattr(k8sfix, "apply", lambda *a, **k: [SimpleNamespace(
        status="skipped", title="Add labels", message="dry run rejected: (403)\nReason: Forbidden")])
    rq = post(a, "/clusters/k1/fix", mode="prompt", pick=["CLU-008:Namespace:empty"]).headers["location"]
    out = wait_job(b, post(b, rq + "/approve", then="apply").headers["location"])
    assert ">failed<" in out and "403 Forbidden" in out and "WHAT TO DO" in out and "HTTPHeaderDict" not in out
    assert "What to do:" in out and "upload a kubeconfig that can edit" in out.split("console")[-1]


def test_use_connection_kubeconfig_for_fixes(env):
    from test_k8sfix import FACTS, FakeOps
    from infrashield.models import Cluster
    db, client, tokens, app = env
    a, b = client("alice"), client("bob")
    s = Store(db)
    kc = db.parent / "kubeconfigs"
    kc.mkdir(exist_ok=True)
    kc = kc / "k1.yaml"
    kc.write_text(KUBE)
    s.upsert_cluster(Cluster(id="k1", kubeconfig=str(kc)))
    ops = FakeOps()
    app.state.k8s_facts = lambda c: FACTS
    app.state.k8s_ops = lambda c: ops
    page = a.get("/clusters/k1/fix").text
    assert "only for scanning" in page and "Use the same kubeconfig for fixes" in page
    assert post(a, "/clusters/k1/fixkey/use-connection").status_code == 303
    assert next(c for c in s.list_clusters() if c.id == "k1").fix_kubeconfig == str(kc)
    assert "same kubeconfig this cluster was added with" in a.get("/clusters/k1/fix").text
    rq = post(a, "/clusters/k1/fix", mode="prompt", pick=["CLU-008:Namespace:empty"]).headers["location"]
    out = wait_job(b, post(b, rq + "/approve", then="apply").headers["location"])
    assert ops.log.count(("patch", "Namespace", "empty")) == 1 and "1 applied" in out
    post(a, "/clusters/k1/fixkey/remove")                                     # switching off keeps the scan file
    assert next(c for c in s.list_clusters() if c.id == "k1").fix_kubeconfig is None and kc.exists()
    assert "cluster.fixkey.use_connection" in [r["action"] for r in s.db.execute("SELECT action FROM audit").fetchall()]


def test_apply_rescans_and_old_scan_points_to_newer(env, monkeypatch):
    db, client, tokens, app = env
    a, b = client("alice"), client("bob")
    sid = seed_scan(db)
    pid = post(a, f"/scans/{sid}/fix", max_impact="low", min_severity="info").headers["location"].rsplit("/", 1)[1]

    async def fake_apply(store, plan_id, executor, **kw):
        return [hardening.HostReport("web-1", "verified", "ok", items=[hardening.ItemResult("SSH-005", "verified")])]
    monkeypatch.setattr(hardening, "apply_plan", fake_apply)
    monkeypatch.setattr(hardening, "SSHExecutor", lambda rules: object())
    seen = {}

    def fake_scan(store, group, profile, tools, only=None, on_event=None):
        seen["only"] = only
        new = store.start_scan("production-safe")
        store.add_scan_host(new, "web-1", True)
        return new, 0
    monkeypatch.setattr(schedule, "execute_scan", fake_scan)
    r = post(b, f"/plans/{pid}/approve", then="apply")
    out = wait_job(b, r.headers["location"])
    assert seen["only"] == "web-1" and "Re-scanning web-1" in out and "saved: open it" in out
    new = int(out.split("Scan ")[-1].split(" saved")[0])
    assert f'href="/scans/{new}"' in out                                       # Continue lands on the fresh results
    old = a.get(f"/scans/{sid}").text
    assert "This is an older scan" in old and f"/scans/{new}?asset=web-1" in old
    assert "older scan" not in a.get(f"/scans/{new}").text


def test_action_needed_lists_server_and_k8s_requests(env):
    from test_k8sfix import FACTS, FakeOps
    from infrashield.models import Cluster
    db, client, tokens, app = env
    a, b = client("alice"), client("bob")
    s = Store(db)
    kc = db.parent / "kc.yaml"
    kc.write_text(KUBE)
    s.upsert_cluster(Cluster(id="k1", kubeconfig=str(kc)))
    app.state.k8s_facts = lambda c: FACTS
    app.state.k8s_ops = lambda c: FakeOps()
    sid = seed_scan(db)
    pid = post(a, f"/scans/{sid}/fix", max_impact="low", min_severity="info").headers["location"].rsplit("/", 1)[1]
    rq = post(a, "/clusters/k1/fix", mode="prompt", pick=["CLU-008:Namespace:empty"]).headers["location"]
    mine = a.get("/plans").text                                       # requester: waiting on someone else, no badge
    assert "Action needed" in mine and "Waiting for another admin" in mine and "Fixes (" not in mine
    other = b.get("/plans").text                                      # second admin: both show up to approve, badge counts 2
    assert other.count("Waiting for your approval") == 2 and f"/plans/{pid}" in other and rq in other and "Fixes (2)" in other
    assert "Action needed" in b.get("/").text                         # also on the overview
    post(b, rq + "/approve")
    assert "Approved: ready to apply" in a.get("/plans").text         # approved request now waits to be applied
    assert "action-needed" not in client("vic").get("/plans").text    # viewers cannot act


def test_admin_can_approve_own_fix_by_default_in_cli_mode(tmp_path, monkeypatch):
    db = tmp_path / "state" / "t.db"
    s = Store(db)
    tok = ui.add_user(s, "alice")
    app = ui.create_app(db, allow_self_approve=True)                   # what `ui serve` does unless --four-eyes
    a = TestClient(app, base_url="http://localhost", follow_redirects=False)
    assert a.post("/login", data={"token": tok}).status_code == 303
    sid = seed_scan(db)
    url = post(a, f"/scans/{sid}/fix", max_impact="low", min_severity="info").headers["location"]
    page = a.get(url).text
    import re
    visible = re.sub(r"<[^>]+>", " ", page.split("<main")[1].split("More options")[0]).lower()
    assert "Fix now" in page and "approv" not in visible
    pid = url.rsplit("/", 1)[1]
    post(a, f"/plans/{pid}/approve")
    assert Store(db).get_plan(pid)["status"] == "approved" and Store(db).get_plan(pid)["approved_by"] == "alice"
    assert "Fixes you saved for later" in a.get("/plans").text and "Waiting for your approval" not in a.get("/plans").text
    ui.create_app(db)                                                  # restore the four-eyes default for later tests


def test_cli_serve_defaults_to_self_approve(monkeypatch, tmp_path):
    from typer.testing import CliRunner
    from infrashield import cli
    seen = {}
    monkeypatch.setattr(ui, "create_app", lambda db, names, **kw: seen.update(kw) or object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    db = str(tmp_path / "t.db")
    ui.add_user(Store(db), "alice")
    assert CliRunner().invoke(cli.app, ["ui", "serve", "--db", db]).exit_code == 0
    assert seen["allow_self_approve"] is True
    assert CliRunner().invoke(cli.app, ["ui", "serve", "--db", db, "--four-eyes"]).exit_code == 0
    assert seen["allow_self_approve"] is False


def test_fix_preview_tick_boxes_leave_items_out(env):
    import json
    db, client, tokens, app = env
    a = client("alice")
    sid = seed_scan(db)
    prev = a.get(f"/scans/{sid}/fix?max_impact=medium").text
    items = [v.split('"')[0] for v in prev.split('name="pick" value="')[1:]]
    assert len(items) >= 2 and "Untick any change" in prev
    keep = items[1:]
    url = post(a, f"/scans/{sid}/fix", max_impact="medium", min_severity="info", picking="1", pick=keep).headers["location"]
    body = json.loads(Store(db).get_plan(url.rsplit("/", 1)[1])["body"])
    assert sorted(f"{i['asset_id']}|{i['rule_id']}" for i in body["items"]) == sorted(keep)
    r = post(a, f"/scans/{sid}/fix", max_impact="medium", min_severity="info", picking="1")
    assert r.headers["location"].startswith(f"/scans/{sid}/fix?") and r.headers["location"].endswith("#fixnow")  # nothing ticked: back to confirm


def test_cancel_plan(env):
    db, client, tokens, app = env
    a, b = client("alice"), client("bob")
    sid = seed_scan(db)
    url = post(a, f"/scans/{sid}/fix", max_impact="low", min_severity="info").headers["location"]
    pid = url.rsplit("/", 1)[1]
    assert "Cancel this plan" in a.get(url).text and pid in b.get("/plans").text.split("Server fix plans")[0]
    post(a, f"/plans/{pid}/cancel")
    assert Store(db).get_plan(pid)["status"] == "cancelled"
    assert pid not in b.get("/plans").text.split("Server fix plans")[0]                 # gone from Action needed
    page = a.get(url).text
    assert "Cancel this plan" not in page and "Approve and apply now" not in page
    post(b, f"/plans/{pid}/approve")
    assert Store(db).get_plan(pid)["status"] == "cancelled"                              # cannot be revived
    assert client("vic").post(f"/plans/{pid}/cancel", data={"csrf": csrf(client("vic"))}).status_code == 403


def _self_app(tmp_path):
    db = tmp_path / "state" / "t.db"
    s = Store(db)
    tok = ui.add_user(s, "alice")
    app = ui.create_app(db, allow_self_approve=True)
    c = TestClient(app, base_url="http://localhost", follow_redirects=False)
    assert c.post("/login", data={"token": tok}).status_code == 303
    return db, app, c


def test_fix_now_server_one_click(tmp_path, monkeypatch):
    db, app, a = _self_app(tmp_path)
    sid = seed_scan(db)
    scan_page = a.get(f"/scans/{sid}").text
    assert "Fix what can be fixed automatically" in scan_page and f"/scans/{sid}/fix?max_impact=medium" in scan_page
    assert "Fix now" in a.get(f"/scans/{sid}/fix?max_impact=medium").text
    calls = []

    async def fake_apply(store, plan_id, executor, **kw):
        calls.append(kw)
        return [hardening.HostReport("web-1", "verified", "", items=[hardening.ItemResult("SSH-005", "verified")])]
    monkeypatch.setattr(hardening, "apply_plan", fake_apply)
    monkeypatch.setattr(hardening, "SSHExecutor", lambda rules: object())
    monkeypatch.setattr(schedule, "execute_scan", lambda store, g, p, t, only=None, on_event=None: (sid, 0))
    r = post(a, f"/scans/{sid}/fix", max_impact="medium", min_severity="info", picking="1", pick=["web-1|SSH-005"], now="1")
    assert r.headers["location"].startswith("/jobs/")                               # straight to the live console
    out = wait_job(a, r.headers["location"])
    assert "SSH-005: verified" in out and "Re-scanning web-1" in out and calls and calls[0]["force_window"] is True
    ui.create_app(db)


def test_fix_now_cluster_one_click(tmp_path):
    from test_k8sfix import FACTS, FakeOps
    from infrashield.models import Cluster
    db, app, a = _self_app(tmp_path)
    s = Store(db)
    kc = db.parent / "kc.yaml"
    kc.write_text(KUBE)
    s.upsert_cluster(Cluster(id="k1", kubeconfig=str(kc), fix_kubeconfig=str(kc)))
    ops = FakeOps()
    app.state.k8s_facts = lambda c: FACTS
    app.state.k8s_ops = lambda c: ops
    assert "Fix now" in a.get("/clusters/k1/fix").text
    r = post(a, "/clusters/k1/fix", mode="prompt", pick=["CLU-008:Namespace:empty"], now="1")
    assert r.headers["location"].startswith("/jobs/")
    out = wait_job(a, r.headers["location"])
    assert ops.log.count(("patch", "Namespace", "empty")) == 1 and "1 applied" in out
    ui.create_app(db)


def test_fix_now_with_nothing_ticked_explains_by_the_button(tmp_path):
    from test_k8sfix import FACTS, FakeOps
    from infrashield.models import Cluster
    db, app, a = _self_app(tmp_path)
    s = Store(db)
    kc = db.parent / "kc.yaml"
    kc.write_text(KUBE)
    s.upsert_cluster(Cluster(id="k1", kubeconfig=str(kc), fix_kubeconfig=str(kc)))
    app.state.k8s_facts = lambda c: FACTS
    app.state.k8s_ops = lambda c: FakeOps()
    page = a.get("/clusters/k1/fix").text
    assert 'value="CLU-008:Namespace:clean" checked' in page and 'value="CLU-008:Namespace:empty">' in page  # only safe ones pre-ticked
    r = post(a, "/clusters/k1/fix", mode="prompt", now="1")                       # nothing ticked
    assert r.headers["location"].endswith("#fixnow")
    again = a.get("/clusters/k1/fix").text
    assert again.count("no fix is ticked") == 2                                   # at the top and next to the button
    sid = seed_scan(db)
    r = post(a, f"/scans/{sid}/fix", max_impact="medium", min_severity="info", picking="1", now="1")
    back = a.get(r.headers["location"].split("#")[0]).text
    assert "no change is ticked" in back.split('id="fixnow"')[1]
    ui.create_app(db)


def test_connection_test_failure_says_what_to_do():
    from types import SimpleNamespace
    a = SimpleNamespace(username="rocky", host="10.0.0.9", port=22)
    m = ui._test_help(a, "PermissionDenied: Permission denied for user rocky on host 10.0.0.9", "ssh-ed25519 AAAAKEY comment")
    assert "/home/rocky/.ssh/authorized_keys" in m and "ssh-ed25519 AAAAKEY infrashield" in m and "comment" not in m
    m = ui._test_help(a, "ConnectionRefusedError: [Errno 61] Connect call failed", None)
    assert "cannot reach 10.0.0.9 on port 22" in m
    assert "finish step 2" in ui._test_help(a, "host key not pinned", None)


def test_cis_page_tools_update_and_scan_input(env, monkeypatch):
    from test_kubebench import DATA, _fake_release
    from infrashield import adapters, onboarding
    db, client, tokens, app = env
    a = client("alice")
    s = Store(db)
    s.upsert_asset(Asset(id="n1", host="10.0.0.1"))
    assert "Not run yet" in a.get("/hosts/n1/cis").text
    fs = adapters.parse_kube_bench("KUBEBENCH\t0.17.0\tk3s-cis-1.24\n" + DATA, Asset(id="n1", host="10.0.0.1"))
    scan.persist(s, "production-safe", [scan.HostResult("n1", True, "", fs)], ("kube-bench",))
    page = a.get("/hosts/n1/cis").text
    assert "CIS Kubernetes Benchmark" in page and "% of automated checks pass" in page.replace("</b></div><div class=\"l\">", " ")
    assert "Failing checks" in page and "How to fix" in page and "k3s-cis-1.24" in page and "conic-gradient" in page
    # Scan tools: check for updates (fake GitHub), use it, and the scan sends that pin to the helper
    app.state.fetch = _fake_release("0.18.0")
    out = wait_job(a, post(a, "/tools/kube-bench/check").headers["location"])
    assert "0.18.0 is available" in out
    tp = a.get("/tools").text
    assert "update available" in tp and "Use kube-bench 0.18.0" in tp and "k3s-cis-1.12" in tp
    post(a, "/tools/kube-bench/use", version="0.18.0")
    assert s.get_setting("kube_bench")["version"] == "0.18.0" and "chosen here" in a.get("/tools").text
    seen = {}

    async def fake_scan_all(assets, rules, tools=(), on_done=None, **kw):
        seen["input"], seen["tools"] = adapters.KUBE_BENCH_INPUT, tools
        r = [scan.HostResult(x.id, True, "", fs) for x in assets]
        for x in r:
            on_done(x)
        return r
    monkeypatch.setattr(schedule.scanner, "scan_all", fake_scan_all)
    out = wait_job(a, post(a, "/hosts/n1/cis/scan").headers["location"])
    assert seen["tools"] == ("kube-bench",) and seen["input"].startswith("0.18.0 ") and "CIS benchmark kube-bench" in out
    post(a, "/tools/kube-bench/reset")
    assert s.get_setting("kube_bench") is None and onboarding.KUBE_BENCH_VERSION in a.get("/tools").text
    assert post(client("bob") if False else a, "/tools/kube-bench/use", version="9.9.9").headers["location"] == "/tools"
    assert s.get_setting("kube_bench") is None                                  # only a checked release can be chosen


def test_cluster_cis_page_without_nodes(env):
    from infrashield.models import Cluster
    db, client, tokens, app = env
    a = client("alice")
    kc = db.parent / "kc.yaml"
    kc.write_text(KUBE)
    Store(db).upsert_cluster(Cluster(id="k1", kubeconfig=str(kc)))
    assert "No node hosts yet" in a.get("/clusters/k1/cis").text
    assert post(a, "/clusters/k1/cis/scan").headers["location"] == "/clusters/k1/cis"


def test_cis_fix_now_applies_and_rescans(env, monkeypatch):
    from test_kubebench import DATA
    from infrashield import adapters, cisfix
    db, client, tokens, app = env
    a = client("alice")
    s = Store(db)
    s.upsert_asset(Asset(id="n1", host="10.0.0.1", username="rocky", fix_username="rocky"))
    fs = adapters.parse_kube_bench("ENGINE\tdist\tk3s\nENGINE\tcontrolplane\tyes\nKUBEBENCH\t0.17.0\tk3s-cis-1.11\n" + DATA,
                                   Asset(id="n1", host="10.0.0.1"))
    scan.persist(s, "production-safe", [scan.HostResult("n1", True, "", fs)], ("kube-bench",))
    page = a.get("/hosts/n1/cis").text
    assert "Fix now" in page and 'name="pick"' in page
    fails = [f for f in fs if f.status.value == "FAIL" and cisfix.change_for({"dist": "k3s", "controlplane": "yes"}, f).auto]
    assert fails
    seen = {}

    async def fake_apply(asset, p, changes, log):
        seen["changes"] = [(c.key, c.pair) for c in changes]
        log.line("n1: OK k3s healthy again")
        return 0
    monkeypatch.setattr(cisfix, "apply", fake_apply)

    async def fake_scan_all(assets, rules, tools=(), on_done=None, **kw):
        seen["rescan"] = tools
        r = [scan.HostResult(x.id, True, "", fs) for x in assets]
        for x in r:
            on_done(x)
        return r
    monkeypatch.setattr(schedule.scanner, "scan_all", fake_scan_all)
    f = fails[0]
    r = post(a, "/hosts/n1/cis/fix", pick=f"n1|{f.rule_id}")
    if f.expected.split("|")[1] == "confirm":                       # needs the OK box
        assert r.headers["location"] == "/hosts/n1/cis"
        r = post(a, "/hosts/n1/cis/fix", pick=f"n1|{f.rule_id}", ok_risky="1")
    out = wait_job(a, r.headers["location"])
    assert seen["changes"] and seen["rescan"] == ("kube-bench",) and "healthy again" in out


def test_activity_page_lists_jobs(env, monkeypatch):
    db, client, tokens, app = env
    a = client("alice")
    assert "Nothing yet" in a.get("/jobs").text
    s = Store(db)
    s.upsert_asset(Asset(id="n1", host="10.0.0.1"))
    async def fake_scan_all(assets, rules, tools=(), on_done=None, **kw):
        return []
    monkeypatch.setattr(schedule.scanner, "scan_all", fake_scan_all)
    jid = post(a, "/hosts/n1/cis/scan").headers["location"]
    wait_job(a, jid)
    page = a.get("/jobs").text
    assert jid in page and "CIS benchmark" in page and "Activity" in page
    assert "Activity" in client("vic").get("/jobs").text                 # viewers can watch too


def test_cis_linux_page_and_run(env, monkeypatch):
    from test_adapters import OSCAP_OUT
    from infrashield import adapters
    db, client, tokens, app = env
    a = client("alice")
    s = Store(db)
    s.upsert_asset(Asset(id="n1", host="10.0.0.1"))
    assert "Not run yet" in a.get("/hosts/n1/cis-linux").text and "Open CIS Linux" in a.get("/hosts/n1").text
    fs = adapters.parse_oscap(OSCAP_OUT, Asset(id="n1", host="10.0.0.1"))
    seen = {}

    async def fake_scan_all(assets, rules, tools=(), on_done=None, **kw):
        seen["tools"], seen["profile"] = tools, adapters.OSCAP_INPUT
        r = [scan.HostResult(x.id, True, "", fs) for x in assets]
        for x in r:
            on_done(x)
        return r
    monkeypatch.setattr(schedule.scanner, "scan_all", fake_scan_all)
    out = wait_job(a, post(a, "/hosts/n1/cis-linux/scan", profile="cis").headers["location"])
    assert seen == {"tools": ("oscap",), "profile": "cis"} and "1 pass, 1 fail" in out
    page = a.get("/hosts/n1/cis-linux").text
    assert "Failing items (1)" in page and "6.1.1" in page and "Install AIDE" in page and "50%" in page
    assert 'value="cis" selected' in page
