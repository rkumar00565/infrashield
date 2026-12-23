"""Web UI: add hosts and clusters, scan, review findings, plan/approve/apply fixes.

Security model (internal tool):
  * binds to 127.0.0.1 by default; Host header allow-list (DNS-rebinding defence); no TLS of its own, so
    for team access use an SSH tunnel or a TLS reverse proxy and pass --allow-host.
  * users are created on the server (`ui add-user`); a user signs in with a random token that is shown once
    and stored only as a SHA-256 hash. Roles: admin (everything) and viewer (read-only).
  * signed HttpOnly SameSite=Strict session cookie + per-session CSRF token on every POST; login throttling.
  * strict CSP, no JavaScript, all data autoescaped; downloads are served as attachments.
  * the UI never accepts a password, private key text, or a free-text key path: it uses keys it generated
    (.infrashield/keys) and kubeconfigs uploaded into .infrashield/kubeconfigs (0600).
  * host keys are only pinned after the user confirms the fingerprint, which is re-fetched and compared.
  * fixing uses the same hash-pinned plans as the CLI; four-eyes (creator cannot approve) only with --four-eyes.
"""
from __future__ import annotations

import ipaddress
import logging
import asyncio
import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from jinja2 import Environment, PackageLoader, select_autoescape
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import cisfix, adapters, compare as comparing, connectivity, engine, enroll, export, hardening, inventory, k8s, k8sfix, keys, onboarding
from . import kubebench, report as reporting, schedule as schedule_mod
from .models import Asset, Cluster, Severity, Status
from .store import Store

env = Environment(loader=PackageLoader("infrashield", "templates/ui"), autoescape=select_autoescape(["html"]))
SEV = ["critical", "high", "medium", "low", "info"]
USERS_SCHEMA = "CREATE TABLE IF NOT EXISTS ui_users (name TEXT PRIMARY KEY, token_hash TEXT NOT NULL, role TEXT NOT NULL);"
CSP = ("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")


# ---------------------------------------------------------------- users
def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def add_user(store: Store, name: str, role: str = "admin", actor: str = "cli") -> str:
    """Create or reset a user; returns the token (shown once, only its hash is stored)."""
    if role not in ("admin", "viewer"):
        raise ValueError("role must be admin or viewer")
    if not name or not all(c.isalnum() or c in "-_." for c in name) or len(name) > 40:
        raise ValueError("user name: letters, digits, - _ . (max 40)")
    token = secrets.token_urlsafe(32)
    store.db.executescript(USERS_SCHEMA)
    with store.db:
        store.db.execute("INSERT OR REPLACE INTO ui_users VALUES(?,?,?)", (name, _hash(token), role))
    store.audit(actor, "ui.user", f"{name} {role}")
    return token


def list_users(store: Store) -> list[dict]:
    store.db.executescript(USERS_SCHEMA)
    return [dict(r) for r in store.db.execute("SELECT name, role FROM ui_users ORDER BY name")]


def admin_count(store: Store) -> int:
    store.db.executescript(USERS_SCHEMA)
    return store.db.execute("SELECT COUNT(*) FROM ui_users WHERE role='admin'").fetchone()[0]


def set_role(store: Store, name: str, role: str, actor: str = "cli") -> bool:
    if role not in ("admin", "viewer"):
        raise ValueError("role must be admin or viewer")
    store.db.executescript(USERS_SCHEMA)
    row = store.db.execute("SELECT role FROM ui_users WHERE name=?", (name,)).fetchone()
    if not row:
        return False
    if row["role"] == "admin" and role != "admin" and admin_count(store) <= 1:
        raise ValueError("cannot demote the last admin")
    with store.db:
        store.db.execute("UPDATE ui_users SET role=? WHERE name=?", (role, name))
    store.audit(actor, "ui.user.role", f"{name} {role}")
    return True


def remove_user(store: Store, name: str, actor: str = "cli") -> bool:
    store.db.executescript(USERS_SCHEMA)
    row = store.db.execute("SELECT role FROM ui_users WHERE name=?", (name,)).fetchone()
    if row and row["role"] == "admin" and admin_count(store) <= 1:
        raise ValueError("cannot remove the last admin")
    with store.db:
        n = store.db.execute("DELETE FROM ui_users WHERE name=?", (name,)).rowcount
    store.audit(actor, "ui.user.remove", name)
    return bool(n)


def friendly(detail: str) -> str:
    """Operator-readable version of a host/cluster error (no CLI hints, no library internals)."""
    d = detail or ""
    if "HostKeyNotPinned" in d or "not pinned" in d:
        return "host key not pinned yet: open the host and finish step 2"
    if "ClusterUnreachable" in d or "MaxRetryError" in d:
        return "cannot reach the Kubernetes API (connection refused or timed out): check the server address and that the cluster is up"
    return d[:200] + ("…" if len(d) > 200 else "")


def _short(e: Exception) -> str:
    """Readable one-line message for pydantic validation errors."""
    from pydantic import ValidationError
    if isinstance(e, ValidationError):
        return "; ".join(f"{'.'.join(map(str, x['loc']))}: {x['msg'].removeprefix('Value error, ')}" for x in e.errors())
    return str(e)


def _parse_lines(text: str) -> inventory.ImportResult:
    """One host per line: `host` or `host:port` (lines starting with # are ignored)."""
    res = inventory.ImportResult()
    for n, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        host, _, port = line.partition(":")
        try:
            p = int(port) if port else 22
            res.assets.append(Asset(id=host if p == 22 else f"{host}-{p}", host=host, port=p))
        except ValueError as e:
            res.rejected.append((f"line {n}", _short(e)))
    return res


# ---------------------------------------------------------------- background jobs
class JobLog(list):
    """The list a background job appends console lines to; also carries a progress bar."""

    def __init__(self, job: dict):
        super().__init__()
        self.job = job

    def line(self, text: str) -> None:
        self.append(f"[{time.strftime('%H:%M:%S')}] {text}")
        t = text.strip()
        if t.startswith("WHAT TO DO:"):                      # shown in the failure banner, not only the console
            todo = self.job.setdefault("todo", [])
            if t[11:].strip() not in todo:
                todo.append(t[11:].strip())

    def problem(self, text: str) -> None:
        """Log a failure that does not stop the job; the job then ends as 'failed' instead of 'done'."""
        self.job["problems"] = self.job.get("problems", 0) + 1
        self.job.setdefault("problem_list", []).append(text)
        self.line(f"PROBLEM {text}")

    def progress(self, done: int, total: int, label: str = "") -> None:
        self.job["progress"] = {"done": done, "total": max(total, 1), "label": label}


def _test_help(a, detail: str, pub: str | None) -> str:
    """Turn a failed connection test into the cause and the next step, in plain words."""
    d = (detail or "").lower()
    msg = f"Failed: {detail}. "
    if "not pinned" in d:
        return "Failed: the host key is not pinned yet: finish step 2 (Fetch host key, compare, Pin) first."
    if "permission denied" in d or "auth" in d or "publickey" in d:
        key = " ".join((pub or "").split()[:2])
        return (msg + f"InfraShield could not log in as '{a.username}' with its SSH key. Either run the onboarding script on the "
                f"server, or, for an existing account, add this one line to /home/{a.username}/.ssh/authorized_keys on "
                f"{a.host}: {key} infrashield (the key is on the SSH keys page). Also check the SSH username above is right.")
    if "host key" in d and ("mismatch" in d or "changed" in d or "verif" in d):
        return msg + "The server's host key is not the pinned one. Press Re-check host key and compare the fingerprint with the server owner."
    if any(w in d for w in ("timed out", "timeout", "refused", "unreachable", "no route", "name or service", "getaddrinfo", "errno")):
        return (msg + f"InfraShield cannot reach {a.host} on port {a.port}. Check the address and SSH port, that sshd is running, "
                "and that the firewall allows this machine.")
    return msg + "See Help → Connection problems."


def _ssh_user(name: str) -> str:
    """SSH login name for a host: a plain Linux user name (never root, never empty)."""
    n = (name or "").strip() or "infrashield"
    if not re.match(r"^[a-z_][a-z0-9_-]{0,31}$", n):
        raise ValueError(f"'{n}' is not a valid Linux user name (lowercase letters, digits, _ and -)")
    if n == "root":
        raise ValueError("connecting as root is not allowed: use a normal account; the setup script gives it only the access it needs")
    return n


BAD = ("failed", "rolled_back", "not_attempted")   # host/change outcomes that make a job end as failed


class Jobs:
    def __init__(self):
        self.items: dict[str, dict] = {}
        self.lock = threading.Lock()

    def start(self, title: str, user: str, fn, back: str = "/") -> str:
        jid = secrets.token_hex(6)
        job = {"id": jid, "title": title, "user": user, "status": "running", "next": None, "back": back,
               "started": time.time(), "progress": None, "ended": None}
        job["log"] = JobLog(job)
        with self.lock:
            self.items[jid] = job
            for old in sorted(self.items, key=lambda k: self.items[k]["started"])[:-100]:
                self.items.pop(old, None)

        def run():
            try:
                job["log"].line("started")
                job["next"] = fn(job["log"])
                if job["progress"]:
                    job["progress"]["done"] = job["progress"]["total"]
                n = job.get("problems", 0)
                job["status"] = "failed" if n else "done"
                job["log"].line(f"finished with {n} problem(s): see the PROBLEM lines above" if n else "finished")
            except Exception as e:  # shown to the operator; never crashes the server
                job["log"].line(f"FAILED {type(e).__name__}: {e}")
                job["status"] = "failed"
            job["ended"] = time.time()
        threading.Thread(target=run, daemon=True).start()
        return jid


class Throttle:
    def __init__(self, limit=8, window=300):
        self.limit, self.window, self.hits = limit, window, defaultdict(deque)

    def blocked(self, key: str) -> bool:
        q = self.hits[key]
        while q and q[0] < time.time() - self.window:
            q.popleft()
        return len(q) >= self.limit

    def fail(self, key: str) -> None:
        self.hits[key].append(time.time())


# ---------------------------------------------------------------- app


class LoggedTrustedHost(TrustedHostMiddleware):
    """TrustedHost that says in the log why a request was refused (the usual 'port open but page will not load')."""

    async def __call__(self, scope, receive, send):
        async def watch(msg):
            if msg["type"] == "http.response.start" and msg["status"] == 400 and scope["type"] == "http":
                host = dict(scope["headers"]).get(b"host", b"").decode("latin1")
                logging.getLogger("uvicorn.error").warning(
                    "Refused request with Host '%s' (not an allowed address). Restart with --allow-host %s", host, host.rsplit(":", 1)[0])
            await send(msg)
        await super().__call__(scope, receive, watch)


class IPOrTrustedHost(LoggedTrustedHost):
    """TrustedHost that also accepts any IP-literal Host header."""

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            host = dict(scope["headers"]).get(b"host", b"").decode("latin1")
            if host.startswith("[") and "]" in host:
                h = host[1:host.index("]")]
            else:
                h = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
            try:
                ipaddress.ip_address(h)
                return await self.app(scope, receive, send)
            except ValueError:
                pass
        await super().__call__(scope, receive, send)


def create_app(db_path: Path, allowed_hosts: list[str] | None = None, allow_self_approve: bool = False, secure_cookies: bool = False, any_ip: bool = False) -> FastAPI:
    env.globals["four_eyes"] = not allow_self_approve
    db_path = Path(db_path)
    state = db_path.parent
    keydir, kubedir = state / "keys", state / "kubeconfigs"
    state.mkdir(parents=True, exist_ok=True)
    secret_file = state / "ui_secret"
    if not secret_file.exists():
        fd = os.open(secret_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_hex(32))
    secret = secret_file.read_text().strip()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(SessionMiddleware, secret_key=secret, session_cookie="infrashield", same_site="strict",
                       https_only=secure_cookies, max_age=8 * 3600)
    names = ["localhost", "127.0.0.1", "[::1]", "testserver", *(allowed_hosts or [])]
    # any_ip: reached by an IP the machine may not see on itself (public/NAT cloud address). IP literals cannot be
    # DNS-rebinding victims, so they are accepted; host names still need --allow-host.
    app.add_middleware(IPOrTrustedHost if any_ip else LoggedTrustedHost, allowed_hosts=names)
    jobs, throttle = Jobs(), Throttle()

    @app.middleware("http")
    async def headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def store() -> Store:
        s = Store(db_path)
        s.db.executescript(USERS_SCHEMA)
        return s

    def actions_for(s: Store, user: str | None) -> list[dict]:
        """Server plans and Kubernetes requests that wait for someone: to approve (by another admin) or to apply."""
        out = []
        for p in _plans(s):
            if p["status"] in ("proposed", "approved"):
                out.append({"kind": "Server fix", "id": p["id"], "href": f"/plans/{p['id']}", "status": p["status"],
                            "by": p["created_by"], "target": "", "approved_by": p["approved_by"]})
        for c in s.list_clusters():
            for q in s.k8s_requests(c.id, limit=50):
                if q["status"] in ("proposed", "approved"):
                    out.append({"kind": "Kubernetes fix", "id": f"#{q['id']}", "href": f"/clusters/{c.id}/requests/{q['id']}",
                                "status": q["status"], "by": q["created_by"], "target": c.id, "approved_by": q["approved_by"]})
        for a in out:
            if allow_self_approve:                                 # no approvals for admins: just "not applied yet"
                a["todo"], a["mine"] = "Saved, not applied yet", True
            elif a["status"] == "approved":
                a["todo"], a["mine"] = "Approved: ready to apply", True
            elif a["by"] == user and not allow_self_approve:
                a["todo"], a["mine"] = "Waiting for another admin to approve", False
            else:
                a["todo"], a["mine"] = "Waiting for your approval", True
        return sorted(out, key=lambda a: not a["mine"])

    def page(request: Request, name: str, status: int = 200, **ctx) -> HTMLResponse:
        sess = request.session
        if sess.get("user") and "actions" not in ctx:
            try:
                ctx["actions"] = actions_for(store(), sess.get("user"))
            except Exception:  # noqa: BLE001  never break a page over the badge
                ctx["actions"] = []
        html = env.get_template(name).render(user=sess.get("user"), role=sess.get("role"), csrf=sess.get("csrf", ""),
                                             flash=sess.pop("flash", None), path=request.url.path,
                                             running_jobs=sum(j["status"] == "running" for j in list(jobs.items.values())), **ctx)
        return HTMLResponse(html, status_code=status)

    def flash(request: Request, msg: str, kind: str = "ok") -> None:
        request.session["flash"] = {"msg": msg, "kind": kind}

    def go(url: str) -> RedirectResponse:
        return RedirectResponse(url, status_code=303)

    from starlette.exceptions import HTTPException as StarletteHTTPException

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc):
        if exc.status_code in (303, 307):
            return RedirectResponse(exc.headers.get("location", "/"), status_code=exc.status_code)
        titles = {400: "Bad request", 403: "Not allowed", 404: "Not found", 409: "Conflict", 429: "Slow down"}
        return page(request, "error.html", exc.status_code, code=exc.status_code, title=titles.get(exc.status_code, "Error"),
                    detail=str(exc.detail))

    class NeedLogin(Exception):
        pass

    @app.exception_handler(NeedLogin)
    async def _login_redirect(request, exc):
        return go("/login")

    def viewer(request: Request) -> str:
        u = request.session.get("user")
        if not u:
            raise NeedLogin()
        row = store().db.execute("SELECT role FROM ui_users WHERE name=?", (u,)).fetchone()
        if not row:                       # user was removed: end the session immediately
            request.session.clear()
            raise NeedLogin()
        request.session["role"] = row["role"]   # role changes apply at once
        return u

    def admin(request: Request, csrf: str = Form("")) -> str:
        u = viewer(request)
        if request.session.get("role") != "admin":
            raise HTTPException(403, "read-only account")
        if not csrf or not hmac.compare_digest(csrf, request.session.get("csrf", "")):
            raise HTTPException(403, "bad CSRF token; reload the page")
        return u

    def ready_assets(s: Store):
        return s.list_assets()

    # ------------------------------------------------ login
    @app.get("/login")
    def login_page(request: Request):
        return page(request, "login.html")

    @app.post("/login")
    def login(request: Request, token: str = Form("")):
        ip = request.client.host if request.client else "?"
        if throttle.blocked(ip):
            return page(request, "login.html", 429, error="Too many failed attempts; wait a few minutes.")
        s = store()
        row = s.db.execute("SELECT name, role FROM ui_users WHERE token_hash=?", (_hash(token.strip()),)).fetchone()
        if not row:
            throttle.fail(ip)
            s.audit("ui", "login.fail", ip)
            return page(request, "login.html", 401, error="Invalid token.")
        request.session.clear()
        request.session.update(user=row["name"], role=row["role"], csrf=secrets.token_urlsafe(24))
        s.audit(row["name"], "login", ip)
        return go("/")

    @app.post("/logout")
    def logout(request: Request, user: str = Depends(viewer)):
        request.session.clear()
        return go("/login")

    # ------------------------------------------------ dashboard
    def overview_rows(s: Store):
        scans = s.list_scans()
        by_asset: dict[str, dict] = {}
        for sc in scans[:20]:                       # newest scan that included each asset
            seen = {h["asset_id"]: h for h in s.scan_hosts(sc["id"]) if h["asset_id"] not in by_asset}
            if not seen:
                continue
            for aid, h in seen.items():
                by_asset[aid] = {"reachable": bool(h["reachable"]), "fails": 0, "worst": None, "scan": sc["id"],
                                 "detail": friendly(h.get("detail", ""))}
            for f in s.findings(sc["id"]):
                d = by_asset.get(f.asset_id)
                if d and d["scan"] == sc["id"] and f.asset_id in seen and f.status == Status.FAIL:
                    d["fails"] += 1
                    if d["worst"] is None or SEV.index(f.severity.value) < SEV.index(d["worst"]):
                        d["worst"] = f.severity.value
        rows = [{"kind": "host", "id": a.id, "address": f"{a.host}:{a.port}", "env": a.environment, "groups": a.groups,
                 "pinned": bool(a.host_key), "scan": by_asset.get(a.id)} for a in s.list_assets()]
        rows += [{"kind": "cluster", "id": c.id, "address": c.context or "default context", "env": c.environment,
                  "groups": c.groups, "pinned": True, "scan": by_asset.get(c.id)} for c in s.list_clusters()]
        groups = sorted({g for r in rows for g in r["groups"]})
        sevs = {k: 0 for k in SEV}
        for r in rows:
            sc = r["scan"]
            r["sev"] = {k: 0 for k in SEV}
            if sc and sc["reachable"]:
                for f in s.findings(sc["scan"]):
                    if f.asset_id == r["id"] and f.status == Status.FAIL:
                        r["sev"][f.severity.value] += 1
                        sevs[f.severity.value] += 1
        rank = lambda r: (r["scan"] is None, [-r["sev"][k] for k in SEV])
        rows.sort(key=rank)
        return scans, rows, sevs

    @app.get("/")
    def dashboard(request: Request, user: str = Depends(viewer)):
        s = store()
        scans, rows, sevs = overview_rows(s)
        latest = scans[0]["id"] if scans else None
        groups = sorted({g for r in rows for g in r["groups"]})
        total_fail = sum(sevs.values())
        stats = {"assets": len(rows), "hosts": sum(r["kind"] == "host" for r in rows),
                 "clusters": sum(r["kind"] == "cluster" for r in rows),
                 "unscanned": sum(1 for r in rows if not r["scan"]),
                 "unreachable": sum(1 for r in rows if r["scan"] and not r["scan"]["reachable"]),
                 "unpinned": sum(1 for r in rows if r["kind"] == "host" and not r["pinned"]),
                 "clean": sum(1 for r in rows if r["scan"] and r["scan"]["reachable"] and not r["scan"]["fails"]),
                 "fails": total_fail}
        checklist = [("Create SSH keys", (keydir / "id_ed25519.pub").exists(), "/setup"),
                     ("Add a host or cluster", bool(rows), "/hosts/new"),
                     ("Pin its host key", bool(rows) and stats["unpinned"] == 0, "/hosts/new"),
                     ("Run a first scan", bool(scans), "/scans")]
        return page(request, "dashboard.html", sevs=sevs, stats=stats, checklist=checklist, sev_order=SEV,
                    recent_scans=scans[:5], rows=rows, latest=latest, groups=groups, plans=_plans(s)[:5],
                    keys_ready=(keydir / "id_ed25519.pub").exists(), jobs=list(jobs.items.values())[-3:])

    @app.get("/help")
    def help_page(request: Request, user: str = Depends(viewer)):
        return page(request, "help.html")

    # ------------------------------------------------ users
    def need_admin(request: Request, user: str = Depends(viewer)) -> str:
        if request.session.get("role") != "admin":
            raise HTTPException(403, "admins only")
        return user

    @app.get("/users")
    def users_page(request: Request, user: str = Depends(need_admin)):
        return page(request, "users.html", users=list_users(store()), me=user)

    def token_page(request: Request, name: str, token: str, verb: str):
        return page(request, "user_token.html", uname=name, token=token, verb=verb)

    @app.post("/users/new")
    def users_create(request: Request, user: str = Depends(admin), name: str = Form(""), role: str = Form("viewer")):
        s = store()
        name = name.strip()
        if any(u["name"] == name for u in list_users(s)):
            flash(request, f"User '{name}' already exists. Use 'Reset token' instead.", "err")
            return go("/users")
        try:
            token = add_user(s, name, role, actor=user)
        except ValueError as e:
            flash(request, str(e), "err")
            return go("/users")
        return token_page(request, name, token, "created")

    @app.post("/users/{name}/reset")
    def users_reset(request: Request, name: str, user: str = Depends(admin)):
        s = store()
        row = next((u for u in list_users(s) if u["name"] == name), None)
        if not row:
            raise HTTPException(404, "unknown user")
        return token_page(request, name, add_user(s, name, row["role"], actor=user), "reset")

    @app.post("/users/{name}/role")
    def users_role(request: Request, name: str, user: str = Depends(admin), role: str = Form("")):
        if name == user:
            flash(request, "You cannot change your own role.", "err")
            return go("/users")
        try:
            if not set_role(store(), name, role, actor=user):
                raise HTTPException(404, "unknown user")
            flash(request, f"{name} is now {role}.")
        except ValueError as e:
            flash(request, str(e), "err")
        return go("/users")

    @app.post("/users/{name}/delete")
    def users_delete(request: Request, name: str, user: str = Depends(admin)):
        if name == user:
            flash(request, "You cannot delete yourself.", "err")
            return go("/users")
        try:
            flash(request, f"User {name} removed; their sessions end immediately." if remove_user(store(), name, actor=user) else "No such user.")
        except ValueError as e:
            flash(request, str(e), "err")
        return go("/users")

    # ------------------------------------------------ audit log
    def audit_rows(s: Store, actor: str, action: str, q: str, before: int | None, limit: int) -> list[dict]:
        sql, args = "SELECT id, ts, actor, action, detail FROM audit WHERE 1=1", []
        for col, val in (("actor", actor), ("action", action)):
            if val:
                sql += f" AND {col} LIKE ? ESCAPE '\\'"
                args.append(val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
        if q:
            sql += " AND (detail LIKE ? ESCAPE '\\' OR actor LIKE ? ESCAPE '\\' OR action LIKE ? ESCAPE '\\')"
            pat = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            args += [pat] * 3
        if before:
            sql += " AND id < ?"
            args.append(before)
        return [dict(r) for r in s.db.execute(sql + " ORDER BY id DESC LIMIT ?", (*args, limit))]

    @app.get("/audit")
    def audit_page(request: Request, user: str = Depends(need_admin), actor: str = "", action: str = "", q: str = "",
                   before: int | None = None):
        rows = audit_rows(store(), actor.strip(), action.strip(), q.strip(), before, 101)
        more = rows[100:]
        rows = rows[:100]
        return page(request, "audit.html", rows=rows, actor=actor, action=action, q=q,
                    next_before=rows[-1]["id"] if more else None)

    @app.get("/audit.csv")
    def audit_csv(user: str = Depends(need_admin), actor: str = "", action: str = "", q: str = ""):
        rows = audit_rows(store(), actor.strip(), action.strip(), q.strip(), None, 50_000)
        body = export._csv(["id", "time", "actor", "action", "detail"], ([r["id"], r["ts"], r["actor"], r["action"], r["detail"]] for r in rows))
        store().audit(user, "audit.export", f"{len(rows)} rows")
        return Response(body, media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="infrashield-audit.csv"'})

    # ------------------------------------------------ setup (keys)
    @app.get("/setup")
    def setup(request: Request, user: str = Depends(viewer)):
        return page(request, "setup.html", have=(keydir / "id_ed25519.pub").exists(), have_fix=(keydir / "fix_ed25519.pub").exists(),
                    pub=_read(keydir / "id_ed25519.pub"), fix_pub=_read(keydir / "fix_ed25519.pub"))

    @app.post("/setup/keys")
    def setup_keys(request: Request, user: str = Depends(admin)):
        made = []
        for fname, comment in (("id_ed25519", "infrashield"), ("fix_ed25519", "infrashield-fix")):
            if not (keydir / fname).exists():
                keys.generate_keypair(keydir / fname, comment)
                made.append(fname)
        store().audit(user, "keys.create", ",".join(made) or "none")
        flash(request, "Keys created." if made else "Keys already exist; nothing changed.")
        return go("/setup")

    def _read(p: Path) -> str:
        return p.read_text().strip() if p.exists() else ""

    # ------------------------------------------------ hosts
    @app.get("/hosts/new")
    def host_new(request: Request, user: str = Depends(viewer)):
        return page(request, "host_new.html", keys_ready=(keydir / "id_ed25519.pub").exists())

    @app.post("/hosts/new")
    def host_create(request: Request, user: str = Depends(admin), id: str = Form(""), host: str = Form(""),
                    port: int = Form(22), environment: str = Form("unknown"), groups: str = Form(""),
                    username: str = Form("infrashield")):
        if not (keydir / "id_ed25519").exists():
            flash(request, "Create the InfraShield keys first (Setup).", "err")
            return go("/setup")
        s = store()
        try:
            a = Asset(id=id.strip() or host.strip().replace(":", "-"), host=host.strip(), port=port, environment=environment.strip() or "unknown",
                      groups=[g.strip() for g in groups.split(",") if g.strip()], key_path=str(keydir / "id_ed25519"),
                      username=_ssh_user(username),
                      fix_key_path=str(keydir / "fix_ed25519") if (keydir / "fix_ed25519").exists() else None)
            if s.get_asset(a.id):
                raise ValueError(f"host '{a.id}' already exists")
            if a.username != "infrashield":          # an existing account (e.g. rocky with sudo): fixes use it too
                a.fix_username, a.fix_key_path = a.username, a.key_path
        except ValueError as e:
            flash(request, f"Cannot add host: {_short(e)}", "err")
            return go("/hosts/new")
        s.upsert_asset(a)
        s.audit(user, "host.add", a.id)
        return go(f"/hosts/{a.id}")

    @app.post("/hosts/import")
    def host_import(request: Request, user: str = Depends(admin), text: str = Form(""), fmt: str = Form("txt")):
        if not (keydir / "id_ed25519").exists():
            flash(request, "Create the InfraShield keys first (Setup).", "err")
            return go("/setup")
        parse = {"lines": _parse_lines, "csv": inventory.parse_csv, "yaml": inventory.parse_yaml}.get(fmt)
        if not parse or len(text) > 200_000:
            flash(request, "Unsupported format or input too large.", "err")
            return go("/hosts/new")
        try:
            res = parse(text)
        except Exception as e:
            flash(request, f"Could not parse: {type(e).__name__}: {e}", "err")
            return go("/hosts/new")
        s = store()
        added = existing = 0
        for a in res.assets:
            if s.get_asset(a.id):
                existing += 1
                continue
            a.key_path = str(keydir / "id_ed25519")
            a.auth = "key"
            a.fix_key_path = str(keydir / "fix_ed25519") if (keydir / "fix_ed25519").exists() else None
            s.upsert_asset(a)
            added += 1
        s.audit(user, "host.import", f"{added} added")
        errs = [f"{a}: {b}" for a, b in res.rejected]
        flash(request, f"Imported {added} host(s)." + (f" {existing} already existed." if existing else "") + (f" {len(errs)} line(s) skipped: {'; '.join(map(str, errs[:3]))}" if errs else ""),
              "ok" if added else "err")
        return go("/")

    def get_host(s: Store, host_id: str) -> Asset:
        a = s.get_asset(host_id)
        if not a:
            raise HTTPException(404, "unknown host")
        return a

    @app.get("/hosts/{host_id}")
    def host_detail(request: Request, host_id: str, user: str = Depends(viewer)):
        s = store()
        a = get_host(s, host_id)
        _, rows, _ = overview_rows(s)
        mine = next((r["scan"] for r in rows if r["id"] == a.id), None)
        fl = []
        if mine:
            fl = sorted((f for f in s.findings(mine["scan"]) if f.asset_id == a.id and f.status == Status.FAIL),
                        key=lambda f: (SEV.index(f.severity.value), f.rule_id))
        inv = s.get_inventory(mine["scan"], a.id) if mine else None
        has_cluster = any(c.id.startswith(a.id) or c.id == a.id + "-k8s" for c in s.list_clusters())
        return page(request, "host_detail.html", a=a, findings=fl, latest=mine["scan"] if mine else None, inv=inv,
                    offer_cluster=bool(inv and inv.get("k8s_master")) and not has_cluster,
                    keys_ready=(keydir / "id_ed25519.pub").exists(), pending=request.session.pop("pending_key", None))

    @app.get("/hosts/{host_id}/onboard.sh")
    def host_script(host_id: str, user: str = Depends(viewer), remediation: int = 0):
        s = store()
        pub = _read(keydir / "id_ed25519.pub")
        if not pub:
            raise HTTPException(409, "create keys first")
        fix = _read(keydir / "fix_ed25519.pub") if remediation else None
        a = get_host(s, host_id)
        text = onboarding.render_script(pub, user=a.username, fix_pubkey=fix or None)
        return Response(text, media_type="text/x-shellscript", headers={"Content-Disposition": 'attachment; filename="infrashield-onboard.sh"'})

    @app.post("/hosts/{host_id}/username")
    def host_username(request: Request, host_id: str, user: str = Depends(admin), username: str = Form("")):
        s = store()
        a = get_host(s, host_id)
        try:
            new = _ssh_user(username)
        except ValueError as e:
            flash(request, str(e), "err")
            return go(f"/hosts/{host_id}")
        old, a.username = a.username, new
        if new == "infrashield":                      # back to the onboarding accounts: separate, normally-off fix account
            a.fix_username = "infrashield-fix"
            a.fix_key_path = str(keydir / "fix_ed25519") if (keydir / "fix_ed25519").exists() else None
        else:                                         # an existing account: scans and fixes both use it, with the same key
            a.fix_username, a.fix_key_path = new, a.key_path
        s.upsert_asset(a)
        s.audit(user, "host.username", f"{host_id} {old} -> {new} (fixes as {a.fix_username})")
        flash(request, f"{host_id} now connects as '{new}' for scans and as '{a.fix_username}' for fixes. Test the connection to check it.")
        return go(f"/hosts/{host_id}")

    @app.post("/hosts/{host_id}/hostkey")
    def host_fetch_key(request: Request, host_id: str, user: str = Depends(admin)):
        s = store()
        a = get_host(s, host_id)
        try:
            pub, fp = asyncio.run(connectivity.fetch_host_key(a.host, a.port))
        except Exception as e:
            flash(request, f"Could not reach {a.host}:{a.port}: {type(e).__name__}: {e}", "err")
            return go(f"/hosts/{host_id}")
        request.session["pending_key"] = {"host": host_id, "fp": fp}
        return go(f"/hosts/{host_id}")

    @app.post("/hosts/{host_id}/pin")
    def host_pin(request: Request, host_id: str, user: str = Depends(admin), fingerprint: str = Form(""),
                 verified: str = Form(""), replace: str = Form("")):
        s = store()
        a = get_host(s, host_id)
        if not verified:
            request.session["pending_key"] = {"host": host_id, "fp": fingerprint}      # keep the form open
            flash(request, "Tick the box to confirm you verified the fingerprint.", "err")
            return go(f"/hosts/{host_id}")
        try:
            pub, fp = asyncio.run(connectivity.fetch_host_key(a.host, a.port))
        except Exception as e:
            flash(request, f"Could not reach host: {type(e).__name__}: {e}", "err")
            return go(f"/hosts/{host_id}")
        if fp != fingerprint.strip():
            flash(request, f"The host now offers {fp}, which is not the fingerprint you confirmed. Nothing was pinned.", "err")
            return go(f"/hosts/{host_id}")
        if a.host_key and a.host_key != pub and not replace:
            request.session["pending_key"] = {"host": host_id, "fp": fp}
            flash(request, "This host's key CHANGED. That can mean a reinstall or an attack. Tick 'replace' only if you know why.", "err")
            return go(f"/hosts/{host_id}")
        a.host_key, a.host_key_fingerprint = pub, fp
        s.upsert_asset(a)
        s.audit(user, "host_key.pin", f"{a.id} {fp}")
        flash(request, f"Pinned {fp}.")
        return go(f"/hosts/{host_id}")

    @app.post("/hosts/{host_id}/test")
    def host_test(request: Request, host_id: str, user: str = Depends(admin)):
        s = store()
        a = get_host(s, host_id)
        v = asyncio.run(connectivity.validate(a))
        flash(request, ("Connected: " + v.detail) if v.ok else _test_help(a, v.detail, _read(keydir / "id_ed25519.pub")),
              "ok" if v.ok else "err")
        return go(f"/hosts/{host_id}")

    @app.post("/hosts/{host_id}/delete")
    def host_delete(request: Request, host_id: str, user: str = Depends(admin), confirm: str = Form("")):
        s = store()
        get_host(s, host_id)
        if confirm.strip() != host_id:
            flash(request, "Type the host name exactly to confirm deletion.", "err")
            return go(f"/hosts/{host_id}")
        plans = s.open_plans_for(host_id)
        if plans:
            flash(request, f"Cannot delete: open fix plan(s) include this host ({', '.join(plans)}).", "err")
            return go(f"/hosts/{host_id}")
        s.delete_asset(host_id)
        s.audit(user, "host.delete", host_id)
        flash(request, f"Host {host_id} removed. Past scan results are kept. On the server, run `sh infrashield-onboard.sh revoke` to remove access.")
        return go("/")

    @app.post("/clusters/{cluster_id}/delete")
    def cluster_delete(request: Request, cluster_id: str, user: str = Depends(admin), confirm: str = Form("")):
        s = store()
        c = next((x for x in s.list_clusters() if x.id == cluster_id), None)
        if not c:
            raise HTTPException(404, "unknown cluster")
        if confirm.strip() != cluster_id:
            flash(request, "Type the cluster name exactly to confirm deletion.", "err")
            return go("/")
        s.delete_cluster(cluster_id)
        for kcp in (c.kubeconfig, c.fix_kubeconfig):
            kc = Path(kcp) if kcp else None
            if kc and kc.parent == kubedir and kc.is_file():       # only files we stored ourselves
                kc.unlink()
        s.audit(user, "cluster.delete", cluster_id)
        flash(request, f"Cluster {cluster_id} removed and its stored kubeconfig deleted. Past scan results are kept. Also remove the read-only account on the cluster.")
        return go("/")

    # ------------------------------------------------ clusters
    @app.get("/clusters/new")
    def cluster_new(request: Request, user: str = Depends(viewer)):
        return page(request, "cluster_new.html")

    @app.get("/clusters/rbac.yaml")
    def rbac(user: str = Depends(viewer)):
        return Response(onboarding.K8S_RBAC, media_type="text/yaml", headers={"Content-Disposition": 'attachment; filename="infrashield-rbac.yaml"'})

    @app.post("/clusters/new")
    async def cluster_create(request: Request, user: str = Depends(admin), id: str = Form(""), context: str = Form(""),
                             environment: str = Form("unknown"), groups: str = Form(""), kubeconfig: UploadFile = File(...)):
        data = await kubeconfig.read(1_000_001)
        s = store()
        try:
            c = Cluster(id=id.strip(), kubeconfig="x", context=context.strip() or None, environment=environment.strip() or "unknown",
                        groups=[g.strip() for g in groups.split(",") if g.strip()])
            if len(data) > 1_000_000 or not data.strip():
                raise ValueError("kubeconfig is empty or too large")
            if any(x.id == c.id for x in s.list_clusters()):
                raise ValueError(f"cluster '{c.id}' already exists")
            kubedir.mkdir(parents=True, exist_ok=True, mode=0o700)
            path = kubedir / f"{c.id}.yaml"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            try:
                k8s.validate_kubeconfig(path, c.context)
            except Exception:
                path.unlink(missing_ok=True)
                raise
            c.kubeconfig = str(path)
        except Exception as e:
            flash(request, f"Cannot add cluster: {_short(e)}", "err")
            return go("/clusters/new")
        s.upsert_cluster(c)
        s.audit(user, "cluster.add", c.id)
        flash(request, f"Cluster {c.id} added. Use 'Scan' to test the connection.")
        return go("/")

    # ------------------------------------------------ one-command setup (enrollment)
    @app.get("/enroll")
    def enroll_page(request: Request, user: str = Depends(need_admin)):
        base = str(request.base_url).rstrip("/")
        return page(request, "enroll.html", server_url=base, keys_ready=(keydir / "id_ed25519.pub").exists(),
                    tokens=store().list_enroll_tokens(), script=None)

    @app.post("/enroll/new")
    def enroll_new(request: Request, user: str = Depends(admin), server_url: str = Form(""), label: str = Form(""),
                   environment: str = Form("unknown"), groups: str = Form(""), minutes: int = Form(60), tools: str = Form("")):
        pub = _read(keydir / "id_ed25519.pub")
        if not pub:
            flash(request, "Create the SSH keys first (SSH keys page).", "err")
            return go("/setup")
        try:
            url = enroll._check_url(server_url)
            minutes = max(5, min(int(minutes), 24 * 60))
            token = secrets.token_urlsafe(32)
            script = enroll.render_setup_script(pub, url, token, "trivy" if tools else "")
            s = store()
            s.add_enroll_token(_hash(token), label.strip()[:60], environment.strip()[:30] or "unknown",
                               ",".join(g.strip() for g in groups.split(",") if g.strip())[:100], user, minutes)
            s.audit(user, "enroll.token", f"{label.strip()[:60]} valid {minutes}m")
        except Exception as e:  # noqa: BLE001
            flash(request, f"Cannot create the setup script: {_short(e)}", "err")
            return go("/enroll")
        return page(request, "enroll.html", server_url=url, keys_ready=True, tokens=store().list_enroll_tokens(), script=script, minutes=minutes)

    @app.post("/api/enroll")
    async def api_enroll(request: Request):
        from fastapi.responses import JSONResponse
        ip = request.client.host if request.client else "?"
        if throttle.blocked("enroll:" + ip):
            return JSONResponse({"ok": False, "message": "too many attempts, wait a few minutes"}, status_code=429)
        auth = request.headers.get("authorization", "")
        tok = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        s = store()
        row = s.find_enroll_token(_hash(tok)) if tok else None
        if not row:
            throttle.fail("enroll:" + ip)
            s.audit("enroll", "enroll.fail", ip)
            return JSONResponse({"ok": False, "message": "invalid, used or expired enrollment token"}, status_code=401)
        raw = await request.body()
        if len(raw) > enroll.MAX_BODY:
            return JSONResponse({"ok": False, "message": "request too large"}, status_code=413)
        try:
            import json as _json
            result = await enroll.process(s, row, _hash(tok), _json.loads(raw or b"{}"), keydir, kubedir)
        except enroll.EnrollError as e:
            s.audit("enroll", "enroll.refused", f"{ip}: {e.message[:120]}")
            return JSONResponse({"ok": False, "message": e.message}, status_code=e.status)
        except ValueError:
            return JSONResponse({"ok": False, "message": "body is not valid JSON"}, status_code=400)
        return JSONResponse(result)

    # ------------------------------------------------ manage hosts / clusters
    @app.get("/hosts")
    def hosts_manage(request: Request, user: str = Depends(viewer)):
        s = store()
        _, rows, _ = overview_rows(s)
        rows = [r for r in rows if r["kind"] == "host"]
        return page(request, "hosts_manage.html", rows=rows, sev_order=SEV, keys_ready=(keydir / "id_ed25519.pub").exists(),
                    groups=sorted({g for r in rows for g in r["groups"]}))

    @app.get("/clusters")
    def clusters_manage(request: Request, user: str = Depends(viewer)):
        s = store()
        _, rows, _ = overview_rows(s)
        rows = [r for r in rows if r["kind"] == "cluster"]
        return page(request, "clusters_manage.html", rows=rows, sev_order=SEV)

    def latest_with(s: Store, asset_id: str, pred, depth: int = 40):
        """(scan id, that asset's findings) from the newest scan whose findings for the asset satisfy pred."""
        for sc in s.list_scans()[:depth]:
            if not any(h["asset_id"] == asset_id and h["reachable"] for h in s.scan_hosts(sc["id"])):
                continue
            fs = [f for f in s.findings(sc["id"]) if f.asset_id == asset_id]
            if any(pred(f) for f in fs):
                return sc["id"], fs
        return None

    def cluster_nodes(s: Store, inv: dict | None) -> list[Asset]:
        """Hosts in the inventory that are this cluster's nodes (matched by node IP or name)."""
        if not inv:
            return []
        ips = {n["ip"] for n in inv.get("nodes", []) if n.get("ip")}
        names = {n["name"] for n in inv.get("nodes", [])}
        return [a for a in s.list_assets() if a.host in ips or a.id in names or a.name in names]

    def tool_versions(s: Store) -> dict:
        pin = s.get_setting("kube_bench")
        return {"kube_bench": pin["version"] if pin else onboarding.KUBE_BENCH_VERSION, "kube_bench_custom": bool(pin),
                "kube_bench_pinned": onboarding.KUBE_BENCH_VERSION, "kube_bench_benchmarks": (pin or {}).get("benchmarks", []),
                "trivy": onboarding.TRIVY_VERSION, "available": s.get_setting("kube_bench_available"),
                "checked_at": s.get_setting("kube_bench_checked_at")}

    app.state.fetch = kubebench.fetch                                         # tests replace this

    @app.get("/tools")
    def tools_page(request: Request, user: str = Depends(viewer)):
        return page(request, "tools.html", tools=tool_versions(store()))

    @app.post("/tools/kube-bench/check")
    def tools_check(request: Request, user: str = Depends(admin)):
        def work(log):
            st = Store(db_path)
            cur = tool_versions(st)
            log.line("Asking GitHub for the latest kube-bench release (github.com/aquasecurity/kube-bench) ...")
            info = kubebench.latest_release(app.state.fetch, log)
            st.set_setting("kube_bench_available", info)
            st.set_setting("kube_bench_checked_at", time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()))
            st.audit(user, "tools.check", f"kube-bench latest {info['version']}")
            if info["version"] == cur["kube_bench"]:
                log.line(f"You already use the latest kube-bench, {info['version']}.")
            else:
                log.line(f"New kube-bench {info['version']} is available (you use {cur['kube_bench']}). Open Scan tools to switch.")
            new = sorted(set(info["benchmarks"]) - set(cur["kube_bench_benchmarks"] or []))
            if cur["kube_bench_benchmarks"] and new:
                log.line("New CIS benchmarks in that release: " + ", ".join(new))
            return "/tools"
        return go(f"/jobs/{jobs.start('Check for kube-bench / CIS updates', user, work, back='/tools')}")

    @app.post("/tools/kube-bench/use")
    def tools_use(request: Request, user: str = Depends(admin), version: str = Form("")):
        s = store()
        info = s.get_setting("kube_bench_available")
        if not info or info.get("version") != version:
            flash(request, "Check for updates first, then choose that version.", "err")
            return go("/tools")
        s.set_setting("kube_bench", {k: info[k] for k in ("version", "sha256", "benchmarks")})
        s.audit(user, "tools.use", f"kube-bench {version}")
        flash(request, f"CIS scans now use kube-bench {version}. Servers download it (checksum-verified) at the next CIS run.")
        return go("/tools")

    @app.post("/tools/kube-bench/reset")
    def tools_reset(request: Request, user: str = Depends(admin)):
        s = store()
        with s.db:
            s.db.execute("DELETE FROM settings WHERE key='kube_bench'")
        s.audit(user, "tools.reset", f"kube-bench back to pinned {onboarding.KUBE_BENCH_VERSION}")
        flash(request, f"CIS scans use the built-in kube-bench {onboarding.KUBE_BENCH_VERSION} again.")
        return go("/tools")

    def cis_summary(s: Store, hosts: list[Asset]) -> dict:
        """CIS Kubernetes Benchmark (kube-bench) results: the newest run on each node host, per section, plus history."""
        out = {"nodes": [], "totals": {"pass": 0, "fail": 0, "manual": 0, "info": 0}, "fails": [], "adjusted": []}
        kb = lambda f: f.rule_id.startswith("KB-")                                     # noqa: E731
        for a in hosts:
            hit = latest_with(s, a.id, kb)
            if not hit:
                out["nodes"].append({"id": a.id, "scan": None})
                continue
            sid, fs = hit
            eng = next((f for f in fs if f.rule_id == "KB-ENGINE"), None)
            fs = [f for f in fs if kb(f) and f.rule_id != "KB-ENGINE"]
            sections: dict[str, dict] = {}
            adjusted = [f for f in fs if f.actual.startswith("InfraShield:")]
            out["adjusted"].extend(adjusted)
            engine_d = cisfix.engine_of(eng)
            for f in fs:
                role, verdict, why = (f.expected.split("|", 2) + ["", ""])[:3]
                for k, v in (("role", role), ("verdict", verdict), ("why", why)):   # view-only extras for the page
                    object.__setattr__(f, k, v)
                if f.status == Status.FAIL:
                    object.__setattr__(f, "fix", cisfix.change_for(engine_d, f))
                key = {"PASS": "pass", "FAIL": "fail", "NOT_TESTED": "manual"}.get(f.status.value, "info")
                sec = sections.setdefault(f.component, {"name": f.component, "role": f.role, "pass": 0, "fail": 0, "manual": 0, "info": 0})
                sec[key] += 1
                out["totals"][key] += 1
                if key == "fail":
                    out["fails"].append(f)
            tot = {k: sum(x[k] for x in sections.values()) for k in ("pass", "fail", "manual", "info")}
            history = []
            for sc in s.list_scans()[:40]:
                hf = [f for f in s.findings(sc["id"]) if f.asset_id == a.id and kb(f) and f.rule_id != "KB-ENGINE"]
                if hf:
                    p_, f_ = sum(f.status == Status.PASS for f in hf), sum(f.status == Status.FAIL for f in hf)
                    history.append({"scan": sc["id"], "at": sc["started_at"][:16].replace("T", " "), "pass": p_, "fail": f_,
                                    "pct": round(100 * p_ / max(p_ + f_, 1))})
            out["nodes"].append({"id": a.id, "scan": sid, "tool": fs[0].tool if fs else "", "sections": list(sections.values()),
                                 "engine": eng.actual if eng else "", "engine_detail": eng.evidence if eng else "",
                                 "adjusted": len(adjusted),
                                 "tot": tot, "pct": round(100 * tot["pass"] / max(tot["pass"] + tot["fail"], 1)),
                                 "history": list(reversed(history[:12]))})
        t_ = out["totals"]
        out["pct"] = round(100 * t_["pass"] / max(t_["pass"] + t_["fail"], 1))
        out["scanned"] = any(n["scan"] for n in out["nodes"])
        out["fails"].sort(key=lambda f: (f.severity != Severity.MEDIUM, f.asset_id, [int(x) if x.isdigit() else 0 for x in f.rule_id[3:].split(".")]))
        return out

    def cis_run(user: str, targets: list[Asset], back: str):
        ids = ",".join(a.id for a in targets)

        def work(log):
            st = Store(db_path)
            pin = st.get_setting("kube_bench") or {"version": onboarding.KUBE_BENCH_VERSION}
            log.line(f"CIS Kubernetes Benchmark with kube-bench {pin['version']} on {ids}. Read-only. kube-bench is downloaded "
                     "from its official GitHub release, checksum-verified, run once and deleted. A node with a large "
                     "journal can take several minutes.")
            sid, down = schedule_mod.execute_scan(st, None, "production-safe", "kube-bench", ids, on_event=log)
            st.audit(user, "scan.cis", f"scan {sid} {ids}")
            log.line(f"Scan {sid} saved" + (f"; {down} unreachable" if down else ""))
            return back
        return go(f"/jobs/{jobs.start(f'CIS benchmark (kube-bench) on {ids}', user, work, back=back)}")

    @app.get("/clusters/{cid}/cis")
    def cluster_cis(request: Request, cid: str, user: str = Depends(viewer)):
        s = store()
        c = get_cluster(s, cid)
        _, rows, _ = overview_rows(s)
        row = next((r for r in rows if r["id"] == cid), None)
        inv = s.get_inventory(row["scan"]["scan"], cid) if row and row["scan"] else None
        nodes = cluster_nodes(s, inv)
        return page(request, "cis.html", title=f"CIS benchmark · {cid}", target=c.id, kind="cluster", nodes=nodes,
                    cis=cis_summary(s, nodes), run_url=f"/clusters/{cid}/cis/scan", tools=tool_versions(s))

    @app.post("/clusters/{cid}/cis/scan")
    def cluster_cis_scan(request: Request, cid: str, user: str = Depends(admin)):
        s = store()
        get_cluster(s, cid)
        _, rows, _ = overview_rows(s)
        row = next((r for r in rows if r["id"] == cid), None)
        nodes = cluster_nodes(s, s.get_inventory(row["scan"]["scan"], cid) if row and row["scan"] else None)
        if not nodes:
            flash(request, "No node of this cluster is added as a host yet. Add the node servers as hosts, scan the "
                           "cluster once, then run the CIS benchmark.", "err")
            return go(f"/clusters/{cid}/cis")
        return cis_run(user, nodes, f"/clusters/{cid}/cis")

    def cis_fix(request: Request, user: str, targets: list[Asset], picks: list[str], ok_risky: bool, back: str):
        s = store()
        summ = cis_summary(s, targets)
        chosen = {tuple(x.split("|", 1)) for x in picks if "|" in x}
        by_node: dict[str, list] = {}
        skipped = []
        for f in summ["fails"]:
            if (f.asset_id, f.rule_id) not in chosen:
                continue
            c = f.fix
            if not c.auto:
                skipped.append(f"{f.rule_id[3:]} on {f.asset_id}: {c.reason}")
            elif c.verdict == "confirm" and not ok_risky:
                skipped.append(f"{f.rule_id[3:]} on {f.asset_id}: needs your OK (tick 'I have read what it can affect')")
            else:
                by_node.setdefault(f.asset_id, []).append(c)
        if not by_node:
            flash(request, "Nothing to apply. " + ("; ".join(skipped) if skipped else "Tick the checks to fix first."), "err")
            return go(back)
        hosts = {a.id: a for a in targets}

        def work(log):
            st = Store(db_path)
            for line in skipped:
                log.line(f"Skipped {line}")
            changed = []
            for i, (aid, changes) in enumerate(by_node.items()):
                a = hosts[aid]
                eng = cisfix.engine_of(next((f for f in (latest_with(st, aid, lambda f: f.rule_id == 'KB-ENGINE') or (0, []))[1]
                                             if f.rule_id == "KB-ENGINE"), None))
                log.progress(i, len(by_node), f"{aid}: {len(changes)} change(s), one restart")
                for c in changes:
                    log.line(f"{aid}: {c.rule_id[3:]} {c.key}: {c.pair}  [{c.verdict}]")
                rc = asyncio.run(cisfix.apply(a, cisfix.NodePlan(aid, eng), changes, log))
                st.audit(user, "cis.fix", f"{aid} {' '.join(c.rule_id for c in changes)} exit={rc}")
                if rc == 0:
                    changed.append(a)
                elif rc == 2:
                    log.problem(f"{aid}: not changed, the engine was not healthy before the fix")
                elif rc == 3:
                    log.line("    WHAT TO DO: the change was rolled back. Read the lines above, check the engine's logs "
                             "(journalctl -u k3s / rke2-server), and fix by hand if the setting is needed.")
            log.progress(len(by_node), len(by_node), "fixes done")
            if changed:
                log.line("Running the CIS benchmark again to confirm …")
                sid, _ = schedule_mod.execute_scan(st, None, "production-safe", "kube-bench", ",".join(a.id for a in changed), on_event=log)
                log.line(f"Scan {sid} saved")
            return back
        return go(f"/jobs/{jobs.start('CIS fix on ' + ', '.join(by_node), user, work, back=back)}")

    @app.post("/hosts/{host_id}/cis/fix")
    async def host_cis_fix(request: Request, host_id: str, user: str = Depends(admin)):
        form = await request.form()
        a = get_host(store(), host_id)
        return cis_fix(request, user, [a], form.getlist("pick"), bool(form.get("ok_risky")), f"/hosts/{host_id}/cis")

    @app.post("/clusters/{cid}/cis/fix")
    async def cluster_cis_fix(request: Request, cid: str, user: str = Depends(admin)):
        form = await request.form()
        s = store()
        get_cluster(s, cid)
        _, rows, _ = overview_rows(s)
        row = next((r for r in rows if r["id"] == cid), None)
        nodes = cluster_nodes(s, s.get_inventory(row["scan"]["scan"], cid) if row and row["scan"] else None)
        return cis_fix(request, user, nodes, form.getlist("pick"), bool(form.get("ok_risky")), f"/clusters/{cid}/cis")

    def cis_linux_summary(s: Store, a: Asset) -> dict:
        """Newest OpenSCAP CIS run on a host: totals, per CIS section, failing items, history."""
        osc = lambda f: f.rule_id.startswith("OSCAP-")                         # noqa: E731
        hit = latest_with(s, a.id, osc)
        out = {"scan": None, "sections": [], "fails": [], "tot": {"pass": 0, "fail": 0, "manual": 0, "info": 0}, "history": []}
        if not hit:
            gap = latest_with(s, a.id, lambda f: f.rule_id == "OSCAP-AVAILABLE", depth=5)
            out["gap"] = next((f.actual for f in gap[1] if f.rule_id == "OSCAP-AVAILABLE"), "") if gap else ""
            return out
        sid, fs = hit
        fs = [f for f in fs if osc(f)]
        secs: dict[str, dict] = {}
        for f in fs:
            key = {"PASS": "pass", "FAIL": "fail", "NOT_TESTED": "manual"}.get(f.status.value, "info")
            top = (f.component.split() + ["", ""])[1].split(".")[0] or "-"
            sec = secs.setdefault(top, {"name": top, "pass": 0, "fail": 0, "manual": 0, "info": 0})
            sec[key] += 1
            out["tot"][key] += 1
            if key == "fail":
                out["fails"].append(f)
        order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}
        out["fails"].sort(key=lambda f: (order.get(f.severity, 5), adapters._cis_key(f.expected[4:].split(",")[0] or "99")))
        out["sections"] = sorted(secs.values(), key=lambda x: int(x["name"]) if x["name"].isdigit() else 99)
        t = out["tot"]
        out.update(scan=sid, tool=fs[0].tool if fs else "", pct=round(100 * t["pass"] / max(t["pass"] + t["fail"], 1)))
        for sc in s.list_scans()[:40]:
            hf = [f for f in s.findings(sc["id"]) if f.asset_id == a.id and osc(f) and f.rule_id != "OSCAP-AVAILABLE"]
            if hf:
                p_, f_ = sum(f.status == Status.PASS for f in hf), sum(f.status == Status.FAIL for f in hf)
                out["history"].append({"scan": sc["id"], "pct": round(100 * p_ / max(p_ + f_, 1)), "pass": p_, "fail": f_,
                                       "at": sc["started_at"][:16].replace("T", " ")})
        out["history"] = list(reversed(out["history"][:12]))
        return out

    @app.get("/hosts/{host_id}/cis-linux")
    def host_cis_linux(request: Request, host_id: str, user: str = Depends(viewer)):
        s = store()
        a = get_host(s, host_id)
        return page(request, "cis_linux.html", title=f"CIS Linux benchmark · {host_id}", a=a, cl=cis_linux_summary(s, a),
                    profiles=onboarding.OSCAP_PROFILES, profile=s.get_setting("oscap_profile") or "cis_server_l1")

    @app.post("/hosts/{host_id}/cis-linux/scan")
    def host_cis_linux_scan(request: Request, host_id: str, user: str = Depends(admin), profile: str = Form("cis_server_l1")):
        s = store()
        a = get_host(s, host_id)
        if profile not in onboarding.OSCAP_PROFILES:
            profile = "cis_server_l1"
        s.set_setting("oscap_profile", profile)

        def work(log):
            st = Store(db_path)
            log.line(f"CIS benchmark for Linux with OpenSCAP and the SCAP Security Guide, profile {profile}, on {a.id}. "
                     "Read-only evaluation (no changes). If openscap-scanner or scap-security-guide is missing, it is installed "
                     "from the system's own repositories for this run and removed afterwards. Takes about 3-8 minutes.")
            adapters.OSCAP_INPUT = profile
            sid, down = schedule_mod.execute_scan(st, None, "production-safe", "oscap", a.id, on_event=log)
            st.audit(user, "scan.cis_linux", f"scan {sid} {a.id} {profile}")
            log.line(f"Scan {sid} saved" + (f"; {down} unreachable" if down else ""))
            return f"/hosts/{a.id}/cis-linux"
        return go(f"/jobs/{jobs.start(f'CIS Linux benchmark (OpenSCAP) on {a.id}', user, work, back=f'/hosts/{a.id}/cis-linux')}")

    @app.get("/hosts/{host_id}/cis")
    def host_cis(request: Request, host_id: str, user: str = Depends(viewer)):
        s = store()
        a = get_host(s, host_id)
        return page(request, "cis.html", title=f"CIS benchmark · {host_id}", target=a.id, kind="host", nodes=[a],
                    cis=cis_summary(s, [a]), run_url=f"/hosts/{host_id}/cis/scan", tools=tool_versions(s))

    @app.post("/hosts/{host_id}/cis/scan")
    def host_cis_scan(request: Request, host_id: str, user: str = Depends(admin)):
        s = store()
        a = get_host(s, host_id)
        return cis_run(user, [a], f"/hosts/{host_id}/cis")

    def image_summary(s: Store, row: dict) -> dict:
        """Container-image vulnerabilities for a cluster, from the latest image scan of each of its node hosts."""
        inv = s.get_inventory(row["scan"]["scan"], row["id"]) if row.get("scan") else None
        nodes = cluster_nodes(s, inv)
        skips = s.skips()
        images: dict[str, dict] = {}
        scanned_at = []
        for a in nodes:
            hit = latest_with(s, a.id, lambda f: f.tool == "trivy-image")
            if not hit:
                continue
            scanned_at.append((a.id, hit[0]))
            for f in hit[1]:
                if f.tool != "trivy-image":
                    continue
                ref = f.component.split(" | ", 1)[0]
                d = images.setdefault(adapters.norm_image(ref), {"ref": ref, "node": a.id, "sev": {k: 0 for k in SEV},
                                                                 "vulns": [], "failed": False, "hidden": 0})
                if f.rule_id == "IMAGE-SCAN-FAILED":
                    d["failed"] = True
                elif f.status == Status.FAIL:
                    if (f.asset_id, f.rule_id, f.component) in skips:
                        d["hidden"] += 1
                        d["vulns"].append(f)
                        continue
                    d["sev"][f.severity.value] += 1
                    d["vulns"].append(f)
        for d in images.values():
            d["vulns"].sort(key=lambda f: (SEV.index(f.severity.value), f.rule_id))
            d["total"] = sum(d["sev"].values())
            d["worst"] = next((k for k in SEV if d["sev"][k]), None)
        totals = {k: sum(d["sev"][k] for d in images.values()) for k in SEV}
        return {"nodes": nodes, "images": images, "scanned_at": scanned_at, "totals": totals,
                "total": sum(totals.values()), "scanned": bool(scanned_at)}

    @app.get("/clusters/{cid}")
    def cluster_detail(request: Request, cid: str, user: str = Depends(viewer)):
        s = store()
        c = get_cluster(s, cid)
        _, rows, _ = overview_rows(s)
        row = next((r for r in rows if r["id"] == cid), None)
        fl = []
        if row and row["scan"]:
            fl = sorted((f for f in s.findings(row["scan"]["scan"]) if f.asset_id == cid and f.status == Status.FAIL),
                        key=lambda f: (SEV.index(f.severity.value), f.rule_id))
        inv = s.get_inventory(row["scan"]["scan"], cid) if row and row["scan"] else None
        img = image_summary(s, row) if row and row["scan"] else None
        if inv and img:
            for p in inv["pods"]:
                p["img"] = [img["images"].get(adapters.norm_image(i)) for i in p["images"]]
            for i in inv["images"]:
                i["key"] = adapters.norm_image(i["image"])
                i["vuln"] = img["images"].get(i["key"])
        cis = cis_summary(s, cluster_nodes(s, inv)) if inv else None
        return page(request, "cluster_detail.html", c=c, row=row, findings=fl, inv=inv, img=img, cis=cis, skips=s.skips(), sev_order=SEV, has_key=bool(c.fix_kubeconfig),
                    requests=s.k8s_requests(cid, 5), changes=s.k8s_changes(cid, 5))

    @app.get("/clusters/{cid}/images")
    def cluster_images(request: Request, cid: str, user: str = Depends(viewer), skipped: int = 0, sev: str = ""):
        s = store()
        c = get_cluster(s, cid)
        _, rows, _ = overview_rows(s)
        row = next((r for r in rows if r["id"] == cid), None)
        img = image_summary(s, row) if row and row["scan"] else None
        if sev and sev not in SEV:
            raise HTTPException(400, "bad severity")
        items = sorted((img or {"images": {}})["images"].items(), key=lambda kv: [-kv[1]["sev"][k] for k in SEV])
        if sev:
            items = [(k, d) for k, d in items if d["sev"][sev] or (skipped and any(f.severity.value == sev for f in d["vulns"]))]
        return page(request, "cluster_images.html", c=c, img=img, items=items, skips=s.skips(), show_skipped=skipped,
                    sev_filter=sev, sev_order=SEV)

    @app.post("/clusters/{cid}/scan-images")
    def cluster_scan_images(request: Request, cid: str, user: str = Depends(admin)):
        s = store()
        get_cluster(s, cid)
        _, rows, _ = overview_rows(s)
        row = next((r for r in rows if r["id"] == cid), None)
        inv = s.get_inventory(row["scan"]["scan"], cid) if row and row["scan"] else None
        nodes = cluster_nodes(s, inv)
        if not nodes:
            flash(request, "No node of this cluster is added as a host yet. Add the node servers as hosts "
                           "(the one-command setup does it), scan the cluster once, then try again.", "err")
            return go(f"/clusters/{cid}")
        ids = ",".join(a.id for a in nodes)

        def work(log):
            st = Store(db_path)
            log.line(f"Scanning container images on {len(nodes)} node(s): {ids}. Read-only; images are read from "
                     "the node's containerd, or from their registry if the node no longer holds the layers.")
            sid, down = schedule_mod.execute_scan(st, None, "production-safe", "trivy-images", ids, on_event=log)
            st.audit(user, "scan.images", f"scan {sid} {cid}")
            log.line(f"Scan {sid} saved" + (f"; {down} unreachable" if down else ""))
            return f"/clusters/{cid}/images"
        return go(f"/jobs/{jobs.start(f'Scan container images of {cid}', user, work, back=f'/clusters/{cid}')}")

    # ------------------------------------------------ kubernetes fixes
    app.state.k8s_ops = lambda c: k8sfix.KubeOps(c.fix_kubeconfig, c.context)          # tests replace these
    app.state.k8s_facts = k8sfix.load_facts

    def get_cluster(s: Store, cid: str) -> Cluster:
        c = next((x for x in s.list_clusters() if x.id == cid), None)
        if not c:
            raise HTTPException(404, "unknown cluster")
        return c

    def analysis(s: Store, c: Cluster):
        facts = app.state.k8s_facts(c)
        failing = set()
        for sc in s.list_scans()[:10]:
            if any(h["asset_id"] == c.id for h in s.scan_hosts(sc["id"])):
                failing = {f.rule_id for f in s.findings(sc["id"]) if f.asset_id == c.id and f.status == Status.FAIL}
                break
        return k8sfix.analyze(facts, failing)

    @app.get("/clusters/{cid}/fix")
    def k8s_fix_page(request: Request, cid: str, user: str = Depends(viewer)):
        s = store()
        c = get_cluster(s, cid)
        try:
            props = analysis(s, c)
            err = ""
        except Exception as e:  # noqa: BLE001
            props, err = [], friendly(str(e))
        counts = {v: sum(p.verdict == v for p in props) for v in ("safe", "confirm", "blocked")}
        groups: list[tuple[str, str, list]] = []
        for p in props:                                   # props are sorted by verdict, then rule
            if not groups or groups[-1][0] != p.verdict or groups[-1][1] != p.rule_id:
                groups.append((p.verdict, p.rule_id, []))
            groups[-1][2].append(p)
        return page(request, "k8s_fix.html", c=c, props=props, groups=groups, counts=counts, err=err, has_key=bool(c.fix_kubeconfig),
                    changes=s.k8s_changes(cid, 15), results=None, requests=s.k8s_requests(cid))

    @app.post("/clusters/{cid}/fix")
    async def k8s_fix_apply(request: Request, cid: str, user: str = Depends(admin)):
        s = store()
        c = get_cluster(s, cid)
        form = await request.form()
        mode = str(form.get("mode", "prompt"))
        chosen = {str(v) for v in form.getlist("pick")}
        if mode not in k8sfix.MODES:
            raise HTTPException(400, "bad mode")
        if mode == "auto_all" and form.get("ack") != "yes":
            flash(request, "Tick the confirmation box to apply everything automatically.", "err")
            return go(f"/clusters/{cid}/fix")
        try:
            props = analysis(s, c)
            todo = k8sfix.select(props, mode, chosen)
            if not todo:
                flash(request, "Nothing was applied: no fix is ticked. Tick the fixes you want (safe ones are ticked for you), "
                               "or choose 'Apply all safe fixes automatically', then press Fix now again.", "err")
                return go(f"/clusters/{cid}/fix#fixnow")
            rid = k8sfix.create_request(s, cid, mode, todo, user)
        except Exception as e:  # noqa: BLE001
            flash(request, f"Could not create the request: {_short(e)}", "err")
            return go(f"/clusters/{cid}/fix")
        if form.get("now") and allow_self_approve:                # "Fix now": approve and apply in one live job
            k8sfix.approve_request(s, cid, rid, user, allow_self=True)
            return await k8s_request_apply(request, cid, rid, user)
        flash(request, "Request created. Nothing has been changed yet: " + ("another admin must approve it." if not allow_self_approve
                                                                           else "approve it below."))
        return go(f"/clusters/{cid}/requests/{rid}")

    def req_ctx(s: Store, c: Cluster, rid: int, user: str):
        import json
        r = s.get_k8s_request(rid)
        if not r or r["cluster_id"] != c.id:
            raise HTTPException(404, "unknown request")
        return dict(c=c, r=r, items=json.loads(r["body"])["items"], me=user,
                    can_approve=r["status"] == "proposed" and (r["created_by"] != user or allow_self_approve),
                    has_key=bool(c.fix_kubeconfig))

    @app.get("/clusters/{cid}/requests/{rid}")
    def k8s_request_page(request: Request, cid: str, rid: int, user: str = Depends(viewer)):
        s = store()
        return page(request, "k8s_request.html", results=None, **req_ctx(s, get_cluster(s, cid), rid, user))

    @app.post("/clusters/{cid}/requests/{rid}/approve")
    async def k8s_request_approve(request: Request, cid: str, rid: int, user: str = Depends(admin), then: str = Form("")):
        s = store()
        get_cluster(s, cid)
        try:
            k8sfix.approve_request(s, cid, rid, user, allow_self=allow_self_approve)
        except ValueError as e:
            flash(request, str(e), "err")
            return go(f"/clusters/{cid}/requests/{rid}")
        if then == "apply":                                         # approve and start applying: lands on the live console
            return await k8s_request_apply(request, cid, rid, user)
        flash(request, "Approved, nothing changed yet. It is valid for 24 hours. Press Apply now to make the changes.")
        return go(f"/clusters/{cid}/requests/{rid}")

    @app.post("/clusters/{cid}/requests/{rid}/reject")
    def k8s_request_reject(request: Request, cid: str, rid: int, user: str = Depends(admin)):
        s = store()
        get_cluster(s, cid)
        try:
            k8sfix.reject_request(s, cid, rid, user)
            flash(request, "Request rejected. Nothing was changed.")
        except ValueError as e:
            flash(request, str(e), "err")
        return go(f"/clusters/{cid}/requests/{rid}")

    def rescan(st: Store, log, ids: list[str]) -> str | None:
        """After a real apply: scan what was changed so the findings lists show the new state (old scans keep the old one)."""
        log.line(f"Re-scanning {', '.join(ids)} so the results show what is fixed now (read-only)")
        try:
            sid, _ = schedule_mod.execute_scan(st, None, "production-safe", "", ",".join(ids), on_event=log)
        except Exception as e:  # noqa: BLE001  the fix itself is done; only the confirmation scan failed
            log.problem(f"the fix was applied, but the confirmation scan failed: {_short(e)}. Press Scan to refresh the results.")
            return None
        log.line(f"Scan {sid} saved: open it to see what is still open")
        return f"/scans/{sid}"

    @app.post("/clusters/{cid}/requests/{rid}/apply")
    async def k8s_request_apply(request: Request, cid: str, rid: int, user: str = Depends(admin)):
        get_cluster(store(), cid)

        def work(log):                                             # every outcome, even "cannot start", shows in the console
            st = Store(db_path)                                    # own connection per thread
            c = get_cluster(st, cid)
            back = f"/clusters/{cid}/requests/{rid}"
            if not c.fix_kubeconfig:
                log.problem("this cluster has no write credential, so InfraShield cannot change it. Nothing was changed.")
                log.line(f"    WHAT TO DO: open the Fix page (/clusters/{cid}/fix#access), under 'Fix access' press "
                         "'Use the same kubeconfig for fixes' (if you added the cluster with an admin kubeconfig) or upload a separate "
                         "one with write access, then press Apply now again. "
                         "The approval stays valid for 24 hours.")
                return back
            log.line(f"Checking request #{rid}: approval, and re-reading the cluster so every change is judged on its current state")
            try:
                todo = k8sfix.approved_items(st, cid, rid)
                fresh = {p.key: p for p in analysis(st, c)}
                ops = app.state.k8s_ops(c)
            except Exception as e:  # noqa: BLE001
                log.problem(f"stopped before changing anything: {_short(e)}")
                return back
            st.update_k8s_request(rid, "applying")
            st.audit(user, "k8s.fix.start", f"{cid} #{rid} n={len(todo)}")
            log.line(f"Applying {len(todo)} change(s) to {cid}; each is checked, dry-run, verified and reverted on failure")
            try:
                results = k8sfix.apply(ops, st, cid, user, todo, fresh, on_step=lambda i, n, p, r: (
                    log.progress(i, n, p.title), log.line(f"{i}/{n} {p.title}: {r.status} {str(r.message).split(chr(10))[0]}")) if r else (
                    log.progress(i - 1, n, p.title), log.line(f"{i}/{n} working on: {p.title}")))
                n_ok = sum(r.status == "applied" for r in results)
                st.update_k8s_request(rid, "applied" if n_ok else "not applied", note=f"{n_ok}/{len(results)} applied")
            except Exception:
                st.update_k8s_request(rid, "approved")
                raise
            forbidden = False
            for r in results:
                msg = str(r.message)
                if "403" in msg or "Forbidden" in msg:
                    forbidden = True
                    log.problem(f"{r.title}: refused by the cluster (403 Forbidden); nothing changed")
                elif r.status in BAD:
                    log.problem(f"{r.title}: {r.status} {_short(msg)}")
            if results and not any(r.status == "applied" for r in results):
                if not forbidden:
                    log.problem("no change was applied")
                if forbidden:
                    log.line("WHAT TO DO: the fix kubeconfig is not allowed to change the cluster (it is read-only). "
                             "On the Fix page, under Fix access, upload a kubeconfig that can edit the cluster, then press Fix now again.")
            log.line(f"{sum(r.status == 'applied' for r in results)} applied, {sum(r.status != 'applied' for r in results)} skipped/reverted. "
                     "Undo is on the Fix page.")
            if any(r.status == "applied" for r in results):
                return rescan(st, log, [cid]) or back
            return back
        return go(f"/jobs/{jobs.start(f'Apply request #{rid} to {cid}', user, work, back=f'/clusters/{cid}/requests/{rid}')}")

    @app.post("/clusters/{cid}/fixkey")
    async def k8s_fixkey(request: Request, cid: str, user: str = Depends(admin), kubeconfig: UploadFile = File(...)):
        s = store()
        c = get_cluster(s, cid)
        data = await kubeconfig.read(1_000_001)
        try:
            if not data.strip() or len(data) > 1_000_000:
                raise ValueError("kubeconfig is empty or too large")
            kubedir.mkdir(parents=True, exist_ok=True, mode=0o700)
            path = kubedir / f"{cid}.fix.yaml"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            try:
                k8s.validate_kubeconfig(path, c.context)
            except Exception:
                path.unlink(missing_ok=True)
                raise
            c.fix_kubeconfig = str(path)
            s.upsert_cluster(c)
            s.audit(user, "cluster.fixkey.set", cid)
            flash(request, "Write credential saved. It is only used when you press Apply.")
        except Exception as e:  # noqa: BLE001
            flash(request, f"Cannot save credential: {_short(e)}", "err")
        return go(f"/clusters/{cid}/fix")

    @app.post("/clusters/{cid}/fixkey/use-connection")
    def k8s_fixkey_use_connection(request: Request, cid: str, user: str = Depends(admin)):
        """Use the kubeconfig the cluster was added with for fixes too (for when it already has write rights)."""
        s = store()
        c = get_cluster(s, cid)
        c.fix_kubeconfig = c.kubeconfig
        s.upsert_cluster(c)
        s.audit(user, "cluster.fixkey.use_connection", cid)
        flash(request, "Fixes will now use the kubeconfig this cluster was added with. If it is read-only, each change "
                       "is refused in the dry run and nothing is changed. You can switch this off under Fix access.")
        return go(f"/clusters/{cid}/fix#access")

    @app.post("/clusters/{cid}/fixkey/remove")
    def k8s_fixkey_remove(request: Request, cid: str, user: str = Depends(admin)):
        s = store()
        c = get_cluster(s, cid)
        if c.fix_kubeconfig:
            p = Path(c.fix_kubeconfig)
            if p.parent == kubedir and str(p) != c.kubeconfig:     # never delete the scan connection's own file
                p.unlink(missing_ok=True)
            c.fix_kubeconfig = None
            s.upsert_cluster(c)
            s.audit(user, "cluster.fixkey.remove", cid)
        flash(request, "Write credential removed.")
        return go(f"/clusters/{cid}/fix")

    @app.post("/clusters/{cid}/undo/{change_id}")
    def k8s_undo(request: Request, cid: str, change_id: int, user: str = Depends(admin)):
        s = store()
        c = get_cluster(s, cid)
        ch = s.get_k8s_change(change_id)
        if not ch or ch["cluster_id"] != cid:
            raise HTTPException(404, "unknown change")
        if ch["status"] != "applied" or not c.fix_kubeconfig:
            flash(request, "Only applied changes can be undone, and the write credential is needed.", "err")
            return go(f"/clusters/{cid}/fix")
        err = k8sfix.rollback_change(app.state.k8s_ops(c), s, ch, user)
        flash(request, "Change undone." if not err else f"Undo failed: {err}", "ok" if not err else "err")
        return go(f"/clusters/{cid}/fix")

    # ------------------------------------------------ scanning
    @app.post("/scan")
    def scan_start(request: Request, user: str = Depends(admin), group: str = Form(""), only: str = Form(""), apps: str = Form("")):
        s = store()
        if not s.list_assets() and not s.list_clusters():
            flash(request, "Add a host or cluster first.", "err")
            return go("/")
        label = only or group or "everything"

        def work(log):
            st = Store(db_path)
            sid, down = schedule_mod.execute_scan(st, group or None, "production-safe", "lynis,trivy" if apps else "lynis", only or None,
                                                  on_event=log)
            st.audit(user, "scan.ui", f"scan {sid} {label}")
            log.line(f"Scan {sid} saved" + (f"; {down} unreachable" if down else ""))
            return f"/scans/{sid}"
        return go(f"/jobs/{jobs.start(f'Scan {label}', user, work)}")

    @app.get("/jobs")
    def jobs_page(request: Request, user: str = Depends(viewer)):
        rows = []
        for j in sorted(list(jobs.items.values()), key=lambda j: j["started"], reverse=True):
            log = j["log"]
            rows.append({"id": j["id"], "title": j["title"], "user": j["user"], "status": j["status"], "progress": j["progress"],
                         "at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(j["started"])),
                         "took": int((j["ended"] or time.time()) - j["started"]),
                         "last": (log[-1][11:] if log else "")[:120]})
        return page(request, "jobs.html", jobs=rows)

    @app.get("/jobs/{jid}")
    def job_page(request: Request, jid: str, user: str = Depends(viewer)):
        j = jobs.items.get(jid)
        if not j:
            raise HTTPException(404, "unknown or expired job")
        return page(request, "job.html", j=j, elapsed=int((j["ended"] or time.time()) - j["started"]))

    @app.get("/scans")
    def scans_page(request: Request, user: str = Depends(viewer)):
        return page(request, "scans.html", scans=store().list_scans())

    @app.get("/scans/{sid}")
    def scan_page(request: Request, sid: int, user: str = Depends(viewer), status: str = "FAIL", asset: str = "",
                  skipped: int = 0):
        s = store()
        sc = s.get_scan(sid)
        if not sc:
            raise HTTPException(404, "unknown scan")
        skips = s.skips()
        allf = [f for f in s.findings(sid) if f.status != Status.NOT_APPLICABLE]
        counts: dict[str, int] = {}
        for f in allf:
            if f.status == Status.FAIL and (f.asset_id, f.rule_id, f.component) not in skips:
                counts[f.asset_id] = counts.get(f.asset_id, 0) + 1
        fl = [f for f in allf if (status == "ALL" or f.status.value == status) and (not asset or f.asset_id == asset)
              and (skipped or (f.asset_id, f.rule_id, f.component) not in skips)]
        fl.sort(key=lambda f: (f.asset_id, f.status != Status.FAIL, SEV.index(f.severity.value), f.rule_id))
        fixable = set(hardening.load_fixes())
        prev = [x["id"] for x in s.list_scans() if x["id"] < sid][:1]
        hosts = [{**h, "detail": friendly(h.get("detail", "")), "kind": "cluster" if s.get_asset(h["asset_id"]) is None else "host",
                  "fails": counts.get(h["asset_id"], 0)} for h in s.scan_hosts(sid)]
        kinds = {h["asset_id"]: h["kind"] for h in hosts}
        newer = {}                                                 # asset -> newest later scan that covered it
        for x in sorted((x["id"] for x in s.list_scans() if x["id"] > sid), reverse=True):
            for h in s.scan_hosts(x):
                if h["asset_id"] in kinds and h["asset_id"] not in newer:
                    newer[h["asset_id"]] = x
        auto_n = sum(1 for f in allf if f.status == Status.FAIL and kinds.get(f.asset_id) == "host" and f.rule_id in fixable
                     and (f.asset_id, f.rule_id, f.component) not in skips)
        k8s_fail = [h for h in hosts if h["kind"] == "cluster" and h["fails"]]
        return page(request, "scan.html", auto_n=auto_n, k8s_fail=k8s_fail, newer=newer, sc=sc, findings=fl[:1000], total=len(fl), hosts=hosts, fixable=fixable,
                    flt=status, asset=asset, show_skipped=skipped, skips=skips, kinds=kinds,
                    prev=prev[0] if prev else None)

    @app.post("/skip")
    def skip_finding(request: Request, user: str = Depends(admin), asset: str = Form(""), rule: str = Form(""),
                     component: str = Form(""), reason: str = Form(""), undo: str = Form(""), back: str = Form("/apps")):
        s = store()
        if not (asset and rule):
            raise HTTPException(400, "missing finding")
        if undo:
            s.remove_skip(asset, rule, component)
            s.audit(user, "finding.unskip", f"{asset} {rule} {component}")
        else:
            s.add_skip(asset, rule, component, reason[:200], user)
            s.audit(user, "finding.skip", f"{asset} {rule} {component}: {reason[:80]}")
        return go(back if back.startswith("/") and not back.startswith("//") else "/apps")

    @app.get("/apps")
    def apps_page(request: Request, user: str = Depends(viewer), skipped: int = 0):
        s = store()
        _, rows, _ = overview_rows(s)
        skips = s.skips()
        out = []
        for r in rows:
            if not r["scan"] or not r["scan"]["reachable"]:
                out.append({"r": r, "inv": None, "vulns": [], "hidden": 0, "scanned": False})
                continue
            sid = r["scan"]["scan"]
            hit = latest_with(s, r["id"], lambda f: f.tool == "trivy") if r["kind"] == "host" else None
            fs = hit[1] if hit else []
            scanned = any(f.rule_id != "TRIVY-AVAILABLE" for f in fs)
            img = image_summary(s, r) if r["kind"] == "cluster" else None
            gap = next((f for f in fs if f.rule_id == "TRIVY-AVAILABLE"), None)
            vulns = [f for f in fs if f.status == Status.FAIL]
            vulns.sort(key=lambda f: (SEV.index(f.severity.value), f.component, f.rule_id))
            hidden = sum(1 for f in vulns if (f.asset_id, f.rule_id, f.component) in skips)
            if not skipped:
                vulns = [f for f in vulns if (f.asset_id, f.rule_id, f.component) not in skips]
            out.append({"r": r, "inv": s.get_inventory(sid, r["id"]), "vulns": vulns[:300], "more": max(0, len(vulns) - 300),
                        "hidden": hidden, "scanned": scanned and gap is None, "gap": gap.actual if gap else "", "sid": sid,
                        "img": img})
        return page(request, "apps.html", items=out, skips=skips, show_skipped=skipped)

    @app.get("/scans/{sid}/report.html")
    def scan_report(sid: int, user: str = Depends(viewer)):
        return _download(lambda: reporting.render(store(), sid), "text/html", f"infrashield-scan-{sid}.html")

    @app.get("/scans/{sid}/findings.csv")
    def scan_csv(sid: int, user: str = Depends(viewer)):
        return _download(lambda: export.findings_csv(store(), sid), "text/csv", f"infrashield-scan-{sid}.csv")

    @app.get("/scans/{sid}/report.pdf")
    def scan_pdf(sid: int, user: str = Depends(viewer)):
        return _download(lambda: export.scan_pdf(store(), sid), "application/pdf", f"infrashield-scan-{sid}.pdf")

    @app.get("/compare")
    def compare_page(a: int, b: int, user: str = Depends(viewer)):
        def render():
            s = store()
            return comparing.render_html(s, comparing.compare(s, a, b))
        return _download(render, "text/html", f"infrashield-compare-{a}-{b}.html")

    def _download(fn, mime: str, name: str):
        try:
            body = fn()
        except ValueError as e:
            raise HTTPException(404, str(e)) from None
        return Response(body, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{name}"'})

    # ------------------------------------------------ fixing
    def _plans(s: Store) -> list[dict]:
        rows = s.db.execute("SELECT id, status, created_by, approved_by, created_at FROM plans ORDER BY rowid DESC").fetchall()
        return [dict(r) for r in rows]

    @app.get("/scans/{sid}/fix")
    def fix_preview(request: Request, sid: int, user: str = Depends(viewer), max_impact: str = "low", min_severity: str = "info",
                    group: str = ""):
        s = store()
        if not s.get_scan(sid):
            raise HTTPException(404, "unknown scan")
        if max_impact not in hardening.IMPACT_ORDER or min_severity not in SEV:
            raise HTTPException(400, "bad option")
        body, warnings = hardening.build_plan(s, sid, group=group or None, max_impact=max_impact, min_severity=min_severity)
        per_host: dict[str, int] = {}
        for i in body["items"]:
            per_host[i["asset_id"]] = per_host.get(i["asset_id"], 0) + 1
        taken = {(i["asset_id"], i["rule_id"]) for i in body["items"]}
        fixes = hardening.load_fixes()
        left, sev_taken = [], {k: 0 for k in SEV}
        hostids = {a.id for a in s.list_assets()}
        clusters = {c.id for c in s.list_clusters()}
        for f in s.findings(sid):
            if f.status != Status.FAIL:
                continue
            if (f.asset_id, f.rule_id) in taken:
                sev_taken[f.severity.value] += 1
                continue
            fx = fixes.get(f.rule_id)
            if f.asset_id in clusters:
                why = "Kubernetes: use the cluster fix page"
            elif f.asset_id not in hostids:
                why = "host no longer in inventory"
            elif not fx:
                why = "manual: no safe automatic fix"
            elif hardening.IMPACT_ORDER[fx.impact] > hardening.IMPACT_ORDER[max_impact]:
                why = f"impact {fx.impact} is above your limit ({max_impact})"
            elif hardening.SEV_ORDER.index(f.severity.value) > hardening.SEV_ORDER.index(min_severity):
                why = f"severity {f.severity.value} is below your minimum"
            elif group:
                why = "outside the chosen group or host not ready (key not pinned / fix key missing)"
            else:
                why = "host not ready for fixing (key not pinned or fix key missing)"
            left.append({"f": f, "why": why})
        left.sort(key=lambda x: (SEV.index(x["f"].severity.value), x["f"].asset_id, x["f"].rule_id))
        return page(request, "fix_preview.html", sid=sid, body=body, left=left[:200], left_total=len(left), sev_taken=sev_taken,
                    cluster_ids=sorted(clusters & {h["asset_id"] for h in s.scan_hosts(sid)}), warnings=warnings, per_host=per_host, max_impact=max_impact,
                    min_severity=min_severity, group=group, hash=hardening.canonical_hash(body) if body["items"] else "")

    @app.post("/scans/{sid}/fix")
    def fix_create(request: Request, sid: int, user: str = Depends(admin), max_impact: str = Form("low"),
                   min_severity: str = Form("info"), group: str = Form(""), picking: str = Form(""),
                   pick: list[str] = Form([]), now: str = Form("")):
        s = store()
        try:
            body, _ = hardening.build_plan(s, sid, group=group or None, max_impact=max_impact, min_severity=min_severity)
            if picking:                                            # the preview's tick boxes: keep only what is ticked
                keep = set(pick)
                body["items"] = [i for i in body["items"] if f"{i['asset_id']}|{i['rule_id']}" in keep]
                left = {i["asset_id"] for i in body["items"]}
                body["host_keys"] = {a: fp for a, fp in body["host_keys"].items() if a in left}
                if not body["items"]:
                    raise ValueError("Nothing was applied: no change is ticked. Tick at least one change, then press Fix now again.")
            plan = hardening.create_plan(s, body, user)
        except ValueError as e:
            flash(request, str(e), "err")
            if picking:                                            # back to the same confirm page, message by the button
                from urllib.parse import urlencode
                return go(f"/scans/{sid}/fix?" + urlencode({"max_impact": max_impact, "min_severity": min_severity, "group": group}) + "#fixnow")
            return go(f"/scans/{sid}")
        if now and allow_self_approve:                             # "Fix now": approve, apply, re-scan in one live job
            return plan_approve(request, plan["id"], user, then="apply")
        if now:
            flash(request, f"{plan['id']} saved. Four-eyes is on, so another admin must approve it before it runs.")
        return go(f"/plans/{plan['id']}")

    @app.get("/plans")
    def plans_page(request: Request, user: str = Depends(viewer)):
        return page(request, "plans.html", plans=_plans(store()))

    @app.get("/plans/{pid}")
    def plan_page(request: Request, pid: str, user: str = Depends(viewer)):
        import json
        s = store()
        p = s.get_plan(pid)
        if not p:
            raise HTTPException(404, "unknown plan")
        body = json.loads(p["body"])
        rem = s.remediations(pid)
        status_of = {(r["asset_id"], r["rule_id"]): r["status"] for r in rem}
        return page(request, "plan.html", p=p, body=body, items=body["items"], rem=rem, status_of=status_of,
                    can_approve=(p["created_by"] != user or allow_self_approve) and p["status"] in ("proposed", "approved"),
                    tz=os.environ.get("INFRASHIELD_TZ", "UTC"))

    @app.post("/plans/{pid}/approve")
    def plan_approve(request: Request, pid: str, user: str = Depends(admin), then: str = Form("")):
        try:
            p = hardening.approve_plan(store(), pid, user, allow_self=allow_self_approve)
        except ValueError as e:
            flash(request, str(e), "err")
            return go(f"/plans/{pid}")
        if then == "apply":                                         # approve and start applying: lands on the live console
            return plan_apply(request, pid, user, confirm_hash=p["hash"], window="", tz="UTC", dry_run="", canary="",
                              batch_size=3, force_window="yes",
                              reason=f"approved and applied now by {user} (Approve and apply now)")
        flash(request, "Approved, nothing changed yet. The approval is valid for 24 hours. Use step 2 below to apply it.")
        return go(f"/plans/{pid}")

    @app.post("/plans/{pid}/cancel")
    def plan_cancel(request: Request, pid: str, user: str = Depends(admin)):
        s = store()
        p = s.get_plan(pid)
        if not p:
            raise HTTPException(404, "unknown plan")
        if p["status"] not in ("proposed", "approved"):
            flash(request, f"{pid} is {p['status']}; only a plan that has not run yet can be cancelled.", "err")
        else:
            s.set_plan_status(pid, "cancelled")
            s.audit(user, "plan.cancel", pid)
            flash(request, f"{pid} cancelled. Nothing was changed on any server.")
        return go(f"/plans/{pid}")

    @app.post("/plans/{pid}/apply")
    def plan_apply(request: Request, pid: str, user: str = Depends(admin), confirm_hash: str = Form(""), window: str = Form(""),
                   tz: str = Form("UTC"), dry_run: str = Form(""), canary: str = Form(""), batch_size: int = Form(3),
                   force_window: str = Form(""), reason: str = Form("")):
        s = store()
        p = s.get_plan(pid)
        if not p:
            raise HTTPException(404, "unknown plan")
        if allow_self_approve and not dry_run and p["status"] == "proposed":   # no separate approval step for admins
            try:
                hardening.approve_plan(s, pid, user, allow_self=True)
            except ValueError as e:
                flash(request, str(e), "err")
                return go(f"/plans/{pid}")

        def work(log):
            st = Store(db_path)
            reports = asyncio.run(hardening.apply_plan(
                st, pid, hardening.SSHExecutor(engine.load_rules()), actor=user, expect_hash=confirm_hash.strip(), window=window.strip() or None,
                tz=tz.strip() or "UTC", force_window=bool(force_window), reason=reason.strip(), dry_run=bool(dry_run),
                batch_size=max(1, min(batch_size, 20)), canary=canary.strip() or None, on_event=log))
            for r in reports:
                (log.problem if r.status in BAD else log.line)(f"{r.asset_id}: {r.status} {r.detail}")
                if "PermissionDenied" in (r.detail or "") or "Permission denied" in (r.detail or ""):
                    ha = st.get_asset(r.asset_id)
                    if ha and ha.fix_username == "infrashield-fix":
                        log.line(f"    WHAT TO DO: fix access is turned off on {r.asset_id}, so InfraShield cannot log in to change it. "
                                 "On that server run: sudo sh infrashield-onboard.sh enable-remediation (turn it off again "
                                 "afterwards with disable-remediation), then press Fix now again. Or, to fix with an existing "
                                 "sudo account instead, set it as the SSH username on the host page. Nothing was changed.")
                    else:
                        log.line(f"    WHAT TO DO: InfraShield could not log in to {r.asset_id} as '{ha.fix_username if ha else '?'}' "
                                 "for fixes. Check that account has the InfraShield SSH key and passwordless sudo, then press "
                                 "Fix now again. Nothing was changed.")
                for i in r.items:
                    log.line(f"    {i.rule_id}: {i.status} {i.detail}")
            changed = sorted({r.asset_id for r in reports if r.status == "verified"})
            if dry_run or not changed:
                return f"/plans/{pid}"
            return rescan(st, log, changed) or f"/plans/{pid}"
        return go(f"/jobs/{jobs.start(('Dry run ' if dry_run else 'Apply ') + pid, user, work, back=f'/plans/{pid}')}")

    @app.post("/plans/{pid}/rollback")
    def plan_rollback(request: Request, pid: str, user: str = Depends(admin), asset: str = Form("")):
        def work(log):
            st = Store(db_path)
            for r in asyncio.run(hardening.rollback_plan(st, pid, hardening.SSHExecutor(engine.load_rules()), actor=user, asset_id=asset or None, on_event=log)):
                (log.problem if r.status in BAD else log.line)(f"{r.asset_id}: {r.status} {r.detail}")
            return f"/plans/{pid}"
        return go(f"/jobs/{jobs.start('Rollback ' + pid, user, work, back=f'/plans/{pid}')}")

    return app
