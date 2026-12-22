"""InfraShield CLI."""
from __future__ import annotations

import asyncio
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from . import adapters, compare as comparing, connectivity, hardening, onboarding, engine, inventory, report as reporting, schedule as schedule_mod, scan as scanner
from .store import Store

app = typer.Typer(help="InfraShield: agentless security assessment and hardening.", no_args_is_help=True)
inv_app = typer.Typer(help="Manage server inventory.", no_args_is_help=True)
app.add_typer(inv_app, name="inventory")
console = Console()

DB_OPTION = typer.Option(Path(".infrashield/infrashield.db"), "--db", envvar="INFRASHIELD_DB", help="SQLite database path.")


@inv_app.command("import")
def inventory_import(file: Path = typer.Option(..., "--file", exists=True, readable=True), db: Path = DB_OPTION):
    """Import assets from YAML/JSON, CSV or TXT."""
    res = inventory.load_file(file)
    store = Store(db)
    for a in res.assets:
        existing = store.get_asset(a.id)
        if existing:  # keep operator-verified host key across re-imports
            a.host_key, a.host_key_fingerprint = existing.host_key, existing.host_key_fingerprint
        store.upsert_asset(a)
    for c in res.clusters:
        store.upsert_cluster(c)
    store.audit("cli", "inventory.import", f"{file.name}: {len(res.assets)} assets, {len(res.clusters)} clusters, {len(res.rejected)} rejected")
    console.print(f"[green]Imported {len(res.assets)} asset(s), {len(res.clusters)} cluster(s)[/green]")
    for label, reason in res.rejected:
        console.print(f"[red]Rejected[/red] {label}: {reason}")
    for w in res.warnings:
        console.print(f"[yellow]Warning[/yellow] {w}")
    raise typer.Exit(1 if res.rejected else 0)


@inv_app.command("list")
def inventory_list(group: str | None = typer.Option(None), db: Path = DB_OPTION):
    store = Store(db)
    t = Table("ID", "Host", "Port", "User", "Auth", "Env", "Groups", "Host key")
    for a in store.list_assets(group):
        t.add_row(a.id, a.host, str(a.port), a.username, a.auth, a.environment,
                  ",".join(a.groups), "pinned" if a.host_key else "[red]not pinned[/red]")
    console.print(t)
    clusters = store.list_clusters(group)
    if clusters:
        ct = Table("Cluster", "Kubeconfig", "Context", "Env", "Groups")
        for c in clusters:
            ct.add_row(c.id, c.kubeconfig, c.context or "-", c.environment, ",".join(c.groups))
        console.print(ct)


@inv_app.command("validate")
def inventory_validate(group: str | None = typer.Option(None), db: Path = DB_OPTION):
    """Check SSH connectivity (key/cert/agent, pinned host key)."""
    store = Store(db)
    assets = store.list_assets(group)

    async def go():
        sem = asyncio.Semaphore(10)

        async def one(a):
            async with sem:
                return await connectivity.validate(a)
        return await asyncio.gather(*(one(a) for a in assets))

    results = asyncio.run(go())
    t = Table("Asset", "Result", "Detail")
    for r in results:
        t.add_row(r.asset_id, "[green]OK[/green]" if r.ok else "[red]FAIL[/red]", r.detail)
    console.print(t)
    raise typer.Exit(0 if all(r.ok for r in results) else 2)


@app.command()
def trust(asset_id: str, yes: bool = typer.Option(False, "--yes", help="Skip prompt (only if you verified the fingerprint out of band)."),
          fingerprint: str | None = typer.Option(None, help="Expected SHA256 fingerprint; refuses on mismatch."),
          db: Path = DB_OPTION):
    """Pin a server's SSH host key after operator verification."""
    store = Store(db)
    asset = store.get_asset(asset_id)
    if not asset:
        console.print(f"[red]Unknown asset {asset_id}[/red]")
        raise typer.Exit(1)
    pub, fp = asyncio.run(connectivity.fetch_host_key(asset.host, asset.port))
    console.print(f"{asset.id} offers host key [bold]{fp}[/bold]")
    if asset.host_key and asset.host_key != pub:
        console.print("[red bold]WARNING: host key CHANGED from the pinned key.[/red bold]")
    if fingerprint is not None:
        if fingerprint != fp:
            console.print("[red]Fingerprint mismatch; not pinning.[/red]")
            raise typer.Exit(1)
    elif not yes and not typer.confirm("Is this fingerprint verified out of band?"):
        raise typer.Exit(1)
    asset.host_key, asset.host_key_fingerprint = pub, fp
    store.upsert_asset(asset)
    store.audit("cli", "host_key.pin", f"{asset.id} {fp}")
    console.print("[green]Pinned.[/green]")


@app.command()
def scan(group: str | None = typer.Option(None), profile: str = typer.Option("production-safe"),
         tools: str = typer.Option("", help="Comma-separated extra tools already installed on hosts: lynis,trivy"),
         db: Path = DB_OPTION):
    """Run the read-only assessment. Exit 0 clean, 1 findings, 2 incomplete."""
    store = Store(db)
    assets = store.list_assets(group)
    clusters = store.list_clusters(group)
    if not assets and not clusters:
        console.print("[red]No assets or clusters.[/red]")
        raise typer.Exit(2)
    tool_list = tuple(t.strip() for t in tools.split(",") if t.strip())
    bad = [t for t in tool_list if t not in adapters.ADAPTERS]
    if bad:
        console.print(f"[red]Unknown tool(s): {', '.join(bad)}[/red]")
        raise typer.Exit(2)
    rules = engine.load_rules()
    results = asyncio.run(scanner.scan_all(assets, rules, tools=tool_list)) if assets else []
    if clusters:
        results += asyncio.run(scanner.scan_clusters(clusters, rules))
    scan_id = scanner.persist(store, profile, results, tool_list)
    fails = errors = 0
    t = Table("Asset", "Reachable", "Fail", "Error", "Not tested", "Pass")
    for r in results:
        c = {}
        for f in r.findings or []:
            c[f.status.value] = c.get(f.status.value, 0) + 1
        fails += c.get("FAIL", 0)
        errors += c.get("ERROR", 0) + (0 if r.reachable else 1)
        t.add_row(r.asset_id, "yes" if r.reachable else f"[red]no[/red] {r.detail}", str(c.get("FAIL", 0)),
                  str(c.get("ERROR", 0)), str(c.get("NOT_TESTED", 0)), str(c.get("PASS", 0)))
    console.print(t)
    console.print(f"Scan id {scan_id}. Run `infrashield findings --scan {scan_id}` for details.")
    raise typer.Exit(2 if errors else (1 if fails else 0))


@app.command()
def findings(scan: int = typer.Option(..., "--scan"), status: str = typer.Option("FAIL"), db: Path = DB_OPTION):
    """List findings for a scan, filtered by status."""
    store = Store(db)
    t = Table("Asset", "Rule", "Severity", "Title", "Actual")
    order = ["critical", "high", "medium", "low", "info"]
    for f in sorted(store.findings(scan), key=lambda f: order.index(f.severity.value)):
        if f.status.value == status.upper():
            t.add_row(f.asset_id, f.rule_id, f.severity.value, f.title, f.actual)
    console.print(t)


@app.command()
def report(scan: int = typer.Option(..., "--scan"), out: Path = typer.Option(Path("report.html"), "--out"), db: Path = DB_OPTION):
    """Write a standalone HTML report for a scan."""
    out.write_text(reporting.render(Store(db), scan), encoding="utf-8")
    console.print(f"[green]Wrote {out}[/green]")


@app.command()
def export(scan: int = typer.Option(..., "--scan"), fmt: str = typer.Option(..., "--format", help="csv or pdf"),
           out: Path = typer.Option(..., "--out"), db: Path = DB_OPTION):
    """Export a scan's findings as CSV or PDF."""
    from . import export as exporting
    try:
        if fmt == "csv":
            out.write_text(exporting.findings_csv(Store(db), scan), encoding="utf-8")
        elif fmt == "pdf":
            out.write_bytes(exporting.scan_pdf(Store(db), scan))
        else:
            raise ValueError("--format must be csv or pdf")
    except ValueError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(2)
    console.print(f"[green]Wrote {out}[/green]")


@app.command()
def keygen(out: Path = typer.Option(Path(".infrashield/keys/id_ed25519"), "--out")):
    """Create the InfraShield SSH keypair (private key stays on this machine, mode 0600)."""
    import os

    import asyncssh
    if out.exists():
        console.print(f"[red]{out} exists; refusing to overwrite.[/red]")
        raise typer.Exit(1)
    out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = asyncssh.generate_private_key("ssh-ed25519", comment="infrashield")
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key.export_private_key())
    pub = key.export_public_key().decode().strip()
    Path(f"{out}.pub").write_text(pub + "\n")
    console.print(f"Private key: {out}\nPublic key:  {out}.pub\n{pub}")


onboard_app = typer.Typer(help="Generate client onboarding artifacts.", no_args_is_help=True)
app.add_typer(onboard_app, name="onboard")


@onboard_app.command("script")
def onboard_script(pubkey: Path = typer.Option(..., "--pubkey", exists=True), out: Path = typer.Option(Path("onboard.sh"), "--out"),
                   user: str = typer.Option("infrashield"), source: str | None = typer.Option(None, "--source", help="Restrict logins to these IPs/CIDRs (comma-separated)"),
                   fix_pubkey: Path | None = typer.Option(None, "--fix-pubkey", exists=True, help="Add enable/disable-remediation modes using this SEPARATE public key")):
    """Write the reviewable root onboarding script for a client server."""
    try:
        out.write_text(onboarding.render_script(pubkey.read_text(), user, source, fix_pubkey.read_text() if fix_pubkey else None), encoding="utf-8")
    except ValueError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1)
    console.print(f"[green]Wrote {out}[/green]. Give it to the client to review, then run: sh {out.name} install")


@onboard_app.command("k8s")
def onboard_k8s(out: Path = typer.Option(Path("infrashield-rbac.yaml"), "--out")):
    """Write read-only Kubernetes RBAC (no Secrets access)."""
    out.write_text(onboarding.K8S_RBAC, encoding="utf-8")
    console.print(f"[green]Wrote {out}[/green]")


@app.command()
def scans(db: Path = DB_OPTION):
    """List past scans."""
    t = Table("Scan", "Started", "Profile", "Tools")
    for s in Store(db).list_scans():
        t.add_row(str(s["id"]), s["started_at"], s["profile"], s.get("tools") or "-")
    console.print(t)


@app.command()
def compare(from_scan: int = typer.Option(..., "--from"), to_scan: int = typer.Option(..., "--to"),
            json_out: Path | None = typer.Option(None, "--json", help="Also write machine-readable JSON."),
            html_out: Path | None = typer.Option(None, "--html", help="Also write a standalone HTML comparison."),
            csv_out: Path | None = typer.Option(None, "--csv", help="Also write the comparison as CSV."),
            db: Path = DB_OPTION):
    """Compare two scans. Exit 0 nothing new, 1 new failures, 2 comparison incomplete."""
    import json
    try:
        c = comparing.compare(Store(db), from_scan, to_scan)
    except ValueError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(2)
    n = c.counts()
    console.print(f"Scan {from_scan} -> {to_scan}: [red]{n['new']} new[/red], [green]{n['resolved']} resolved[/green], "
                  f"{n['persistent']} persistent, [yellow]{n['unknown']} unknown[/yellow], "
                  f"{n['coverage_lost']} lost coverage, {n['hosts_not_compared']} host(s) not compared")
    for title, items in (("New failures", c.new), ("Resolved (verified)", c.resolved),
                         ("Unknown (not proven fixed)", c.unknown), ("Coverage lost", c.coverage_lost)):
        if not items:
            continue
        t = Table("Asset", "Rule", "Severity", "Title", "Note", title=title)
        for i in items[:200]:
            f = i.finding
            t.add_row(f.asset_id, f.rule_id, f.severity.value, f.title, i.note)
        console.print(t)
        if len(items) > 200:
            console.print(f"... {len(items) - 200} more (use --json)")
    for asset, reason in c.not_compared:
        console.print(f"[yellow]Not compared[/yellow] {asset}: {reason}")
    if json_out:
        json_out.write_text(json.dumps(c.to_dict(), indent=2), encoding="utf-8")
    if csv_out:
        from . import export as exporting
        csv_out.write_text(exporting.comparison_csv(c), encoding="utf-8")
    if html_out:
        html_out.write_text(comparing.render_html(Store(db), c), encoding="utf-8")
        console.print(f"HTML comparison written to {html_out}")
    raise typer.Exit(1 if n["new"] else (2 if (n["unknown"] or n["coverage_lost"] or n["hosts_not_compared"]) else 0))


schedule_app = typer.Typer(help="Scheduled scans. A cron/systemd timer calls `schedule run-due`; there is no daemon.")
app.add_typer(schedule_app, name="schedule")


def _os_user() -> str:
    import getpass
    return getpass.getuser()


@schedule_app.command("add")
def schedule_add(name: str, daily_at: str | None = typer.Option(None, "--daily-at", help="HH:MM in --tz"),
                 every_hours: int | None = typer.Option(None, "--every-hours"),
                 tz: str = typer.Option("UTC"), group: str | None = typer.Option(None),
                 profile: str = typer.Option("production-safe"), tools: str = typer.Option(""),
                 out_dir: Path = typer.Option(Path(".infrashield/scheduled"), "--out-dir", help="Reports are written here"),
                 db: Path = DB_OPTION):
    """Create or replace a scheduled scan."""
    try:
        schedule_mod.add(Store(db), name, group=group, profile=profile, tools=tools, daily_at=daily_at,
                         every_hours=every_hours, tz=tz, out_dir=out_dir, actor=_os_user())
    except ValueError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(2)
    console.print(f"[green]Schedule {name} saved.[/green] Make sure a timer runs `infrashield schedule run-due` "
                  "(see `infrashield schedule crontab`).")


@schedule_app.command("list")
def schedule_list(db: Path = DB_OPTION):
    t = Table("Name", "When", "Group", "Enabled", "Last run", "Last scan", "Last result")
    for s in schedule_mod.list_all(Store(db)):
        when = f"daily {s['daily_at']} {s['tz']}" if s["daily_at"] else f"every {s['every_hours']}h"
        t.add_row(s["name"], when, s["group_name"] or "all", "yes" if s["enabled"] else "no", s["last_run_at"] or "-",
                  str(s["last_scan_id"] or "-"), s["last_result"])
    console.print(t)


@schedule_app.command("remove")
def schedule_remove(name: str, db: Path = DB_OPTION):
    if not schedule_mod.remove(Store(db), name, _os_user()):
        console.print("[red]No such schedule.[/red]")
        raise typer.Exit(2)


@schedule_app.command("enable")
def schedule_enable(name: str, db: Path = DB_OPTION):
    if not schedule_mod.set_enabled(Store(db), name, True, _os_user()):
        raise typer.Exit(2)


@schedule_app.command("disable")
def schedule_disable(name: str, db: Path = DB_OPTION):
    if not schedule_mod.set_enabled(Store(db), name, False, _os_user()):
        raise typer.Exit(2)


@schedule_app.command("run-due")
def schedule_run_due(name: str | None = typer.Option(None, "--name", help="Only this schedule"), db: Path = DB_OPTION):
    """Run schedules that are due. Exit 0 clean/nothing due, 1 new failures, 2 incomplete/error/busy."""
    results = schedule_mod.run_due(Store(db), only=name)
    if results is None:
        console.print("[yellow]Another run-due is in progress; skipping.[/yellow]")
        raise typer.Exit(2)
    if not results:
        console.print("Nothing due.")
    for r in results:
        console.print(f"{r.name}: scan {r.scan_id or '-'}: {r.detail}")
    raise typer.Exit(max((r.exit_code for r in results), default=0))


@schedule_app.command("crontab")
def schedule_crontab(db: Path = DB_OPTION):
    """Print a crontab line that checks for due scans every 15 minutes."""
    console.print(schedule_mod.crontab_line(db), soft_wrap=True, markup=False, highlight=False)


ui_app = typer.Typer(help="Web UI: add hosts/clusters, scan and fix from a browser.", no_args_is_help=True)
app.add_typer(ui_app, name="ui")


@ui_app.command("add-user")
def ui_add_user(name: str, role: str = typer.Option("admin", help="admin (can change things) or viewer (read-only)"), db: Path = DB_OPTION):
    """Create a UI user (or reset their token). The token is shown once."""
    from . import ui as ui_mod
    try:
        token = ui_mod.add_user(Store(db), name, role)
    except ValueError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(2)
    console.print(f"User [bold]{name}[/bold] ({role}). Access token (shown once, give it only to {name}):")
    console.print(token, markup=False, highlight=False)


@ui_app.command("list-users")
def ui_list_users(db: Path = DB_OPTION):
    from . import ui as ui_mod
    t = Table("User", "Role")
    for u in ui_mod.list_users(Store(db)):
        t.add_row(u["name"], u["role"])
    console.print(t)


@ui_app.command("remove-user")
def ui_remove_user(name: str, db: Path = DB_OPTION):
    from . import ui as ui_mod
    if not ui_mod.remove_user(Store(db), name):
        raise typer.Exit(2)


@ui_app.command("serve")
def ui_serve(host: str = typer.Option("127.0.0.1", help="Bind address. 127.0.0.1 = this machine only; 0.0.0.0 = reachable by the server's IP (use with --tls-self-signed or a TLS cert)."),
             port: int = typer.Option(8800), allow_host: list[str] = typer.Option([], "--allow-host", help="Extra names/IPs people will type in the browser. Detected automatically for 0.0.0.0."),
             tls_cert: Path = typer.Option(None, "--tls-cert", help="TLS certificate (PEM) to serve https directly."),
             tls_key: Path = typer.Option(None, "--tls-key", help="TLS private key (PEM)."),
             tls_self_signed: bool = typer.Option(False, "--tls-self-signed", help="Create (once) and use a self-signed certificate for the allowed names/IPs. Browsers warn once."),
             log_level: str = typer.Option("info", "--log-level", help="debug, info (shows every request), warning or error."),
             four_eyes: bool = typer.Option(False, "--four-eyes", help="Require a second admin to approve every fix. Default: an admin may approve their own fixes."),
             db: Path = DB_OPTION):
    """Start the web UI."""
    import ipaddress
    import os
    import socket
    import subprocess

    import uvicorn

    from . import ui as ui_mod
    if not ui_mod.list_users(Store(db)):
        console.print("[red]No UI users yet. Create one: infrashield ui add-user NAME[/red]")
        raise typer.Exit(2)
    loopback = host in ("127.0.0.1", "localhost", "::1")
    names = list(allow_host)
    if not loopback:
        if host == "0.0.0.0":
            try:
                names += [ai[4][0] for ai in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)]
            except OSError:
                pass
            names += [ip for ip in _local_ips()]
        else:
            names.append(host)
    names = sorted({n for n in names if n and n != "0.0.0.0"})
    ssl_args: dict = {}
    if tls_self_signed and not tls_cert:
        d = Path(db).resolve().parent / "tls"
        d.mkdir(parents=True, exist_ok=True)
        tls_cert, tls_key = d / "ui.crt", d / "ui.key"
        if not tls_cert.exists():
            sans = ",".join(("IP:" if _is_ip(n) else "DNS:") + n for n in names + ["localhost"])
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                            "-days", "825", "-subj", "/CN=infrashield", "-addext", f"subjectAltName={sans}",
                            "-keyout", str(tls_key), "-out", str(tls_cert)], check=True, capture_output=True)
            os.chmod(tls_key, 0o600)
            console.print(f"Created a self-signed certificate in {d} (delete it to regenerate after the IP changes).")
    if tls_cert:
        if not tls_key:
            console.print("[red]--tls-cert needs --tls-key[/red]")
            raise typer.Exit(2)
        ssl_args = {"ssl_certfile": str(tls_cert), "ssl_keyfile": str(tls_key)}
    if not loopback and not ssl_args:
        console.print("[yellow]Warning: no TLS. Tokens and pages travel unencrypted. Add --tls-self-signed, or use a TLS reverse proxy / VPN.[/yellow]")
    application = ui_mod.create_app(db, names, allow_self_approve=not (four_eyes or os.environ.get("INFRASHIELD_FOUR_EYES") == "1"),
                                    secure_cookies=bool(ssl_args), any_ip=host == "0.0.0.0")
    scheme = "https" if ssl_args else "http"
    shown = names if host == "0.0.0.0" and names else [host]
    for n in shown:
        console.print(f"InfraShield UI on {scheme}://{n}:{port}")
    console.print("Fix approval: " + ("four-eyes, a second admin must approve." if four_eyes or os.environ.get("INFRASHIELD_FOUR_EYES") == "1"
                                     else "an admin may approve their own fixes (add --four-eyes to require a second admin)."))
    console.print(f"Logging at '{log_level}'. Open exactly one of the addresses above ({scheme.upper()} - not {'http' if ssl_args else 'https'}).")
    uvicorn.run(application, host=host, port=port, log_level=log_level.lower(), **ssl_args)


def _is_ip(s: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _local_ips() -> list[str]:
    """Best-effort addresses of this machine (no traffic is sent)."""
    import socket
    out = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))
            out.append(s.getsockname()[0])
    except OSError:
        pass
    return out


harden_app = typer.Typer(help="Plan, approve and apply reviewed hardening fixes.", no_args_is_help=True)
app.add_typer(harden_app, name="harden")
AS = typer.Option(None, "--as", help="Your name for the audit trail (default: OS user).")


def _actor(name: str | None) -> str:
    import getpass
    return name or getpass.getuser()


def _plan_table(body: dict) -> Table:
    t = Table("Asset", "Rule", "Severity", "Impact", "Change", "Observed")
    for i in body["items"]:
        t.add_row(i["asset_id"], i["rule_id"], i["severity"], i["impact"], i["line"], i["observed"])
    return t


@harden_app.command("plan")
def harden_plan(scan: int = typer.Option(..., "--scan"), group: str | None = typer.Option(None),
                asset: list[str] = typer.Option(None, "--asset"), rule: list[str] = typer.Option(None, "--rule"),
                max_impact: str = typer.Option("low", help="low or medium"), min_severity: str = typer.Option("info"),
                by: str | None = AS, db: Path = DB_OPTION):
    """Create a hardening plan from a scan's failing findings that have an automated fix."""
    store = Store(db)
    try:
        body, warns = hardening.build_plan(store, scan, group=group, assets=asset or None, rule_ids=rule or None,
                                           max_impact=max_impact, min_severity=min_severity)
        plan = hardening.create_plan(store, body, _actor(by))
    except ValueError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(2)
    for w in warns:
        console.print(f"[yellow]{w}[/yellow]")
    console.print(_plan_table(body))
    console.print(f"[green]{plan['id']}[/green] created, hash [bold]{plan['hash'][:12]}[/bold]. Someone else must approve it: "
                  f"infrashield harden approve {plan['id']}")


@harden_app.command("show")
def harden_show(plan_id: str, db: Path = DB_OPTION):
    import json
    p = Store(db).get_plan(plan_id)
    if not p:
        console.print("[red]unknown plan[/red]")
        raise typer.Exit(2)
    console.print(_plan_table(json.loads(p["body"])))
    console.print(f"{p['id']} status {p['status']}, hash {p['hash'][:12]}, created by {p['created_by']}, approved by {p['approved_by'] or '-'}")


@harden_app.command("approve")
def harden_approve(plan_id: str, by: str | None = AS, db: Path = DB_OPTION):
    """Approve a plan after reviewing it with `harden show`. The creator cannot approve their own plan."""
    import os
    try:
        p = hardening.approve_plan(Store(db), plan_id, _actor(by), allow_self=os.environ.get("INFRASHIELD_ALLOW_SELF_APPROVE") == "1")
    except ValueError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(2)
    console.print(f"[green]Approved {p['id']}[/green] (valid 24h). Hash to give the executor: [bold]{p['hash'][:12]}[/bold]")


def _print_reports(reports):
    t = Table("Asset", "Result", "Detail")
    colour = {"verified": "green", "dry_run": "cyan", "skipped": "yellow", "not_attempted": "yellow"}
    for r in reports:
        t.add_row(r.asset_id, f"[{colour.get(r.status, 'red')}]{r.status}[/]", r.detail)
        for i in r.items:
            t.add_row("", f"  {i.status}", f"{i.rule_id}: {i.detail}")
    console.print(t)


@harden_app.command("apply")
def harden_apply(plan_id: str, hash: str = typer.Option(..., "--hash", help="Plan hash (first 8+ chars) shown at approval"),
                 window: str | None = typer.Option(None, help="Maintenance window, e.g. 22:00-06:00"),
                 tz: str = typer.Option("UTC", envvar="INFRASHIELD_TZ", help="Window time zone, e.g. Asia/Kolkata"),
                 force_window: bool = typer.Option(False, "--force-window"), reason: str = typer.Option(""),
                 dry_run: bool = typer.Option(False, "--dry-run", help="Check each host and show what would change; changes nothing"),
                 batch_size: int = typer.Option(3), canary: str | None = typer.Option(None, help="Asset id to change first"),
                 by: str | None = AS, db: Path = DB_OPTION):
    """Apply an approved plan: canary host first, then batches; roll back on any failure."""
    store = Store(db)
    try:
        reports = asyncio.run(hardening.apply_plan(
            store, plan_id, hardening.SSHExecutor(engine.load_rules()), actor=_actor(by), expect_hash=hash, window=window, tz=tz,
            force_window=force_window, reason=reason, dry_run=dry_run, batch_size=batch_size, canary=canary))
    except ValueError as e:
        console.print(f"[red]Refused: {e}[/red]")
        raise typer.Exit(2)
    _print_reports(reports)
    raise typer.Exit(1 if any(r.status in ("failed", "rolled_back") for r in reports) else 0)


@harden_app.command("status")
def harden_status(plan_id: str, db: Path = DB_OPTION):
    store = Store(db)
    t = Table("Time", "Asset", "Rule", "Status", "Job", "Detail")
    for r in store.remediations(plan_id):
        t.add_row(r["ts"], r["asset_id"], r["rule_id"], r["status"], r["job_id"], r["detail"])
    console.print(t)


@harden_app.command("rollback")
def harden_rollback(plan_id: str, asset: str | None = typer.Option(None, "--asset"), by: str | None = AS, db: Path = DB_OPTION):
    """Roll back applied changes (needs remediation access to be enabled again on the host)."""
    store = Store(db)
    try:
        reports = asyncio.run(hardening.rollback_plan(store, plan_id, hardening.SSHExecutor(engine.load_rules()),
                                                      actor=_actor(by), asset_id=asset))
    except ValueError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(2)
    _print_reports(reports)
    raise typer.Exit(0 if all(r.status == "rolled_back" for r in reports) else 1)


@app.command()
def rules():
    """List loaded rules."""
    rs = engine.load_rules()
    t = Table("ID", "Severity", "Title")
    for r in rs:
        t.add_row(r.id, r.severity.value, r.title)
    console.print(t)
    console.print(f"{len(rs)} rules")


if __name__ == "__main__":
    app()
