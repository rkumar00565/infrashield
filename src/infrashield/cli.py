"""InfraShield CLI."""
from __future__ import annotations

import asyncio
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from . import adapters, compare as comparing, connectivity, onboarding, engine, inventory, report as reporting, scan as scanner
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
                   user: str = typer.Option("infrashield"), source: str | None = typer.Option(None, "--source", help="Restrict logins to these IPs/CIDRs (comma-separated)")):
    """Write the reviewable root onboarding script for a client server."""
    try:
        out.write_text(onboarding.render_script(pubkey.read_text(), user, source), encoding="utf-8")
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
    raise typer.Exit(1 if n["new"] else (2 if (n["unknown"] or n["coverage_lost"] or n["hosts_not_compared"]) else 0))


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
