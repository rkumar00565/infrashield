"""Scan runner: connect, collect, evaluate, persist. Bounded concurrency, per-host isolation."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass

from . import adapters, appinv, collectors, connectivity, engine, k8s
from .models import Asset, Cluster, Finding
from .store import Store


@dataclass
class HostResult:
    asset_id: str
    reachable: bool
    detail: str = ""
    findings: list[Finding] | None = None
    inventory: dict | None = None


async def gather_facts(conn, rules) -> dict:
    """Detect services first, then collect only what the applicable host rules need."""
    facts = await collectors.collect(conn, ["roles"])
    roles = engine.roles_from(facts)
    active = [r for r in rules if engine.target_of(r) == "host" and engine.applicable(r, roles) is True]
    wanted = [n for n in engine.needed_collectors(active) if n not in facts]
    facts.update(await collectors.collect(conn, wanted))
    return facts


async def scan_asset(asset: Asset, rules, tools: tuple[str, ...] = ()) -> HostResult:
    try:
        conn = await connectivity.connect(asset)
    except Exception as e:  # noqa: BLE001 - unreachable hosts are recorded, never marked compliant
        return HostResult(asset.id, False, f"{type(e).__name__}: {e}")
    try:
        facts = await gather_facts(conn, rules)
        found = engine.evaluate(asset, facts, rules)
        facts.update(await collectors.collect(conn, [n for n in appinv.APP_EXTRA_COLLECTORS if n not in facts]))
        inv = appinv.host_inventory(facts)
        for tool in tools:
            if tool == "kube-bench" and not inv.get("k8s_node"):
                continue                                            # the CIS Kubernetes benchmark only applies to nodes
            found += await adapters.run_adapter(conn, asset, tool)
        if "trivy" in tools and inv.get("k8s_node"):          # a Kubernetes node: also scan its container images
            found += await adapters.run_adapter(conn, asset, "trivy-images")
        return HostResult(asset.id, True, findings=found, inventory=inv)
    finally:
        conn.close()


async def scan_cluster(cluster: Cluster, rules) -> HostResult:
    try:
        facts = await k8s.collect_cluster(cluster)
    except Exception as e:  # noqa: BLE001 - unreachable or invalid clusters are recorded, never marked compliant
        return HostResult(cluster.id, False, f"{type(e).__name__}: {e}")
    found = engine.evaluate(cluster, facts, rules, target="cluster")
    return HostResult(cluster.id, True, findings=found, inventory=appinv.cluster_inventory(facts, found))


async def scan_clusters(clusters: list[Cluster], rules, concurrency: int = 3, on_done=None) -> list[HostResult]:
    sem = asyncio.Semaphore(concurrency)

    async def one(c: Cluster) -> HostResult:
        async with sem:
            r = await scan_cluster(c, rules)
            if on_done:
                on_done(r)
            return r

    return await asyncio.gather(*(one(c) for c in clusters))


async def scan_all(assets: list[Asset], rules, concurrency: int = 10, tools: tuple[str, ...] = (), on_done=None) -> list[HostResult]:
    sem = asyncio.Semaphore(concurrency)

    async def one(a: Asset) -> HostResult:
        async with sem:
            r = await scan_asset(a, rules, tools)
            if on_done:
                on_done(r)
            return r

    return await asyncio.gather(*(one(a) for a in assets))


def persist(store: Store, profile: str, results: list[HostResult], tools: tuple[str, ...] = ()) -> int:
    scan_id = store.start_scan(profile, tools)
    for r in results:
        store.add_scan_host(scan_id, r.asset_id, r.reachable, r.detail)
        for f in r.findings or []:
            store.add_finding(scan_id, f)
        if r.inventory:
            store.add_inventory(scan_id, r.asset_id, r.inventory)
    store.audit("cli", "scan.complete", f"scan {scan_id}: {len(results)} hosts")
    return scan_id
