"""Read-only Kubernetes API collection.

Only list/get calls for the resource kinds in SPECS. Secrets and ConfigMaps are never
requested, and container env/envFrom are stripped before anything is evaluated.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import yaml

from .collectors import CLUSTER_FACTS, Fact
from .models import Cluster

SPECS = {
    "k8s_nodes": ("CoreV1Api", "list_node"),
    "k8s_namespaces": ("CoreV1Api", "list_namespace"),
    "k8s_pods": ("CoreV1Api", "list_pod_for_all_namespaces"),
    "k8s_services": ("CoreV1Api", "list_service_for_all_namespaces"),
    "k8s_serviceaccounts": ("CoreV1Api", "list_service_account_for_all_namespaces"),
    "k8s_clusterroles": ("RbacAuthorizationV1Api", "list_cluster_role"),
    "k8s_clusterrolebindings": ("RbacAuthorizationV1Api", "list_cluster_role_binding"),
    "k8s_roles": ("RbacAuthorizationV1Api", "list_role_for_all_namespaces"),
    "k8s_rolebindings": ("RbacAuthorizationV1Api", "list_role_binding_for_all_namespaces"),
    "k8s_networkpolicies": ("NetworkingV1Api", "list_network_policy_for_all_namespaces"),
    "k8s_ingresses": ("NetworkingV1Api", "list_ingress_for_all_namespaces"),
}
assert set(SPECS) | {"k8s_version"} == set(CLUSTER_FACTS)
FORBIDDEN_KINDS = ("secret", "configmap")
assert not any(k in name for name in SPECS for k in FORBIDDEN_KINDS)
TIMEOUT = 30


class ClusterUnreachable(Exception):
    pass


def validate_kubeconfig(path: str | Path, context: str | None = None) -> None:
    """Refuse kubeconfigs that could run local commands or skip TLS verification."""
    p = Path(path).expanduser()
    if not p.is_file():
        raise ValueError(f"kubeconfig not found: {p}")
    if p.stat().st_size > 1_000_000:
        raise ValueError("kubeconfig too large")
    cfg = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    if not isinstance(cfg, dict):
        raise ValueError("kubeconfig is not a mapping")
    for u in cfg.get("users") or []:
        user = u.get("user") or {}
        if "exec" in user:
            raise ValueError(f"user '{u.get('name')}' uses an exec credential plugin (runs local commands); use a token or client certificate")
        ap = user.get("auth-provider") or {}
        if ap and ("cmd-path" in (ap.get("config") or {})):
            raise ValueError(f"user '{u.get('name')}' uses an auth-provider command")
    for c in cfg.get("clusters") or []:
        if (c.get("cluster") or {}).get("insecure-skip-tls-verify"):
            raise ValueError(f"cluster '{c.get('name')}' disables TLS verification")
    if context and context not in [c.get("name") for c in cfg.get("contexts") or []]:
        raise ValueError(f"context '{context}' not in kubeconfig")


def _slim(obj: dict, keep_command: bool = False) -> dict:
    obj.get("metadata", {}).pop("managedFields", None)
    spec = obj.get("spec")
    if isinstance(spec, dict):
        for key in ("containers", "initContainers", "ephemeralContainers"):
            for c in spec.get(key) or []:
                c.pop("env", None)
                c.pop("envFrom", None)
                if not keep_command:
                    c.pop("command", None)
                    c.pop("args", None)
    st = obj.get("status")
    if isinstance(st, dict) and "nodeInfo" in st:          # Node: keep (versions, readiness, addresses)
        return obj
    if isinstance(spec, dict) and "containers" in spec and isinstance(st, dict):   # Pod: keep only phase and brief state
        brief = []
        for cs in st.get("containerStatuses") or []:
            state = {k: {"reason": (v or {}).get("reason")} for k, v in (cs.get("state") or {}).items() if k in ("waiting", "terminated")}
            brief.append({"restartCount": cs.get("restartCount", 0), "state": state})
        obj["status"] = {"phase": st.get("phase"), "containerStatuses": brief}
        return obj
    obj.pop("status", None)
    return obj


def _collect_sync(cluster: Cluster) -> dict[str, Fact]:
    from kubernetes import client, config

    validate_kubeconfig(cluster.kubeconfig, cluster.context)
    api = config.new_client_from_config(config_file=str(Path(cluster.kubeconfig).expanduser()), context=cluster.context)
    facts: dict[str, Fact] = {}
    try:
        v = client.VersionApi(api).get_code(_request_timeout=15)
        facts["k8s_version"] = Fact(json.dumps(api.sanitize_for_serialization(v)), ok=True)
    except Exception as e:  # noqa: BLE001
        raise ClusterUnreachable(f"{type(e).__name__}: {e}") from e
    for name, (api_cls, method) in SPECS.items():
        try:
            fn = getattr(getattr(client, api_cls)(api), method)
            items, token = [], None
            while True:
                kw = {"limit": 500, "_request_timeout": TIMEOUT}
                if token:
                    kw["_continue"] = token
                resp = fn(**kw)
                for it in resp.items:
                    d = api.sanitize_for_serialization(it)
                    pod_cp = name == "k8s_pods" and (d.get("metadata", {}).get("labels") or {}).get("component") == "kube-apiserver"
                    items.append(_slim(d, keep_command=pod_cp))
                token = resp.metadata._continue if resp.metadata else None
                if not token:
                    break
            facts[name] = Fact(json.dumps(items), ok=True)
        except Exception as e:  # noqa: BLE001 - a denied list becomes ERROR for dependent rules only
            facts[name] = Fact(ok=False, error=f"{type(e).__name__}: {str(e)[:150]}")
    return facts


async def collect_cluster(cluster: Cluster) -> dict[str, Fact]:
    return await asyncio.to_thread(_collect_sync, cluster)
