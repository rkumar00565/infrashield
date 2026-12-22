"""Inventory of what runs where: host services/ports and Kubernetes nodes/pods/images.

Pure functions over collected facts, so they are testable without a live server.
Application-level vulnerabilities come from the Trivy adapter (tool == "trivy"); this module
only describes what is running and flags risky pod settings.
"""
from __future__ import annotations

import json
import re

from .models import Finding

APP_EXTRA_COLLECTORS = ["apps_services", "apps_versions", "k8s_master", "listening"]
_SYSTEM_SERVICES = re.compile(r"^(systemd-|dbus|getty|serial-getty|user@|polkit|chronyd|rsyslog|auditd|irqbalance|"
                              r"NetworkManager|firewalld|crond?|atd|lvm2|multipathd|tuned|gssproxy|sssd|qemu-guest)")


def k8s_master_kind(facts) -> str:
    """'k3s' | 'rke2' | 'kubeadm' when this host is a Kubernetes control-plane node, else ''."""
    f = facts.get("k8s_master")
    text = f.stdout if f and f.ok is not None and f.stdout else ""
    lines = {ln.strip() for ln in text.splitlines()}
    if "k3s active" in lines or "k3s-kubeconfig" in lines:
        return "k3s"
    if "rke2-server active" in lines or "rke2-kubeconfig" in lines:
        return "rke2"
    if "kubeadm-apiserver" in lines:
        return "kubeadm"
    return ""


def is_k8s_node(facts) -> bool:
    """Any Kubernetes node (control plane or worker): its kubelet/agent service is running."""
    f = facts.get("k8s_master")
    lines = {ln.strip() for ln in (f.stdout if f and f.stdout else "").splitlines()}
    return bool(lines & {"k3s active", "k3s-agent active", "rke2-server active", "rke2-agent active", "kubelet active"})


def host_inventory(facts) -> dict:
    def text(n: str) -> str:
        f = facts.get(n)
        return f.stdout if f else ""

    services = sorted({s.removesuffix(".service") for s in text("apps_services").split()
                       if s.endswith(".service") and not _SYSTEM_SERVICES.match(s)})
    ports = []
    for line in text("listening").splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] not in ("tcp", "udp"):
            continue
        proc = re.search(r'users:\(\("([^"]+)"', line)
        ports.append({"proto": parts[0], "address": parts[4], "process": proc.group(1) if proc else ""})
    versions = []
    for ln in text("apps_versions").splitlines():
        bits = ln.strip().split(None, 1)
        if bits:
            versions.append({"binary": bits[0], "package": bits[1].strip() if len(bits) > 1 else ""})
    return {"kind": "host", "services": services, "ports": ports[:200], "binaries": versions,
            "k8s_master": k8s_master_kind(facts), "k8s_node": is_k8s_node(facts)}


def _items(facts, name: str) -> list[dict]:
    f = facts.get(name)
    if not f or not f.ok:
        return []
    try:
        data = json.loads(f.stdout)
        return data if isinstance(data, list) else data.get("items", [])
    except (ValueError, AttributeError):
        return []


def _pod_state(pod: dict) -> str:
    phase = pod.get("status", {}).get("phase", "Unknown")
    for cs in pod.get("status", {}).get("containerStatuses") or []:
        w = (cs.get("state") or {}).get("waiting")
        t = (cs.get("state") or {}).get("terminated")
        if w and w.get("reason"):
            return w["reason"]
        if t and t.get("reason") and phase != "Succeeded":
            return t["reason"]
    return phase


def _image_flag(image: str) -> str:
    tag = image.rsplit("/", 1)[-1]
    if "@sha256:" in image:
        return ""
    if ":" not in tag:
        return "no tag (floats to latest)"
    return "uses :latest" if tag.endswith(":latest") else ""


def cluster_inventory(facts, findings: list[Finding]) -> dict:
    nodes = []
    for n in _items(facts, "k8s_nodes"):
        labels = n["metadata"].get("labels") or {}
        roles = sorted(k.split("/", 1)[1] for k in labels if k.startswith("node-role.kubernetes.io/")) or ["worker"]
        ready = next((c["status"] for c in n.get("status", {}).get("conditions", []) if c["type"] == "Ready"), "Unknown")
        info = n.get("status", {}).get("nodeInfo", {})
        ip = next((a["address"] for a in n.get("status", {}).get("addresses", []) if a["type"] == "InternalIP"), "")
        nodes.append({"name": n["metadata"]["name"], "roles": roles, "ready": ready == "True", "ip": ip,
                      "version": info.get("kubeletVersion", ""), "os": info.get("osImage", ""),
                      "runtime": info.get("containerRuntimeVersion", "")})
    # threat text per pod from failing findings whose evidence/actual names it
    fails = [f for f in findings if f.status.value == "FAIL"]
    pods, images = [], {}
    for p in _items(facts, "k8s_pods"):
        spec, meta = p.get("spec", {}), p["metadata"]
        ctrs = (spec.get("containers") or []) + (spec.get("initContainers") or [])
        flags = []
        if spec.get("hostNetwork"):
            flags.append("host network")
        if spec.get("hostPID"):
            flags.append("host PID")
        if any((c.get("securityContext") or {}).get("privileged") for c in ctrs):
            flags.append("privileged")
        if any("hostPath" in v for v in spec.get("volumes") or []):
            flags.append("host path mount")
        imgs = [c.get("image", "") for c in ctrs]
        for i in imgs:
            fl = _image_flag(i)
            if fl and fl not in flags:
                flags.append(fl)
            images.setdefault(i, {"image": i, "pods": 0, "flag": fl})["pods"] += 1
        ref = f"{meta['namespace']}/{meta['name']}"
        related = sorted({f.rule_id for f in fails if ref in f.actual or ref in f.evidence})
        restarts = sum(cs.get("restartCount", 0) for cs in p.get("status", {}).get("containerStatuses") or [])
        pods.append({"namespace": meta["namespace"], "name": meta["name"], "node": spec.get("nodeName", ""),
                     "state": _pod_state(p), "restarts": restarts, "images": imgs, "flags": flags, "rules": related})
    pods.sort(key=lambda p: (not p["flags"], p["namespace"], p["name"]))
    states: dict[str, int] = {}
    for p in pods:
        states[p["state"]] = states.get(p["state"], 0) + 1
    return {"kind": "cluster", "nodes": nodes, "pods": pods, "states": dict(sorted(states.items(), key=lambda kv: -kv[1])),
            "images": sorted(images.values(), key=lambda i: -i["pods"])}
