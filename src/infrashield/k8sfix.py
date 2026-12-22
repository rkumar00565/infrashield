"""Kubernetes fixes that look before they leap.

Every proposed change goes through four gates before anything is written:
  1. ANALYSE  - read-only facts decide a verdict: safe / confirm / blocked, with plain-language reasons.
  2. VALIDATE - at apply time the facts are re-read; if the situation changed the fix is skipped.
  3. DRY-RUN  - the API server validates the change (server-side dry run) before it is made for real.
  4. VERIFY   - after the change the API and the workload are checked; on doubt the change is rolled back.
'blocked' fixes are never applied by the tool: the reason and a suggestion are shown instead.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

PLATFORM_NS = {"kube-system", "kube-public", "kube-node-lease"}
BUILTIN_ANON_ROLES = {"system:public-info-viewer", "system:discovery", "system:basic-user"}
BASELINE_CAPS = {"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE", "SETFCAP",
                 "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"}
SAFE, CONFIRM, BLOCKED = "safe", "confirm", "blocked"
MODES = ("prompt", "auto_safe", "auto_all")
PSA_KEYS = ("enforce", "warn", "audit")

ADVICE = {  # rules that are never auto-fixed: why, and what to do
    "CLU-001": ("Removing cluster-admin from a subject can lock people or automation out of the cluster.",
                "Review each binding; replace cluster-admin with a narrower role, then delete the old binding."),
    "CLU-002": ("Wildcard roles are often used by controllers and operators; narrowing them blindly breaks those components.",
                "Replace '*' verbs/resources with the explicit list the application needs (check its documentation or audit log)."),
    "CLU-003": ("Roles that can read Secrets are usually needed by the workloads bound to them.",
                "Restrict to named Secrets with resourceNames, or move the workload to its own namespace-scoped role."),
    "CLU-005": ("Workloads using the default service account may rely on the permissions granted to it.",
                "Create a dedicated service account for each app, grant it only what it needs, then remove the binding to 'default'."),
    "CLU-007": ("A default-deny NetworkPolicy stops all traffic that is not explicitly allowed; applying it blind will break applications.",
                "Start by listing who talks to whom, add allow rules per app, then add default-deny last."),
    "CLU-009": ("Privileged containers usually need the privilege (CNI, storage, monitoring agents). Removing it can crash them.",
                "Ask the owner whether it is required. If not, remove 'privileged: true' and add only the specific capabilities needed."),
    "CLU-010": ("Pods sharing host PID/IPC are normally node agents; changing them stops monitoring or networking.",
                "Confirm the owner needs it. If not, set hostPID/hostIPC to false in the workload spec."),
    "CLU-011": ("Host networking is needed by some system pods and ingress controllers; switching it off changes their ports and addresses.",
                "Use a Service or Ingress instead of host networking when the app allows it."),
    "CLU-012": ("hostPath mounts are used for logs, sockets and node agents; removing them breaks those paths.",
                "Replace with a PersistentVolume, emptyDir or a read-only hostPath limited to one directory."),
    "CLU-013": ("Images built to run as root may fail to start as a normal user (file permissions, ports below 1024).",
                "Rebuild the image to use a non-root user, then set runAsNonRoot: true and a runAsUser."),
    "CLU-015": ("Added capabilities such as NET_ADMIN or SYS_ADMIN are often required by network and storage tooling.",
                "Drop all capabilities and add back only what the container really needs."),
    "CLU-016": ("Pinning images needs a decision about which version to run; guessing could roll the app back or forward.",
                "Pin each image to a specific version or digest in your deployment manifests."),
    "CLU-017": ("Moving workloads out of 'default' changes their DNS names and what depends on them.",
                "Create a named namespace and redeploy the workload there."),
    "CLU-018": ("NodePort services may be what external clients use today.",
                "Put an Ingress or LoadBalancer in front, move clients over, then switch the Service to ClusterIP."),
    "CLU-019": ("Enabling TLS needs a certificate; without one the ingress would stop serving traffic.",
                "Install cert-manager or provide a certificate Secret, then add a tls: section to the Ingress."),
    "CLU-020": ("Upgrading Kubernetes is a planned change with node drains and possible API removals.",
                "Plan an upgrade to a supported version (test in staging, read the release notes for removed APIs)."),
}


@dataclass
class Proposal:
    key: str
    rule_id: str
    title: str
    kind: str          # Namespace | ServiceAccount | ClusterRoleBinding | Deployment | StatefulSet | DaemonSet | advice
    namespace: str
    name: str
    verdict: str
    reasons: list[str] = field(default_factory=list)
    suggestion: str = ""
    op: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


# ------------------------------------------------------------------ analysis (pure, read-only)
def _owner_workload(pod: dict) -> tuple[str, str] | None:
    refs = pod["metadata"].get("ownerReferences") or []
    for r in refs:
        if r.get("kind") in ("StatefulSet", "DaemonSet"):
            return r["kind"], r["name"]
        if r.get("kind") == "ReplicaSet":
            m = re.match(r"^(.*)-[a-z0-9]{6,10}$", r["name"])
            if m:
                return "Deployment", m.group(1)
    return None


def _containers(pod: dict):
    spec = pod.get("spec") or {}
    return (spec.get("containers") or []) + (spec.get("initContainers") or [])


def _baseline_violations(pod: dict) -> list[str]:
    spec, out = pod.get("spec") or {}, []
    for flag in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.get(flag):
            out.append(flag)
    if any("hostPath" in v for v in spec.get("volumes") or []):
        out.append("hostPath volume")
    for c in _containers(pod):
        sc = c.get("securityContext") or {}
        if sc.get("privileged"):
            out.append("privileged container")
        added = {str(x).upper() for x in (sc.get("capabilities") or {}).get("add") or []}
        if added - BASELINE_CAPS:
            out.append("extra capabilities " + ",".join(sorted(added - BASELINE_CAPS)))
        if any(p.get("hostPort") for p in c.get("ports") or []):
            out.append("hostPort")
    return sorted(set(out))


MANAGED_PREFIXES = ("cattle-", "fleet-", "cluster-fleet-", "c-", "p-", "user-", "local")


def _managed(name: str, labels: dict) -> bool:
    """Namespaces owned by a platform (Rancher etc.) are recreated and relabelled by it; never treat them as 'safe'."""
    return name.startswith(MANAGED_PREFIXES) or any("cattle.io" in k or k.endswith("managed-by") for k in labels)


def analyze(facts: dict, failing_rules: set[str] | None = None) -> list[Proposal]:
    """facts: name -> parsed list (see load_facts). failing_rules: rule ids failing in the latest scan (for advice)."""
    pods = facts.get("k8s_pods") or []
    out: list[Proposal] = []
    nslabels = {n["metadata"]["name"]: (n["metadata"].get("labels") or {}) for n in facts.get("k8s_namespaces") or []}

    # CLU-008: Pod Security labels
    for ns in facts.get("k8s_namespaces") or []:
        n = ns["metadata"]["name"]
        labels = ns["metadata"].get("labels") or {}
        if "pod-security.kubernetes.io/enforce" in labels:
            continue
        key = f"CLU-008:Namespace:{n}"
        title = f"Add Pod Security labels to namespace {n}"
        if n in PLATFORM_NS:
            out.append(Proposal(key, "CLU-008", title, "Namespace", "", n, BLOCKED,
                                ["System namespace managed by Kubernetes itself; enforcing a policy here can stop core components."],
                                "Leave as is. Platform namespaces legitimately need privileged pods."))
            continue
        bad = {}
        for p in pods:
            if p["metadata"].get("namespace") == n:
                v = _baseline_violations(p)
                if v:
                    bad[p["metadata"]["name"]] = v
        if bad:
            sample = "; ".join(f"{k}: {', '.join(v)}" for k, v in list(bad.items())[:3])
            out.append(Proposal(key, "CLU-008", title, "Namespace", "", n, CONFIRM,
                                [f"{len(bad)} running pod(s) would violate the 'baseline' standard ({sample}).",
                                 "Enforcing it would reject these pods the next time they are recreated, so the app could fail to restart.",
                                 "Safe alternative applied here: 'warn' and 'audit' labels only. Nothing is blocked; violations are reported."],
                                "Fix the listed pods first, then enforce 'baseline'. Until then the finding stays open.",
                                {"type": "label_ns", "labels": {"pod-security.kubernetes.io/warn": "baseline",
                                                                "pod-security.kubernetes.io/audit": "baseline"}}))
        else:
            cnt = sum(1 for p in pods if p["metadata"].get("namespace") == n)
            managed = _managed(n, labels)
            verdict = SAFE if cnt and not managed else CONFIRM
            why = [f"All {cnt} running pod(s) already meet the 'baseline' standard, so enforcing it breaks nothing today."
                   if cnt else "The namespace has no running pods, so nothing can break today, but pods created later (jobs, new apps) could be rejected.",
                   "New pods that break the standard will be rejected (that is the purpose)."]
            if managed:
                why.append("This namespace looks managed by a platform (for example Rancher). It may create jobs or pods later that need more "
                           "privileges than 'baseline' allows, and it may overwrite the labels.")
            out.append(Proposal(key, "CLU-008", title, "Namespace", "", n, verdict, why,
                                "",
                                {"type": "label_ns", "labels": {"pod-security.kubernetes.io/enforce": "baseline",
                                                                "pod-security.kubernetes.io/warn": "baseline",
                                                                "pod-security.kubernetes.io/audit": "baseline"}}))

    # CLU-006: default service account token auto-mount
    bindings = (facts.get("k8s_rolebindings") or []) + (facts.get("k8s_clusterrolebindings") or [])
    for sa in facts.get("k8s_serviceaccounts") or []:
        n, ns = sa["metadata"]["name"], sa["metadata"]["namespace"]
        if n != "default" or sa.get("automountServiceAccountToken") is False:
            continue
        key = f"CLU-006:ServiceAccount:{ns}/default"
        title = f"Stop auto-mounting API tokens for the default service account in {ns}"
        if ns in PLATFORM_NS:
            out.append(Proposal(key, "CLU-006", title, "ServiceAccount", ns, n, BLOCKED,
                                ["System namespace; core components may use this account."], "Leave as is."))
            continue
        users = [p["metadata"]["name"] for p in pods if p["metadata"].get("namespace") == ns
                 and ((p.get("spec") or {}).get("serviceAccountName") or "default") == "default"]
        has_rbac = any(sub.get("kind") == "ServiceAccount" and sub.get("name") == "default" and
                       (sub.get("namespace") == ns or b["metadata"].get("namespace") == ns)
                       for b in bindings for sub in b.get("subjects") or [])
        op = {"type": "sa_automount"}
        if not users:
            managed = _managed(ns, nslabels.get(ns, {}))
            out.append(Proposal(key, "CLU-006", title, "ServiceAccount", ns, n, CONFIRM if managed else SAFE,
                                ["No running pod in this namespace uses the default service account, so nothing depends on its token."]
                                + (["The namespace looks platform-managed; its controllers may create pods later that expect the token."] if managed else []),
                                "", op))
        elif has_rbac:
            out.append(Proposal(key, "CLU-006", title, "ServiceAccount", ns, n, BLOCKED,
                                [f"{len(users)} pod(s) use this account AND it has permissions granted to it ({', '.join(users[:3])}).",
                                 "They probably call the Kubernetes API with that token; they would lose access when restarted."],
                                "Give each app its own service account with the permissions it needs, then disable auto-mount on 'default'."))
        else:
            out.append(Proposal(key, "CLU-006", title, "ServiceAccount", ns, n, CONFIRM,
                                [f"{len(users)} pod(s) use this account ({', '.join(users[:3])}). It has no extra permissions, "
                                 "so the token only allows basic discovery.",
                                 "Running pods keep their token. Pods created after the change will not get one; an app that calls the API "
                                 "just to discover things could fail on restart."], "", op))

    # CLU-004: anonymous access
    roles = {r["metadata"]["name"]: r for r in facts.get("k8s_clusterroles") or []}
    for b in facts.get("k8s_clusterrolebindings") or []:
        subs = [s["name"] for s in b.get("subjects") or [] if s.get("name") in ("system:anonymous", "system:unauthenticated")]
        role = (b.get("roleRef") or {}).get("name", "")
        if not subs or role == "system:public-info-viewer":
            continue
        name = b["metadata"]["name"]
        key = f"CLU-004:ClusterRoleBinding:{name}"
        title = f"Remove anonymous access granted by binding {name}"
        rules = (roles.get(role) or {}).get("rules") or []
        desc = "; ".join(f"{','.join(r.get('verbs') or [])} {','.join((r.get('resources') or r.get('nonResourceURLs') or []))}" for r in rules[:3])
        if role in BUILTIN_ANON_ROLES or name.startswith("system:"):
            out.append(Proposal(key, "CLU-004", title, "ClusterRoleBinding", "", name, BLOCKED,
                                [f"Built-in Kubernetes binding ({role}); the API server recreates it and health checks/discovery can depend on it."],
                                "Leave as is unless you know your clients never use anonymous discovery."))
        else:
            out.append(Proposal(key, "CLU-004", title, "ClusterRoleBinding", "", name, CONFIRM,
                                [f"Role '{role}' gives unauthenticated clients: {desc or 'unknown rules'}.",
                                 "Load-balancer health checks, monitoring probes or webhooks may be using this without credentials; "
                                 "they would get 401/403 after removal."],
                                "Give those clients a token/certificate first. The binding is saved and can be restored with one click.",
                                {"type": "delete_crb"}))

    # CLU-014: allowPrivilegeEscalation
    groups: dict[tuple[str, str, str], list[dict]] = {}
    blocked: list[Proposal] = []
    for p in pods:
        ns = p["metadata"].get("namespace", "")
        for c in (p.get("spec") or {}).get("containers") or []:
            sc = c.get("securityContext") or {}
            if sc.get("allowPrivilegeEscalation") is False:
                continue
            owner = _owner_workload(p)
            pname = p["metadata"]["name"]
            if ns in PLATFORM_NS:
                continue
            key = f"CLU-014:Pod:{ns}/{pname}"
            if not owner:
                if not any(b.key == key for b in blocked):
                    blocked.append(Proposal(key, "CLU-014", f"Disable privilege escalation in pod {ns}/{pname}", "Pod", ns, pname, BLOCKED,
                                            ["Not managed by a Deployment/StatefulSet/DaemonSet (bare pod or Job); changing it means deleting and recreating it."],
                                            "Change the manifest you deployed it from and redeploy."))
                continue
            groups.setdefault((owner[0], ns, owner[1]), []).append({"pod": pname, "container": c, "sc": sc})
    for (kind, ns, wname), items in sorted(groups.items()):
        key = f"CLU-014:{kind}:{ns}/{wname}"
        title = f"Disable privilege escalation in {kind} {ns}/{wname}"
        names = sorted({i["container"]["name"] for i in items})
        conflicts = [i["container"]["name"] for i in items
                     if i["sc"].get("privileged") or "SYS_ADMIN" in {str(x).upper() for x in (i["sc"].get("capabilities") or {}).get("add") or []}]
        if conflicts:
            out.append(Proposal(key, "CLU-014", title, kind, ns, wname, BLOCKED,
                                [f"Container(s) {', '.join(sorted(set(conflicts)))} are privileged or add SYS_ADMIN; Kubernetes rejects "
                                 "allowPrivilegeEscalation=false together with those."],
                                "Remove the privilege/capability first (see CLU-009/CLU-015), then this can be applied."))
            continue
        out.append(Proposal(key, "CLU-014", title, kind, ns, wname, CONFIRM,
                            [f"Triggers a rolling restart of the pods of {kind} '{wname}' (containers: {', '.join(names)}).",
                             "Apps that rely on setuid programs (sudo, ping, su) may fail to start; with one replica expect a brief interruption.",
                             "The change is checked by the API server first, then the rollout is watched and reverted automatically if pods do not become ready."],
                            "", {"type": "workload_privesc", "containers": names}))
    out.extend(blocked)

    # advice-only rules from the latest scan
    done = {p.rule_id for p in out}
    for rid in sorted(failing_rules or ()):
        if rid in ADVICE and not any(p.rule_id == rid for p in out if p.kind != "advice"):
            why, sug = ADVICE[rid]
            out.append(Proposal(f"{rid}:advice", rid, ADVICE_TITLES.get(rid, rid), "advice", "", "", BLOCKED, [why], sug))
    order = {SAFE: 0, CONFIRM: 1, BLOCKED: 2}
    out.sort(key=lambda p: (order[p.verdict], p.rule_id, p.key))
    return out


ADVICE_TITLES = {k: None for k in ADVICE}


def _titles() -> None:
    from . import engine
    for r in engine.load_rules():
        if r.id in ADVICE_TITLES:
            ADVICE_TITLES[r.id] = r.title


_titles()


def select(proposals: list[Proposal], mode: str, chosen: set[str] | None = None) -> list[Proposal]:
    """Which proposals may be applied under this mode. Blocked ones never are."""
    if mode not in MODES:
        raise ValueError("unknown mode")
    ok = [p for p in proposals if p.verdict != BLOCKED and p.op]
    if mode == "prompt":
        return [p for p in ok if p.key in (chosen or set())]
    if mode == "auto_safe":
        return [p for p in ok if p.verdict == SAFE]
    return ok


# ------------------------------------------------------------------ live operations
class KubeOps:
    """The only code that writes to the cluster (uses a separate, opt-in write kubeconfig)."""

    def __init__(self, kubeconfig: str, context: str | None):
        from kubernetes import client, config
        self.c = client
        self.api = config.new_client_from_config(config_file=str(Path(kubeconfig).expanduser()), context=context)
        self.core, self.apps, self.rbac = client.CoreV1Api(self.api), client.AppsV1Api(self.api), client.RbacAuthorizationV1Api(self.api)

    def _s(self, o):
        return self.api.sanitize_for_serialization(o)

    def read(self, kind: str, ns: str, name: str) -> dict:
        m = {"Namespace": lambda: self.core.read_namespace(name), "ServiceAccount": lambda: self.core.read_namespaced_service_account(name, ns),
             "ClusterRoleBinding": lambda: self.rbac.read_cluster_role_binding(name),
             "Deployment": lambda: self.apps.read_namespaced_deployment(name, ns), "StatefulSet": lambda: self.apps.read_namespaced_stateful_set(name, ns),
             "DaemonSet": lambda: self.apps.read_namespaced_daemon_set(name, ns)}
        return self._s(m[kind]())

    def patch(self, kind: str, ns: str, name: str, body: dict, dry_run: bool = False) -> dict:
        kw = {"dry_run": "All"} if dry_run else {}
        m = {"Namespace": lambda: self.core.patch_namespace(name, body, **kw),
             "ServiceAccount": lambda: self.core.patch_namespaced_service_account(name, ns, body, **kw),
             "Deployment": lambda: self.apps.patch_namespaced_deployment(name, ns, body, **kw),
             "StatefulSet": lambda: self.apps.patch_namespaced_stateful_set(name, ns, body, **kw),
             "DaemonSet": lambda: self.apps.patch_namespaced_daemon_set(name, ns, body, **kw)}
        return self._s(m[kind]())

    def delete(self, kind: str, ns: str, name: str) -> None:
        assert kind == "ClusterRoleBinding"
        self.rbac.delete_cluster_role_binding(name)

    def create(self, kind: str, ns: str, body: dict) -> None:
        assert kind == "ClusterRoleBinding"
        self.rbac.create_cluster_role_binding(body)

    def api_ok(self) -> bool:
        try:
            self.c.VersionApi(self.api).get_code(_request_timeout=10)
            return True
        except Exception:  # noqa: BLE001
            return False

    def rollout_ready(self, kind: str, ns: str, name: str, timeout: int = 120) -> tuple[bool, str]:
        end = time.time() + timeout
        last = "no status"
        while time.time() < end:
            o = self.read(kind, ns, name)
            st, spec = o.get("status") or {}, o.get("spec") or {}
            gen_ok = st.get("observedGeneration", 0) >= o["metadata"].get("generation", 0)
            if kind == "DaemonSet":
                want = st.get("desiredNumberScheduled", 0)
                done = st.get("updatedNumberScheduled", 0) == want and st.get("numberAvailable", 0) == want
            else:
                want = spec.get("replicas", 1)
                done = st.get("updatedReplicas", 0) == want and st.get("readyReplicas", 0) == want and st.get("replicas", 0) == want
            last = f"{st.get('readyReplicas', st.get('numberAvailable', 0))}/{want} ready"
            if gen_ok and done:
                return True, last
            time.sleep(3)
        return False, f"not ready after {timeout}s ({last})"


def _body_for(p: Proposal, before: dict | None) -> dict:
    t = p.op["type"]
    if t == "label_ns":
        return {"metadata": {"labels": p.op["labels"]}}
    if t == "sa_automount":
        return {"automountServiceAccountToken": False}
    if t == "workload_privesc":
        return {"spec": {"template": {"spec": {"containers": [{"name": n, "securityContext": {"allowPrivilegeEscalation": False}}
                                                              for n in p.op["containers"]]}}}}
    raise ValueError(t)


def _undo_body(p: Proposal, before: dict) -> dict:
    t = p.op["type"]
    if t == "label_ns":
        old = (before.get("metadata", {}).get("labels") or {})
        return {"metadata": {"labels": {k: old.get(k) for k in p.op["labels"]}}}
    if t == "sa_automount":
        return {"automountServiceAccountToken": before.get("automountServiceAccountToken")}
    if t == "workload_privesc":
        cs = {c["name"]: c for c in before["spec"]["template"]["spec"]["containers"]}
        return {"spec": {"template": {"spec": {"containers": [
            {"name": n, "securityContext": {"allowPrivilegeEscalation": (cs.get(n, {}).get("securityContext") or {}).get("allowPrivilegeEscalation")}}
            for n in p.op["containers"]]}}}}
    raise ValueError(t)


def _snapshot(p: Proposal, before: dict) -> dict:
    keep = {"metadata": {"labels": (before.get("metadata", {}).get("labels") or {})}}
    t = p.op["type"]
    if t == "label_ns":
        return keep
    if t == "sa_automount":
        return {"automountServiceAccountToken": before.get("automountServiceAccountToken")}
    if t == "workload_privesc":
        return {"spec": {"template": {"spec": {"containers": [
            {"name": c["name"], "securityContext": {"allowPrivilegeEscalation": (c.get("securityContext") or {}).get("allowPrivilegeEscalation")}}
            for c in before["spec"]["template"]["spec"]["containers"]]}}}, "replicas": before["spec"].get("replicas")}
    if t == "delete_crb":
        b = dict(before)
        b["metadata"] = {k: v for k, v in before["metadata"].items() if k in ("name", "labels", "annotations")}
        return b
    raise ValueError(t)


@dataclass
class Result:
    key: str
    title: str
    status: str   # applied | skipped | failed | rolled_back
    message: str
    change_id: int | None = None


def apply(ops, store, cluster_id: str, actor: str, proposals: list[Proposal], fresh: dict[str, Proposal], on_step=None) -> list[Result]:
    """Apply already-selected proposals. `fresh` is the re-analysis done just now (gate 2)."""
    results: list[Result] = []
    if not ops.api_ok():
        return [Result(p.key, p.title, "skipped", "cluster API not reachable; nothing changed") for p in proposals]
    for idx, p in enumerate(proposals, 1):
        if on_step:
            if idx > 1:
                on_step(idx - 1, len(proposals), proposals[idx - 2], results[-1])
            on_step(idx, len(proposals), p, None)
        f = fresh.get(p.key)
        if f is None or f.verdict == BLOCKED or f.op != p.op:
            why = "no longer needed" if f is None else "the situation changed: " + (f.reasons[0] if f.reasons else "now blocked")
            results.append(Result(p.key, p.title, "skipped", why + ". Nothing was changed."))
            continue
        try:
            before = ops.read(p.kind, p.namespace, p.name)
            snap = _snapshot(p, before)
            if p.op["type"] == "delete_crb":
                cid = store.record_k8s_change(cluster_id, actor, p.key, p.title, snap, "applying")
                ops.delete(p.kind, p.namespace, p.name)
                ok, msg = ops.api_ok(), "binding removed"
            else:
                body = _body_for(p, before)
                try:
                    ops.patch(p.kind, p.namespace, p.name, body, dry_run=True)
                except Exception as e:  # noqa: BLE001
                    results.append(Result(p.key, p.title, "skipped", f"the cluster rejected this change in a dry run, nothing changed: {str(e)[:160]}"))
                    continue
                cid = store.record_k8s_change(cluster_id, actor, p.key, p.title, snap, "applying")
                ops.patch(p.kind, p.namespace, p.name, body)
                ok, msg = ops.api_ok(), "change applied"
                if ok and p.kind in ("Deployment", "StatefulSet", "DaemonSet"):
                    ok, msg = ops.rollout_ready(p.kind, p.namespace, p.name)
                    msg = "rollout healthy: " + msg if ok else msg
            if ok:
                store.set_k8s_change_status(cid, "applied")
                store.audit(actor, "k8s.fix", f"{cluster_id} {p.key}")
                results.append(Result(p.key, p.title, "applied", msg, cid))
            else:
                err = _revert(ops, p, snap)
                store.set_k8s_change_status(cid, "rolled_back" if not err else "failed")
                store.audit(actor, "k8s.fix.rollback", f"{cluster_id} {p.key}")
                results.append(Result(p.key, p.title, "rolled_back" if not err else "failed",
                                      f"{msg}. Reverted automatically." if not err else f"{msg}. AUTOMATIC REVERT FAILED: {err}", cid))
        except Exception as e:  # noqa: BLE001
            results.append(Result(p.key, p.title, "failed", f"{type(e).__name__}: {str(e)[:200]}"))
    if on_step and proposals and results:
        on_step(len(proposals), len(proposals), proposals[-1], results[-1])
    return results


def _revert(ops, p: Proposal, snap: dict) -> str:
    try:
        if p.op["type"] == "delete_crb":
            ops.create("ClusterRoleBinding", "", snap)
        else:
            ops.patch(p.kind, p.namespace, p.name, _undo_body(p, snap if p.op["type"] != "label_ns" else {"metadata": snap["metadata"]}))
        return ""
    except Exception as e:  # noqa: BLE001
        return f"{type(e).__name__}: {str(e)[:150]}"


def rollback_change(ops, store, change: dict, actor: str) -> str:
    """Undo a recorded change. Returns '' on success or an error text."""
    key = change["proposal_key"]
    rid, kind, rest = key.split(":", 2)
    ns, _, name = rest.rpartition("/") if "/" in rest else ("", "", rest)
    snap = json.loads(change["before"])
    if kind == "ClusterRoleBinding":
        try:
            ops.create(kind, "", snap)
        except Exception as e:  # noqa: BLE001
            return f"{type(e).__name__}: {str(e)[:150]}"
    else:
        op = {"CLU-008": {"type": "label_ns", "labels": {k: None for k in
                          ("pod-security.kubernetes.io/enforce", "pod-security.kubernetes.io/warn", "pod-security.kubernetes.io/audit")}},
              "CLU-006": {"type": "sa_automount"},
              "CLU-014": {"type": "workload_privesc", "containers": [c["name"] for c in (snap.get("spec", {}).get("template", {}).get("spec", {}).get("containers") or [])]}}[rid]
        p = Proposal(key, rid, "", kind, ns, name, SAFE, op=op)
        if rid == "CLU-008":
            body = {"metadata": {"labels": {k: (snap["metadata"]["labels"] or {}).get(k) for k in op["labels"]}}}
        else:
            body = _undo_body(p, snap if rid != "CLU-006" else snap)
        try:
            ops.patch(kind, ns, name, body)
        except Exception as e:  # noqa: BLE001
            return f"{type(e).__name__}: {str(e)[:150]}"
    store.set_k8s_change_status(change["id"], "undone")
    store.audit(actor, "k8s.fix.undo", f"{change['cluster_id']} {key}")
    return ""


def load_facts(cluster) -> dict:
    """Fresh read-only facts for a cluster, parsed."""
    from . import k8s
    raw = k8s._collect_sync(cluster)
    return {k: (json.loads(f.stdout) if f.ok and k != "k8s_version" else None) for k, f in raw.items()}


# ------------------------------------------------------------------ four-eyes requests
APPROVAL_VALID_HOURS = 24


def _hash(body: dict) -> str:
    import hashlib
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def create_request(store, cluster_id: str, mode: str, chosen: list[Proposal], actor: str) -> int:
    """Pin the exact fixes (key + operation) a person asked for. Nothing is changed yet."""
    if not chosen:
        raise ValueError("nothing selected")
    body = {"cluster": cluster_id, "items": [{"key": p.key, "title": p.title, "verdict": p.verdict, "op": p.op} for p in chosen]}
    rid = store.add_k8s_request(cluster_id, mode, json.dumps(body, sort_keys=True), _hash(body), actor)
    store.audit(actor, "k8s.request", f"{cluster_id} #{rid} n={len(chosen)} mode={mode}")
    return rid


def _load(store, rid: int, cluster_id: str) -> dict:
    r = store.get_k8s_request(rid)
    if not r or r["cluster_id"] != cluster_id:
        raise ValueError("unknown request")
    if _hash(json.loads(r["body"])) != r["hash"]:
        raise ValueError("stored request does not match its hash; refusing")
    return r


def approve_request(store, cluster_id: str, rid: int, actor: str, allow_self: bool = False) -> None:
    r = _load(store, rid, cluster_id)
    if r["status"] != "proposed":
        raise ValueError(f"request is {r['status']}; cannot approve")
    if actor == r["created_by"] and not allow_self:
        raise ValueError("the person who requested these fixes cannot approve them (four-eyes rule)")
    store.update_k8s_request(rid, "approved", approver=actor)
    store.audit(actor, "k8s.approve", f"{cluster_id} #{rid} {r['hash'][:12]}")


def reject_request(store, cluster_id: str, rid: int, actor: str, note: str = "") -> None:
    r = _load(store, rid, cluster_id)
    if r["status"] not in ("proposed", "approved"):
        raise ValueError(f"request is {r['status']}")
    store.update_k8s_request(rid, "rejected", note=note[:200])
    store.audit(actor, "k8s.reject", f"{cluster_id} #{rid}")


def approved_items(store, cluster_id: str, rid: int, now=None) -> list[Proposal]:
    """The pinned proposals of an approved, unexpired request (raises otherwise)."""
    from datetime import datetime, timedelta, timezone
    r = _load(store, rid, cluster_id)
    if r["status"] != "approved":
        raise ValueError(f"request is {r['status']}; it must be approved first")
    now = now or datetime.now(timezone.utc)
    when = datetime.fromisoformat(r["approved_at"].replace("Z", "+00:00"))
    if now - when > timedelta(hours=APPROVAL_VALID_HOURS):
        store.update_k8s_request(rid, "expired")
        raise ValueError("approval is older than 24 hours; request and approve again")
    return [Proposal(i["key"], i["key"].split(":")[0], i["title"], i["key"].split(":")[1], *_ns_name(i["key"]), i["verdict"], op=i["op"])
            for i in json.loads(r["body"])["items"]]


def _ns_name(key: str) -> tuple[str, str]:
    rest = key.split(":", 2)[2]
    ns, _, name = rest.rpartition("/")
    return (ns, name)
