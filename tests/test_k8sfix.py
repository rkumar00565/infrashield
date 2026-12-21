import copy
import json

import pytest

from infrashield import k8sfix
from infrashield.k8sfix import BLOCKED, CONFIRM, SAFE
from infrashield.store import Store


def ns(name, labels=None):
    return {"metadata": {"name": name, "labels": labels or {}}}


def pod(name, namespace, owner=None, sa=None, **spec):
    md = {"name": name, "namespace": namespace}
    if owner:
        md["ownerReferences"] = [{"kind": owner[0], "name": owner[1]}]
    c = spec.pop("container", {"name": "app", "image": "x:1"})
    s = {"containers": [c], **spec}
    if sa:
        s["serviceAccountName"] = sa
    return {"metadata": md, "spec": s}


FACTS = {
    "k8s_namespaces": [ns("kube-system"), ns("clean"), ns("agents"), ns("empty"), ns("done", {"pod-security.kubernetes.io/enforce": "baseline"})],
    "k8s_pods": [
        pod("a-1", "clean", ("ReplicaSet", "web-5d8f7c9b6"), container={"name": "app", "image": "x:1"}),
        pod("n-1", "agents", ("DaemonSet", "node-agent"), hostNetwork=True,
            container={"name": "agent", "image": "x:1", "securityContext": {"privileged": True}}),
        pod("bare", "clean"),
    ],
    "k8s_serviceaccounts": [{"metadata": {"name": "default", "namespace": n}} for n in ("clean", "agents", "empty", "kube-system")],
    "k8s_rolebindings": [], "k8s_clusterroles": [{"metadata": {"name": "probe"}, "rules": [{"verbs": ["get"], "nonResourceURLs": ["/healthz"]}]}],
    "k8s_clusterrolebindings": [
        {"metadata": {"name": "anon-probe"}, "roleRef": {"name": "probe"}, "subjects": [{"kind": "User", "name": "system:anonymous"}]},
        {"metadata": {"name": "system:discovery"}, "roleRef": {"name": "system:discovery"}, "subjects": [{"kind": "Group", "name": "system:unauthenticated"}]},
    ],
}


def by_key(props):
    return {p.key: p for p in props}


def test_verdicts_explain_and_block_risky_fixes():
    p = by_key(k8sfix.analyze(FACTS))
    assert p["CLU-008:Namespace:clean"].verdict == SAFE                       # has pods, all comply, not platform-managed
    assert p["CLU-008:Namespace:empty"].verdict == CONFIRM                    # nothing to check against: future pods unknown
    assert p["CLU-008:Namespace:kube-system"].verdict == BLOCKED
    assert "CLU-008:Namespace:done" not in p                                  # already enforced
    warn = p["CLU-008:Namespace:agents"]                                     # pods would violate baseline
    assert warn.verdict == CONFIRM and "enforce" not in " ".join(warn.op["labels"]) and "would violate" in warn.reasons[0]
    assert p["CLU-008:Namespace:clean"].op["labels"]["pod-security.kubernetes.io/enforce"] == "baseline"
    assert p["CLU-006:ServiceAccount:empty/default"].verdict == SAFE          # no pod uses it
    assert p["CLU-006:ServiceAccount:kube-system/default"].verdict == BLOCKED
    assert p["CLU-004:ClusterRoleBinding:anon-probe"].verdict == CONFIRM and "health" in p["CLU-004:ClusterRoleBinding:anon-probe"].reasons[1].lower()
    assert p["CLU-004:ClusterRoleBinding:system:discovery"].verdict == BLOCKED
    assert p["CLU-014:Deployment:clean/web"].verdict == CONFIRM
    assert p["CLU-014:DaemonSet:agents/node-agent"].verdict == BLOCKED       # privileged: API would reject
    assert p["CLU-014:Pod:clean/bare"].verdict == BLOCKED and p["CLU-014:Pod:clean/bare"].suggestion


def test_platform_managed_namespaces_are_never_auto_safe():
    f = copy.deepcopy(FACTS)
    f["k8s_namespaces"] += [ns("cattle-system"), ns("fleet-local"), ns("tools", {"app.kubernetes.io/managed-by": "Helm"})]
    f["k8s_pods"] += [pod("r", "cattle-system"), pod("t", "tools")]
    f["k8s_serviceaccounts"] += [{"metadata": {"name": "default", "namespace": "cattle-system"}}]
    p = by_key(k8sfix.analyze(f))
    assert p["CLU-008:Namespace:cattle-system"].verdict == CONFIRM and "platform" in p["CLU-008:Namespace:cattle-system"].reasons[-1]
    assert p["CLU-008:Namespace:tools"].verdict == CONFIRM
    assert p["CLU-006:ServiceAccount:cattle-system/default"].verdict in (CONFIRM, BLOCKED)


def test_default_sa_with_rbac_is_blocked_when_pods_use_it():
    f = copy.deepcopy(FACTS)
    f["k8s_pods"].append(pod("u", "empty", sa="default"))
    assert by_key(k8sfix.analyze(f))["CLU-006:ServiceAccount:empty/default"].verdict == CONFIRM
    f["k8s_rolebindings"] = [{"metadata": {"namespace": "empty", "name": "rb"}, "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": "empty"}]}]
    p = by_key(k8sfix.analyze(f))["CLU-006:ServiceAccount:empty/default"]
    assert p.verdict == BLOCKED and "lose access" in p.reasons[1]


def test_advice_for_failing_rules_without_an_automatic_fix():
    p = k8sfix.analyze(FACTS, {"CLU-007", "CLU-020"})
    a = by_key(p)
    assert a["CLU-007:advice"].verdict == BLOCKED and "default-deny" in a["CLU-007:advice"].reasons[0] and a["CLU-007:advice"].suggestion


def test_modes():
    props = k8sfix.analyze(FACTS)
    safe = {p.key for p in k8sfix.select(props, "auto_safe")}
    allp = {p.key for p in k8sfix.select(props, "auto_all")}
    assert safe and safe < allp and all(by_key(props)[k].verdict == SAFE for k in safe)
    assert not any(by_key(props)[k].verdict == BLOCKED for k in allp)
    assert k8sfix.select(props, "prompt") == []
    one = k8sfix.select(props, "prompt", {"CLU-008:Namespace:empty", "CLU-014:Pod:clean/bare"})
    assert [p.key for p in one] == ["CLU-008:Namespace:empty"]             # blocked pick ignored
    with pytest.raises(ValueError):
        k8sfix.select(props, "yolo")


class FakeOps:
    def __init__(self):
        self.objs = {("Namespace", "", "empty"): {"metadata": {"name": "empty", "labels": {"keep": "1"}}},
                     ("ServiceAccount", "empty", "default"): {"metadata": {}, "automountServiceAccountToken": None},
                     ("ClusterRoleBinding", "", "anon-probe"): {"metadata": {"name": "anon-probe", "uid": "u", "resourceVersion": "9"}, "roleRef": {"name": "probe"}},
                     ("Deployment", "clean", "web"): {"metadata": {"generation": 1}, "spec": {"replicas": 2, "template": {"spec": {"containers": [{"name": "app"}]}}}}}
        self.log, self.dry_fail, self.healthy, self.up = [], False, True, True

    def api_ok(self):
        return self.up

    def read(self, kind, ns_, name):
        return copy.deepcopy(self.objs[(kind, ns_, name)])

    def patch(self, kind, ns_, name, body, dry_run=False):
        self.log.append(("dry" if dry_run else "patch", kind, name))
        if dry_run:
            if self.dry_fail:
                raise RuntimeError("admission webhook denied")
            return {}
        o = self.objs[(kind, ns_, name)]
        for k, v in (body.get("metadata", {}).get("labels") or {}).items():
            o["metadata"].setdefault("labels", {})
            o["metadata"]["labels"][k] = v
            if v is None:
                del o["metadata"]["labels"][k]
        if "automountServiceAccountToken" in body:
            o["automountServiceAccountToken"] = body["automountServiceAccountToken"]
        for c in (((body.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []:
            o["spec"]["template"]["spec"]["containers"][0]["securityContext"] = c["securityContext"]
        return {}

    def delete(self, kind, ns_, name):
        self.log.append(("delete", kind, name))
        del self.objs[(kind, ns_, name)]

    def create(self, kind, ns_, body):
        self.log.append(("create", kind, body["metadata"]["name"]))
        self.objs[(kind, ns_, body["metadata"]["name"])] = body

    def rollout_ready(self, kind, ns_, name, timeout=120):
        return (self.healthy, "2/2 ready" if self.healthy else "0/2 ready after 120s")


@pytest.fixture
def st(tmp_path):
    return Store(tmp_path / "t.db")


def run(st, ops, keys):
    props = k8sfix.analyze(FACTS)
    fresh = {p.key: p for p in props}
    todo = [fresh[k] for k in keys]
    return k8sfix.apply(ops, st, "c1", "alice", todo, fresh)


def test_apply_dry_run_verify_and_undo(st):
    ops = FakeOps()
    r = run(st, ops, ["CLU-008:Namespace:empty", "CLU-006:ServiceAccount:empty/default", "CLU-004:ClusterRoleBinding:anon-probe"])
    assert [x.status for x in r] == ["applied"] * 3
    assert ops.log[0][0] == "dry"                                            # validated before the real change
    assert ops.objs[("Namespace", "", "empty")]["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "baseline"
    assert ("ClusterRoleBinding", "", "anon-probe") not in ops.objs
    ch = {c["proposal_key"]: c for c in st.k8s_changes("c1")}
    for k, c in ch.items():
        assert k8sfix.rollback_change(ops, st, c, "alice") == ""
    assert ops.objs[("Namespace", "", "empty")]["metadata"]["labels"] == {"keep": "1"}   # original labels back
    assert ops.objs[("ServiceAccount", "empty", "default")]["automountServiceAccountToken"] is None
    assert ("ClusterRoleBinding", "", "anon-probe") in ops.objs
    assert {c["status"] for c in st.k8s_changes("c1")} == {"undone"}


def test_dry_run_rejection_changes_nothing(st):
    ops = FakeOps()
    ops.dry_fail = True
    r = run(st, ops, ["CLU-008:Namespace:empty"])
    assert r[0].status == "skipped" and "dry run" in r[0].message and "labels" not in ops.objs[("Namespace", "", "empty")]["metadata"].get("labels", {}).get("pod-security.kubernetes.io/enforce", "")
    assert st.k8s_changes("c1") == []


def test_unhealthy_rollout_is_reverted_automatically(st):
    ops = FakeOps()
    ops.healthy = False
    r = run(st, ops, ["CLU-014:Deployment:clean/web"])
    assert r[0].status == "rolled_back" and "Reverted" in r[0].message
    sc = ops.objs[("Deployment", "clean", "web")]["spec"]["template"]["spec"]["containers"][0]["securityContext"]
    assert sc["allowPrivilegeEscalation"] is None                            # put back to the original value
    assert st.k8s_changes("c1")[0]["status"] == "rolled_back"


def test_stale_and_unreachable(st):
    props = k8sfix.analyze(FACTS)
    p = by_key(props)["CLU-008:Namespace:empty"]
    r = k8sfix.apply(FakeOps(), st, "c1", "a", [p], {})                       # fix disappeared since review
    assert r[0].status == "skipped" and "no longer needed" in r[0].message
    ops = FakeOps()
    ops.up = False
    assert k8sfix.apply(ops, st, "c1", "a", [p], {p.key: p})[0].status == "skipped" and ops.log == []


def test_four_eyes_request_lifecycle(st):
    from datetime import datetime, timedelta, timezone
    props = k8sfix.analyze(FACTS)
    chosen = [p for p in props if p.key == "CLU-008:Namespace:empty"]
    rid = k8sfix.create_request(st, "c1", "prompt", chosen, "alice")
    with pytest.raises(ValueError, match="four-eyes"):
        k8sfix.approve_request(st, "c1", rid, "alice")
    with pytest.raises(ValueError, match="approved first"):
        k8sfix.approved_items(st, "c1", rid)
    k8sfix.approve_request(st, "c1", rid, "bob")
    items = k8sfix.approved_items(st, "c1", rid)
    assert items[0].key == chosen[0].key and items[0].op == chosen[0].op and items[0].name == "empty"
    with pytest.raises(ValueError, match="24 hours"):
        k8sfix.approved_items(st, "c1", rid, now=datetime.now(timezone.utc) + timedelta(hours=25))
    assert st.get_k8s_request(rid)["status"] == "expired"
    rid2 = k8sfix.create_request(st, "c1", "prompt", chosen, "alice")
    k8sfix.approve_request(st, "c1", rid2, "bob")
    st.db.execute("UPDATE k8s_requests SET body=replace(body,'baseline','privileged') WHERE id=?", (rid2,))
    st.db.commit()
    with pytest.raises(ValueError, match="hash"):
        k8sfix.approved_items(st, "c1", rid2)                              # tampered after approval
    with pytest.raises(ValueError, match="unknown"):
        k8sfix.approve_request(st, "other-cluster", rid2, "bob")
    with pytest.raises(ValueError, match="nothing"):
        k8sfix.create_request(st, "c1", "prompt", [], "alice")
    k8sfix.approve_request(st, "c1", k8sfix.create_request(st, "c1", "prompt", chosen, "alice"), "alice", allow_self=True)   # lab mode
