import json
from datetime import date

import pytest
from kubernetes import client

from infrashield import engine, inventory, k8s, scan
from infrashield.collectors import Fact
from infrashield.models import Asset, Cluster, Status
from infrashield.store import Store

A = Asset(id="n1", host="1.2.3.4")
C = Cluster(id="prod", kubeconfig="/x")


def host_eval(facts, prefix=None):
    rules = [r for r in engine.load_rules() if prefix is None or r.id.startswith(prefix)]
    return {f.rule_id: f for f in engine.evaluate(A, facts, rules)}


def F(**kw):
    return {k: Fact(v, ok=True) for k, v in kw.items()}


# ---------- node level ----------
APISERVER_GOOD = ("/usr/local/bin/kube-apiserver --anonymous-auth=false --authorization-mode=Node,RBAC --profiling=false "
                  "--audit-log-path=/var/log/audit.log --audit-log-maxage=30 --audit-log-maxbackup=10 "
                  "--kubelet-certificate-authority=/ca.crt --encryption-provider-config=/enc.yaml "
                  "--enable-admission-plugins=NodeRestriction,PodSecurity --service-account-lookup=true\n")
APISERVER_BAD = ("kube-apiserver --anonymous-auth=true --authorization-mode=AlwaysAllow --token-auth-file=/t.csv "
                 "--audit-log-maxage=7 --service-account-lookup=false\n")
KUBELET_GOOD = "/var/lib/rancher/rke2/bin/kubelet --anonymous-auth=false --authorization-mode=Webhook --read-only-port=0 --protect-kernel-defaults=true\n"
KUBELET_BAD = "kubelet --anonymous-auth=true --authorization-mode=AlwaysAllow,Webhook --read-only-port 10255 --streaming-connection-idle-timeout=0\n"
CP_GOOD = APISERVER_GOOD + "kube-controller-manager --profiling=false --use-service-account-credentials=true\nkube-scheduler --profiling=false\n"


def test_proc_flag_parsing_forms():
    f = engine._proc_flags("kube-apiserver --a=1 --b 2 --c --d=x=y", "kube-apiserver")
    assert f == {"a": "1", "b": "2", "c": "true", "d": "x=y"}
    assert engine._proc_flags("kubelet --a=1", "etcd") is None


def test_control_plane_good_and_bad():
    base = {"roles": "kubelet\nk8s-control-plane\netcd\nrke2\n"}
    out = host_eval(F(**base, k8s_procs=KUBELET_GOOD + CP_GOOD), prefix=("APS", "KCM", "SCH", "KUB"))
    assert {k: v.status for k, v in out.items() if v.status != Status.PASS} == {}
    cp_bad = "kube-controller-manager --profiling=true\nkube-scheduler\n"
    bad = host_eval(F(**base, k8s_procs=KUBELET_BAD + APISERVER_BAD + cp_bad), prefix=("APS", "KCM", "SCH", "KUB"))
    for rid in ["APS-001", "APS-002", "APS-003", "APS-004", "APS-005", "APS-007", "APS-008", "APS-009", "APS-010", "APS-011",
                "KCM-001", "SCH-001", "KUB-001", "KUB-002", "KUB-003", "KUB-005"]:
        assert bad[rid].status == Status.FAIL, rid
    assert bad["APS-006"].status == Status.FAIL


def test_absent_kubelet_flag_is_not_tested_not_fail():
    out = host_eval(F(roles="kubelet\n", k8s_procs="kubelet --config=/etc/k.yaml\n"), prefix="KUB")
    assert out["KUB-001"].status == Status.NOT_TESTED and out["KUB-004"].status == Status.NOT_TESTED
    assert out["KUB-003"].status == Status.PASS  # read-only port defaults to disabled


def test_etcd_flags_in_config_file_not_failed():
    out = host_eval(F(roles="etcd\n", k8s_procs="etcd --config-file=/var/lib/rancher/rke2/server/db/etcd/config\n"), prefix="ETC")
    assert out["ETC-001"].status == Status.NOT_TESTED and out["ETC-003"].status == Status.PASS


def test_node_rules_not_applicable_on_plain_hosts_and_forwarding_exempt_on_k8s():
    plain = host_eval(F(roles="", k8s_procs="x"), prefix=("KUB", "APS", "ETC", "RKE"))
    assert all(v.status == Status.NOT_APPLICABLE for v in plain.values())
    sysctl = "net.ipv4.ip_forward = 1\n"
    on_k8s = host_eval(F(roles="kubelet\n", sysctl=sysctl), prefix="NET-001")
    off = host_eval(F(roles="", sysctl=sysctl), prefix="NET-001")
    assert on_k8s["NET-001"].status == Status.NOT_APPLICABLE and off["NET-001"].status == Status.FAIL


def test_rke2_files_and_profile():
    perms = ("600 root root /etc/rancher/rke2/rke2.yaml\n600 root root /etc/rancher/rke2/config.yaml\n"
             "600 root root /var/lib/rancher/rke2/server/token\n600 root root /var/lib/rancher/rke2/server/tls/server-ca.key\n"
             "700 root root /var/lib/rancher/rke2/server/db/etcd\n")
    sysctl = "vm.overcommit_memory = 1\nkernel.panic_on_oops = 1\nkernel.panic = 10\nvm.panic_on_oom = 0\n"
    good = host_eval(F(roles="rke2\n", rke2_perms=perms, rke2_config='profile: "cis"\nselinux: true\n', sysctl=sysctl), prefix="RKE")
    assert {k: v.status for k, v in good.items() if v.status != Status.PASS} == {}
    bad = host_eval(F(roles="rke2\n", rke2_perms=perms.replace("600 root root /etc/rancher/rke2/rke2.yaml", "644 root root /etc/rancher/rke2/rke2.yaml")
                      .replace("server-ca.key", "x.key").replace("600 root root /var/lib/rancher/rke2/server/tls/x.key", "644 root root /var/lib/rancher/rke2/server/tls/x.key"),
                      rke2_config="node-name: a\n", sysctl=sysctl.replace("= 10", "= 0")), prefix="RKE")
    for rid in ["RKE-001", "RKE-004", "RKE-006", "RKE-009"]:
        assert bad[rid].status == Status.FAIL, rid


def test_failed_rke2_helper_is_error():
    out = host_eval({"roles": Fact("rke2\n", ok=True), "rke2_perms": Fact(ok=False)}, prefix="RKE-001")
    assert out["RKE-001"].status == Status.ERROR


# ---------- cluster level ----------
def meta(name, ns=None, **kw):
    m = {"name": name, **kw}
    if ns:
        m["namespace"] = ns
    return m


def pod(name, ns, containers, **spec):
    return {"metadata": meta(name, ns), "spec": {"containers": containers, **spec}}


def cluster_facts(**kw):
    base = {n: [] for n in ("k8s_nodes", "k8s_namespaces", "k8s_pods", "k8s_services", "k8s_serviceaccounts", "k8s_clusterroles",
                            "k8s_clusterrolebindings", "k8s_roles", "k8s_rolebindings", "k8s_networkpolicies", "k8s_ingresses")}
    base["k8s_version"] = {"gitVersion": "v1.33.1+rke2r1"}
    base.update(kw)
    return {k: Fact(json.dumps(v), ok=True) for k, v in base.items()}


def clu(facts):
    rules = [r for r in engine.load_rules() if r.id.startswith("CLU-")]
    return {f.rule_id: f for f in engine.evaluate(C, facts, rules, target="cluster")}


def test_clean_cluster_passes_everything(monkeypatch):
    monkeypatch.setattr(engine, "today", lambda: date(2026, 1, 1))
    ns = [{"metadata": meta("app", labels={"pod-security.kubernetes.io/enforce": "restricted"})},
          {"metadata": meta("kube-system")}]
    facts = cluster_facts(k8s_namespaces=ns, k8s_networkpolicies=[{"metadata": meta("deny", "app")}],
                          k8s_pods=[pod("a", "app", [{"name": "c", "image": "reg/x:1.2@sha256:abc",
                                                       "securityContext": {"allowPrivilegeEscalation": False}}])],
                          k8s_serviceaccounts=[{"metadata": meta("default", "app"), "automountServiceAccountToken": False}])
    out = clu(facts)
    assert {k: v.status for k, v in out.items() if v.status != Status.PASS} == {}


def test_workload_findings():
    bad = pod("bad", "prod", [{"name": "c", "image": "nginx:latest",
                               "securityContext": {"privileged": True, "runAsUser": 0, "capabilities": {"add": ["SYS_ADMIN"]}}}],
              hostPID=True, hostNetwork=True, volumes=[{"name": "v", "hostPath": {"path": "/"}}])
    sys_pod = pod("sys", "kube-system", [{"name": "c", "image": "x", "securityContext": {"privileged": True}}], hostNetwork=True)
    dflt = pod("d", "default", [{"name": "c", "image": "reg/app"}])
    out = clu(cluster_facts(k8s_pods=[bad, sys_pod, dflt]))
    for rid in ["CLU-009", "CLU-010", "CLU-011", "CLU-012", "CLU-013", "CLU-014", "CLU-015", "CLU-016", "CLU-017"]:
        assert out[rid].status == Status.FAIL, rid
    assert "kube-system" not in out["CLU-009"].evidence          # system namespaces excluded
    assert "prod/bad" in out["CLU-009"].evidence


def test_rbac_findings():
    crb = [{"metadata": meta("admins"), "roleRef": {"name": "cluster-admin"}, "subjects": [{"kind": "User", "name": "alice"}]},
           {"metadata": meta("cluster-admin"), "roleRef": {"name": "cluster-admin"}, "subjects": [{"kind": "Group", "name": "system:masters"}]},
           {"metadata": meta("anon"), "roleRef": {"name": "edit"}, "subjects": [{"kind": "User", "name": "system:anonymous"}]},
           {"metadata": meta("public"), "roleRef": {"name": "system:public-info-viewer"}, "subjects": [{"kind": "Group", "name": "system:unauthenticated"}]},
           {"metadata": meta("sa"), "roleRef": {"name": "view"}, "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": "app"}]}]
    cr = [{"metadata": meta("god"), "rules": [{"verbs": ["*"], "resources": ["*"]}]},
          {"metadata": meta("cluster-admin"), "rules": [{"verbs": ["*"], "resources": ["*"]}]},
          {"metadata": meta("system:node"), "rules": [{"verbs": ["*"], "resources": ["*"]}]},
          {"metadata": meta("secrets-reader"), "rules": [{"verbs": ["get"], "resources": ["secrets"]}]}]
    out = clu(cluster_facts(k8s_clusterrolebindings=crb, k8s_clusterroles=cr))
    assert out["CLU-001"].status == Status.FAIL and "alice" in out["CLU-001"].evidence and "system:masters" not in out["CLU-001"].evidence
    assert out["CLU-002"].evidence.strip() == "cluster/god"
    assert "secrets-reader" in out["CLU-003"].evidence
    assert out["CLU-004"].status == Status.FAIL and "public" not in out["CLU-004"].evidence
    assert out["CLU-005"].status == Status.FAIL


def test_network_and_namespace_findings():
    ns = [{"metadata": meta("a")}, {"metadata": meta("b")}, {"metadata": meta("kube-system")}]
    out = clu(cluster_facts(k8s_namespaces=ns, k8s_networkpolicies=[{"metadata": meta("p", "a")}],
                            k8s_services=[{"metadata": meta("s", "a"), "spec": {"type": "NodePort"}}],
                            k8s_ingresses=[{"metadata": meta("i", "a"), "spec": {}}, {"metadata": meta("j", "a"), "spec": {"tls": [{}]}}],
                            k8s_serviceaccounts=[{"metadata": meta("default", "a")}]))
    assert out["CLU-007"].evidence == "b"
    assert out["CLU-018"].status == Status.FAIL and out["CLU-019"].evidence == "a/i" and out["CLU-006"].status == Status.FAIL


def test_psa_satisfied_by_cluster_wide_admission_config():
    api = {"metadata": meta("kube-apiserver-m1", "kube-system", labels={"component": "kube-apiserver"}),
           "spec": {"containers": [{"name": "kube-apiserver", "command": ["kube-apiserver", "--admission-control-config-file=/psa.yaml"]}]}}
    ns = [{"metadata": meta("app")}]
    assert clu(cluster_facts(k8s_namespaces=ns, k8s_pods=[api]))["CLU-008"].status == Status.PASS
    assert clu(cluster_facts(k8s_namespaces=ns))["CLU-008"].status == Status.FAIL


@pytest.mark.parametrize("ver,expect", [("v1.34.2+rke2r1", Status.FAIL), ("v1.34.2", Status.FAIL), ("v1.20.0", Status.FAIL),
                                       ("v1.99.0", Status.PASS), ("garbage", Status.NOT_TESTED)])
def test_version_support(monkeypatch, ver, expect):
    monkeypatch.setattr(engine, "today", lambda: date(2026, 12, 22))
    assert clu(cluster_facts(k8s_version={"gitVersion": ver}))["CLU-020"].status == expect


def test_denied_list_is_error_only_for_dependent_rules():
    f = cluster_facts()
    f["k8s_clusterrolebindings"] = Fact(ok=False, error="403")
    out = clu(f)
    assert out["CLU-001"].status == Status.ERROR and out["CLU-009"].status == Status.PASS


def test_host_scan_ignores_cluster_rules_and_never_collects_api_facts():
    rules = engine.load_rules()
    host_active = [r for r in rules if engine.target_of(r) == "host"]
    assert not [n for n in engine.needed_collectors(host_active) if n.startswith("k8s_") and n != "k8s_procs"]
    assert not any(r.id.startswith("CLU-") for r in host_active)


# ---------- real kubernetes client objects: JSON key names must match what the checks read ----------
def test_checks_work_on_real_client_serialization():
    p = client.V1Pod(
        metadata=client.V1ObjectMeta(name="p", namespace="prod"),
        spec=client.V1PodSpec(host_pid=True, host_network=True,
                              volumes=[client.V1Volume(name="v", host_path=client.V1HostPathVolumeSource(path="/"))],
                              containers=[client.V1Container(name="c", image="nginx:latest",
                                          env=[client.V1EnvVar(name="DB_PASSWORD", value="hunter2")],
                                          security_context=client.V1SecurityContext(
                                              privileged=True, run_as_user=0,
                                              capabilities=client.V1Capabilities(add=["SYS_ADMIN"])))]))
    d = k8s._slim(client.ApiClient().sanitize_for_serialization(p))
    assert "env" not in d["spec"]["containers"][0] and "hunter2" not in json.dumps(d)   # secrets never kept
    out = clu(cluster_facts(k8s_pods=[d]))
    for rid in ["CLU-009", "CLU-010", "CLU-011", "CLU-012", "CLU-013", "CLU-015", "CLU-016"]:
        assert out[rid].status == Status.FAIL, rid
    crb = client.V1ClusterRoleBinding(metadata=client.V1ObjectMeta(name="x"),
                                      role_ref=client.V1RoleRef(api_group="rbac.authorization.k8s.io", kind="ClusterRole", name="cluster-admin"),
                                      subjects=[client.RbacV1Subject(kind="User", name="bob", api_group="rbac.authorization.k8s.io")])
    out = clu(cluster_facts(k8s_clusterrolebindings=[client.ApiClient().sanitize_for_serialization(crb)]))
    assert "bob" in out["CLU-001"].evidence


def test_collector_never_requests_secrets_or_configmaps():
    assert not [n for n in k8s.SPECS if "secret" in n or "configmap" in n]
    assert not [m for _, m in k8s.SPECS.values() if "secret" in m or "config_map" in m]


# ---------- kubeconfig safety and inventory ----------
def kc(tmp_path, user=None, cluster=None):
    import yaml
    p = tmp_path / "kc.yaml"
    p.write_text(yaml.safe_dump({"clusters": [{"name": "c", "cluster": cluster or {"server": "https://x"}}],
                                 "users": [{"name": "u", "user": user or {"token": "t"}}],
                                 "contexts": [{"name": "ctx", "context": {"cluster": "c", "user": "u"}}]}))
    return p


def test_kubeconfig_validation(tmp_path):
    k8s.validate_kubeconfig(kc(tmp_path), "ctx")
    with pytest.raises(ValueError, match="exec"):
        k8s.validate_kubeconfig(kc(tmp_path, user={"exec": {"command": "sh"}}))
    with pytest.raises(ValueError, match="TLS"):
        k8s.validate_kubeconfig(kc(tmp_path, cluster={"server": "https://x", "insecure-skip-tls-verify": True}))
    with pytest.raises(ValueError, match="context"):
        k8s.validate_kubeconfig(kc(tmp_path), "nope")
    with pytest.raises(ValueError, match="not found"):
        k8s.validate_kubeconfig(tmp_path / "missing")


def test_inventory_clusters():
    r = inventory.parse_yaml("clusters:\n- {id: prod, kubeconfig: /kc, context: x, groups: [p]}\n- {id: bad, kubeconfig: /kc, token: abc}\n- {id: nokc}\nassets: []\n")
    assert [c.id for c in r.clusters] == ["prod"] and len(r.rejected) == 2
    s = Store(":memory:")
    s.upsert_cluster(r.clusters[0])
    assert s.list_clusters("p")[0].context == "x" and s.list_clusters("q") == []


async def test_unreachable_cluster_recorded_not_compliant(monkeypatch):
    async def boom(c):
        raise k8s.ClusterUnreachable("refused")
    monkeypatch.setattr(scan.k8s, "collect_cluster", boom)
    r = await scan.scan_cluster(C, engine.load_rules())
    assert not r.reachable and r.findings is None
