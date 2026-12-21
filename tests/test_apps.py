import json

from infrashield import appinv, scan
from infrashield.collectors import Fact
from infrashield.models import Asset, Cluster, Finding, Severity, Status
from infrashield.store import Store
from test_ui import env, csrf, post  # noqa: F401  (fixture reuse)


def _pods():
    return {"items": [
        {"metadata": {"namespace": "app", "name": "web-1"}, "spec": {"nodeName": "n1", "hostNetwork": True,
         "containers": [{"image": "nginx:latest", "securityContext": {"privileged": True}}]},
         "status": {"phase": "Running", "containerStatuses": [{"restartCount": 7, "state": {}}]}},
        {"metadata": {"namespace": "app", "name": "db-1"}, "spec": {"nodeName": "n1", "containers": [{"image": "pg:15"}]},
         "status": {"phase": "Pending", "containerStatuses": [{"state": {"waiting": {"reason": "ImagePullBackOff"}}}]}},
    ]}


def _nodes():
    return {"items": [{"metadata": {"name": "n1", "labels": {"node-role.kubernetes.io/control-plane": ""}},
                       "status": {"conditions": [{"type": "Ready", "status": "True"}],
                                  "nodeInfo": {"kubeletVersion": "v1.30", "osImage": "Rocky"},
                                  "addresses": [{"type": "InternalIP", "address": "10.0.0.1"}]}}]}


def test_cluster_inventory_flags_threats():
    facts = {"k8s_pods": Fact(json.dumps(_pods()), True), "k8s_nodes": Fact(json.dumps(_nodes()), True)}
    inv = appinv.cluster_inventory(facts, [])
    assert inv["nodes"][0]["roles"] == ["control-plane"] and inv["nodes"][0]["ready"]
    assert inv["pods"][0]["name"] == "web-1"                      # risky pods first
    assert {"privileged", "host network", "uses :latest"} <= set(inv["pods"][0]["flags"])
    assert inv["states"]["ImagePullBackOff"] == 1


def test_host_inventory_and_master_detection():
    facts = {"k8s_master": Fact("k3s active\nk3s-kubeconfig\n", True),
             "apps_services": Fact("nginx.service\nsshd.service\ngetty@tty1.service\n", True),
             "listening": Fact('tcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=1,fd=6))\n', True),
             "apps_versions": Fact("nginx nginx-1.20\n", True)}
    inv = appinv.host_inventory(facts)
    assert inv["k8s_master"] == "k3s" and "nginx" in inv["services"] and not any("getty" in x for x in inv["services"])
    assert inv["ports"][0]["process"] == "nginx"
    assert appinv.k8s_master_kind({"k8s_master": Fact("kubelet active\n", True)}) == ""


def test_ui_labels_skip_and_offer(env):
    db, client, tokens, app = env
    s = Store(db)
    s.upsert_asset(Asset(id="web1", host="10.0.0.5"))
    s.upsert_cluster(Cluster(id="k1", kubeconfig="/x", context="ctx"))
    sid = s.start_scan("p")
    s.add_scan_host(sid, "web1", True)
    s.add_scan_host(sid, "k1", True)
    s.add_finding(sid, Finding(asset_id="web1", rule_id="CVE-2024-1", status=Status.FAIL, severity=Severity.HIGH,
                               title="bad openssl", component="openssl 1.0", actual="fixed in 1.1", tool="trivy"))
    s.add_finding(sid, Finding(asset_id="k1", rule_id="K8S-1", status=Status.FAIL, severity=Severity.LOW, title="x"))
    s.add_inventory(sid, "web1", {"kind": "host", "services": ["nginx"], "ports": [], "binaries": [], "k8s_master": "k3s"})
    s.add_inventory(sid, "k1", appinv.cluster_inventory(
        {"k8s_pods": Fact(json.dumps(_pods()), True), "k8s_nodes": Fact(json.dumps(_nodes()), True)}, []))
    a = client("alice")
    page = a.get(f"/scans/{sid}").text
    assert ">K8s<" in page and ">Host<" in page and "/clusters/k1" in page and "/hosts/web1" in page
    assert "K1" not in page and "k1" in a.get(f"/scans/{sid}?asset=k1").text and "CVE-2024-1" not in a.get(f"/scans/{sid}?asset=k1").text
    assert "bad openssl" in a.get("/apps").text
    assert "Kubernetes master (k3s)" in a.get("/hosts/web1").text and "10.0.0.1" in a.get("/clusters/k1").text
    assert "web-1" in a.get("/clusters/k1").text and "privileged" in a.get("/clusters/k1").text
    r = post(a, "/skip", asset="web1", rule="CVE-2024-1", component="openssl 1.0", reason="accepted", back="/apps")
    assert r.status_code == 303
    assert "bad openssl" not in a.get("/apps").text and "bad openssl" in a.get("/apps?skipped=1").text
    assert "CVE-2024-1" not in a.get(f"/scans/{sid}").text
    # viewers cannot skip
    v = client("vic")
    assert v.post("/skip", data={"csrf": csrf(v), "asset": "web1", "rule": "x"}).status_code == 403
    post(a, "/skip", asset="web1", rule="CVE-2024-1", component="openssl 1.0", undo="1")
    assert "bad openssl" in a.get("/apps").text
