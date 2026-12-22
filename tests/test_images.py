import json
import subprocess

from infrashield import adapters, appinv, onboarding, schedule
from infrashield.collectors import Fact
from infrashield.models import Asset, Cluster, Finding, Severity, Status
from infrashield.store import Store
from test_ui import env, csrf, post, wait_job  # noqa: F401  (fixture reuse)

A = Asset(id="node1", host="10.0.0.1")
OUT = ("IMAGE\tdocker.io/library/nginx:1.25\n"
       "TRIVY\tCVE-1\topenssl\t3.0\t3.1\tCRITICAL\tnginx (debian 12)\thttps://x/1\tbad ssl\n"
       "TRIVY\tCVE-1\topenssl\t3.0\t3.1\tCRITICAL\tnginx (debian 12)\thttps://x/1\tbad ssl\n"
       "TRIVY\tCVE-2\tzlib\t1.2\t\tMEDIUM\tnginx (debian 12)\t\tzlib bug\n"
       "IMAGE\tquay.io/app/api:v2\n"
       "IMAGE\tregistry.local/broken:1\n"
       "IMAGEFAIL\tregistry.local/broken:1\n")


def test_parse_images_output():
    out = adapters.parse_trivy_images(OUT, A)
    vulns = [f for f in out if f.status == Status.FAIL]
    assert [f.rule_id for f in vulns] == ["CVE-1", "CVE-2"]                                 # duplicate line collapsed
    assert vulns[0].component == "docker.io/library/nginx:1.25 | openssl 3.0" and vulns[0].tool == "trivy-image"
    assert vulns[0].severity == Severity.CRITICAL and vulns[1].actual.startswith("no fix available yet")
    scanned = {f.component for f in out if f.rule_id == "IMAGE-SCANNED"}
    assert scanned == {"docker.io/library/nginx:1.25", "quay.io/app/api:v2"}                # clean image still counted
    assert [f.component for f in out if f.rule_id == "IMAGE-SCAN-FAILED"] == ["registry.local/broken:1"]


def test_parse_images_rejects_garbage():
    import pytest
    with pytest.raises(ValueError):
        adapters.parse_trivy_images("<html>oops</html>", A)


def test_norm_image():
    n = adapters.norm_image
    assert n("nginx") == n("docker.io/library/nginx:latest") == "nginx:latest"
    assert n("docker.io/grafana/grafana:10.4.2") == "grafana/grafana:10.4.2"
    assert n("quay.io/jetstack/cert-manager-webhook:v1.18.3") == "quay.io/jetstack/cert-manager-webhook:v1.18.3"
    assert n("registry.local:5000/app") == "registry.local:5000/app:latest"                 # port is not a tag
    assert n("nginx:1.25@sha256:abc") == "nginx:1.25"


def test_node_detection():
    assert appinv.is_k8s_node({"k8s_master": Fact("k3s-agent active\n", True)})
    assert appinv.is_k8s_node({"k8s_master": Fact("kubelet active\n", True)})
    assert not appinv.is_k8s_node({"k8s_master": Fact("k3s inactive\nkubelet inactive\n", True)})


def test_helper_is_fixed_and_valid_shell():
    body = onboarding.HELPERS["run-trivy-images"]
    assert subprocess.run(["sh", "-n", "-c", body], capture_output=True).returncode == 0
    assert "--image-src $src" in body and "</dev/null" in body and "IMAGEFAIL" in body
    script = onboarding.render_script("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtestkeytestkeytestkeytestkeytestkey1234 t")
    assert "/usr/local/libexec/infrashield/run-trivy-images" in script                     # sudoers entry generated


def _seed(db):
    s = Store(db)
    s.upsert_asset(Asset(id="node1", host="10.0.0.1"))
    s.upsert_cluster(Cluster(id="k1", kubeconfig="/x", context="c"))
    pods = [{"metadata": {"namespace": "web", "name": "nginx-1"}, "spec": {"nodeName": "n1", "containers": [{"image": "nginx:1.25"}]},
             "status": {"phase": "Running", "containerStatuses": []}}]
    nodes = [{"metadata": {"name": "n1", "labels": {}}, "status": {"conditions": [{"type": "Ready", "status": "True"}],
              "nodeInfo": {}, "addresses": [{"type": "InternalIP", "address": "10.0.0.1"}]}}]
    sid = s.start_scan("p")
    s.add_scan_host(sid, "k1", True)
    s.add_inventory(sid, "k1", appinv.cluster_inventory({"k8s_pods": Fact(json.dumps(pods), True),
                                                         "k8s_nodes": Fact(json.dumps(nodes), True)}, []))
    sid2 = s.start_scan("p")
    s.add_scan_host(sid2, "node1", True)
    for f in adapters.parse_trivy_images(OUT, Asset(id="node1", host="10.0.0.1")):
        s.add_finding(sid2, f)
    return s, sid, sid2


def test_cluster_pages_show_image_vulns_and_skip(env):
    db, client, tokens, app = env
    s, sid, sid2 = _seed(db)
    a = client("alice")
    page = a.get("/clusters/k1").text
    assert "Container image vulnerabilities" in page and "2</b> known vulnerabilities" in page
    assert "/clusters/k1/images#img-nginx-1-25" in page                                     # pod image joined to the scan
    imgs = a.get("/clusters/k1/images").text
    assert "CVE-1" in imgs and "could not be scanned" in imgs and "no known vulnerabilities" in imgs
    assert "CVE-2" not in a.get("/clusters/k1/images?sev=critical").text
    r = post(a, "/skip", asset="node1", rule="CVE-1", component="docker.io/library/nginx:1.25 | openssl 3.0",
             reason="base image update planned", back="/clusters/k1/images")
    assert r.status_code == 303 and r.headers["location"] == "/clusters/k1/images"
    assert ">CVE-1<" not in a.get("/clusters/k1/images").text and "CVE-1" in a.get("/clusters/k1/images?skipped=1").text
    assert "1</b> known vulnerabilities" in a.get("/clusters/k1").text                       # skipped one no longer counted
    # an image-only scan does not hide host application results on the Applications page
    s.add_finding(sid2, Finding(asset_id="node1", rule_id="CVE-9", status=Status.FAIL, severity=Severity.HIGH,
                                title="host pkg", component="bash 5", tool="trivy"))
    sid3 = s.start_scan("p")
    s.add_scan_host(sid3, "node1", True)
    apps = a.get("/apps").text
    assert "host pkg" in apps and "/clusters/k1/images" in apps


def test_scan_images_button(env, monkeypatch):
    db, client, tokens, app = env
    a = client("alice")
    s = Store(db)
    s.upsert_cluster(Cluster(id="k2", kubeconfig="/x", context="c"))
    assert post(a, "/clusters/k2/scan-images").headers["location"] == "/clusters/k2"          # no nodes known: explained
    s, sid, sid2 = _seed(db)
    seen = {}

    def fake(store, group, profile, tools, only=None, on_event=None):
        seen.update(tools=tools, only=only)
        return sid2, 0
    monkeypatch.setattr(schedule, "execute_scan", fake)
    r = post(a, "/clusters/k1/scan-images")
    assert r.headers["location"].startswith("/jobs/")
    done = wait_job(a, r.headers["location"])
    assert seen == {"tools": "trivy-images", "only": "node1"} and "/clusters/k1/images" in done
    v = client("vic")
    assert v.post("/clusters/k1/scan-images", data={"csrf": csrf(v)}).status_code == 403


def _bootstrap_run(tmp_path, payload: bytes, good_sum: bool):
    """Run the temporary-Trivy bootstrap with a fake download (no network) and a fake 'trivy'."""
    import hashlib
    import io
    import os
    import shutil
    import tarfile
    if not shutil.which("sha256sum"):
        import pytest
        pytest.skip("needs sha256sum (Linux coreutils)")
    tgz = tmp_path / "t.tgz"
    with tarfile.open(tgz, "w:gz") as tf:
        info = tarfile.TarInfo("trivy")
        info.size, info.mode = len(payload), 0o755
        tf.addfile(info, io.BytesIO(payload))
    real = hashlib.sha256(tgz.read_bytes()).hexdigest()
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "curl").write_text(f'#!/bin/sh\nwhile [ "$1" != "-o" ]; do shift; done\ncp {tgz} "$2"\n')
    (bin_ / "curl").chmod(0o755)
    for tool in ("sha256sum", "tar", "mktemp", "rm", "uname", "cat", "sh"):
        os.symlink(shutil.which(tool), bin_ / tool)
    body = onboarding.TRIVY_BOOTSTRAP.replace("/var/tmp/infrashield-trivy", str(tmp_path / "w"))
    for s in onboarding.TRIVY_SHA256.values():
        body = body.replace(s, real if good_sum else "0" * 64)
    body = body.replace("PATH=/usr/local/sbin", f"PATH={bin_}:/nonexistent", 1) + '"$TRIVY" $CACHE\necho "W=$W"\n'
    return subprocess.run(["sh", "-c", body], capture_output=True, text=True, env={"PATH": str(bin_)})


def test_temporary_trivy_used_then_deleted(tmp_path):
    r = _bootstrap_run(tmp_path, b"#!/bin/sh\necho fake-trivy \"$@\"\n", good_sum=True)
    assert r.returncode == 0, r.stderr
    assert "fake-trivy --cache-dir" in r.stdout and "temporary Trivy" in r.stderr
    w = r.stdout.split("W=")[1].strip()
    import os
    assert w and not os.path.exists(w)                                    # program + database folder removed


def test_temporary_trivy_refuses_bad_checksum(tmp_path):
    r = _bootstrap_run(tmp_path, b"#!/bin/sh\necho evil\n", good_sum=False)
    assert r.returncode == 4 and "checksum mismatch" in r.stderr and "evil" not in r.stdout
    import glob
    assert not glob.glob(str(tmp_path / "w") + "*")                       # nothing left behind


def test_remove_tools_mode_present():
    s = onboarding.render_script("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtestkeytestkeytestkeytestkeytestkey1234 t")
    assert 'remove-tools' in s and "rm -rf /root/.cache/trivy" in s
    assert subprocess.run(["sh", "-n", "-c", s], capture_output=True).returncode == 0


def test_failed_image_is_a_job_problem(env, monkeypatch):
    from infrashield import scan as scanner
    db, client, tokens, app = env
    a = client("alice")
    Store(db).upsert_asset(Asset(id="node1", host="10.0.0.1", host_key_fingerprint="x", host_key="k"))

    async def fake_scan_all(assets, rules, tools=(), on_done=None):
        rs = [scanner.HostResult(x.id, True, "", adapters.parse_trivy_images(OUT, x)) for x in assets]
        for r in rs:
            on_done(r)
        return rs
    monkeypatch.setattr(scanner, "scan_all", fake_scan_all)
    out = wait_job(a, post(a, "/scan", only="node1").headers["location"])
    assert ">failed<" in out and "PROBLEM node1: image registry.local/broken:1 could not be scanned" in out
    assert "1 problem(s)" in out and "Continue" in out                                    # the other images are still saved
