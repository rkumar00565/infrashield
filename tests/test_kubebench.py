"""kube-bench (CIS Kubernetes Benchmark): parser, helper script, release check, scan wiring and the CIS page."""
import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path

from infrashield import adapters, kubebench, onboarding
from infrashield.models import Asset, Status

DATA = (Path(__file__).parent / "data" / "kube-bench-k3s.json").read_text()
A = Asset(id="n1", host="10.0.0.1")


def test_parse_real_k3s_output():
    fs = adapters.parse_kube_bench("KUBEBENCH\t0.17.0\tk3s-cis-1.24\n" + DATA, A)
    assert fs and all(f.rule_id.startswith("KB-") for f in fs)
    st = {f.status for f in fs}
    assert {Status.PASS, Status.FAIL, Status.NOT_TESTED, Status.NOT_APPLICABLE} <= st
    f = next(f for f in fs if f.status == Status.FAIL)
    assert f.tool == "kube-bench 0.17.0 k3s-cis-1.24" and f.component.split()[0].count(".") == 1 and f.evidence
    assert {f.expected for f in fs} >= {"master", "node"}
    assert all(f.actual.startswith("manual check") for f in fs if f.status == Status.NOT_TESTED)


def test_parse_rejects_garbage():
    import pytest
    with pytest.raises(ValueError):
        adapters.parse_kube_bench("KUBEBENCH\t0.17.0\tauto\nno json here", A)


def test_helper_script_is_valid_sh_and_pins_release():
    s = onboarding.KUBE_BENCH_SCRIPT
    subprocess.run(["sh", "-n"], input=s.encode(), check=True)
    assert onboarding.KUBE_BENCH_VERSION in s and onboarding.KUBE_BENCH_SHA256["amd64"] in s
    assert "sha256sum -c" in s and "rm -rf" in s and "github.com/aquasecurity/kube-bench/releases/download" in s
    assert "run-kube-bench" in onboarding.HELPERS
    assert "/usr/local/libexec/infrashield/run-kube-bench" in onboarding.render_script("ssh-ed25519 " + "A" * 68)


def _fake_release(ver="0.18.0", tamper=False):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for n in ("cfg/config.yaml", "cfg/cis-2.1/master.yaml", "cfg/k3s-cis-1.12/node.yaml", "kube-bench"):
            info = tarfile.TarInfo(n)
            info.size = 1
            tf.addfile(info, io.BytesIO(b"x"))
    blob = buf.getvalue()
    sha = hashlib.sha256(blob).hexdigest()
    sums = f"{'0' * 64 if tamper else sha}  kube-bench_{ver}_linux_amd64.tar.gz\n{'1' * 64}  kube-bench_{ver}_linux_arm64.tar.gz\n"

    def get(url):
        if url == kubebench.API:
            return json.dumps({"tag_name": f"v{ver}", "published_at": "2027-01-10T00:00:00Z"}).encode()
        if url.endswith("checksums.txt"):
            return sums.encode()
        if url.endswith("linux_amd64.tar.gz"):
            return blob
        raise AssertionError(url)
    return get


def test_latest_release_verifies_and_lists_benchmarks():
    info = kubebench.latest_release(_fake_release())
    assert info["version"] == "0.18.0" and info["benchmarks"] == ["cis-2.1", "k3s-cis-1.12"]
    assert info["sha256"]["arm64"] == "1" * 64


def test_latest_release_refuses_bad_checksum():
    import pytest
    with pytest.raises(ValueError, match="checksum"):
        kubebench.latest_release(_fake_release(tamper=True))


ENGINE = ("KUBEBENCH\t0.17.0\tk3s-cis-1.11\nENGINE\tdist\tk3s\nENGINE\tversion\t1.34\nENGINE\tcontrolplane\tyes\n"
          "ENGINE\tdatastore\tsqlite\nENGINE\tconfig\t/etc/rancher/k3s/config.yaml\nENGINE\tports\t22 6443 10250\n"
          "ENGINE\tkubelet\t --read-only-port=0 --node-ip=10.0.0.1\n")


def _f(title, section="1.2 API Server", status=Status.FAIL):
    from infrashield.models import Finding, Severity
    return Finding(asset_id="n1", rule_id="KB-x", status=status, severity=Severity.MEDIUM, title=title,
                   component=section, actual="", evidence="CIS text")


def test_engine_facts_parsed_and_results_adjusted():
    fs = adapters.parse_kube_bench(ENGINE + DATA, A)
    eng = next(f for f in fs if f.rule_id == "KB-ENGINE")
    assert "k3s 1.34" in eng.actual and "datastore: sqlite" in eng.actual and "control plane" in eng.actual
    etcd = [f for f in fs if f.expected.startswith("etcd|")]
    assert etcd and all(f.status == Status.NOT_APPLICABLE and "no etcd" in f.actual for f in etcd)
    for f in fs:
        if f.status == Status.FAIL:
            assert f.expected.count("|") == 2 and "CIS benchmark text" in f.evidence


def test_adjust_rules():
    from infrashield import cisadjust
    eng = {"dist": "k3s", "controlplane": "yes", "datastore": "sqlite", "ports": "22 6443", "kubelet": "--read-only-port=0",
           "config": "/etc/rancher/k3s/config.yaml"}
    f = cisadjust.adjust(_f("Ensure that the --etcd-cafile argument is set as appropriate"), eng, "FAIL", "master")
    assert f.status == Status.NOT_APPLICABLE and "SQLite" not in f.actual and "sqlite, not etcd" in f.actual and "kube-bench said FAIL" in f.actual
    f = cisadjust.adjust(_f("Verify that if defined, the --read-only-port argument is set to 0", "4.2 Kubelet"), eng, "FAIL", "node")
    assert f.status == Status.PASS and "10255" in f.actual
    f = cisadjust.adjust(_f("Verify that the --read-only-port argument is set to 0", "4.2 Kubelet"),
                         {**eng, "ports": "10255"}, "FAIL", "node")
    assert f.status == Status.FAIL                                        # really open: stays a failure
    f = cisadjust.adjust(_f("Ensure that the --service-account-extend-token-expiration parameter is set to false"), eng, "FAIL", "master")
    assert f.status == Status.FAIL and f.expected.split("|")[1] == "confirm"
    assert 'kube-apiserver-arg:\n  - "service-account-extend-token-expiration=false"' in f.evidence
    assert "systemctl restart k3s " in f.evidence and "second 'kube-apiserver-arg:'" in f.evidence and "create the file" in f.evidence
    f = cisadjust.adjust(_f("Ensure that the --profiling argument is set to false"), {**eng, "datastore": "etcd"}, "FAIL", "master")
    assert f.status == Status.FAIL and f.expected.split("|")[1] == "safe"
    worker = {**eng, "controlplane": "no"}
    assert cisadjust.adjust(_f("Ensure that the --profiling argument is set to false"), worker, "FAIL", "master").status == Status.NOT_APPLICABLE
    f = cisadjust.adjust(_f("Ensure that the --protect-kernel-defaults argument is set to true", "4.2 Kubelet"), worker, "FAIL", "node")
    assert f.expected.split("|")[1] == "blocked" and "kubelet-arg:" in f.evidence and "k3s-agent" in f.evidence


def test_fix_steps_per_engine():
    from infrashield import cisadjust
    t = "Ensure that the --profiling argument is set to false"
    s, v, _ = cisadjust.fix_steps({"dist": "kubeadm", "controlplane": "yes"}, t, "1.2", "")
    assert "/etc/kubernetes/manifests/kube-apiserver.yaml" in s and "--profiling=false" in s and "apiServer.extraArgs" in s
    s, _, _ = cisadjust.fix_steps({"dist": "kubeadm", "controlplane": "yes"}, t, "1.3", "")
    assert "controllerManager.extraArgs" in s
    s, _, _ = cisadjust.fix_steps({"dist": "rke2", "controlplane": "yes"}, t, "1.2", "")
    assert "/etc/rancher/rke2/config.yaml" in s and "rke2-server" in s
    s, _, _ = cisadjust.fix_steps({"dist": "microk8s", "controlplane": "yes"}, t, "1.2", "")
    assert "/var/snap/microk8s/current/args/kube-apiserver" in s
    s, _, _ = cisadjust.fix_steps({"dist": "unknown"}, t, "1.2", "")
    assert "provider" in s and "Do not edit" in s
    s, _, _ = cisadjust.fix_steps({"dist": "k3s", "controlplane": "no"}, t, "1.2", "")
    assert "k3s server node" in s
