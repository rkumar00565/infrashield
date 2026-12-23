import os
import subprocess
from pathlib import Path

from infrashield import adapters, cisfix
from infrashield.models import Asset, Finding, Severity, Status
from test_kubebench import DATA

K3S = {"dist": "k3s", "controlplane": "yes", "datastore": "sqlite"}


def fail(title, section="1.2 API Server", verdict="confirm"):
    return Finding(asset_id="n1", rule_id="KB-1.2.30", status=Status.FAIL, severity=Severity.MEDIUM, title=title,
                   component=section, expected=f"master|{verdict}|why")


def test_change_for_engines():
    c = cisfix.change_for(K3S, fail("Ensure that the --service-account-extend-token-expiration parameter is set to false"))
    assert c.auto and c.key == "kube-apiserver-arg" and c.pair == "service-account-extend-token-expiration=false"
    assert not cisfix.change_for(K3S, fail("Ensure --protect-kernel-defaults is set to true", "4.2 Kubelet", "blocked")).auto
    assert "value" in cisfix.change_for(K3S, fail("Ensure that the --audit-log-path argument is set")).reason
    assert "kubeadm" in cisfix.change_for({"dist": "kubeadm"}, fail("Ensure --profiling is set to false")).reason
    agent = cisfix.change_for({"dist": "k3s", "controlplane": "no"}, fail("Ensure --profiling is set to false"))
    assert "server" in agent.reason
    k = cisfix.change_for({"dist": "rke2", "controlplane": "no"}, fail("Ensure --event-qps is set to 0", "4.2 Kubelet", "safe"))
    assert k.auto and k.key == "kubelet-arg"


def test_engine_stored_with_scan():
    fs = adapters.parse_kube_bench("ENGINE\tdist\tk3s\nENGINE\tcontrolplane\tyes\nKUBEBENCH\t0.17.0\tk3s-cis-1.11\n" + DATA,
                                   Asset(id="n1", host="h"))
    eng = cisfix.engine_of(next(f for f in fs if f.rule_id == "KB-ENGINE"))
    assert eng["dist"] == "k3s" and eng["controlplane"] == "yes"
    with __import__("pytest").raises(ValueError):
        cisfix.stdin_for(cisfix.NodePlan("n1", K3S), [cisfix.Change("x", "", "safe", "", "a-arg", "x=1;rm")])


def _run(tmp: Path, cfg: str | None, healthy_after=True):
    root, bin_ = tmp / "root", tmp / "bin"
    (root / "etc/rancher/k3s").mkdir(parents=True, exist_ok=True)
    bin_.mkdir(exist_ok=True)
    if cfg is not None:
        (root / "etc/rancher/k3s/config.yaml").write_text(cfg)
    flag = tmp / "restarted"
    (bin_ / "systemctl").write_text(f'#!/bin/sh\n[ "$1" = restart ] && touch {flag}\n'
                                    f'[ "$1" = is-active ] && {{ [ -e {flag} ] && [ {int(not healthy_after)} = 1 ] && '
                                    f'grep -q "service-account" {root}/etc/rancher/k3s/config.yaml && exit 1; exit 0; }}\nexit 0\n')
    (bin_ / "k3s").write_text("#!/bin/sh\nexit 0\n")
    (bin_ / "journalctl").write_text("#!/bin/sh\necho 'Running kube-apiserver --service-account-extend-token-expiration=false'\n")
    (bin_ / "sleep").write_text("#!/bin/sh\nexit 0\n")
    for f in bin_.iterdir():
        f.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "CISFIX_ROOT": str(root)}
    r = subprocess.run(["sh", "-c", cisfix.FIX_SCRIPT], input="k3s yes\nkube-apiserver-arg service-account-extend-token-expiration=false\n",
                       capture_output=True, text=True, env=env)
    out = (root / "etc/rancher/k3s/config.yaml")
    return r, out.read_text() if out.exists() else None


def test_fix_script_creates_merges_and_rolls_back(tmp_path):
    assert subprocess.run(["sh", "-n", "-c", cisfix.FIX_SCRIPT]).returncode == 0
    r, cfg = _run(tmp_path / "a", None)
    assert r.returncode == 0, r.stdout + r.stderr
    assert cfg == 'kube-apiserver-arg:\n  - "service-account-extend-token-expiration=false"\n' and "OK in use" in r.stdout
    existing = 'write-kubeconfig-mode: "0644"\nkube-apiserver-arg:\n  - "profiling=false"\n  - "service-account-extend-token-expiration=true"\nnode-name: x\n'
    r, cfg = _run(tmp_path / "b", existing)
    assert r.returncode == 0 and cfg.count("kube-apiserver-arg:") == 1 and '"profiling=false"' in cfg
    assert "expiration=true" not in cfg and "expiration=false" in cfg and cfg.endswith("node-name: x\n")
    r, cfg = _run(tmp_path / "c", "kube-apiserver-arg:\n  - \"profiling=false\"\n")
    assert r.returncode == 0 and cfg.count("kube-apiserver-arg:") == 1 and "profiling=false" in cfg and "expiration=false" in cfg
    r, cfg = _run(tmp_path / "d", 'kube-apiserver-arg: ["profiling=false"]\n')
    assert r.returncode == 3 and "not a list" in r.stdout and cfg == 'kube-apiserver-arg: ["profiling=false"]\n'
    r, cfg = _run(tmp_path / "e", "node-name: x\n", healthy_after=False)
    assert r.returncode == 3 and "ROLLBACK done" in r.stdout and cfg == "node-name: x\n"
