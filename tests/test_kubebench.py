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
