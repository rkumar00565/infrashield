import re
import shutil
import subprocess

import pytest
import yaml

from infrashield import collectors, onboarding

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dGQ " + "infrashield"


def test_script_syntax_and_contents(tmp_path):
    s = onboarding.render_script(KEY, source_cidrs="203.0.113.0/24,2001:db8::/32")
    p = tmp_path / "o.sh"
    p.write_text(s)
    assert subprocess.run(["sh", "-n", str(p)]).returncode == 0
    assert 'from="203.0.113.0/24,2001:db8::/32",no-port-forwarding' in s
    assert "passwd -l" in s and "visudo -cf" in s
    if shutil.which("shellcheck"):
        assert subprocess.run(["shellcheck", "-S", "error", str(p)]).returncode == 0


def test_sudoers_only_fixed_helpers():
    s = onboarding.render_script(KEY)
    lines = [l for l in s.splitlines() if "NOPASSWD" in l and l.startswith("infrashield ")]
    assert len(lines) == len(onboarding.HELPERS)
    for l in lines:
        assert re.fullmatch(r"infrashield ALL=\(root\) NOPASSWD: /usr/local/libexec/infrashield/[a-z0-9-]+ \"\"", l), l
    assert "*" not in "".join(lines) and "ALL=(ALL)" not in s


@pytest.mark.parametrize("bad", [
    KEY + "\nssh-rsa AAAA",
    'command="rm -rf /" ' + KEY,
    "ssh-ed25519 AAAA'; rm -rf / #",
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dGQ $(id)",
    "",
])
def test_rejects_malicious_keys(bad):
    with pytest.raises(ValueError):
        onboarding.render_script(bad)


@pytest.mark.parametrize("kw", [{"user": "root; id"}, {"user": "Bad"}, {"source_cidrs": '1.1.1.1",command="x'}])
def test_rejects_bad_params(kw):
    with pytest.raises(ValueError):
        onboarding.render_script(KEY, **kw)


def test_collectors_use_only_installed_helpers():
    used = set(re.findall(r"libexec/infrashield/([a-z0-9-]+)", " ".join(collectors.COLLECTORS.values())))
    from infrashield import adapters
    used |= set(re.findall(r"libexec/infrashield/([a-z0-9-]+)", adapters.LYNIS_CMD + adapters.TRIVY_CMD))
    assert used and used <= set(onboarding.HELPERS)


def test_k8s_rbac_is_valid_and_read_only():
    docs = list(yaml.safe_load_all(onboarding.K8S_RBAC))
    role = next(d for d in docs if d["kind"] == "ClusterRole")
    for r in role["rules"]:
        assert set(r["verbs"]) <= {"get", "list"}
        assert "secrets" not in r["resources"] and "pods/exec" not in r["resources"]
