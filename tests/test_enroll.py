import re
import subprocess

import asyncssh
import pytest
from fastapi.testclient import TestClient

from infrashield import connectivity, enroll, ui
from infrashield.store import Store

KUBE_OK = """apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: 'https://10.0.0.5:6443', certificate-authority-data: QUJD}}]
users: [{name: u, user: {token: abc}}]
contexts: [{name: c, context: {cluster: c, user: u}}]
current-context: c
"""
KUBE_EXEC = KUBE_OK.replace("token: abc", "exec: {command: /bin/evil}")


def pubkey():
    k = asyncssh.generate_private_key("ssh-ed25519")
    line = k.export_public_key("openssh").decode().strip()
    return line, k.export_public_key("openssh") and asyncssh.import_public_key(line).get_fingerprint("sha256")


@pytest.fixture
def env(tmp_path, monkeypatch):
    db = tmp_path / "state" / "t.db"
    s = Store(db)
    tok = ui.add_user(s, "alice")
    app = ui.create_app(db)
    keys = db.parent / "keys"
    keys.mkdir(parents=True, exist_ok=True)
    key = asyncssh.generate_private_key("ssh-ed25519")
    (keys / "id_ed25519").write_text(key.export_private_key().decode())
    (keys / "id_ed25519.pub").write_text(key.export_public_key("openssh").decode())
    c = TestClient(app, base_url="http://localhost", follow_redirects=False)
    assert c.post("/login", data={"token": tok}).status_code == 303
    host_line, fp = pubkey()

    async def unreachable(h, p=22):
        raise OSError("no route")
    monkeypatch.setattr(connectivity, "fetch_host_key", unreachable)
    return db, c, s, host_line, fp, monkeypatch


def make_script(c, **extra):
    html = c.get("/enroll").text
    csrf = re.search(r'name="csrf" value="([^"]+)"', html).group(1)
    r = c.post("/enroll/new", data={"csrf": csrf, "server_url": "https://shield.example.com", "label": "t", "environment": "prod",
                                    "groups": "web, eu", "minutes": 60, **extra})
    assert r.status_code == 200, r.text[:300]
    import html as h
    text = h.unescape(re.search(r'<textarea[^>]*>(.*?)</textarea>', r.text, re.S).group(1))
    return text, re.search(r"ENROLL_TOKEN='([^']+)'", text).group(1)


def enroll_call(c, token, host_line, **over):
    body = {"hostname": "web-01", "address": "10.9.9.9", "port": 22, "host_keys": [host_line], **over}
    return c.post("/api/enroll", json=body, headers={"Authorization": f"Bearer {token}"})


def test_script_is_generated_once_and_is_valid_shell(env, tmp_path):
    db, c, s, hl, fp, mp = env
    text, token = make_script(c)
    p = tmp_path / "setup.sh"
    p.write_text(text)
    assert subprocess.run(["sh", "-n", str(p)]).returncode == 0
    row = s.db.execute("SELECT hash FROM enroll_tokens").fetchone()
    assert row["hash"] != token and token.encode() not in db.read_bytes()      # only a hash is stored
    assert "infrashield-fix" not in text                                      # no remediation access from the setup script
    r = c.post("/enroll/new", data={"csrf": re.search(r'name="csrf" value="([^"]+)"', c.get("/enroll").text).group(1),
                                    "server_url": "http://shield.example.com", "minutes": 60})
    assert r.status_code == 303                                               # plain http to a remote name refused


def test_enroll_host_and_cluster_verified_from_server(env):
    db, c, s, hl, fp, mp = env
    _, token = make_script(c)

    async def live(h, p=22):
        k = asyncssh.import_public_key(hl)
        return k.export_public_key("openssh").decode().strip(), k.get_fingerprint("sha256")
    mp.setattr(connectivity, "fetch_host_key", live)
    r = enroll_call(c, token, hl, k8s={"distro": "k3s", "kubeconfig": KUBE_OK})
    assert r.status_code == 200 and r.json()["verified"] is True and r.json()["cluster"] == "web-01-k8s"
    a = s.get_asset("web-01")
    assert a.host == "10.9.9.9" and a.host_key_fingerprint == fp and a.environment == "prod" and a.groups == ["web", "eu"]
    cl = next(x for x in s.list_clusters() if x.id == "web-01-k8s")
    assert (db.parent / "kubeconfigs" / "web-01-k8s.yaml").stat().st_mode & 0o077 == 0 and cl.groups == ["web", "eu"]
    assert enroll_call(c, token, hl).status_code == 401                        # one-time
    acts = [r["action"] for r in s.db.execute("SELECT action FROM audit")]
    assert "enroll.host" in acts and "enroll.cluster" in acts


def test_unreachable_host_is_pinned_but_flagged(env):
    db, c, s, hl, fp, mp = env
    _, token = make_script(c)
    r = enroll_call(c, token, hl)
    assert r.status_code == 200 and r.json()["verified"] is False and s.get_asset("web-01").host_key_fingerprint == fp


def test_wrong_key_at_address_is_refused_and_token_survives(env):
    db, c, s, hl, fp, mp = env
    _, token = make_script(c)
    other, _ = pubkey()

    async def impostor(h, p=22):
        k = asyncssh.import_public_key(other)
        return k.export_public_key("openssh").decode().strip(), k.get_fingerprint("sha256")
    mp.setattr(connectivity, "fetch_host_key", impostor)
    r = enroll_call(c, token, hl)
    assert r.status_code == 409 and "not one of the keys" in r.json()["message"] and s.get_asset("web-01") is None
    mp.undo()
    assert enroll_call(c, token, hl).status_code == 200                        # a refusal does not burn the token


def test_dangerous_kubeconfig_refused_and_token_survives(env):
    db, c, s, hl, fp, mp = env
    _, token = make_script(c)
    r = enroll_call(c, token, hl, k8s={"kubeconfig": KUBE_EXEC})
    assert r.status_code == 400 and "rejected" in r.json()["message"]
    assert s.get_asset("web-01") is None and not list((db.parent / "kubeconfigs").glob(".enroll*"))
    assert enroll_call(c, token, hl).status_code == 200


def test_bad_tokens_are_throttled_and_audited(env):
    db, c, s, hl, fp, mp = env
    for _ in range(8):
        assert enroll_call(c, "nope", hl).status_code == 401
    assert enroll_call(c, "nope", hl).status_code == 429
    assert s.db.execute("SELECT count(*) c FROM audit WHERE action='enroll.fail'").fetchone()["c"] == 8


def test_expired_token_and_conflicting_host(env):
    db, c, s, hl, fp, mp = env
    _, t1 = make_script(c)
    s.db.execute("UPDATE enroll_tokens SET expires_at='2000-01-01T00:00:00Z'")
    s.db.commit()
    assert enroll_call(c, t1, hl).status_code == 401
    _, t2 = make_script(c)
    assert enroll_call(c, t2, hl).status_code == 200
    _, t3 = make_script(c)
    r = enroll_call(c, t3, hl, address="10.1.1.1")                             # same name, different address
    assert r.status_code == 409 and "already exists" in r.json()["message"]
    assert enroll_call(c, t3, hl, address="10.9.9.9").status_code == 200       # idempotent re-run


def test_only_admins_see_enrollment(env):
    db, c, s, hl, fp, mp = env
    v = TestClient(ui.create_app(db), base_url="http://localhost", follow_redirects=False)
    vt = ui.add_user(s, "vic", "viewer")
    v.post("/login", data={"token": vt})
    assert v.get("/enroll").status_code == 403
    assert v.post("/enroll/new", data={"server_url": "https://x.example.com"}).status_code in (400, 403)


def sh(script_text, tmp_path, snippet):
    p = tmp_path / "s.sh"
    p.write_text(script_text)
    return subprocess.run(["sh", "-c", f". {p}; {snippet}"], env={"INFRASHIELD_SOURCE_ONLY": "1", "PATH": "/usr/bin:/bin"},
                          capture_output=True, text=True)


def test_shell_helpers_escape_json_and_build_kubeconfig(env, tmp_path):
    db, c, s, hl, fp, mp = env
    text, _ = make_script(c)
    r = sh(text, tmp_path, "printf 'a \"q\" \\\\ b\\nz\\r\\n' | json_str")
    assert r.stdout == 'a \\"q\\" \\\\ b\\nz', r.stderr
    r = sh(text, tmp_path, "kc() { case \"$*\" in *'.server'*) echo https://127.0.0.1:6443;; *certificate-authority-data*) echo QUJD;; esac; }; "
                           "build_kubeconfig 10.0.0.5 TOK web-01")
    assert "server: https://10.0.0.5:6443" in r.stdout and "token: TOK" in r.stdout and "certificate-authority-data: QUJD" in r.stdout, r.stderr
    assert enroll.k8s.validate_kubeconfig(_w(tmp_path, r.stdout)) is None     # the server accepts what the script builds


def _w(tmp_path, text):
    p = tmp_path / "kc.yaml"
    p.write_text(text)
    return p


def test_detect_mode_changes_nothing(env, tmp_path):
    db, c, s, hl, fp, mp = env
    text, _ = make_script(c)
    p = tmp_path / "s.sh"
    p.write_text(text)
    r = subprocess.run(["sh", str(p), "detect"], capture_output=True, text=True)
    assert "what was detected" in r.stdout and "nothing was changed" in r.stdout.lower() and r.returncode == 0


def test_offline_bundle_mode_writes_file_and_sends_nothing(env, tmp_path):
    import json
    db, c, s, hl, fp, mp = env
    text, token = make_script(c)
    script = tmp_path / "s.sh"
    script.write_text(text)
    shim = tmp_path / "shim"
    shim.mkdir()
    (shim / "id").write_text('#!/bin/sh\n[ "$1" = "-u" ] && { echo 0; exit 0; }\nexec /usr/bin/id "$@"\n')
    (shim / "sh").write_text('#!/bin/sh\ncase "$1" in *onboard.sh) exit 0;; esac\nexec /bin/sh "$@"\n')
    for f in shim.iterdir():
        f.chmod(0o755)
    out = tmp_path / "bundle.json"
    import os
    r = subprocess.run(["/bin/sh", str(script), "-y"], capture_output=True, text=True, timeout=60,
                       env={"PATH": f"{shim}:/usr/bin:/bin", "INFRASHIELD_ADDRESS": "10.7.7.7", "INFRASHIELD_BUNDLE": str(out)})
    assert r.returncode == 0 and "Offline mode" in r.stdout, r.stdout + r.stderr
    assert oct(os.stat(out).st_mode & 0o777) == "0o600"
    body = json.loads(out.read_text())
    assert body["address"] == "10.7.7.7" and body["host_keys"] and body["k8s"] is None
    assert token not in out.read_text()                                        # the bundle never contains the enrollment token
    assert s.get_asset("web-01") is None and s.db.execute("SELECT used_at FROM enroll_tokens").fetchone()["used_at"] is None
    assert enroll_call(c, token, hl, **{k: body[k] for k in ("hostname", "address", "port", "host_keys")}).status_code == 200   # and it can be submitted later


def test_tools_install_step():
    import subprocess
    from infrashield import enroll
    s = enroll.render_setup_script("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtestkeytestkeytestkeytestkeytestkey1234 t", "https://x.example", "a" * 40, "trivy")
    assert 'INFRASHIELD_TOOLS="${INFRASHIELD_TOOLS-trivy}"' in s and "install-tools" in s and "trivy-repo" in s
    assert "INFRASHIELD_TOOLS=" not in enroll.render_setup_script("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtestkeytestkeytestkeytestkeytestkey1234 t", "https://x.example", "a" * 40).split("TOKEN_HOURS")[0]
    import pytest
    with pytest.raises(ValueError):
        enroll.render_setup_script("k", "https://x.example", "a" * 40, "trivy;rm -rf /")
    from infrashield import onboarding
    sh = onboarding.render_script("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtestkeytestkeytestkeytestkeytestkey1234 t")
    assert subprocess.run(["sh", "-n", "-c", sh], capture_output=True).returncode == 0
