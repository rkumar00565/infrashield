"""Run the REAL generated apply helper (sh) against a fake filesystem root with stubbed system commands."""
import os
import stat
import subprocess
import textwrap

import pytest

from infrashield import hardening
from infrashield.applyhelper import render_apply_helper

LINES = ["file /etc/shadow 640 root", "file /etc/group 644 root", "sysctl net.ipv4.conf.all.send_redirects 0",
         "sysctl net.ipv6.conf.all.accept_redirects 0", "sshd x11forwarding no", "sshd maxauthtries 4"]

STUBS = {
    "stat": '#!/bin/sh\nif [ "$(uname)" = Darwin ]; then exec /usr/bin/stat -f "%Lp %Su %Sg" "$3"; else exec /usr/bin/stat "$@"; fi\n',
    "chown": '#!/bin/sh\necho "chown $*" >> "$STUB_STATE/log"\n',
    "sysctl": textwrap.dedent('''\
        #!/bin/sh
        mkdir -p "$STUB_STATE/sysctl"
        case "$1" in
          -n) f="$STUB_STATE/sysctl/$2"; [ -f "$f" ] && cat "$f" || exit 1 ;;
          -w) k="${2%%=*}"; v="${2#*=}"; [ -f "$STUB_STATE/sysctl/$k" ] || exit 1; echo "$v" > "$STUB_STATE/sysctl/$k"
              echo "sysctl -w $2" >> "$STUB_STATE/log" ;;
        esac
        '''),
    # fails validation only while the InfraShield drop-in is present (like a real bad config would)
    "sshd": '#!/bin/sh\n[ ! -f "$STUB_STATE/sshd_fail" ] || [ ! -f "$STUB_ROOT/etc/ssh/sshd_config.d/00-infrashield.conf" ] || exit 1\necho "sshd $*" >> "$STUB_STATE/log"\n',
    "systemctl": '#!/bin/sh\necho "systemctl $*" >> "$STUB_STATE/log"\n',
    "service": '#!/bin/sh\necho "service $*" >> "$STUB_STATE/log"\n',
}


@pytest.fixture
def box(tmp_path):
    root, stubs, state = tmp_path / "root", tmp_path / "stubs", tmp_path / "state"
    for d in ("etc/ssh/sshd_config.d", "etc/sysctl.d", "var/lib"):
        (root / d).mkdir(parents=True)
    state.mkdir(); stubs.mkdir()
    for name, body in STUBS.items():
        p = stubs / name
        p.write_text(body)
        p.chmod(0o755)
    (root / "etc/shadow").write_text("x")
    os.chmod(root / "etc/shadow", 0o644)
    (root / "etc/group").write_text("x")
    os.chmod(root / "etc/group", 0o644)
    (root / "etc/ssh/sshd_config").write_text("Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n")
    (state / "sysctl").mkdir()
    (state / "sysctl/net.ipv4.conf.all.send_redirects").write_text("1\n")
    (state / "sysctl/net.ipv6.conf.all.accept_redirects").write_text("1\n")
    helper = tmp_path / "apply.sh"
    helper.write_text(render_apply_helper(LINES, root=str(root), require_root=False))

    class Box:
        pass
    b = Box()
    b.root, b.state, b.helper, b.stubs = root, state, helper, stubs

    def run(sub, stdin=""):
        env = {"PATH": f"{stubs}:/usr/bin:/bin:/usr/sbin:/sbin", "STUB_STATE": str(state), "STUB_ROOT": str(root), "HOME": str(tmp_path)}
        r = subprocess.run(["sh", str(helper), sub], input=stdin, capture_output=True, text=True, env=env, timeout=30)
        return r.returncode, r.stdout
    b.run = run
    b.mode = lambda rel: stat.S_IMODE(os.stat(root / rel).st_mode)
    b.log = lambda: (state / "log").read_text() if (state / "log").exists() else ""
    return b


JOB = "job PLAN-001-abcd1234\n"


def test_apply_changes_everything_then_rollback_restores(box):
    rc, out = box.run("apply", JOB + "\n".join(LINES) + "\n")
    assert rc == 0 and "DONE apply" in out and "ERR" not in out, out
    assert box.mode("etc/shadow") == 0o640 and box.mode("etc/group") == 0o644
    assert "net.ipv4.conf.all.send_redirects = 0" in (box.root / "etc/sysctl.d/99-infrashield.conf").read_text()
    assert (box.state / "sysctl/net.ipv4.conf.all.send_redirects").read_text().strip() == "0"
    drop = (box.root / "etc/ssh/sshd_config.d/00-infrashield.conf").read_text()
    assert "x11forwarding no" in drop and "maxauthtries 4" in drop
    assert "systemctl reload" in box.log() and "sshd -t" in box.log()
    assert box.log().count("systemctl reload") == 1

    rc, out = box.run("rollback", JOB)
    assert rc == 0 and "DONE rollback" in out, out
    assert box.log().count("systemctl reload") == 2          # reloaded again because apply had reloaded
    assert box.mode("etc/shadow") == 0o644
    assert not (box.root / "etc/sysctl.d/99-infrashield.conf").exists()
    assert not (box.root / "etc/ssh/sshd_config.d/00-infrashield.conf").exists()
    assert (box.state / "sysctl/net.ipv4.conf.all.send_redirects").read_text().strip() == "1"
    assert box.run("rollback", JOB)[0] == 0          # idempotent


def test_rejects_anything_not_on_the_allowlist_and_changes_nothing(box):
    for bad in ["file /etc/passwd 777 root", "file /etc/shadow 777 root", "sysctl kernel.panic 0", "sshd permitrootlogin yes",
                "file /etc/shadow 640 root; touch /tmp/pwned", "sysctl net.ipv4.conf.all.send_redirects 0 && id",
                "file /etc/shadow 640 $(touch pwned)", "rm -rf /", "file /etc/../etc/shadow 640 root"]:
        rc, out = box.run("apply", JOB + LINES[0] + "\n" + bad + "\n")
        assert rc != 0 and "ERR action not allowed" in out, (bad, out)
        assert box.mode("etc/shadow") == 0o644, bad          # validated before any change
    assert not (box.state / "pwned").exists() and not os.path.exists("pwned")
    assert not (box.root / "var/lib/infrashield/backups").exists()


def test_only_tightens_never_widens(box):
    os.chmod(box.root / "etc/shadow", 0o600)
    rc, out = box.run("apply", JOB + "file /etc/shadow 640 root\n")
    assert rc == 0 and box.mode("etc/shadow") == 0o600


def test_failed_sshd_validation_auto_rolls_back_everything(box):
    (box.state / "sshd_fail").write_text("1")
    rc, out = box.run("apply", JOB + "\n".join(LINES) + "\n")
    assert rc != 0 and "sshd rejected" in out and "rolled back" in out, out
    assert "systemctl reload" not in box.log()               # never reloaded, so nothing to reload back
    assert box.mode("etc/shadow") == 0o644
    assert not (box.root / "etc/ssh/sshd_config.d/00-infrashield.conf").exists()
    assert not (box.root / "etc/sysctl.d/99-infrashield.conf").exists()
    assert (box.state / "sysctl/net.ipv4.conf.all.send_redirects").read_text().strip() == "1"
    assert not (box.root / "var/lib/infrashield/lock").exists()        # lock released


def test_refuses_ssh_change_without_include_and_undoes_earlier_actions(box):
    (box.root / "etc/ssh/sshd_config").write_text("Port 22\n")
    rc, out = box.run("apply", JOB + "file /etc/shadow 640 root\nsshd x11forwarding no\n")
    assert rc != 0 and "does not include" in out
    assert box.mode("etc/shadow") == 0o644


def test_lock_job_reuse_and_missing_job(box):
    (box.root / "var/lib/infrashield/lock").mkdir(parents=True)
    rc, out = box.run("apply", JOB + LINES[0] + "\n")
    assert rc != 0 and "another InfraShield job" in out and box.mode("etc/shadow") == 0o644
    assert (box.root / "var/lib/infrashield/lock").exists()            # someone else's lock is left alone
    (box.root / "var/lib/infrashield/lock").rmdir()
    assert box.run("apply", JOB + LINES[0] + "\n")[0] == 0
    rc, out = box.run("apply", JOB + LINES[1] + "\n")
    assert rc != 0 and "already used" in out
    assert box.run("apply", LINES[0] + "\n")[0] != 0                   # no job line
    assert box.run("apply", "job bad id!\n" + LINES[0] + "\n")[0] != 0


def test_symlink_and_unsupported_sysctl_are_skipped(box):
    os.remove(box.root / "etc/group")
    os.symlink(box.root / "etc/shadow", box.root / "etc/group")
    (box.state / "sysctl/net.ipv6.conf.all.accept_redirects").unlink()
    rc, out = box.run("apply", JOB + "file /etc/group 644 root\nsysctl net.ipv6.conf.all.accept_redirects 0\nfile /etc/shadow 640 root\n")
    assert rc == 0 and "SKIP file /etc/group is a symlink" in out and "SKIP sysctl net.ipv6.conf.all.accept_redirects unsupported" in out


def test_check_reports_capabilities(box):
    rc, out = box.run("check")
    assert rc == 0 and "CAP sshd_include yes" in out and "CAP lock free" in out
    (box.root / "etc/ssh/sshd_config").write_text("Port 22\n")
    assert "CAP sshd_include no" in box.run("check")[1]


def test_unknown_subcommand_and_rendering_guards():
    with pytest.raises(ValueError):
        render_apply_helper(["sysctl a b; rm -rf /"])
    with pytest.raises(ValueError):
        render_apply_helper(["x"], root="/tmp/a b")
    real = render_apply_helper(hardening.allowlist())
    assert 'id -u' in real                                              # production helper insists on root
    assert subprocess.run(["sh", "-n", "-c", real]).returncode == 0
