from infrashield import engine
from infrashield.collectors import CLUSTER_FACTS, COLLECTORS, Fact
from infrashield.models import Asset, Status

ASSET = Asset(id="t", host="1.2.3.4")

GOOD = {
    "roles": "",
    "sshd_config": "permitrootlogin no\npasswordauthentication no\npermitemptypasswords no\nmaxauthtries 3\nx11forwarding no\nlogingracetime 30\n"
                   "ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\nmacs hmac-sha2-256-etm@openssh.com\n"
                   "kexalgorithms curve25519-sha256,sntrup761x25519-sha512\nclientaliveinterval 300\nclientalivecountmax 3\n"
                   "allowtcpforwarding no\nhostbasedauthentication no\nignorerhosts yes\npermituserenvironment no\n"
                   "kbdinteractiveauthentication no\nhostkeyalgorithms ssh-ed25519,rsa-sha2-512\nloglevel info\nbanner /etc/issue.net\nmaxsessions 4\nallowagentforwarding no\ngatewayports no\n",
    "sysctl": "net.ipv4.ip_forward = 0\nnet.ipv4.conf.all.accept_redirects = 0\nnet.ipv4.conf.all.accept_source_route = 0\n"
              "net.ipv4.tcp_syncookies = 1\nnet.ipv4.conf.all.rp_filter = 1\nkernel.randomize_va_space = 2\n"
              "fs.suid_dumpable = 0\nkernel.kptr_restrict = 2\n"
              "net.ipv4.conf.all.send_redirects = 0\nnet.ipv4.conf.default.accept_redirects = 0\n"
              "net.ipv4.conf.all.secure_redirects = 0\nnet.ipv4.conf.all.log_martians = 1\n"
              "net.ipv4.icmp_echo_ignore_broadcasts = 1\nnet.ipv4.icmp_ignore_bogus_error_responses = 1\n"
              "net.ipv6.conf.all.accept_redirects = 0\nnet.ipv4.conf.default.rp_filter = 1\n"
              "net.ipv4.conf.default.accept_source_route = 0\nnet.ipv6.conf.all.accept_source_route = 0\n"
              "kernel.dmesg_restrict = 1\nkernel.yama.ptrace_scope = 1\nkernel.unprivileged_bpf_disabled = 2\n"
              "net.ipv6.conf.default.accept_redirects = 0\nkernel.kexec_load_disabled = 1\nfs.protected_regular = 2\nnet.core.bpf_jit_harden = 2\nfs.protected_hardlinks = 1\nfs.protected_symlinks = 1\nkernel.sysrq = 0\n",
    "listening": "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:*\n",
    "file_perms": "640 root shadow /etc/shadow\n640 root shadow /etc/gshadow\n644 root root /etc/passwd\n600 root root /etc/ssh/sshd_config\n"
                  "644 root root /etc/group\n600 root root /etc/crontab\n755 root root /etc/cron.d\n440 root root /etc/sudoers\n"
                  "600 root root /etc/ssh/ssh_host_ed25519_key\n600 root root /etc/ssh/ssh_host_rsa_key\n660 root docker /var/run/docker.sock\n700 root root /root\n640 root shadow /etc/shadow-\n",
    "services": "auditd active\nchrony active\nufw active\ntelnet.socket inactive\nvsftpd inactive\napparmor active\n"
                "rsyslog active\nunattended-upgrades active\nsmbd inactive\nsnmpd inactive\n",
    "login_defs": "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\nUMASK 027\nENCRYPT_METHOD YESCRYPT\n",
    "lsmod": "ext4\nxfs\nnf_tables\n",
    "mounts": "/ rw,relatime\n/dev/shm rw,nosuid,nodev,noexec\n/tmp rw,nosuid,nodev\n",
    "selinux": "unavailable\n",
    "system_accts_shells": "",
    "dup_uids": "",
    "passwd_nonshadow": "",
    "reboot_required": "",
    "dup_users": "",
    "rhosts": "",
    "world_writable": "",
    "unowned": "",
    "suid_files": "/usr/bin/sudo\n/usr/bin/passwd\n/usr/bin/fusermount3\n/usr/bin/mount\n",
    "pam_policy": "password requisite pam_pwquality.so retry=3\nauth required pam_faillock.so preauth\n",
    "os_release": 'ID=ubuntu\nVERSION_ID="24.04"\n',
    "uid0_accounts": "root\n",
    "empty_password_accounts": "",
    "pending_security_updates": "0\n",
}
BAD = dict(GOOD)
BAD.update({
    "sshd_config": GOOD["sshd_config"].replace("permitrootlogin no", "permitrootlogin yes").replace("passwordauthentication no", "passwordauthentication yes")
                   .replace("maxauthtries 3", "maxauthtries 10").replace("x11forwarding no", "x11forwarding yes")
                   .replace("logingracetime 30", "logingracetime 120").replace("clientaliveinterval 300", "clientaliveinterval 0"),
    "sysctl": GOOD["sysctl"].replace("ip_forward = 0", "ip_forward = 1"),
    "listening": GOOD["listening"] + "tcp LISTEN 0 128 0.0.0.0:3306 0.0.0.0:*\ntcp LISTEN 0 1 *:23 *:*\n".replace("*:23 *:*", "0.0.0.0:23 0.0.0.0:*"),
    "file_perms": GOOD["file_perms"].replace("640 root shadow /etc/shadow", "644 root shadow /etc/shadow"),
    "services": "auditd inactive\nchrony inactive\nufw inactive\nvsftpd active\nsmbd active\n",
    "login_defs": "PASS_MAX_DAYS 99999\nPASS_MIN_DAYS 0\nUMASK 022\nENCRYPT_METHOD MD5\n",
    "lsmod": "ext4\ncramfs\n",
    "mounts": "/ rw\n/dev/shm rw,relatime\n/tmp rw,relatime\n",
    "dup_uids": "1001\n",
    "passwd_nonshadow": "legacy\n",
    "reboot_required": "reboot-required\n",
    "rhosts": "/root/.rhosts\n",
    "suid_files": "/usr/bin/sudo\n/usr/local/bin/backdoor\n",
    "pam_policy": "",
    "os_release": 'ID=ubuntu\nVERSION_ID="18.04"\n',
    "uid0_accounts": "root\ntoor\n",
    "empty_password_accounts": "bob\n",
    "pending_security_updates": "7\n",
})


def facts(d):
    return {k: Fact(v, ok=True) for k, v in d.items()}


def by_id(fs):
    return {f.rule_id: f for f in fs}


def test_rules_load():
    rules = engine.load_rules()
    assert len(rules) >= 100
    for r in rules:  # every check's collectors must exist
        assert not [n for n in engine._needs(r) if n not in COLLECTORS and n not in CLUSTER_FACTS], r.id


def test_known_good_has_no_failures():
    out = engine.evaluate(ASSET, facts(GOOD), engine.load_rules())
    assert [f.rule_id for f in out if f.status not in (Status.PASS, Status.NOT_APPLICABLE)] == []


def test_known_bad_fails_expected_rules():
    out = by_id(engine.evaluate(ASSET, facts(BAD), engine.load_rules()))
    for rid in ["SSH-001", "SSH-002", "SSH-004", "SSH-005", "SSH-006", "NET-001", "NET-010", "NET-011",
                "FIL-001", "ACC-001", "ACC-002", "SVC-001", "SVC-002", "SVC-003", "SVC-010", "PKG-001",
                "SSH-010", "ACC-004", "ACC-010", "ACC-011", "ACC-012", "ACC-014", "ACC-015", "PAM-001", "PAM-002",
                "KRN-011", "FIL-012", "MNT-001", "SVC-011", "SVC-020", "SVC-021", "SVC-022", "PKG-010", "ACC-016", "PKG-011"]:
        assert out[rid].status == Status.FAIL, rid
    assert out["SSH-003"].status == Status.PASS


def test_failed_collection_is_error_not_pass():
    f = facts(GOOD)
    f["sshd_config"] = Fact(ok=False, error="sshd: command not found")
    out = by_id(engine.evaluate(ASSET, f, engine.load_rules()))
    assert out["SSH-001"].status == Status.ERROR


def test_missing_option_is_not_tested():
    f = facts(GOOD)
    f["sshd_config"] = Fact("port 22\n", ok=True)
    assert by_id(engine.evaluate(ASSET, f, engine.load_rules()))["SSH-001"].status == Status.NOT_TESTED


def test_new_known_bad_extras():
    f = facts(BAD)
    f["sshd_config"] = Fact(GOOD["sshd_config"].replace("ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
                                                         "ciphers aes128-cbc,3des-cbc").replace("clientaliveinterval 300", "clientaliveinterval 0"), ok=True)
    out = by_id(engine.evaluate(ASSET, f, engine.load_rules()))
    assert out["SSH-007"].status == Status.FAIL
    assert out["SSH-010"].status == Status.FAIL  # 0 is below min 1
    assert out["SSH-009"].status == Status.PASS


def test_mount_not_separate_is_not_applicable():
    f = facts(GOOD)
    f["mounts"] = Fact("/ rw\n/dev/shm rw,nosuid,nodev,noexec\n", ok=True)
    out = by_id(engine.evaluate(ASSET, f, engine.load_rules()))
    assert out["MNT-002"].status == Status.NOT_APPLICABLE and out["MNT-001"].status == Status.PASS


def test_eol_uses_date_and_unknown_distro_not_tested(monkeypatch):
    from datetime import date
    monkeypatch.setattr(engine, "today", lambda: date(2029, 6, 1))
    f = facts(GOOD)
    assert by_id(engine.evaluate(ASSET, f, engine.load_rules()))["PKG-010"].status == Status.FAIL  # 24.04 EOL 2029-04-30
    monkeypatch.setattr(engine, "today", lambda: date(2026, 12, 22))
    assert by_id(engine.evaluate(ASSET, f, engine.load_rules()))["PKG-010"].status == Status.PASS
    f["os_release"] = Fact('ID=arch\nVERSION_ID="1"\n', ok=True)
    assert by_id(engine.evaluate(ASSET, f, engine.load_rules()))["PKG-010"].status == Status.NOT_TESTED


def test_ssh_host_key_glob_flags_open_key():
    f = facts(GOOD)
    f["file_perms"] = Fact(GOOD["file_perms"].replace("600 root root /etc/ssh/ssh_host_rsa_key", "644 root root /etc/ssh/ssh_host_rsa_key"), ok=True)
    out = by_id(engine.evaluate(ASSET, f, engine.load_rules()))["FIL-009"]
    assert out.status == Status.FAIL and "ssh_host_rsa_key" in out.actual


def test_absent_docker_is_not_tested():
    f = facts(GOOD)
    f["file_perms"] = Fact(GOOD["file_perms"].replace("660 root docker /var/run/docker.sock\n", ""), ok=True)
    assert by_id(engine.evaluate(ASSET, f, engine.load_rules()))["DOC-001"].status == Status.NOT_TESTED


def test_fact_empty_reports_cap_honestly():
    from infrashield import engine
    from infrashield.collectors import Fact
    exp = {"fact": "unowned"}
    few = engine.CHECKS["fact_empty"][0](dict(unowned=Fact("\n".join(f"/f{i}" for i in range(3)), ok=True)), exp)
    many = engine.CHECKS["fact_empty"][0](dict(unowned=Fact("\n".join(f"/f{i}" for i in range(50)), ok=True)), exp)
    assert few.actual == "3 found" and "50 or more" in many.actual and "capped" in many.actual


def test_k3s_node_counts_as_kubelet_and_firewalld_blocks_ports():
    assert "k8s-node" in engine.roles_from({"roles": Fact("nginx\nk3s\n", ok=True)})
    assert "k8s-node" not in engine.roles_from({"roles": Fact("nginx\n", ok=True)})
    listen = Fact("tcp LISTEN 0 128 0.0.0.0:5432 0.0.0.0:*\ntcp LISTEN 0 128 0.0.0.0:443 0.0.0.0:*\n", ok=True)
    fn = engine.CHECKS["no_public_listener"][0]
    assert fn({"listening": listen}, {"ports": [5432]}).status == Status.FAIL
    fw = Fact("ACTIVE\nZONE public default\n80/tcp 3000-3200/tcp\n22/tcp\n443/tcp\n", ok=True)
    o = fn({"listening": listen, "firewall": fw}, {"ports": [5432]})
    assert o.status == Status.PASS and "firewalld" in o.actual
    assert fn({"listening": listen, "firewall": fw}, {"ports": [443]}).status == Status.FAIL
    for risky in ("ACTIVE\nZONE public ACCEPT\n", "ACTIVE\nZONE public default\nRICH\n22/tcp\n", ""):
        assert fn({"listening": listen, "firewall": Fact(risky, ok=True)}, {"ports": [5432]}).status == Status.FAIL
    assert engine._fw_allows({"3000-3200/tcp"}, "3100") and not engine._fw_allows({"3000-3200/tcp"}, "5432")


def test_unowned_skips_container_runtime_paths():
    cmd = COLLECTORS["unowned"]
    assert "/var/lib/rancher -o" in cmd and "-prune" in cmd and "-print" in cmd
    import subprocess
    from infrashield.collectors import FIREWALLD_OPEN
    assert subprocess.run(["sh", "-n", "-c", FIREWALLD_OPEN]).returncode == 0


def test_firewalld_rich_rules_and_virtual_zones():
    listen = Fact("tcp LISTEN 0 128 0.0.0.0:5432 0.0.0.0:*\ntcp LISTEN 0 128 0.0.0.0:6443 0.0.0.0:*\n", ok=True)
    fn = engine.CHECKS["no_public_listener"][0]
    fw = Fact('ACTIVE\nSKIP docker docker0 br-1\nZONE public default\n'
              'RICH rule family="ipv4" source address="10.42.0.0/16" port port="5432" protocol="tcp" accept\n'
              'RICH rule port port="10250" protocol="tcp" reject\n'
              'RICH rule family="ipv4" source address="51.79.49.104" port port="6443" protocol="tcp" accept\n80/tcp\n', ok=True)
    assert fn({"listening": listen, "firewall": fw}, {"ports": [5432]}).status == Status.PASS
    assert fn({"listening": listen, "firewall": fw}, {"ports": [6443]}).status == Status.FAIL     # open to one outside IP
    bad = Fact('ACTIVE\nZONE public default\nRICH rule family="ipv4" source address="1.2.3.4" accept\n', ok=True)
    assert fn({"listening": listen, "firewall": bad}, {"ports": [5432]}).status == Status.FAIL
