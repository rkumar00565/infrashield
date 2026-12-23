"""Read-only fact collectors.

Every command here is a fixed, reviewed string: nothing is interpolated from
inventory or scanner data. Collectors only gather; rules evaluate elsewhere,
so rules can be unit-tested against recorded facts without a live server.
"""
from __future__ import annotations

import asyncio
import shlex
from dataclasses import dataclass

from . import connectivity

FIREWALLD_OPEN = """command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1 || exit 0
echo ACTIVE
for z in $(firewall-cmd --get-active-zones | grep -v '^[[:space:]]'); do
  [ "$z" = trusted ] && continue
  ifs=$(firewall-cmd --zone="$z" --list-interfaces); src=$(firewall-cmd --zone="$z" --list-sources)
  virt=yes; for i in $ifs; do case "$i" in docker*|br-*|cni*|veth*|flannel*|virbr*|cali*|vxlan*) ;; *) virt=no;; esac; done
  [ "$virt" = yes ] && [ -z "$src" ] && [ -n "$ifs" ] && { echo "SKIP $z $ifs"; continue; }
  echo "ZONE $z $(firewall-cmd --permanent --zone="$z" --get-target 2>/dev/null)"
  firewall-cmd --zone="$z" --list-rich-rules | sed 's/^/RICH /'
  [ -n "$(firewall-cmd --zone="$z" --list-forward-ports)" ] && echo "RICH forward-ports"
  firewall-cmd --zone="$z" --list-ports
  for s in $(firewall-cmd --zone="$z" --list-services); do firewall-cmd --info-service="$s" | sed -n 's/^ *ports: *//p'; done
done"""

# Security updates that can actually be installed (dnf check-update --security lists packages, not advisories, so
# advisories for module streams or versions that are not installed are not counted).
SECURITY_UPDATES = (
    'PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"\n'
    "if command -v apt-get >/dev/null 2>&1; then apt-get -s upgrade 2>/dev/null | grep -ci '^Inst.*security' || true\n"
    "elif command -v dnf >/dev/null 2>&1; then dnf -q check-update --security </dev/null 2>/dev/null | "
    "grep -cE '^[A-Za-z0-9_.+-]+\\.(x86_64|aarch64|noarch|i686) ' || true\n"
    "else exit 1; fi"
)

SERVICE_UNITS = (
    "auditd chronyd chrony systemd-timesyncd ntp ntpd ufw firewalld nftables "
    "fail2ban apparmor telnet.socket rsh.socket vsftpd rpcbind avahi-daemon cups "
    "rsyslog syslog-ng systemd-journald nfs-server smbd nmbd snmpd tftpd-hpa isc-dhcp-server "
    "named slapd squid dovecot unattended-upgrades dnf-automatic.timer dnf-automatic-install.timer"
)

CLUSTER_FACTS = [
    "k8s_version", "k8s_nodes", "k8s_namespaces", "k8s_pods", "k8s_services", "k8s_serviceaccounts",
    "k8s_clusterroles", "k8s_clusterrolebindings", "k8s_roles", "k8s_rolebindings",
    "k8s_networkpolicies", "k8s_ingresses",
]  # filled by infrashield.k8s over the API, not by SSH commands

COLLECTORS: dict[str, str] = {
    "os_release": "cat /etc/os-release",
    "kernel": "uname -r",
    "sshd_config": "sudo -n /usr/local/libexec/infrashield/sshd-config 2>/dev/null || sshd -T 2>/dev/null",
    "sysctl": "sysctl -a 2>/dev/null",
    "listening": "ss -H -tulnp 2>/dev/null || ss -H -tuln",
    "file_perms": (
        "stat -c '%a %U %G %n' /etc/passwd /etc/shadow /etc/group /etc/gshadow "
        "/etc/ssh/sshd_config /etc/crontab /etc/cron.d /etc/sudoers /etc/ssh/ssh_host_*_key "
        "/var/run/docker.sock /root /etc/shadow- /etc/nginx/nginx.conf /etc/haproxy/haproxy.cfg 2>/dev/null; true"
    ),
    "services": f"for u in {SERVICE_UNITS}; do echo \"$u $(systemctl is-active $u 2>/dev/null)\"; done",
    "uid0_accounts": "awk -F: '$3==0{print $1}' /etc/passwd",
    "empty_password_accounts": "sudo -n /usr/local/libexec/infrashield/empty-passwords",
    "roles": (
        'PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin"; '
        "for b in nginx haproxy; do command -v $b >/dev/null 2>&1 && echo $b; done; "
        "ps -eo comm= | awk '$1==\"kubelet\"{print \"kubelet\"} $1==\"kube-apiserver\"{print \"k8s-control-plane\"} "
        "$1==\"etcd\"{print \"etcd\"}' | sort -u; "
        "[ -d /var/lib/rancher/rke2 ] && echo rke2; [ -d /var/lib/rancher/k3s ] && echo k3s; "
        "[ -d /etc/kubernetes/manifests ] && echo kubeadm; true"
    ),
    "nginx_config": (
        "sudo -n /usr/local/libexec/infrashield/nginx-config 2>/dev/null || "
        '(PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"; nginx -T 2>/dev/null)'
    ),
    "haproxy_config": "sudo -n /usr/local/libexec/infrashield/haproxy-config 2>/dev/null || cat /etc/haproxy/haproxy.cfg 2>/dev/null",
    "k8s_procs": (
        "ps -eo args= | awk '{n=split($1,a,\"/\"); b=a[n]; if (b ~ /^(kubelet|kube-apiserver|"
        "kube-controller-manager|kube-scheduler|etcd|kube-proxy)$/) print}'"
    ),
    "apps_services": (
        "systemctl list-units --type=service --state=running --no-legend --plain 2>/dev/null | awk '{print $1}'"
    ),
    "apps_versions": (
        'PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin"; '
        "for b in nginx haproxy sshd httpd apache2 mysqld mariadbd postgres redis-server mongod docker containerd; do "
        "command -v $b >/dev/null 2>&1 && echo \"$b $(rpm -q --whatprovides $(command -v $b) 2>/dev/null | head -1 || true)"
        "$(dpkg -S $(command -v $b) 2>/dev/null | head -1)\"; done; true"
    ),
    "k8s_master": (
        "for u in k3s k3s-agent rke2-server rke2-agent kubelet; do systemctl is-active $u 2>/dev/null | sed \"s/^/$u /\"; done; "
        "[ -f /etc/kubernetes/manifests/kube-apiserver.yaml ] && echo kubeadm-apiserver; "
        "[ -f /etc/rancher/rke2/rke2.yaml ] && echo rke2-kubeconfig; [ -f /etc/rancher/k3s/k3s.yaml ] && echo k3s-kubeconfig; true"
    ),
    "rke2_perms": "sudo -n /usr/local/libexec/infrashield/rke2-perms",
    "rke2_config": "sudo -n /usr/local/libexec/infrashield/rke2-config",
    "login_defs": "grep -Ev '^[[:space:]]*(#|$)' /etc/login.defs",
    "lsmod": "lsmod | awk 'NR>1{print $1}'",
    "mounts": "findmnt -rn -o TARGET,OPTIONS",
    "selinux": "getenforce 2>/dev/null || echo unavailable",
    "system_accts_shells": (
        r"""awk -F: '$3<1000 && $3!=0 && $7!~/(nologin|false|sync|shutdown|halt)$/ {print $1 ":" $7}' /etc/passwd"""
    ),
    "passwd_nonshadow": "awk -F: '$2!=\"x\"{print $1}' /etc/passwd",
    "reboot_required": "test -e /var/run/reboot-required && echo reboot-required; true",
    "dup_uids": "cut -d: -f3 /etc/passwd | sort | uniq -d",
    "dup_users": "cut -d: -f1 /etc/passwd | sort | uniq -d",
    "rhosts": "ls /etc/hosts.equiv 2>/dev/null; find /home /root -maxdepth 2 -name .rhosts 2>/dev/null; true",
    "world_writable": (
        "timeout 25 find /etc /usr /bin /sbin /lib /opt -xdev -type f -perm -0002 2>/dev/null | head -50; true"
    ),
    "unowned": (
        r"timeout 25 find /etc /usr /var /opt -xdev \( -path /var/lib/rancher -o -path /var/lib/kubelet -o -path /var/lib/containerd "
        r"-o -path /var/lib/docker -o -path /var/lib/containers -o -path /var/log/pods -o -path /var/log/containers \) -prune "
        r"-o \( -nouser -o -nogroup \) -print 2>/dev/null | head -50; true"
    ),
    "suid_files": "timeout 25 find /usr /bin /sbin /opt -xdev -type f -perm -4000 2>/dev/null; true",
    # firewalld: what it lets in from outside. Zones other than 'trusted' (where k8s puts its pod network).
    "firewall": (
        'sudo -n /usr/local/libexec/infrashield/firewalld-open 2>/dev/null || sudo -n sh -c '
        + shlex.quote(FIREWALLD_OPEN) + ' 2>/dev/null; true'
    ),
    "pam_policy": (
        "grep -rEh '^[[:space:]]*[^#[:space:]].*pam_(pwquality|passwdqc|faillock|tally2)' /etc/pam.d 2>/dev/null; true"
    ),
    "pending_security_updates": (
        # root helper (dnf needs root to read its metadata); apt can be queried unprivileged as a fallback
        "sudo -n sh -c " + shlex.quote(SECURITY_UPDATES) + " 2>/dev/null || "
        "sudo -n /usr/local/libexec/infrashield/security-updates 2>/dev/null || "
        "{ command -v apt-get >/dev/null 2>&1 && apt-get -s upgrade 2>/dev/null | grep -ci '^Inst.*security'; true; }"
    ),
}


@dataclass
class Fact:
    stdout: str = ""
    ok: bool = False
    error: str = ""


Facts = dict[str, Fact]

# Collectors whose legitimate output may be empty (success = exit status 0).
EMPTY_OK = {
    "roles", "rke2_config", "apps_services", "apps_versions", "k8s_master",
    "empty_password_accounts", "pending_security_updates", "system_accts_shells", "dup_uids", "dup_users",
    "passwd_nonshadow", "reboot_required", "rhosts", "world_writable", "unowned", "suid_files", "firewall", "pam_policy",
}


async def collect(conn, names: list[str] | None = None) -> Facts:
    facts: Facts = {}
    for name in names or list(COLLECTORS):
        try:
            r = await connectivity.run(conn, COLLECTORS[name])
            ok = r.exit_status == 0 and (bool(r.stdout.strip()) or name in EMPTY_OK)
            facts[name] = Fact(r.stdout, ok=ok, error=r.stderr.strip()[:200])
        except Exception as e:  # noqa: BLE001 - record, never crash a scan
            facts[name] = Fact(ok=False, error=f"{type(e).__name__}: {e}")
    return facts
