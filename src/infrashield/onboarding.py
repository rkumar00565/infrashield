"""Generate the client-side onboarding script and Kubernetes RBAC.

The script is meant to be read by the client before they run it as root. It:
  * creates a password-less `infrashield` user (login by SSH key only),
  * installs our public key with forwarding disabled (optionally source-restricted),
  * installs a few root-owned, fixed-purpose helper scripts,
  * allows sudo for those helpers ONLY (no wildcards, no shells, no editors),
  * can be fully reverted with `revoke`.
"""
from __future__ import annotations

import re

HELPER_DIR = "/usr/local/libexec/infrashield"
# GitHub first: mirror.gcr.io refuses some cloud IP ranges (HTTP 403) and Trivy does not always fall back after that.
TRIVY_DB_REPOS = "ghcr.io/aquasecurity/trivy-db:2,public.ecr.aws/aquasecurity/trivy-db:2,mirror.gcr.io/aquasec/trivy-db:2"
TRIVY_JAVA_DB_REPOS = "ghcr.io/aquasecurity/trivy-java-db:1,public.ecr.aws/aquasecurity/trivy-java-db:1,mirror.gcr.io/aquasec/trivy-java-db:1"
# Container runtime storage changes while pods start and stop (Trivy then fails mid-walk), and it holds image layers,
# not host software. Host scans skip it; container images need an image scanner.
TRIVY_SKIP_DIRS = ",".join([
    "/proc", "/sys", "/dev", "/run", "/var/lib/rancher/k3s/agent/containerd", "/var/lib/rancher/rke2/agent/containerd",
    "/var/lib/containerd", "/var/lib/docker", "/var/lib/kubelet/pods", "/var/lib/containers",
    "/tmp", "/var/tmp", "/var/log", "/var/cache", "/var/spool", "/var/lib/rsyslog", "/var/lib/systemd",
])
TRIVY_TEMPLATE = ('{{- range . }}{{- $t := .Target }}{{- range .Vulnerabilities }}'
                  'TRIVY{{"\\t"}}{{ .VulnerabilityID }}{{"\\t"}}{{ .PkgName }}{{"\\t"}}{{ .InstalledVersion }}{{"\\t"}}'
                  '{{ .FixedVersion }}{{"\\t"}}{{ .Severity }}{{"\\t"}}{{ if .PkgPath }}/{{ .PkgPath }}{{ else }}{{ $t }}{{ end }}{{"\\t"}}{{ .PrimaryURL }}{{"\\t"}}'
                  '{{ .Title | replace "\\n" " " | replace "\\t" " " | trunc 200 }}{{"\\n"}}{{ end }}{{ end }}')
# Temporary Trivy: when Trivy is not installed, each scan downloads a pinned, checksum-verified release into a
# private temporary folder, runs it with its database in that folder, and deletes everything when it finishes.
TRIVY_VERSION = "0.77.0"
TRIVY_SHA256 = {"Linux-64bit": "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6",
                "Linux-ARM64": "fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595"}
TRIVY_BOOTSTRAP = (
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/var/lib/rancher/rke2/bin\n"
    "W=$(mktemp -d /var/tmp/infrashield-trivy.XXXXXX)\n"
    "trap 'rm -rf \"$W\"' EXIT INT TERM HUP\n"
    "CACHE=''\n"
    "if command -v trivy >/dev/null 2>&1; then\n"
    "  TRIVY=$(command -v trivy)\n"
    "else\n"
    "  case \"$(uname -m)\" in\n"
    "    x86_64|amd64) A=Linux-64bit; SUM=" + TRIVY_SHA256["Linux-64bit"] + " ;;\n"
    "    aarch64|arm64) A=Linux-ARM64; SUM=" + TRIVY_SHA256["Linux-ARM64"] + " ;;\n"
    "    *) echo \"ERROR temporary Trivy: unsupported CPU $(uname -m)\" >&2; exit 4 ;;\n"
    "  esac\n"
    "  U=https://github.com/aquasecurity/trivy/releases/download/v" + TRIVY_VERSION + "/trivy_" + TRIVY_VERSION + "_$A.tar.gz\n"
    "  { command -v curl >/dev/null 2>&1 && curl -fsSL --retry 2 -o \"$W/t.tgz\" \"$U\"; } || wget -q -O \"$W/t.tgz\" \"$U\" "
    "|| { echo 'ERROR temporary Trivy: download failed (does this server reach github.com?)' >&2; exit 4; }\n"
    "  echo \"$SUM  $W/t.tgz\" | sha256sum -c - >/dev/null 2>&1 || { echo 'ERROR temporary Trivy: checksum mismatch, not used' >&2; exit 4; }\n"
    "  tar -xzf \"$W/t.tgz\" -C \"$W\" trivy && rm -f \"$W/t.tgz\"\n"
    "  TRIVY=\"$W/trivy\"; CACHE=\"--cache-dir $W/cache\"\n"
    "  echo 'INFO using a temporary Trivy " + TRIVY_VERSION + "; it and its database are deleted when this scan ends' >&2\n"
    "fi\n"
)
# Temporary Lynis (CISOfy, a general security audit for Linux, macOS, BSD, Solaris and AIX): when Lynis is not
# installed, each scan downloads the pinned official release from downloads.cisofy.com into a private temporary folder,
# verifies its checksum, runs a read-only audit and deletes everything when it finishes. Prints report.dat on stdout.
LYNIS_VERSION = "3.1.7"
LYNIS_SHA256 = "b5314a07fd85fa3ffc7da57b508f0108ec3280d84e4af823f805d95cbbc2428c"
LYNIS_SCRIPT = (
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
    "case \"$(uname -s)\" in Linux|Darwin|FreeBSD|OpenBSD|NetBSD|DragonFly|SunOS|AIX) ;; "
    "*) echo \"ERROR Lynis does not support $(uname -s)\" >&2; exit 5 ;; esac\n"
    "W=$(mktemp -d /var/tmp/infrashield-lynis.XXXXXX)\n"
    "trap 'rm -rf \"$W\"' EXIT INT TERM HUP\n"
    "if command -v lynis >/dev/null 2>&1; then\n"
    "  lynis audit system --quick --quiet --no-colors --logfile /dev/null --report-file \"$W/report.dat\" >/dev/null 2>&1\n"
    "else\n"
    "  U=https://downloads.cisofy.com/lynis/lynis-" + LYNIS_VERSION + ".tar.gz\n"
    "  { command -v curl >/dev/null 2>&1 && curl -fsSL --retry 2 -o \"$W/l.tgz\" \"$U\"; } || wget -q -O \"$W/l.tgz\" \"$U\" "
    "|| { echo 'ERROR temporary Lynis: download failed (does this server reach downloads.cisofy.com?)' >&2; exit 4; }\n"
    "  echo \"" + LYNIS_SHA256 + "  $W/l.tgz\" | sha256sum -c - >/dev/null 2>&1 || "
    "{ echo 'ERROR temporary Lynis: checksum mismatch, not used' >&2; exit 4; }\n"
    "  tar --no-same-owner -xzf \"$W/l.tgz\" -C \"$W\" && rm -f \"$W/l.tgz\" && chown -R 0:0 \"$W/lynis\" && chmod -R go-w \"$W/lynis\"\n"
    "  echo 'INFO using a temporary Lynis " + LYNIS_VERSION + "; it is deleted when this scan ends' >&2\n"
    "  (cd \"$W/lynis\" && ./lynis audit system --quick --quiet --no-colors --logfile /dev/null "
    "--report-file \"$W/report.dat\" >/dev/null 2>&1)\n"
    "fi\n"
    "[ -s \"$W/report.dat\" ] || { echo 'ERROR Lynis produced no report' >&2; exit 6; }\n"
    "cat \"$W/report.dat\"\n"
)
# CIS benchmark for Linux with OpenSCAP and the SCAP Security Guide (ComplianceAsCode). Read-only evaluation
# (never --remediate). Uses the distribution's own signed packages: if openscap-scanner or scap-security-guide is not
# installed, the helper installs it for this run and removes it again afterwards. stdin (optional): the profile name,
# default cis_server_l1. Prints OSCAP header, one RULE line per rule with its severity and CIS item numbers, then
# oscap's per-rule results.
OSCAP_PROFILES = ("cis_server_l1", "cis", "cis_workstation_l1", "cis_workstation_l2")
OSCAP_SCRIPT = r"""PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
PROF=''; read -r PROF 2>/dev/null || true
case "$PROF" in cis_server_l1|cis|cis_workstation_l1|cis_workstation_l2) ;; *) PROF=cis_server_l1 ;; esac
[ -r /etc/os-release ] && . /etc/os-release
M=${VERSION_ID%%.*}
case "${ID:-}" in
  rocky) C="rl$M rhel$M" ;; almalinux) C="almalinux$M rhel$M" ;; rhel) C="rhel$M" ;; centos) C="cs$M rhel$M" ;; ol) C="ol$M" ;;
  *) echo "ERROR CIS for Linux with OpenSCAP supports RHEL, Rocky, AlmaLinux, CentOS Stream and Oracle Linux; this is ${PRETTY_NAME:-unknown}" >&2; exit 5 ;;
esac
command -v dnf >/dev/null 2>&1 || { echo "ERROR dnf not found" >&2; exit 5; }
W=$(mktemp -d /var/tmp/infrashield-oscap.XXXXXX); ADDED=''
cleanup() { rm -rf "$W"; [ -z "$ADDED" ] || { dnf -y -q remove $ADDED >/dev/null 2>&1 && echo "INFO removed $ADDED again" >&2; }; }
trap cleanup EXIT INT TERM HUP
for pkg in openscap-scanner scap-security-guide; do
  rpm -q "$pkg" >/dev/null 2>&1 && continue
  dnf -y -q install "$pkg" </dev/null >/dev/null 2>&1 || { echo "ERROR could not install $pkg from the system repositories" >&2; exit 4; }
  ADDED="$ADDED $pkg"; echo "INFO installed $pkg for this scan; it is removed when the scan ends" >&2
done
DS=''
for c in $C; do [ -r "/usr/share/xml/scap/ssg/content/ssg-$c-ds.xml" ] && { DS="/usr/share/xml/scap/ssg/content/ssg-$c-ds.xml"; break; }; done
[ -n "$DS" ] || { echo "ERROR no SCAP Security Guide content for ${PRETTY_NAME:-this system}" >&2; exit 5; }
P=xccdf_org.ssgproject.content_profile_$PROF
oscap info --profiles "$DS" 2>/dev/null | grep -q "^$P:" || { echo "ERROR profile $PROF is not in $(basename "$DS")" >&2; exit 5; }
printf 'OSCAP\t%s\t%s\t%s\t%s\n' "$(oscap --version | head -1 | awk '{print $NF}')" "$(rpm -q --qf '%{version}' scap-security-guide)" "$(basename "$DS" -ds.xml)" "$PROF"
awk '/<xccdf-1.2:Rule /{ id=$0; sub(/.*id="/,"",id); sub(/".*/,"",id); sv=$0; if (sv ~ /severity="/) {sub(/.*severity="/,"",sv); sub(/".*/,"",sv)} else sv="unknown"; refs="" }
     /<xccdf-1.2:reference / && /cisecurity\.org\/benchmark/ { r=$0; sub(/.*">/,"",r); sub(/<.*/,"",r); refs=refs (refs?",":"") r }
     /<xccdf-1.2:title/ && id && !t[id] { tt=$0; sub(/.*<xccdf-1.2:title[^>]*>/,"",tt); sub(/<.*/,"",tt); t[id]=tt }
     /<\/xccdf-1.2:Rule>/ { if (id) printf "RULE\t%s\t%s\t%s\t%s\n", id, sv, refs, t[id]; id="" }' "$DS"
oscap xccdf eval --profile "$P" --results "$W/r.xml" "$DS" 2>"$W/err" | tr -d '\r'
rc=$?
[ -s "$W/r.xml" ] || { echo "ERROR oscap did not finish: $(tail -1 "$W/err")" >&2; exit 6; }
exit 0
"""
# Temporary kube-bench (CIS Kubernetes Benchmark, github.com/aquasecurity/kube-bench): each run downloads an official
# release into a private temporary folder, verifies its checksum, runs it read-only on the node and deletes it.
# The dashboard may send a newer official release on stdin ("VERSION SHA256_AMD64 SHA256_ARM64", from
# Settings -> Scan tools -> Check for updates); without that line the pinned release below is used.
KUBE_BENCH_VERSION = "0.17.0"
KUBE_BENCH_SHA256 = {"amd64": "6cdba6e4a191beca209270b4ff8d4f49405a865532b648f29c3b97ab110567ff",
                     "arm64": "e711180a24be81e69dc6f18ca3f8ebeac2614b78696ffe26887d923b66a232c0"}
KUBE_BENCH_SCRIPT = (
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/var/lib/rancher/rke2/bin\n"
    "W=$(mktemp -d /var/tmp/infrashield-kb.XXXXXX)\n"
    "trap 'rm -rf \"$W\"' EXIT INT TERM HUP\n"
    "VER=''; S64=''; SARM=''\n"
    "read -r VER S64 SARM 2>/dev/null || true\n"
    "case \"$VER\" in ''|*[!0-9.]*) VER=''; esac\n"
    "case \"$S64$SARM\" in *[!0-9a-f]*) VER='' ;; esac\n"
    "if [ -z \"$VER\" ] || [ ${#S64} -ne 64 ] || [ ${#SARM} -ne 64 ]; then VER=" + KUBE_BENCH_VERSION
    + "; S64=" + KUBE_BENCH_SHA256["amd64"] + "; SARM=" + KUBE_BENCH_SHA256["arm64"] + "; fi\n"
    "case \"$(uname -m)\" in\n"
    "  x86_64|amd64) A=linux_amd64; SUM=$S64 ;;\n"
    "  aarch64|arm64) A=linux_arm64; SUM=$SARM ;;\n"
    "  *) echo \"ERROR kube-bench: unsupported CPU $(uname -m)\" >&2; exit 4 ;;\n"
    "esac\n"
    "U=https://github.com/aquasecurity/kube-bench/releases/download/v$VER/kube-bench_${VER}_$A.tar.gz\n"
    "{ command -v curl >/dev/null 2>&1 && curl -fsSL --retry 2 -o \"$W/kb.tgz\" \"$U\"; } || wget -q -O \"$W/kb.tgz\" \"$U\" "
    "|| { echo 'ERROR kube-bench: download failed (does this server reach github.com?)' >&2; exit 4; }\n"
    "echo \"$SUM  $W/kb.tgz\" | sha256sum -c - >/dev/null 2>&1 || { echo 'ERROR kube-bench: checksum mismatch, not used' >&2; exit 4; }\n"
    "tar -xzf \"$W/kb.tgz\" -C \"$W\" && rm -f \"$W/kb.tgz\"\n"
    "# pick the CIS benchmark that matches this distribution and Kubernetes version\n"
    "P=''; V=''\n"
    "if command -v k3s >/dev/null 2>&1; then P=k3s; V=$(k3s --version 2>/dev/null | sed -n 's/^k3s version v\\([0-9]*\\.[0-9]*\\).*/\\1/p' | head -n1)\n"
    "elif command -v rke2 >/dev/null 2>&1; then P=rke2; V=$(rke2 --version 2>/dev/null | sed -n 's/^rke2 version v\\([0-9]*\\.[0-9]*\\).*/\\1/p' | head -n1)\n"
    "fi\n"
    "B=''\n"
    "if [ -n \"$P\" ]; then\n"
    "  # kube-bench's own table maps Kubernetes versions to CIS benchmarks; take the newest one that exists for this\n"
    "  # distribution (e.g. k3s-cis-1.11) and is meant for this Kubernetes version or an older one\n"
    "  B=$(awk '/^version_mapping:/ {m=1; next} m && /^[^ ]/ {m=0} m {gsub(/\"/, \"\"); sub(/:$/, \"\", $1); "
    "if ($1 ~ /^[0-9]+[.][0-9]+$/) print $1, $2}' \"$W/cfg/config.yaml\" | sort -t. -k1,1n -k2,2n |\n"
    "    while read -r kv cis; do\n"
    "      if [ -d \"$W/cfg/$P-$cis\" ] && { [ -z \"$V\" ] || [ \"$(printf '%s\\n%s\\n' \"$kv\" \"$V\" | sort -t. -k1,1n -k2,2n | tail -n1)\" = \"$V\" ]; }; then\n"
    "        echo \"$P-$cis\"\n"
    "      fi\n"
    "    done | tail -n1)\n"
    "fi\n"
    "# k3s/rke2 checks read the service journal dozens of times: read it once and serve those reads from a copy\n"
    "if [ \"$P\" = k3s ] || [ \"$P\" = rke2 ]; then\n"
    "  mkdir \"$W/shim\"\n"
    "  journalctl -m -u $P --grep 'Running kube' --no-pager > \"$W/j1\" 2>/dev/null || true\n"
    "  journalctl -m -u $P -u $P-agent --grep 'Running kube' --no-pager > \"$W/j2\" 2>/dev/null || true\n"
    "  printf '#!/bin/sh\\ncase \"$*\" in\\n  \"-m -u %s\") exec cat \"%s/j1\" ;;\\n  \"-m -u %s -u %s-agent\") exec cat \"%s/j2\" ;;\\nesac\\nexec /usr/bin/journalctl \"$@\"\\n' "
    "\"$P\" \"$W\" \"$P\" \"$P\" \"$W\" > \"$W/shim/journalctl\"\n"
    "  chmod 755 \"$W/shim/journalctl\"; PATH=\"$W/shim:$PATH\"\n"
    "fi\n"
    "# engine facts, so InfraShield can tell which CIS results fit this Kubernetes engine (no secrets: flags only)\n"
    "E=$P; CP=no; DS=''; CFG=''\n"
    "if [ -z \"$E\" ]; then\n"
    "  if command -v microk8s >/dev/null 2>&1 || [ -d /var/snap/microk8s ]; then E=microk8s\n"
    "  elif [ -f /etc/kubernetes/manifests/kube-apiserver.yaml ] || [ -f /etc/kubernetes/kubelet.conf ]; then E=kubeadm\n"
    "  else E=unknown; fi\n"
    "  [ -n \"$V\" ] || V=$(kubelet --version 2>/dev/null | sed -n 's/^Kubernetes v\\([0-9]*\\.[0-9]*\\).*/\\1/p')\n"
    "fi\n"
    "case \"$E\" in\n"
    "  k3s) systemctl is-active -q k3s 2>/dev/null && CP=yes; CFG=/etc/rancher/k3s/config.yaml\n"
    "       if [ -d /var/lib/rancher/k3s/server/db/etcd/member ]; then DS=etcd\n"
    "       elif grep -qs '^datastore-endpoint' /etc/rancher/k3s/config.yaml || "
    "grep -qs 'datastore-endpoint' /etc/systemd/system/k3s.service; then DS=external\n"
    "       elif [ -f /var/lib/rancher/k3s/server/db/state.db ]; then DS=sqlite; fi ;;\n"
    "  rke2) systemctl is-active -q rke2-server 2>/dev/null && CP=yes; CFG=/etc/rancher/rke2/config.yaml; DS=etcd ;;\n"
    "  kubeadm) [ -f /etc/kubernetes/manifests/kube-apiserver.yaml ] && CP=yes; CFG=/etc/kubernetes/manifests\n"
    "       [ -f /etc/kubernetes/manifests/etcd.yaml ] && DS=etcd ;;\n"
    "  microk8s) CP=yes; CFG=/var/snap/microk8s/current/args; DS=dqlite ;;\n"
    "esac\n"
    "printf 'ENGINE\\tdist\\t%s\\nENGINE\\tversion\\t%s\\nENGINE\\tcontrolplane\\t%s\\nENGINE\\tdatastore\\t%s\\nENGINE\\tconfig\\t%s\\n' "
    "\"$E\" \"$V\" \"$CP\" \"$DS\" \"$CFG\"\n"
    "[ -f \"$CFG\" ] && printf 'ENGINE\\tconfig_exists\\tyes\\n'\n"
    "printf 'ENGINE\\tports\\t%s\\n' \"$(ss -ltnH 2>/dev/null | awk '{print $4}' | sed 's/.*://' | sort -un | tr '\\n' ' ')\"\n"
    "if [ -f \"$W/j2\" ]; then printf 'ENGINE\\tkubelet\\t%s\\n' \"$(grep 'Running kubelet' \"$W/j2\" | tail -n1 | sed 's/.*Running kubelet//' | tr -d '\\\"' | cut -c1-3000)\"; fi\n"
    "printf 'KUBEBENCH\\t%s\\t%s\\n' \"$VER\" \"${B:-auto}\"\n"
    "cd \"$W\"\n"
    "./kube-bench run --config-dir \"$W/cfg\" --config \"$W/cfg/config.yaml\" ${B:+--benchmark \"$B\"} --json 2>/dev/null"
)
from .collectors import FIREWALLD_OPEN, SECURITY_UPDATES  # noqa: E402

HELPERS = {
    "sshd-config": 'exec "$(command -v sshd || echo /usr/sbin/sshd)" -T',
    "run-kube-bench": KUBE_BENCH_SCRIPT,
    "empty-passwords": "exec awk -F: '($2==\"\"){print $1}' /etc/shadow",
    "run-lynis": LYNIS_SCRIPT,
    "run-oscap": OSCAP_SCRIPT,
    "nginx-config": 'PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"\nexec nginx -T 2>/dev/null',
    "haproxy-config": (
        "cat /etc/haproxy/haproxy.cfg\n"
        "for f in /etc/haproxy/conf.d/*.cfg; do\n"
        '  if [ -f "$f" ]; then cat "$f"; fi\n'
        "done"
    ),
    "rke2-perms": (
        "stat -c '%a %U %G %n' /etc/rancher/rke2/config.yaml /etc/rancher/rke2/rke2.yaml "
        "/var/lib/rancher/rke2/server/token /var/lib/rancher/rke2/server/tls "
        "/var/lib/rancher/rke2/server/tls/*.key /var/lib/rancher/rke2/server/db/etcd 2>/dev/null || true"
    ),
    "rke2-config": (
        "for f in /etc/rancher/rke2/config.yaml /etc/rancher/rke2/config.yaml.d/*.yaml; do\n"
        '  if [ -f "$f" ]; then grep -Eiv \'(token|secret|password)\' "$f" || true; fi\n'
        "done"
    ),
    "firewalld-open": FIREWALLD_OPEN,
    "security-updates": SECURITY_UPDATES,
    # Container images on a Kubernetes node, read straight from the node's containerd (no registry pulls, no
    # credentials). Takes no input: the image list comes from the node's own crictl. One IMAGE line per image,
    # then that image's TRIVY lines; IMAGEFAIL if one image could not be scanned.
    "run-trivy-images": (
        TRIVY_BOOTSTRAP +
        "SOCK=''\n"
        "for s in /run/k3s/containerd/containerd.sock /run/containerd/containerd.sock; do\n"
        "  if [ -S \"$s\" ]; then SOCK=$s; break; fi\n"
        "done\n"
        "if [ -z \"$SOCK\" ]; then echo 'no containerd socket on this node' >&2; exit 3; fi\n"
        "command -v crictl >/dev/null 2>&1 || { echo 'crictl not found on this node' >&2; exit 3; }\n"
        "export CONTAINERD_ADDRESS=\"$SOCK\" CONTAINERD_NAMESPACE=k8s.io\n"
        "\"$TRIVY\" image $CACHE --download-db-only --db-repository " + TRIVY_DB_REPOS + " >/dev/null 2>&1 || true\n"
        "crictl --runtime-endpoint \"unix://$SOCK\" images 2>/dev/null | awk 'NR>1 && $2!=\"<none>\" {print $1\":\"$2}' | sort -u |\n"
        "while read -r img; do\n"
        "  printf 'IMAGE\\t%s\\n' \"$img\"\n"
        "  # local layers first; if containerd no longer holds them, read the image from its (public) registry\n"
        "  for src in containerd remote; do\n"
        "    if \"$TRIVY\" image $CACHE --image-src $src --quiet --scanners vuln --severity CRITICAL,HIGH,MEDIUM --skip-db-update "
        "--java-db-repository " + TRIVY_JAVA_DB_REPOS + " --format template --template '" + TRIVY_TEMPLATE + "' \"$img\" </dev/null 2>/dev/null; then\n"
        "      continue 2\n"
        "    fi\n"
        "  done\n"
        "  printf 'IMAGEFAIL\\t%s\\n' \"$img\"\n"
        "done"
    ),
    # Compact output: one tab-separated line per vulnerability (a full JSON report of a busy server is tens of MB).
    "run-trivy": (TRIVY_BOOTSTRAP + "out=\"$W/out\"\n"
                  "# files on a live server can vanish while Trivy walks the disk: retry a few times\n"
                  "for try in 1 2 3; do\n"
                  "  if \"$TRIVY\" rootfs $CACHE --quiet --scanners vuln --severity CRITICAL,HIGH,MEDIUM --skip-dirs " + TRIVY_SKIP_DIRS
                  + " --format template --template '"
                  + TRIVY_TEMPLATE + "' --db-repository " + TRIVY_DB_REPOS + " --java-db-repository " + TRIVY_JAVA_DB_REPOS + " / > \"$out\"; then cat \"$out\"; exit 0; fi\n"
                  "  sleep 3\ndone\nexit 1"),
}

_KEY_RE = re.compile(r"^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) [A-Za-z0-9+/=]{20,} ?[A-Za-z0-9@._:+-]{0,64}$")
_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_FROM_RE = re.compile(r"^[0-9a-fA-F:./,]{1,200}$")


def validate_pubkey(text: str) -> str:
    """Accept exactly one plain OpenSSH public key line, with no options."""
    line = text.strip()
    if "\n" in line or "\r" in line or not _KEY_RE.match(line):
        raise ValueError("expected a single OpenSSH public key line (ssh-ed25519 / ecdsa / rsa) with no options")
    return line


def render_script(pubkey: str, user: str = "infrashield", source_cidrs: str | None = None,
                  fix_pubkey: str | None = None, fix_user: str = "infrashield-fix") -> str:
    key = validate_pubkey(pubkey)
    fix_key = validate_pubkey(fix_pubkey) if fix_pubkey else None
    if fix_key and (not _USER_RE.match(fix_user) or fix_user == user):
        raise ValueError("invalid or duplicate remediation username")
    if fix_key and fix_key.split()[1] == key.split()[1]:
        raise ValueError("the remediation key must differ from the assessment key")
    if not _USER_RE.match(user):
        raise ValueError("invalid username")
    if source_cidrs is not None and not _FROM_RE.match(source_cidrs):
        raise ValueError("source restriction must be comma-separated IPs/CIDRs")
    opts = "no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty"
    trivy_repos, trivy_java_repos = TRIVY_DB_REPOS, TRIVY_JAVA_DB_REPOS
    if source_cidrs:
        opts = f'from="{source_cidrs}",{opts}'
    helpers = "\n".join(f"write_helper {name} <<'HELPER_EOF'\n{body}\nHELPER_EOF" for name, body in HELPERS.items())
    sudoers = "\n".join(f"{user} ALL=(root) NOPASSWD: {HELPER_DIR}/{n} \"\"" for n in HELPERS)
    script = f"""#!/bin/sh
# InfraShield client onboarding. READ BEFORE RUNNING; run as root.
#   sh onboard.sh install   create the assessment account and helpers
#   sh onboard.sh revoke    remove access, helpers and sudo rights
#
# What `install` does:
#   1. Creates local user '{user}' with NO password (SSH key login only).
#   2. Authorises one public key, with port/X11/agent forwarding and PTY disabled.
#   3. Installs {len(HELPERS)} fixed read-only helpers in {HELPER_DIR} (root-owned).
#   4. Grants sudo for exactly those helpers, nothing else (validated with visudo).
# It never opens ports, changes SSH config, or installs scanner software.
set -eu

USER_NAME='{user}'
HELPER_DIR='{HELPER_DIR}'
SUDOERS_FILE="/etc/sudoers.d/infrashield"
KEY_LINE='{opts} {key}'

[ "$(id -u)" -eq 0 ] || {{ echo "Run as root." >&2; exit 1; }}
MODE="${{1:-}}"

write_helper() {{
  {{ printf '#!/bin/sh\\nset -eu\\n'; cat; }} > "$HELPER_DIR/$1"
  chown root:root "$HELPER_DIR/$1"
  chmod 0755 "$HELPER_DIR/$1"
}}

install_all() {{
  if ! id "$USER_NAME" >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
      useradd --create-home --shell /bin/bash "$USER_NAME"
    else
      adduser -D -s /bin/sh "$USER_NAME"
    fi
  fi
  # Key-only account: lock the password (no password can ever be used).
  passwd -l "$USER_NAME" >/dev/null 2>&1 || usermod -L "$USER_NAME" 2>/dev/null || true

  HOME_DIR="$(getent passwd "$USER_NAME" | cut -d: -f6)"
  install -d -m 0700 -o "$USER_NAME" -g "$(id -gn "$USER_NAME")" "$HOME_DIR/.ssh"
  printf '%s\\n' "$KEY_LINE" > "$HOME_DIR/.ssh/authorized_keys"
  chown "$USER_NAME:$(id -gn "$USER_NAME")" "$HOME_DIR/.ssh/authorized_keys"
  chmod 0600 "$HOME_DIR/.ssh/authorized_keys"

  install -d -m 0755 -o root -g root "$HELPER_DIR"
{helpers}

  TMP="$(mktemp)"
  cat > "$TMP" <<'SUDOERS'
# Managed by InfraShield onboarding. Fixed helpers only.
{sudoers}
SUDOERS
  if visudo -cf "$TMP" >/dev/null; then
    install -m 0440 -o root -g root "$TMP" "$SUDOERS_FILE"
    rm -f "$TMP"
  else
    rm -f "$TMP"
    echo "sudoers validation failed; nothing granted." >&2
    exit 1
  fi

  echo "Installed. Send these host key fingerprints to InfraShield operators (out of band):"
  for f in /etc/ssh/ssh_host_*_key.pub; do [ -f "$f" ] && ssh-keygen -lf "$f"; done
}}

revoke_all() {{
  rm -f "$SUDOERS_FILE"
  rm -rf "$HELPER_DIR"
  if id "$USER_NAME" >/dev/null 2>&1; then
    HOME_DIR="$(getent passwd "$USER_NAME" | cut -d: -f6)"
    rm -f "$HOME_DIR/.ssh/authorized_keys"
    passwd -l "$USER_NAME" >/dev/null 2>&1 || usermod -L "$USER_NAME" 2>/dev/null || true
  fi
  echo "Access revoked. The account '$USER_NAME' remains locked; remove with userdel if desired."
}}

install_tools() {{
  # Optional and not needed for Trivy: without it each scan uses a temporary copy that is deleted afterwards.
  # Installing permanently only makes scans faster. Names: trivy lynis (INFRASHIELD_TOOLS, default trivy). Undo: remove-tools.
  WANT="${{INFRASHIELD_TOOLS:-trivy}}"
  [ "$(id -u)" -eq 0 ] || {{ echo "run as root" >&2; exit 1; }}
  for tool in $(printf '%s' "$WANT" | tr ',' ' '); do
    case "$tool" in
      trivy)
        if command -v trivy >/dev/null 2>&1; then echo "trivy: already installed"; continue; fi
        if command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
          cat > /etc/yum.repos.d/trivy.repo <<'TRIVYREPO'
[trivy]
name=Trivy repository
baseurl=https://aquasecurity.github.io/trivy-repo/rpm/releases/$releasever/$basearch/
gpgcheck=1
enabled=1
gpgkey=https://aquasecurity.github.io/trivy-repo/rpm/public.key
TRIVYREPO
          (command -v dnf >/dev/null 2>&1 && dnf -y install trivy) || yum -y install trivy
        elif command -v apt-get >/dev/null 2>&1; then
          apt-get install -y curl gnupg >/dev/null
          curl -fsSL https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor -o /usr/share/keyrings/trivy.gpg
          echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" > /etc/apt/sources.list.d/trivy.list
          apt-get update >/dev/null && apt-get install -y trivy
        else
          echo "trivy: no supported package manager (dnf/yum/apt); install it yourself" >&2; continue
        fi
        {{ trivy image --download-db-only --db-repository {trivy_repos} && trivy image --download-java-db-only --java-db-repository {trivy_java_repos}; }} >/dev/null 2>&1 || echo "trivy: installed; the first scan will download its database (needs internet)"
        echo "trivy: installed" ;;
      lynis)
        if command -v lynis >/dev/null 2>&1; then echo "lynis: already installed"; continue; fi
        (command -v dnf >/dev/null 2>&1 && dnf -y install lynis) || (command -v apt-get >/dev/null 2>&1 && apt-get install -y lynis) \
          || echo "lynis: could not install (on RHEL-like systems enable EPEL first)" >&2 ;;
      *) echo "unknown tool '$tool' (known: trivy lynis)" >&2 ;;
    esac
  done
}}

remove_tools() {{
  # Undo install-tools: remove the scanners and everything they downloaded.
  [ "$(id -u)" -eq 0 ] || {{ echo "run as root" >&2; exit 1; }}
  if command -v dnf >/dev/null 2>&1; then dnf -y remove trivy lynis >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then yum -y remove trivy lynis >/dev/null 2>&1 || true
  elif command -v apt-get >/dev/null 2>&1; then apt-get remove -y trivy lynis >/dev/null 2>&1 || true; fi
  rm -f /etc/yum.repos.d/trivy.repo /etc/apt/sources.list.d/trivy.list /usr/share/keyrings/trivy.gpg
  rm -rf /root/.cache/trivy /var/tmp/infrashield-trivy.*
  command -v trivy >/dev/null 2>&1 && echo "trivy is still on PATH: $(command -v trivy) (not installed by InfraShield?)" || echo "scan tools removed"
}}

if [ "$MODE" = install-tools ]; then install_tools; exit $?; fi
if [ "$MODE" = remove-tools ]; then remove_tools; exit $?; fi

case "$MODE" in
  install) install_all ;;
  revoke) revoke_all ;;
  *) echo "usage: sh $0 install|revoke" >&2; exit 2 ;;
esac
"""
    if fix_key:
        script = script.replace('case "$MODE" in\n  install) install_all ;;\n  revoke) revoke_all ;;\n  *) echo "usage: sh $0 install|revoke"',
                                _fix_block(fix_key, fix_user, opts) + 'case "$MODE" in\n  install) install_all ;;\n  revoke) revoke_all; disable_fix ;;\n'
                                '  enable-remediation) enable_fix ;;\n  disable-remediation) disable_fix ;;\n'
                                '  *) echo "usage: sh $0 install|revoke|enable-remediation|disable-remediation"', 1)
        assert "enable_fix" in script
        script = script.replace("# It never opens ports,", f"# Remediation (only if you run enable-remediation): see the block below; account '{fix_user}'.\n# It never opens ports,", 1)
    return script


def _fix_block(fix_key: str, fix_user: str, opts: str) -> str:
    from . import hardening
    from .applyhelper import render_apply_helper
    helper = render_apply_helper(hardening.allowlist())
    block = r'''
# ---- Remediation account (OFF by default; enable only for an approved maintenance window) ----
# enable-remediation : creates '@@FU@@' (key login only), installs the apply helper, allows sudo for
#                      exactly: apply check | apply apply | apply rollback  (no other command).
#                      The helper only runs allowlisted, reversible actions and rolls itself back on failure.
# disable-remediation: removes that access again. Backups stay in /var/lib/infrashield for rollback.
FIX_USER='@@FU@@'
FIX_KEY_LINE='@@FK@@'
FIX_SUDOERS="/etc/sudoers.d/infrashield-fix"
STATE_DIR='/var/lib/infrashield'

enable_fix() {
  if ! id "$FIX_USER" >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
      useradd --create-home --shell /bin/bash "$FIX_USER"
    else
      adduser -D -s /bin/sh "$FIX_USER"
    fi
  fi
  passwd -l "$FIX_USER" >/dev/null 2>&1 || usermod -L "$FIX_USER" 2>/dev/null || true
  FHOME="$(getent passwd "$FIX_USER" | cut -d: -f6)"
  install -d -m 0700 -o "$FIX_USER" -g "$(id -gn "$FIX_USER")" "$FHOME/.ssh"
  printf '%s\n' "$FIX_KEY_LINE" > "$FHOME/.ssh/authorized_keys"
  chown "$FIX_USER:$(id -gn "$FIX_USER")" "$FHOME/.ssh/authorized_keys"
  chmod 0600 "$FHOME/.ssh/authorized_keys"
  install -d -m 0755 -o root -g root "$HELPER_DIR"
  cat > "$HELPER_DIR/apply" <<'APPLY_EOF'
@@HELPER@@
APPLY_EOF
  chown root:root "$HELPER_DIR/apply"; chmod 0755 "$HELPER_DIR/apply"
  install -d -m 0700 -o root -g root "$STATE_DIR"
  TMP="$(mktemp)"
  cat > "$TMP" <<'FIXSUDOERS'
# Managed by InfraShield. Remediation helper only, fixed arguments.
@@FU@@ ALL=(root) NOPASSWD: /usr/local/libexec/infrashield/apply check
@@FU@@ ALL=(root) NOPASSWD: /usr/local/libexec/infrashield/apply apply
@@FU@@ ALL=(root) NOPASSWD: /usr/local/libexec/infrashield/apply rollback
FIXSUDOERS
  if visudo -cf "$TMP" >/dev/null; then
    install -m 0440 -o root -g root "$TMP" "$FIX_SUDOERS"; rm -f "$TMP"
  else
    rm -f "$TMP"; echo "sudoers validation failed; remediation not enabled." >&2; exit 1
  fi
  echo "Remediation ENABLED for '$FIX_USER'. Run 'disable-remediation' when the maintenance window ends."
}

disable_fix() {
  rm -f "$FIX_SUDOERS"
  if id "$FIX_USER" >/dev/null 2>&1; then
    FHOME="$(getent passwd "$FIX_USER" | cut -d: -f6)"
    rm -f "$FHOME/.ssh/authorized_keys"
    passwd -l "$FIX_USER" >/dev/null 2>&1 || usermod -L "$FIX_USER" 2>/dev/null || true
  fi
  echo "Remediation DISABLED. Backups remain in $STATE_DIR (re-enable to roll back)."
}

'''
    return (block.replace("@@FU@@", fix_user).replace("@@FK@@", f"{opts} {fix_key}").replace("@@HELPER@@", helper.rstrip("\n")))


def _indent(text: str, n: int = 2) -> str:
    return "\n".join(" " * n + l for l in text.splitlines())


K8S_RBAC = """# Read-only access for InfraShield. Review before applying: kubectl apply -f this.yaml
# Exactly what InfraShield lists, nothing more. No Secrets, ConfigMaps, pods/exec or write verbs.
apiVersion: v1
kind: Namespace
metadata: {name: infrashield}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: infrashield-assessor, namespace: infrashield}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: infrashield-readonly}
rules:
  - apiGroups: [""]
    resources: [nodes, namespaces, pods, services, serviceaccounts]
    verbs: [get, list]
  - apiGroups: [rbac.authorization.k8s.io]
    resources: [roles, rolebindings, clusterroles, clusterrolebindings]
    verbs: [get, list]
  - apiGroups: [networking.k8s.io]
    resources: [networkpolicies, ingresses]
    verbs: [get, list]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: infrashield-readonly}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: infrashield-readonly}
subjects:
  - {kind: ServiceAccount, name: infrashield-assessor, namespace: infrashield}
"""
