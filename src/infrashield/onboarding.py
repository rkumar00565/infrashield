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
HELPERS = {
    "sshd-config": 'exec "$(command -v sshd || echo /usr/sbin/sshd)" -T',
    "empty-passwords": "exec awk -F: '($2==\"\"){print $1}' /etc/shadow",
    "run-lynis": "exec lynis audit system --quick --quiet --no-colors --logfile /dev/null --report-file /dev/stdout",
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
    "run-trivy": "exec trivy rootfs --quiet --format json --scanners vuln --severity CRITICAL,HIGH,MEDIUM /",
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


def render_script(pubkey: str, user: str = "infrashield", source_cidrs: str | None = None) -> str:
    key = validate_pubkey(pubkey)
    if not _USER_RE.match(user):
        raise ValueError("invalid username")
    if source_cidrs is not None and not _FROM_RE.match(source_cidrs):
        raise ValueError("source restriction must be comma-separated IPs/CIDRs")
    opts = "no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty"
    if source_cidrs:
        opts = f'from="{source_cidrs}",{opts}'
    helpers = "\n".join(f"write_helper {name} <<'HELPER_EOF'\n{body}\nHELPER_EOF" for name, body in HELPERS.items())
    sudoers = "\n".join(f"{user} ALL=(root) NOPASSWD: {HELPER_DIR}/{n} \"\"" for n in HELPERS)
    return f"""#!/bin/sh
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

case "$MODE" in
  install) install_all ;;
  revoke) revoke_all ;;
  *) echo "usage: sh $0 install|revoke" >&2; exit 2 ;;
esac
"""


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
