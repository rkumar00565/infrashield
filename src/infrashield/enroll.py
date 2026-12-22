"""One-command enrollment: a setup script run ON a server registers that server with InfraShield.

Trust model
  * An admin creates a one-time enrollment token in the UI (stored as a hash, expires, single use).
  * The script, run as root on the target, installs the same read-only access as the onboarding script,
    detects a Kubernetes control plane (k3s / RKE2 / kubeadm), creates the read-only service account there,
    and POSTs {address, SSH port, host keys, read-only kubeconfig} to /api/enroll with the token.
  * The server never trusts the reported host key blindly: it connects to the address and the live key must
    match one the script reported. If the server cannot reach the host, the reported key is pinned and the
    result says it is unverified.
  * No passwords exist anywhere in this flow. The kubeconfig carries a read-only, time-limited token.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
from pathlib import Path

from . import connectivity, k8s, onboarding
from .models import Asset, Cluster
from .store import Store

URL_RE = re.compile(r"^https?://[A-Za-z0-9.\-\[\]:]{1,200}(/[A-Za-z0-9._~/\-]{0,100})?$")
MAX_BODY = 400_000


class EnrollError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def _check_url(url: str) -> str:
    url = url.strip().rstrip("/")
    if not URL_RE.match(url):
        raise ValueError("server URL must look like https://infrashield.example.com")
    if url.startswith("http://") and not re.match(r"^http://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?(/|$)", url):
        raise ValueError("the server URL must use https (plain http is only allowed for localhost)")
    return url


def render_setup_script(pubkey: str, server_url: str, token: str, tools: str = "") -> str:
    """The full script an admin copies to the target. Embeds the onboarding script and the read-only RBAC."""
    url = _check_url(server_url)
    if not re.fullmatch(r"[A-Za-z0-9_\-]{20,80}", token):
        raise ValueError("bad token")
    onboard = onboarding.render_script(pubkey)
    for marker in ("INFRASHIELD_ONBOARD_EOF", "INFRASHIELD_RBAC_EOF"):
        assert marker not in onboard and marker not in onboarding.K8S_RBAC
    if not re.fullmatch(r"(trivy|lynis)(,(trivy|lynis))*|", tools):
        raise ValueError("bad tools")
    script = SCRIPT.replace("TOKEN_HOURS=", f'INFRASHIELD_TOOLS="${{INFRASHIELD_TOOLS-{tools}}}"\n' + "TOKEN_HOURS=", 1) if tools else SCRIPT
    return (script.replace("@@ENROLL_URL@@", url).replace("@@TOKEN@@", token)
            .replace("@@ONBOARD@@", onboard.rstrip("\n")).replace("@@RBAC@@", onboarding.K8S_RBAC.rstrip("\n")))


def _id_from(hostname: str) -> str:
    h = re.sub(r"[^A-Za-z0-9._-]", "-", (hostname or "").strip())[:60].strip("-.") or "host"
    return h


async def _live_key(address: str, port: int):
    try:
        return await asyncio.wait_for(connectivity.fetch_host_key(address, port), 6)
    except Exception:  # noqa: BLE001 - unreachable from the server is a normal case (NAT, firewall)
        return None


async def process(store: Store, token_row: dict, token_hash: str, payload: dict, keydir: Path, kubedir: Path, actor: str = "enroll") -> dict:
    import asyncssh
    if not isinstance(payload, dict):
        raise EnrollError(400, "bad request body")
    if not (keydir / "id_ed25519").exists():
        raise EnrollError(409, "this InfraShield server has no SSH keys yet (Setup / SSH keys)")
    hid = _id_from(str(payload.get("hostname", "")))
    address = str(payload.get("address", "")).strip()
    try:
        port = int(payload.get("port", 22))
    except (TypeError, ValueError):
        raise EnrollError(400, "bad port") from None
    claimed: dict[str, str] = {}
    for line in (payload.get("host_keys") or [])[:6]:
        try:
            k = asyncssh.import_public_key(str(line).strip())
            claimed[k.get_fingerprint("sha256")] = k.export_public_key("openssh").decode().strip()
        except Exception:  # noqa: BLE001
            raise EnrollError(400, "a reported host key is not a valid OpenSSH public key") from None
    if not claimed:
        raise EnrollError(400, "no host key reported")
    try:
        asset = Asset(id=hid, host=address, port=port, environment=token_row["environment"] or "unknown",
                      groups=[g for g in (token_row["groups"] or "").split(",") if g], key_path=str(keydir / "id_ed25519"),
                      fix_key_path=str(keydir / "fix_ed25519") if (keydir / "fix_ed25519").exists() else None)
    except ValueError as e:
        raise EnrollError(400, f"invalid host data: {str(e)[:150]}") from None

    live = await _live_key(address, port)
    if live:
        pub, fp = live
        if fp not in claimed:
            raise EnrollError(409, f"the key offered at {address}:{port} is not one of the keys this host reported. "
                                   "Wrong address, or something else answers there. Nothing was registered.")
        verified = True
    else:
        fp, pub = next(iter(claimed.items()))
        verified = False
    asset.host_key, asset.host_key_fingerprint = pub, fp

    existing = store.get_asset(hid)
    if existing and (existing.host != address or existing.port != port or (existing.host_key and existing.host_key_fingerprint != fp)):
        raise EnrollError(409, f"a host named '{hid}' already exists with different address or host key; remove it in the UI first")

    cluster = None
    kube_text = ""
    k = payload.get("k8s")
    if k:
        kube_text = str((k or {}).get("kubeconfig", ""))
        if not kube_text.strip() or len(kube_text) > 1_000_000:
            raise EnrollError(400, "kubeconfig is empty or too large")
        kubedir.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = kubedir / f".enroll-{os.getpid()}-{hid}.yaml"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(kube_text)
        try:
            k8s.validate_kubeconfig(tmp)
        except Exception as e:  # noqa: BLE001
            tmp.unlink(missing_ok=True)
            raise EnrollError(400, f"kubeconfig rejected: {str(e)[:150]}") from None
        cluster = Cluster(id=f"{hid}-k8s", kubeconfig="x", environment=asset.environment, groups=asset.groups)

    if not store.consume_enroll_token(token_hash, hid):        # single use, decided atomically
        if k:
            tmp.unlink(missing_ok=True)
        raise EnrollError(401, "this enrollment token was already used or has expired")

    store.upsert_asset(asset)
    store.audit(actor, "enroll.host", f"{hid} {address}:{port} {fp} verified={verified} via token #{token_row['id']}")
    if cluster:
        final = kubedir / f"{cluster.id}.yaml"
        os.replace(tmp, final)
        cluster.kubeconfig = str(final)
        old = next((c for c in store.list_clusters() if c.id == cluster.id), None)
        if old:
            cluster.fix_kubeconfig = old.fix_kubeconfig
        store.upsert_cluster(cluster)
        store.audit(actor, "enroll.cluster", f"{cluster.id} distro={str((k or {}).get('distro', ''))[:20]}")
    return {"ok": True, "host": hid, "cluster": cluster.id if cluster else None, "verified": verified, "fingerprint": fp,
            "message": ("Host registered and its SSH key verified from the server." if verified else
                        "Host registered. The InfraShield server could not reach it to double-check the SSH key, so the reported key is pinned; "
                        "run 'Test connection' on the host page.")}


SCRIPT = r'''#!/bin/sh
# InfraShield one-command setup. READ BEFORE RUNNING. Run as root ON the server you want to protect.
#
#   sudo sh infrashield-setup.sh            detect, show the plan, ask, then do it
#   sudo sh infrashield-setup.sh -y         same, without the question
#        sh infrashield-setup.sh detect     only show what was detected (changes nothing)
#
# What it does:
#   1. HOST   Creates a password-less, read-only 'infrashield' SSH account with fixed read-only helpers
#             (the same as the standalone onboarding script, embedded below).
#   2. K8S    If this is a k3s / RKE2 / kubeadm control-plane node: creates a read-only service account
#             and a time-limited token (default 30 days; INFRASHIELD_K8S_TOKEN_HOURS to change).
#   3. ENROLL Sends the address, SSH port, public host keys and (if found) the read-only kubeconfig to
#             @@ENROLL_URL@@ using a ONE-TIME token. No password is sent or stored anywhere.
# Offline: if this server cannot reach InfraShield, set INFRASHIELD_BUNDLE=/path/file.json; the data is
# written to that file instead of being sent, and you submit it from a machine that can.
# It never changes SSH settings, opens ports or installs scanner software.
set -eu

ENROLL_URL='@@ENROLL_URL@@'
ENROLL_TOKEN='@@TOKEN@@'
TOKEN_HOURS="${INFRASHIELD_K8S_TOKEN_HOURS:-720}"
YES=0
MODE=run
for a in "$@"; do
  case "$a" in
    -y|--yes) YES=1 ;;
    detect|--detect) MODE=detect ;;
    *) ;;
  esac
done

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# stdin -> JSON string body (no surrounding quotes)
json_str() {
  tr -d '\r\t' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | awk 'BEGIN{ORS=""} NR>1{print "\\n"} {print}'
}

detect_address() {
  if [ -n "${INFRASHIELD_ADDRESS:-}" ]; then printf '%s' "$INFRASHIELD_ADDRESS"; return; fi
  a=""
  if command -v ip >/dev/null 2>&1; then
    a="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"
  fi
  [ -n "$a" ] || a="$(hostname -I 2>/dev/null | awk '{print $1}')"
  [ -n "$a" ] || a="$(hostname -f 2>/dev/null || hostname)"
  printf '%s' "$a"
}

detect_port() {
  SSHD="$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)"
  p=""
  if [ -x "$SSHD" ]; then p="$("$SSHD" -T 2>/dev/null | awk '$1=="port"{print $2; exit}')"; fi
  printf '%s' "${p:-22}"
}

host_keys() {
  for t in ed25519 ecdsa rsa; do
    f="/etc/ssh/ssh_host_${t}_key.pub"
    if [ -f "$f" ]; then cut -d' ' -f1,2 "$f"; fi
  done
}

find_k8s() {
  K8S_KC=""; K8S_DISTRO=""; K8S_BIN=""
  if [ -f /etc/rancher/k3s/k3s.yaml ]; then K8S_KC=/etc/rancher/k3s/k3s.yaml; K8S_DISTRO=k3s
  elif [ -f /etc/rancher/rke2/rke2.yaml ]; then K8S_KC=/etc/rancher/rke2/rke2.yaml; K8S_DISTRO=rke2
  elif [ -f /etc/kubernetes/admin.conf ]; then K8S_KC=/etc/kubernetes/admin.conf; K8S_DISTRO=kubeadm
  else return 1; fi
  for b in "$(command -v kubectl 2>/dev/null || true)" /usr/local/bin/kubectl /var/lib/rancher/rke2/bin/kubectl /usr/bin/kubectl; do
    if [ -n "$b" ] && [ -x "$b" ]; then K8S_BIN="$b"; break; fi
  done
  if [ -z "$K8S_BIN" ] && [ "$K8S_DISTRO" = k3s ] && command -v k3s >/dev/null 2>&1; then K8S_BIN=k3s; fi
  [ -n "$K8S_BIN" ] || return 1
  return 0
}

kc() {
  if [ "$K8S_BIN" = k3s ]; then k3s kubectl --kubeconfig "$K8S_KC" "$@"; else "$K8S_BIN" --kubeconfig "$K8S_KC" "$@"; fi
}

build_kubeconfig() { # $1=address $2=token $3=name -> stdout
  server="$(kc config view --raw -o jsonpath='{.clusters[0].cluster.server}' 2>/dev/null || true)"
  port="${server##*:}"; port="${port%%/*}"
  case "$port" in ''|*[!0-9]*) port=6443 ;; esac
  ca="$(kc config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' 2>/dev/null || true)"
  if [ -z "$ca" ]; then
    caf="$(kc config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority}' 2>/dev/null || true)"
    if [ -n "$caf" ] && [ -f "$caf" ]; then ca="$(base64 < "$caf" | tr -d '\n')"; fi
  fi
  [ -n "$ca" ] || die "could not read the cluster CA certificate"
  cat <<KUBE
apiVersion: v1
kind: Config
clusters:
- name: $3
  cluster:
    server: https://$1:$port
    certificate-authority-data: $ca
users:
- name: infrashield-assessor
  user:
    token: $2
contexts:
- name: $3
  context: {cluster: $3, user: infrashield-assessor}
current-context: $3
KUBE
}

if [ "${INFRASHIELD_SOURCE_ONLY:-}" = 1 ]; then return 0 2>/dev/null || exit 0; fi

HOSTNAME_="$(hostname -s 2>/dev/null || hostname)"
ADDRESS="$(detect_address)"
PORT="$(detect_port)"
KEYS="$(host_keys)"
[ -n "$KEYS" ] || die "no SSH host keys found in /etc/ssh (is OpenSSH server installed?)"
HAS_K8S=0
if find_k8s; then HAS_K8S=1; fi

say "InfraShield setup: what was detected"
say "  host name        : $HOSTNAME_"
say "  address          : $ADDRESS  (override with INFRASHIELD_ADDRESS=...)"
say "  SSH port         : $PORT"
say "  SSH host keys    : $(printf '%s\n' "$KEYS" | wc -l | tr -d ' ')"
if [ "$HAS_K8S" = 1 ]; then
  say "  Kubernetes       : $K8S_DISTRO control plane (kubeconfig $K8S_KC)"
else
  say "  Kubernetes       : not detected on this machine (host only)"
fi
say "  InfraShield      : $ENROLL_URL"
[ "$MODE" = detect ] && { say "Detect only: nothing was changed."; exit 0; }

[ "$(id -u)" -eq 0 ] || die "run as root (sudo sh $0)"
command -v curl >/dev/null 2>&1 || die "curl is required"
if [ -z "${INFRASHIELD_BUNDLE:-}" ]; then
  case "$ENROLL_URL" in
    https://*) ;;
    http://localhost*|http://127.0.0.1*|http://\[::1\]*) ;;
    *) die "the enrollment URL must be https" ;;
  esac
fi

if [ "$YES" != 1 ]; then
  [ -r /dev/tty ] || die "no terminal for the question; re-run with -y"
  printf 'Create the read-only access%s and register with InfraShield? [y/N] ' "$([ "$HAS_K8S" = 1 ] && echo ' (host + Kubernetes)')" > /dev/tty
  read -r ans < /dev/tty
  case "$ans" in y|Y|yes|YES) ;; *) say "Cancelled. Nothing was changed."; exit 0 ;; esac
fi

TMP="$(mktemp -d)"
chmod 700 "$TMP"
trap 'rm -rf "$TMP"' EXIT

# ---- 1. host access
cat > "$TMP/onboard.sh" <<'INFRASHIELD_ONBOARD_EOF'
@@ONBOARD@@
INFRASHIELD_ONBOARD_EOF
say "[1/3] Creating the read-only host access..."
sh "$TMP/onboard.sh" install >/dev/null
say "      done."
if [ -z "${INFRASHIELD_TOOLS+x}" ] && [ "$YES" != 1 ] && [ -r /dev/tty ]; then
  printf 'Vulnerability scans download Trivy temporarily and delete it afterwards. Install it permanently instead (faster scans)? [y/N] ' > /dev/tty
  read -r tans < /dev/tty
  case "$tans" in y|Y|yes|YES) INFRASHIELD_TOOLS=trivy ;; *) INFRASHIELD_TOOLS="" ;; esac
fi
if [ -n "${INFRASHIELD_TOOLS:-}" ]; then
  say "      Installing scan tools ($INFRASHIELD_TOOLS)..."
  INFRASHIELD_TOOLS="$INFRASHIELD_TOOLS" sh "$TMP/onboard.sh" install-tools || say "      Tool install failed; the host is still enrolled. You can retry: sh onboard.sh install-tools"
fi

# ---- 2. kubernetes
KUBE_JSON="null"
if [ "$HAS_K8S" = 1 ]; then
  say "[2/3] Creating read-only Kubernetes access ($K8S_DISTRO)..."
  if ! kc get --raw /readyz >/dev/null 2>&1; then
    say "      API server not ready; skipping Kubernetes (host will still be registered)."
  else
    cat > "$TMP/rbac.yaml" <<'INFRASHIELD_RBAC_EOF'
@@RBAC@@
INFRASHIELD_RBAC_EOF
    kc apply -f "$TMP/rbac.yaml" >/dev/null
    TOK=""
    for h in "$TOKEN_HOURS" 24 1; do
      TOK="$(kc -n infrashield create token infrashield-assessor --duration="${h}h" 2>/dev/null || true)"
      if [ -n "$TOK" ]; then USED_H="$h"; break; fi
    done
    if [ -z "$TOK" ]; then
      say "      could not create a token; skipping Kubernetes."
    else
      build_kubeconfig "$ADDRESS" "$TOK" "$HOSTNAME_" > "$TMP/kubeconfig"
      KUBE_JSON="{\"distro\":\"$K8S_DISTRO\",\"kubeconfig\":\"$(json_str < "$TMP/kubeconfig")\"}"
      say "      done (token valid ${USED_H}h; re-run this script to renew it)."
      say "      Note: the API certificate must include $ADDRESS; if the first scan reports a certificate name error, add --tls-san $ADDRESS to the cluster server config."
    fi
  fi
else
  say "[2/3] No Kubernetes control plane here: skipped."
fi

# ---- 3. enroll
say "[3/3] Registering with InfraShield..."
KEYS_JSON=""
for k in $(printf '%s\n' "$KEYS" | tr ' ' '#'); do
  k="$(printf '%s' "$k" | tr '#' ' ')"
  KEYS_JSON="${KEYS_JSON}${KEYS_JSON:+,}\"$k\""
done
HN_JSON="$(printf '%s' "$HOSTNAME_" | json_str)"
printf '{"hostname":"%s","address":"%s","port":%s,"host_keys":[%s],"k8s":%s}' "$HN_JSON" "$ADDRESS" "$PORT" "$KEYS_JSON" "$KUBE_JSON" > "$TMP/body.json"
if [ -n "${INFRASHIELD_BUNDLE:-}" ]; then
  ( umask 077; cp "$TMP/body.json" "$INFRASHIELD_BUNDLE" )
  say "      Offline mode: wrote $INFRASHIELD_BUNDLE (it holds the read-only Kubernetes token; delete it after use)."
  say "      Copy it to a machine that can reach InfraShield and send it with the same one-time token:"
  say "        curl -H 'Authorization: Bearer <token from this script>' --data-binary @FILE $ENROLL_URL/api/enroll"
  exit 0
fi
CACERT_OPT=""
[ -n "${INFRASHIELD_CACERT:-}" ] && CACERT_OPT="--cacert $INFRASHIELD_CACERT"
set +e
printf 'header = "Authorization: Bearer %s"\n' "$ENROLL_TOKEN" | curl -sS -m 90 $CACERT_OPT -K - \
  -H 'Content-Type: application/json' --data-binary @"$TMP/body.json" -o "$TMP/resp.json" -w '%{http_code}' "$ENROLL_URL/api/enroll" > "$TMP/code" 2> "$TMP/err"
RC=$?
set -e
CODE="$(cat "$TMP/code" 2>/dev/null || true)"
if [ "$RC" -ne 0 ] || [ "$CODE" != 200 ]; then
  say "      FAILED (HTTP ${CODE:-none}): $(cat "$TMP/err" 2>/dev/null) $(cat "$TMP/resp.json" 2>/dev/null)"
  say "      The read-only access from step 1 is installed. To undo it: sh <(onboarding script) revoke, or ask the InfraShield admin for a new setup command."
  exit 1
fi
say "      $(sed -n 's/.*"message": *"\([^"]*\)".*/\1/p' "$TMP/resp.json")"
say "Done. Open InfraShield and press Scan."
'''
