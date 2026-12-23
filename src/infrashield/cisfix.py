"""Apply CIS Kubernetes Benchmark fixes from InfraShield, the engine's own way, with a health check and rollback.

What it does, per node:
1. Works out the change for each chosen failing check from the engine facts kube-bench's helper recorded:
   k3s / RKE2 -> one line in a '<component>-arg' list in /etc/rancher/<engine>/config.yaml;
   MicroK8s   -> one '--flag=value' line in /var/snap/microk8s/current/args/<component>.
   kubeadm (static pod manifests) and managed clusters are not changed automatically: their steps are shown instead.
   A fix rated 'blocked', or one whose value the benchmark leaves to you, is never applied.
2. On the node, in one root shell script (sent over SSH with sudo, reads its changes from stdin):
   checks the cluster is healthy first (refuses if not), backs up the file, makes all changes, restarts the
   engine once, waits up to 3 minutes for it to be healthy again, and checks each flag is in use.
   If it does not come back healthy, it restores the backup, restarts again and says so.
Nothing is interpolated into the script: changes go on stdin and are validated on both sides.
"""
from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field

from . import cisadjust, connectivity
from .models import Asset, Finding

AUTO_ENGINES = ("k3s", "rke2", "microk8s")
_SAFE = re.compile(r"^[a-z0-9-]+-arg [a-z0-9][a-z0-9-]*=[a-z0-9.,:/_-]+$")


@dataclass
class Change:
    rule_id: str
    title: str
    verdict: str
    why: str
    key: str = ""         # config list key (k3s/rke2) or component (microk8s)
    pair: str = ""        # flag=value
    reason: str = ""      # why it cannot be applied automatically ('' = it can)

    @property
    def auto(self) -> bool:
        return not self.reason


@dataclass
class NodePlan:
    asset_id: str
    engine: dict
    changes: list[Change] = field(default_factory=list)


def engine_of(eng: Finding | None) -> dict:
    if not eng:
        return {}
    try:
        e = json.loads(eng.expected)
        return e if isinstance(e, dict) else {"dist": eng.expected}
    except ValueError:
        return {"dist": eng.expected}


def change_for(engine: dict, f: Finding) -> Change:
    role, verdict, why = (f.expected.split("|", 2) + ["", ""])[:3]
    c = Change(f.rule_id, f.title, verdict or "confirm", why)
    e = engine.get("dist") or "unknown"
    section = f.component.split()[0] if f.component else ""
    comp = cisadjust.COMPONENT.get(section.split(".")[0] if section.startswith("2") else ".".join(section.split(".")[:2]), "")
    flags = cisadjust._FLAG.findall(f.title)
    m = cisadjust._VALUE.search(f.title)
    if c.verdict == "blocked":
        c.reason = "blocked: applying it as is would break the node"
    elif e not in AUTO_ENGINES:
        c.reason = (f"{cisadjust.ENGINES.get(e, e)}: InfraShield does not change this engine automatically; "
                    "follow the steps shown")
    elif not flags or not comp or comp == "etcd":
        c.reason = "not a single component flag: follow the CIS text"
    elif not m:
        c.reason = "the benchmark leaves the value to you: follow the steps shown"
    elif e == "k3s" and comp != "kubelet" and engine.get("controlplane") != "yes":
        c.reason = f"{comp} runs on the k3s server: fix it there"
    else:
        c.pair = f"{flags[0]}={m.group(1).lower()}"
        c.key = ("kubelet-arg" if comp == "kubelet" else f"{comp}-arg") if e != "microk8s" else f"{comp}-arg"
    return c


def plan(engine: dict, fails: list[Finding], asset_id: str) -> NodePlan:
    return NodePlan(asset_id, engine, [change_for(engine, f) for f in fails])


# Runs as root. stdin: line 1 "ENGINE CONTROLPLANE(yes|no)", then one "key flag=value" per line.
# Prints STEP/OK/FAIL/ROLLBACK lines; exit 0 = applied and healthy, 2 = refused (unhealthy before), 3 = rolled back.
FIX_SCRIPT = r'''set -u
read -r ENG CP || exit 9
case "$ENG" in k3s|rke2|microk8s) ;; *) echo "FAIL unsupported engine"; exit 9;; esac
CH=$(mktemp); trap 'rm -f "$CH"' EXIT
while read -r k p; do
  case "$k $p" in *[!a-z0-9=.,:/_\ -]*) echo "FAIL bad change line"; exit 9;; esac
  [ -n "$k" ] && echo "$k $p" >> "$CH"
done
TS=$(date +%Y%m%d-%H%M%S)
if [ "$ENG" = microk8s ]; then UNIT=snap.microk8s.daemon-kubelite; else
  if [ "$CP" = yes ]; then UNIT=$ENG; [ "$ENG" = rke2 ] && UNIT=rke2-server; else UNIT=$ENG-agent; fi; fi
KC=""
case "$ENG" in
  k3s) KC="k3s kubectl";;
  rke2) KC="/var/lib/rancher/rke2/bin/kubectl --kubeconfig /etc/rancher/rke2/rke2.yaml";;
  microk8s) KC="microk8s kubectl";;
esac
healthy() {
  systemctl is-active --quiet "$UNIT" 2>/dev/null || { [ "$ENG" = microk8s ] && microk8s status --wait-ready --timeout 5 >/dev/null 2>&1; } || return 1
  [ "$CP" = yes ] || return 0
  $KC get --raw /readyz >/dev/null 2>&1
}
echo "STEP check the cluster is healthy before changing anything ($UNIT)"
healthy || { echo "FAIL $UNIT is not healthy now: nothing changed"; exit 2; }
echo "OK healthy"
if [ "$ENG" = microk8s ]; then DIR=${CISFIX_ROOT:-}/var/snap/microk8s/current/args; FILES=$(cut -d' ' -f1 "$CH" | sed 's/-arg$//' | sort -u)
else DIR=${CISFIX_ROOT:-}/etc/rancher/$ENG; FILES=config.yaml; fi
BK=${CISFIX_ROOT:-}/var/lib/infrashield/cis-backup-$TS; mkdir -p "$BK"; chmod 700 "$BK"
for f in $FILES; do if [ -e "$DIR/$f" ]; then cp -p "$DIR/$f" "$BK/$f"; else : > "$BK/$f.absent"; fi; done
echo "OK backup in $BK"
restore() { for f in $FILES; do if [ -e "$BK/$f.absent" ]; then rm -f "$DIR/$f"; else cp -p "$BK/$f" "$DIR/$f"; fi; done; }
while read -r k p; do
  fl=${p%%=*}
  if [ "$ENG" = microk8s ]; then
    F="$DIR/${k%-arg}"
    [ -e "$F" ] || { echo "FAIL $F missing"; restore; exit 3; }
    if grep -q -- "^--$fl[= ]" "$F"; then sed -i "s|^--$fl[= ].*|--$p|" "$F"; else echo "--$p" >> "$F"; fi
  else
    F="$DIR/config.yaml"; mkdir -p "$DIR"; [ -e "$F" ] || { : > "$F"; chmod 600 "$F"; }
    if grep -Eq "^$k:[[:space:]]*[^[:space:]#]" "$F"; then echo "FAIL $k in $F is not a list: edit it by hand"; restore; exit 3; fi
    if grep -q "^$k:" "$F"; then
      if awk -v k="$k" -v fl="$fl" '$0 ~ "^"k":" {inb=1; next} inb && /^[^ \t-]/ {inb=0} inb && index($0, fl"=") {f=1} END {exit !f}' "$F"; then
        awk -v k="$k" -v fl="$fl" -v p="$p" '$0 ~ "^"k":" {inb=1; print; next} inb && /^[^ \t-]/ {inb=0}
          inb && index($0, fl"=") {print "  - \"" p "\""; next} {print}' "$F" > "$F.new" && cat "$F.new" > "$F" && rm -f "$F.new"
      else
        awk -v k="$k" -v p="$p" '{print} $0 ~ "^"k":" {print "  - \"" p "\""}' "$F" > "$F.new" && cat "$F.new" > "$F" && rm -f "$F.new"
      fi
    else
      [ -s "$F" ] && [ -n "$(tail -c1 "$F")" ] && echo >> "$F"
      printf '%s:\n  - "%s"\n' "$k" "$p" >> "$F"
    fi
  fi
  echo "OK set $k $p in $F"
done < "$CH"
START=$(date '+%Y-%m-%d %H:%M:%S')
echo "STEP restart $UNIT (running pods keep running)"
if [ "$ENG" = microk8s ]; then snap restart microk8s >/dev/null 2>&1; else systemctl restart "$UNIT"; fi
i=0; until healthy; do i=$((i+5)); [ $i -ge 180 ] && break; sleep 5; done
if ! healthy; then
  echo "FAIL $UNIT not healthy after 3 minutes: restoring the backup"
  restore
  if [ "$ENG" = microk8s ]; then snap restart microk8s >/dev/null 2>&1; else systemctl restart "$UNIT"; fi
  i=0; until healthy; do i=$((i+5)); [ $i -ge 180 ] && break; sleep 5; done
  if healthy; then echo "ROLLBACK done: $UNIT healthy again with the old settings"; else echo "ROLLBACK done but $UNIT is still not healthy: check it now"; fi
  exit 3
fi
echo "OK $UNIT healthy again after ${i}s"
sleep 3
while read -r k p; do
  if [ "$ENG" = microk8s ]; then
    ps -eo args | grep -q -- "--$p" && echo "OK in use: --$p" || echo "OK set: --$p (could not see it in the process list)"
  elif journalctl -u "$UNIT" --since "$START" --no-pager 2>/dev/null | grep -q -- "--$p"; then echo "OK in use: --$p"
  else echo "OK set: --$p (not seen in the journal yet)"; fi
done < "$CH"
exit 0
'''


def stdin_for(p: NodePlan, changes: list[Change]) -> str:
    lines = [f"{p.engine.get('dist')} {'yes' if p.engine.get('controlplane') == 'yes' else 'no'}"]
    for c in changes:
        line = f"{c.key} {c.pair}"
        if not _SAFE.match(line):
            raise ValueError(f"refusing unexpected change text: {line!r}")
        lines.append(line)
    return "\n".join(lines) + "\n"


async def apply(asset: Asset, p: NodePlan, changes: list[Change], log) -> int:
    """Apply on one node over SSH. Returns the script's exit status (0 ok, 2 refused, 3 rolled back)."""
    if not changes:
        return 0
    if asset.fix_username == "infrashield-fix":
        log.problem(f"{asset.id}: CIS fixes need a sudo account; the 'infrashield-fix' account may only run the hardening "
                    "helper. Nothing was changed.")
        log.line("    WHAT TO DO: on the host page set the SSH username to an existing account with passwordless sudo "
                 "(for example rocky), then press Fix now again.")
        return 9
    data = stdin_for(p, changes)
    conn = await connectivity.connect(asset, remediation=True)
    try:
        r = await connectivity.run(conn, "sudo -n sh -c " + shlex.quote(FIX_SCRIPT), timeout=600, input=data)
    finally:
        conn.close()
    for line in (r.stdout or "").splitlines():
        (log.problem if line.startswith(("FAIL", "ROLLBACK")) else log.line)(f"{asset.id}: {line}")
    if r.exit_status not in (0, 2, 3):
        log.problem(f"{asset.id}: fix script ended with {r.exit_status}: {(r.stderr or '').strip()[:300]}")
        if "password" in (r.stderr or "").lower():
            log.line(f"    WHAT TO DO: give '{asset.fix_username}' passwordless sudo on {asset.id}, then press Fix now again.")
    return r.exit_status
