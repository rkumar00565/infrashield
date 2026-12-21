"""The root-owned helper installed on a client server for remediation.

Security model:
  * It can only run actions whose full text matches an allowlist baked into the script
    (generated from InfraShield's reviewed rules). Nothing from stdin is evaluated.
  * All actions are validated before any change is made.
  * Every change is recorded in a per-job backup so it can be rolled back; any failure or
    interruption triggers an automatic rollback.
  * Actions only tighten: file modes are AND-ed with the maximum mode (never widened).
"""
from __future__ import annotations

import re

_LINE_RE = re.compile(r"^[A-Za-z0-9._/ -]+$")

TEMPLATE = r'''#!/bin/sh
# InfraShield apply helper (generated; do not edit). Usage: apply check|apply|rollback
# Reads "job <ID>" then allowlisted action lines on stdin.
set -eu
umask 077
R='@@ROOT@@'
STATE="$R/var/lib/infrashield"
SYSCTL_FILE="$R/etc/sysctl.d/99-infrashield.conf"
SSHD_DIR="$R/etc/ssh/sshd_config.d"
SSHD_FILE="$SSHD_DIR/00-infrashield.conf"
SSHD_MAIN="$R/etc/ssh/sshd_config"
VERSION=1

die() { echo "ERR $*"; exit 1; }
@@ROOTCHECK@@

allowed_line() {
  case "$1" in
@@ALLOWED@@
    *) return 1 ;;
  esac
}

valid_job() {
  case "$1" in ''|*[!A-Za-z0-9-]*) return 1 ;; esac
  [ "${#1}" -le 40 ]
}

has_include() {
  grep -Eqi '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' "$SSHD_MAIN" 2>/dev/null
}

reload_sshd() {
  systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null \
    || service sshd reload 2>/dev/null || service ssh reload 2>/dev/null
}

snapshot() {  # snapshot <name> <file>: remember the original of a drop-in, once per job
  if [ ! -f "$B/$1.orig" ] && [ ! -f "$B/$1.absent" ]; then
    if [ -f "$2" ]; then cp -p "$2" "$B/$1.orig"; else : > "$B/$1.absent"; fi
  fi
}

restore_file() {  # restore_file <name> <file>
  if [ -f "$B/$1.orig" ]; then cp -p "$B/$1.orig" "$2"
  elif [ -f "$B/$1.absent" ]; then rm -f "$2"; fi
}

rollback_job() {
  B="$1"
  [ -f "$B/manifest" ] || return 0
  [ ! -f "$B/rolled_back" ] || return 0
  rb_rc=0
  restore_file sysctl "$SYSCTL_FILE"
  restore_file sshd "$SSHD_FILE"
  while read -r kind f1 f2 f3 f4; do
    case "$kind" in
      file)
        if [ -e "$R$f1" ] && [ ! -L "$R$f1" ]; then
          chmod "$f2" "$R$f1" || rb_rc=1
          chown "$f3:$f4" "$R$f1" || rb_rc=1
        fi ;;
      sysctl) sysctl -w "$f1=$f2" >/dev/null 2>&1 || rb_rc=1 ;;
    esac
  done < "$B/manifest"
  if [ -f "$B/sshd.reloaded" ]; then   # sshd only needs reloading if we reloaded it
    if sshd -t 2>/dev/null; then reload_sshd || rb_rc=1; else rb_rc=1; fi
  fi
  [ "$rb_rc" -eq 0 ] && touch "$B/rolled_back"
  return "$rb_rc"
}

act_file() {  # act_file <path> <max_mode> <owner>
  logical="$1"; max="$2"; owner="$3"; p="$R$logical"
  if [ ! -e "$p" ]; then echo "SKIP file $logical missing"; return 0; fi
  if [ -L "$p" ]; then echo "SKIP file $logical is a symlink"; return 0; fi
  set -- $(stat -c '%a %U %G' "$p")
  cur="$1"; cu="$2"; cg="$3"
  echo "file $logical $cur $cu $cg" >> "$B/manifest"
  new="$(printf '%o' $(( 0$cur & 0$max )))"
  [ "$new" = "$cur" ] || chmod "$new" "$p"
  [ "$cu" = "$owner" ] || chown "$owner" "$p"
  echo "OK file $logical mode $cur->$new owner $cu->$owner"
}

act_sysctl() {  # act_sysctl <key> <value>
  key="$1"; val="$2"
  if ! old="$(sysctl -n "$key" 2>/dev/null)"; then echo "SKIP sysctl $key unsupported"; return 0; fi
  snapshot sysctl "$SYSCTL_FILE"
  echo "sysctl $key $old" >> "$B/manifest"
  mkdir -p "$(dirname "$SYSCTL_FILE")"
  tmp="$(mktemp)"
  { [ -f "$SYSCTL_FILE" ] && grep -v "^$key[[:space:]]*=" "$SYSCTL_FILE" || true
    echo "$key = $val"; } > "$tmp"
  cat "$tmp" > "$SYSCTL_FILE"; chmod 644 "$SYSCTL_FILE"; rm -f "$tmp"
  sysctl -w "$key=$val" >/dev/null || die "sysctl -w $key failed"
  echo "OK sysctl $key $old->$val"
}

act_sshd() {  # act_sshd <option> <value>
  opt="$1"; val="$2"
  has_include || die "sshd_config does not include sshd_config.d; refusing to change SSH"
  snapshot sshd "$SSHD_FILE"
  : > "$B/sshd.touched"
  mkdir -p "$SSHD_DIR"
  tmp="$(mktemp)"
  { [ -f "$SSHD_FILE" ] && grep -Eiv "^[[:space:]]*$opt[[:space:]]" "$SSHD_FILE" || true
    echo "$opt $val"; } > "$tmp"
  cat "$tmp" > "$SSHD_FILE"; chmod 644 "$SSHD_FILE"; rm -f "$tmp"
  echo "OK sshd $opt $val"
}

on_exit() {
  exit_rc=$?
  if [ "${FINISHED:-0}" -ne 1 ] && [ "${ACTIVE:-0}" -eq 1 ] && [ -d "${B:-/nonexistent}" ]; then
    echo "ERR failed or interrupted; rolling back job $JOB"
    rollback_job "$B" && echo "OK rolled back $JOB" || echo "ERR rollback incomplete for $JOB"
  fi
  [ "${LOCKED:-0}" -eq 1 ] && rmdir "$STATE/lock" 2>/dev/null || true
  [ -z "${TMPIN:-}" ] || rm -f "$TMPIN"
  exit "$exit_rc"
}

read_job_line() {  # reads stdin into $TMPIN, sets JOB
  TMPIN="$(mktemp)"; cat > "$TMPIN"
  JOB=""
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      "job "*) [ -z "$JOB" ] || die "duplicate job line"; JOB="${line#job }"
               valid_job "$JOB" || die "invalid job id" ;;
    esac
  done < "$TMPIN"
  [ -n "$JOB" ] || die "missing job line"
}

take_lock() {
  mkdir -p "$STATE"
  mkdir "$STATE/lock" 2>/dev/null || die "another InfraShield job is running on this host"
  LOCKED=1
}

do_check() {
  echo "CAP version $VERSION"
  if has_include; then echo "CAP sshd_include yes"; else echo "CAP sshd_include no"; fi
  if [ -d "$STATE/lock" ]; then echo "CAP lock busy"; else echo "CAP lock free"; fi
  echo "DONE check"
}

do_apply() {
  read_job_line
  n=0
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      "job "*|"") ;;
      *) allowed_line "$line" || die "action not allowed: $line"; n=$((n+1)) ;;
    esac
  done < "$TMPIN"
  [ "$n" -gt 0 ] || die "no actions"
  B="$STATE/backups/$JOB"
  trap 'exit 1' HUP INT TERM
  trap on_exit EXIT
  take_lock
  [ ! -e "$B" ] || die "job id already used"
  mkdir -p "$B"; : > "$B/manifest"
  ACTIVE=1
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      "job "*|"") ;;
      "file "*)   set -- $line; act_file "$2" "$3" "$4" ;;
      "sysctl "*) set -- $line; act_sysctl "$2" "$3" ;;
      "sshd "*)   set -- $line; act_sshd "$2" "$3" ;;
    esac
  done < "$TMPIN"
  if [ -f "$B/sshd.touched" ]; then
    sshd -t || die "sshd rejected the new configuration"
    reload_sshd || die "could not reload sshd"
    : > "$B/sshd.reloaded"
    echo "OK sshd reloaded"
  fi
  FINISHED=1
  echo "DONE apply $JOB"
}

do_rollback() {
  read_job_line
  B="$STATE/backups/$JOB"
  [ -d "$B" ] || die "no backup for job $JOB"
  trap 'exit 1' HUP INT TERM
  trap on_exit EXIT
  take_lock
  rollback_job "$B" || die "rollback incomplete"
  FINISHED=1
  echo "DONE rollback $JOB"
}

case "${1:-}" in
  check) do_check ;;
  apply) do_apply ;;
  rollback) do_rollback ;;
  *) die "usage: apply check|apply|rollback" ;;
esac
'''


def render_apply_helper(allowed_lines: list[str], root: str = "", require_root: bool = True) -> str:
    for line in allowed_lines:
        if not _LINE_RE.match(line):
            raise ValueError(f"unsafe characters in allowlist line: {line!r}")
    if not re.match(r"^[A-Za-z0-9._/-]*$", root):
        raise ValueError("unsafe root prefix")
    allowed = "\n".join(f'    "{l}") return 0 ;;' for l in sorted(set(allowed_lines)))
    rootcheck = '[ "$(id -u)" -eq 0 ] || die "must run as root"' if require_root else ""
    return TEMPLATE.replace("@@ROOT@@", root).replace("@@ALLOWED@@", allowed).replace("@@ROOTCHECK@@", rootcheck)
