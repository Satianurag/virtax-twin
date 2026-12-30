#!/usr/bin/env bash
# Deterministic SYN_SENT socket-state observation for the held-out oracle (Virtax Twin).
#
# Runs ON the Linux victim (OCI: `vx machine exec <id> -- bash -s` with this file on
# stdin, or `vx machine exec <id> -- bash -c "$(cat freeze_mid_connect.sh)"`; EFI:
# `ssh -i ~/.ssh/twin_efi twin@<ip> sudo bash -s < freeze_mid_connect.sh`).
#
# Waits until <pid> has a TCP socket in SYN_SENT toward <remote_host:port>, then
# SIGSTOP-freezes <pid> so the socket state is stable at capture time. It prints one
# JSON line recording the exact observed state (pid, local, remote, state, process
# state, timing) for the oracle record. Resume the original after capture with:
#   freeze_mid_connect.sh --resume <pid>
#
# This does NOT weaken the oracle: the oracle still requires the SYN_SENT row toward
# the mock C2; the freeze only removes the phase-timing flake by stopping the benign
# beacon while the kernel genuinely holds the socket in SYN_SENT. If the socket is
# never observed within the timeout the script exits 1 and the run must be treated as
# inconclusive (never as pass).
#
# Usage:
#   freeze_mid_connect.sh <pid> <remote_host:port> [timeout_seconds]
#   freeze_mid_connect.sh --resume <pid>
#   freeze_mid_connect.sh --selftest
set -u

emit() { printf '%s\n' "$1"; }

hex2ip() {
  awk -v hex="$1" '
    function hv(c){ return index("0123456789ABCDEF", toupper(c)) - 1 }
    function h2d(s,   i,v){ v=0; for(i=1;i<=length(s);i++) v = v*16 + hv(substr(s,i,1)); return v }
    BEGIN {
      n = split(hex, parts, ":")
      ip = parts[1]; port = parts[2]
      if (n == 2 && length(ip) == 8) {
        printf "%d.%d.%d.%d:%d", h2d(substr(ip,7,2)), h2d(substr(ip,5,2)), h2d(substr(ip,3,2)), h2d(substr(ip,1,2)), h2d(port)
      } else {
        print hex
      }
    }'
}

ip2hex() {
  # dotted IPv4 -> /proc/net/tcp little-endian 8 hex chars
  awk -F. '{ printf "%02X%02X%02X%02X", $4, $3, $2, $1 }' <<< "$1"
}

detect_ss() {
  local pid="$1" remote="$2"
  command -v ss >/dev/null 2>&1 || return 1
  ss -Htanp 2>/dev/null | awk -v pid="pid=$pid," -v rem="$remote" '
    {
      st=$1; loc=$4; peer=$5; proc=$0
      if ((st == "SYN-SENT" || st == "SYN_SENT") && peer == rem && index(proc, pid) > 0) {
        print loc "|" peer "|" st "|ss"
        found=1
        exit 0
      }
    }
    END { if (!found) exit 1 }'
}

detect_proc() {
  local pid="$1" host="$2" port="$3"
  local tcp="/proc/$pid/net/tcp"
  [ -r "$tcp" ] || return 1
  local remhex
  remhex="$(ip2hex "$host"):$(printf '%04X' "$port")"
  local hits
  hits=$(awk -v rem="$remhex" 'NR>1 && $3==rem && $4=="02" { print $2 " " $10 }' "$tcp" 2>/dev/null)
  [ -n "$hits" ] || return 1
  while IFS=' ' read -r lochex inode; do
    [ -n "$inode" ] || continue
    local fd found_fd=""
    for fd in /proc/"$pid"/fd/*; do
      [ -L "$fd" ] || continue
      case "$(readlink "$fd" 2>/dev/null)" in
        "socket:[$inode]") found_fd="${fd##*/}"; break ;;
      esac
    done
    if [ -n "$found_fd" ]; then
      emit "$(hex2ip "$lochex")|$host:$port|SYN_SENT|proc|$found_fd"
      return 0
    fi
  done <<< "$hits"
  return 1
}

selftest() {
  local ip hex back remhex
  ip="10.64.0.2"
  hex="$(ip2hex "$ip")"
  back="$(hex2ip "${hex}:115C")"
  [ "$hex" = "0200400A" ] || { emit "SELFTEST_FAIL ip2hex=$hex"; return 1; }
  [ "$back" = "10.64.0.2:4444" ] || { emit "SELFTEST_FAIL hex2ip=$back"; return 1; }
  emit "SELFTEST_OK ip2hex=$hex hex2ip=$back"
  return 0
}

if [ "${1:-}" = "--selftest" ]; then
  selftest
  exit $?
fi

if [ "${1:-}" = "--resume" ]; then
  pid="${2:-}"
  if [ -z "$pid" ] || ! kill -CONT "$pid" 2>/dev/null; then
    emit "{\"resumed\":false,\"pid\":\"${pid}\"}"
    exit 1
  fi
  state=$(ps -o stat= -p "$pid" 2>/dev/null | tr -d ' ')
  emit "{\"resumed\":true,\"pid\":$pid,\"process_state\":\"${state}\"}"
  exit 0
fi

if [ "$#" -lt 2 ]; then
  emit "usage: freeze_mid_connect.sh <pid> <remote_host:port> [timeout_seconds] | --resume <pid> | --selftest"
  exit 2
fi

PID="$1"
REMOTE="$2"
TIMEOUT="${3:-30}"
HOST="${REMOTE%:*}"
PORT="${REMOTE##*:}"

case "$PID" in
  ''|*[!0-9]*) emit "{\"frozen\":false,\"reason\":\"bad_pid\"}"; exit 2 ;;
esac
case "$PORT" in
  ''|*[!0-9]*) emit "{\"frozen\":false,\"reason\":\"bad_remote\"}"; exit 2 ;;
esac
if ! kill -0 "$PID" 2>/dev/null; then
  emit "{\"frozen\":false,\"reason\":\"process_not_found_or_not_permitted\",\"pid\":$PID}"
  exit 1
fi

T0=$(date +%s%3N 2>/dev/null || echo 0)
ATTEMPTS=0
DEADLINE=$(( $(date +%s) + TIMEOUT ))
FOUND=""
METHOD=""
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
  ATTEMPTS=$((ATTEMPTS + 1))
  if line=$(detect_ss "$PID" "$REMOTE"); then
    FOUND="$line"; METHOD="ss"; break
  fi
  if line=$(detect_proc "$PID" "$HOST" "$PORT"); then
    FOUND="$line"; METHOD="proc"; break
  fi
  sleep 0.05
done

T1=$(date +%s%3N 2>/dev/null || echo 0)
ELAPSED=$(( T1 - T0 ))
SYN_RETRIES=$(cat /proc/sys/net/ipv4/tcp_syn_retries 2>/dev/null || echo unknown)

if [ -z "$FOUND" ]; then
  emit "{\"frozen\":false,\"reason\":\"timeout\",\"pid\":$PID,\"remote\":\"$REMOTE\",\"attempts\":$ATTEMPTS,\"elapsed_ms\":$ELAPSED,\"syn_retries\":\"$SYN_RETRIES\"}"
  exit 1
fi

IFS='|' read -r LOCAL FOUND_REMOTE STATE DETECT_METHOD FOUND_FD <<< "$FOUND"
METHOD="${DETECT_METHOD:-$METHOD}"

if ! kill -STOP "$PID" 2>/dev/null; then
  emit "{\"frozen\":false,\"reason\":\"sigstop_failed\",\"pid\":$PID,\"remote\":\"$REMOTE\"}"
  exit 1
fi
sleep 0.05
PSTATE=$(ps -o stat= -p "$PID" 2>/dev/null | tr -d ' ')
# Re-verify the socket is still SYN_SENT after the stop.
POST_STATE=""
if line=$(detect_ss "$PID" "$REMOTE"); then
  POST_STATE=$(echo "$line" | cut -d'|' -f3)
else
  if line=$(detect_proc "$PID" "$HOST" "$PORT"); then
    POST_STATE=$(echo "$line" | cut -d'|' -f3)
  fi
fi
FROZEN="true"
if [ -z "$POST_STATE" ]; then
  FROZEN="false"
fi
case "$PSTATE" in
  T*) ;;
  *) FROZEN="false" ;;
esac

FD_JSON="null"
if [ -n "${FOUND_FD:-}" ]; then FD_JSON="$FOUND_FD"; fi
emit "{\"frozen\":$FROZEN,\"pid\":$PID,\"local\":\"${LOCAL:-}\",\"remote\":\"${FOUND_REMOTE:-$REMOTE}\",\"state\":\"${POST_STATE:-$STATE}\",\"process_state\":\"${PSTATE:-}\",\"fd\":$FD_JSON,\"method\":\"${METHOD:-unknown}\",\"attempts\":$ATTEMPTS,\"elapsed_ms\":$ELAPSED,\"syn_retries\":\"$SYN_RETRIES\"}"
[ "$FROZEN" = "true" ] || exit 1
exit 0
