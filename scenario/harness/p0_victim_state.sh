#!/usr/bin/env bash
# Snapshot of controlled-scenario state inside the victim (evidence log).
set -u
echo "--- processes"
for p in /proc/[0-9]*; do
  c=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null)
  [ -n "$c" ] && echo "${p#/proc/} $c"
done | grep -E 'beacon|bash --norc|apache2|mysqld|script|main.sh' || true
echo "--- tcp"
cat /proc/net/tcp | head -25
echo "--- beacon log tail"
tail -5 /var/log/twin-beacon.log 2>/dev/null || true
echo "--- cron fixture"
cat /etc/cron.d/twin-beacon 2>/dev/null || true
echo "--- http /login.php"
timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/80; printf "GET /login.php HTTP/1.0\r\n\r\n" >&3; head -1 <&3' 2>/dev/null | tr -d '\r' || true
echo "--- bash history file"
cat /root/.bash_history 2>/dev/null || true
echo "--- provenance marker files"
ls -la /dev/shm/twin-provenance-* 2>/dev/null || true
for f in /dev/shm/twin-provenance-*; do [ -f "$f" ] && echo "$f: $(cat "$f")"; done 2>/dev/null || true
