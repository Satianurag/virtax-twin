#!/bin/bash
# Analyze an EFI Linux memory dump (LiME format, AVML v0.21.0) with Volatility 3 + YARA.
# Usage: efi-analyze.sh <dump> <symbol-dir> <rules.yar> <outdir>
set -u
DUMP=${1:?dump}
SYMDIR=${2:?symbol dir}
RULES=${3:?yara rules}
OUT=${4:?outdir}
VOL=${VOL:-$HOME/tf5/venv/bin/vol}
mkdir -p "$OUT"
run() {
  name=$1
  shift
  /usr/bin/time -v -o "$OUT/$name.time" "$@" > "$OUT/$name.txt" 2> "$OUT/$name.err"
  rc=$?
  wall=$(grep 'Elapsed (wall clock)' "$OUT/$name.time" | awk '{print $NF}')
  rss=$(grep 'Maximum resident' "$OUT/$name.time" | awk '{print $NF}')
  echo "$name rc=$rc wall=$wall rss_kb=$rss"
}
run banners "$VOL" -s "$SYMDIR" -f "$DUMP" banners
run pslist "$VOL" -s "$SYMDIR" -f "$DUMP" linux.pslist
run psaux "$VOL" -s "$SYMDIR" -f "$DUMP" linux.psaux
run bash "$VOL" -s "$SYMDIR" -f "$DUMP" linux.bash
run sockstat "$VOL" -s "$SYMDIR" -f "$DUMP" linux.sockstat
run malfind "$VOL" -s "$SYMDIR" -f "$DUMP" linux.malfind
run envars "$VOL" -s "$SYMDIR" -f "$DUMP" linux.envars
run yara yara -s -w "$RULES" "$DUMP"
