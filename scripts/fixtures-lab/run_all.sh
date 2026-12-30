#!/usr/bin/env bash
# Run the fixture lab experiments E-FIX-2 -> 1 -> 3 -> 4 -> 6 on the boxd host, then clean up
# only the efix-* resources. Run on the host from ~/fixtures-lab (see README.md).
# Usage: ./run_all.sh [N_SEEDS] [N_CONTROLS]
set -uo pipefail
cd "$(dirname "$0")"
SEEDS="${1:-10}"
CONTROLS="${2:-3}"
PY="${PYTHON:-python3}"
mkdir -p results
rc=0
for exp in efix2_forkproof efix1_uchron efix3_forkdiff efix4_rewindlens efix6_rewind; do
  echo "=== $exp ==="
  case "$exp" in
    efix2_forkproof) "$PY" -u efix2_forkproof.py --seeds "$SEEDS" --controls "$CONTROLS" ;;
    efix4_rewindlens) "$PY" -u efix4_rewindlens.py --seeds "$SEEDS" --repeats 2 --budget 200 ;;
    efix6_rewind) "$PY" -u efix6_rewind.py --seeds "$SEEDS" --same-net-controls "$CONTROLS" ;;
    *) "$PY" -u "$exp.py" --seeds "$SEEDS" ;;
  esac
  r=$?
  echo "$exp rc=$r"
  [ "$r" -eq 0 ] || rc=1
done
echo "=== cleanup ==="
"$PY" -u cleanup.py --prefix efix
exit "$rc"
