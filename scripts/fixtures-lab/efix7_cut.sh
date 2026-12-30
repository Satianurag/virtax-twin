#!/usr/bin/env bash
# E-FIX-7 runner (twin-b EFI lab): consistent-cut 2-VM experiment (Fission/Multiverse-style).
#
# Two guest VMs A (p1-victim) and B (efix7-b, same EFI base image) exchange sequenced
# messages through an external witness relay (efix7-witness, a third EFI VM on p1-open;
# a host-process witness was measured unreachable from guests on virtax 0.1.26).
#   (a) barrier-coordinated capture (app pause/drain barrier + optional vx machine
#       pause, capture A then B back-to-back, fork both points, read counters/journals,
#       cut_check.py check) -> expected consistent (zero in flight), N=10;
#   (b) uncoordinated capture (capture A, wait 1.5 s, capture B) -> expected
#       inconsistent orphan receive flagged by cut_check.py, N=10.
# Also runs checker fail-closed controls and re-checks the score.py LISTEN local-port
# fix against the E-FIX-5 artifacts.
#
# Idempotent: leftover efix7-* resources are cleaned before/after; completed run dirs
# are skipped unless --fresh. Only efix7-* resources and our files/dirs on p1-victim
# (/opt/efix7, /var/lib/efix7) are touched; p1-victim / p1-c2 / p1-open / cold-point /
# p1-* disks are preserved and twin-b is left running.
#
# Usage (on the twin-b host, after copying scripts/fixtures-lab + scenario/fixtures):
#   bash ~/fixtures-lab/efix7_cut.sh --coordinated 10 --uncoordinated 10 --fresh
#   bash ~/fixtures-lab/efix7_cut.sh --coordinated 1 --uncoordinated 1 --fresh
#
# Env overrides: EFIX7_RESULTS, EFIX7_SCRIPTS, EFIX7_VX.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="$HOME/.local/bin:$HOME/bin:$PATH"
exec python3 -u "$HERE/efix7_cut.py" "$@"
