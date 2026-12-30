#!/usr/bin/env bash
# E-FIX-5 runner (twin-b EFI lab): Plainsight-style randomized harmless sentinels +
# external before/after guest truth + strict scoring, N=20 + controls.
#
# Idempotent: leftover efix5-* resources are cleaned before/after each run; completed
# run dirs are skipped unless --fresh. Only efix5-* resources and the provenance
# marker planted by `twin capture` are touched; p1-victim / p1-c2 / p1-open, ~/p1,
# ~/bin, ~/cases, ~/hard are preserved and twin-b is left running.
#
# Usage (on the twin-b host, after copying scripts/fixtures-lab + scenario/fixtures):
#   bash ~/fixtures-lab/efix5.sh --runs 20 --commit <git-sha>
#   bash ~/fixtures-lab/efix5.sh --runs 1 --killed-controls 1 --no-sentinel-controls 1 --fresh
#
# Env overrides: EFIX5_TWIN, EFIX5_FIXTURES, EFIX5_RESULTS, EFIX5_COMMIT, EFIX5_VX.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="$HOME/.local/bin:$HOME/bin:$PATH"
exec python3 -u "$HERE/efix5_sentinels.py" "$@"
