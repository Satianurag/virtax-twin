#!/usr/bin/env bash
# Run every fixture test suite + the offline oracle checks (loopback only, ~35 s).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

echo "== journal_app =="
(cd "$HERE/journal_app" && python3 -m unittest -v test_journal_app)

echo "== causal =="
(cd "$HERE/causal" && python3 -m unittest -v test_causal)

echo "== sentinels =="
(cd "$HERE/sentinels" && python3 -m unittest -v test_sentinels)

echo "== consistent_cut =="
(cd "$HERE/consistent_cut" && python3 -m unittest -v test_cut)

echo "== oracle helpers =="
"$HERE/oracle/freeze_mid_connect.sh" --selftest
python3 "$HERE/oracle/score_legacy_analysis.py"

echo "ALL FIXTURE TESTS OK"
