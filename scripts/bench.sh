#!/usr/bin/env bash
# Local ledger microbenchmark (NOT the Tier-1 boxd evidence program).
# Writes results/local/ledger-bench.txt with host facts and a JSON summary.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENTRIES="${ENTRIES:-1000}"
OUT="$ROOT/results/local/ledger-bench.txt"
mkdir -p "$ROOT/results/local"

cargo build --manifest-path "$ROOT/Cargo.toml" --release >/dev/null
BIN="$ROOT/target/release/twin"

{
  echo "# Virtax Twin local ledger microbenchmark"
  echo "# scope: local-microbench:not-tier1-evidence — this is NOT the boxd capture/fork/acquisition evidence"
  echo "# see docs/evidence-program.md for the Tier-1 evidence program (TODO(evidence))"
  echo "# date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "# uname: $(uname -a)"
  if [ "$(uname -s)" = "Darwin" ]; then
    echo "# cpu: $(sysctl -n machdep.cpu.brand_string 2>/dev/null || echo unknown)"
  elif [ -r /proc/cpuinfo ]; then
    echo "# cpu: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ *//')"
  fi
  echo "# rustc: $(rustc --version)"
  echo "# entries: $ENTRIES"
  echo
  "$BIN" ledger bench --entries "$ENTRIES"
} > "$OUT"

echo "wrote $OUT"
tail -n +1 "$OUT" | sed -n '1,40p'
