#!/usr/bin/env bash
# Run the sentinel generator/collector/scorer tests (loopback, local, ~3 s).
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -m unittest -v test_sentinels
