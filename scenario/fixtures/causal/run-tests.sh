#!/usr/bin/env bash
# Run the causal generator/replay/reducer tests (loopback, ~30 s).
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -m unittest -v test_causal
