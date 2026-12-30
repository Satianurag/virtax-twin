#!/usr/bin/env bash
# Run the loopback invariant tests for the synthetic journal service.
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -m unittest -v test_journal_app
