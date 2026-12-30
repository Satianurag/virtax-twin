#!/usr/bin/env bash
# Offline test suite for the Virtax Twin case-bundle viewer + verifiers.
# Runs the Python/Node test matrix and, when a local Chrome/Chromium binary is
# present, a headless-browser smoke test of the self-contained HTML viewer.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

# Fixture outputs go to a temp dir (never the tracked tree); override with VIEWER_TEST_OUT.
if [ -z "${VIEWER_TEST_OUT:-}" ]; then
  VIEWER_TEST_OUT="$(mktemp -d "${TMPDIR:-/tmp}/virtax-twin-viewer-tests.XXXXXX")"
  trap 'rm -rf "$VIEWER_TEST_OUT"' EXIT
fi
export VIEWER_TEST_OUT

echo "== viewer test suite (offline)"
python3 viewer/tests/test_viewer.py

echo "== JavaScript syntax checks"
node --check viewer/verify.js
node --check viewer/ui/app.js
echo "  node --check viewer/verify.js viewer/ui/app.js: OK"

CHROME_BIN="${CHROME_BIN:-}"
if [ -z "$CHROME_BIN" ]; then
  for candidate in \
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
    "/Applications/Chromium.app/Contents/MacOS/Chromium" \
    "$(command -v google-chrome || true)" \
    "$(command -v chromium || true)" \
    "$(command -v chromium-browser || true)"; do
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then CHROME_BIN="$candidate"; break; fi
  done
fi

if [ -n "$CHROME_BIN" ] && [ -x "$CHROME_BIN" ] && command -v node >/dev/null 2>&1; then
  echo "== headless browser smoke test (optional; Chrome found)"
  CHROME_BIN="$CHROME_BIN" node viewer/tests/browser_smoke.mjs \
    "$VIEWER_TEST_OUT/clean/case-p0-1229215503-279870.html:valid" \
    "$VIEWER_TEST_OUT/hostile-XSS/case-p0-1229215503-279870.html:valid" \
    "$VIEWER_TEST_OUT/anchor-token-mismatch/case-dvwa-beacon-1798618788.html:invalid" \
    "$VIEWER_TEST_OUT/forged-tsa/case-p0-1229215503-279870.html:invalid" \
    "viewer/dist/case-dvwa-beacon-1798618788.html:valid" \
    "viewer/dist/case-dvwa-beacon-1798619110.html:valid" \
    "viewer/dist/case-p0-1229215503-279870.html:valid" \
    "viewer/dist/case-dvwa-beacon-1798592155.html:unanchored"
else
  echo "== headless browser smoke test skipped (Chrome or node not found)"
fi

echo "== all viewer tests passed"
