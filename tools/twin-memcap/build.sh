#!/usr/bin/env bash
# Build twin-memcap as a static x86-64 Linux binary (no runtime deps).
set -euo pipefail
cd "$(dirname "$0")"
OUT="${1:-twin-memcap}"
gcc -O2 -Wall -Wextra -Werror -static -Wl,--build-id=none twin_memcap.c -o "$OUT"
chmod 755 "$OUT"
"$OUT" --version
sha256sum "$OUT"
