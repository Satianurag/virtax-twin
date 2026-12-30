#!/usr/bin/env bash
# Build the NoCloud cloud-init seed ISO for the EFI scenario.
# The seed creates user `twin` with passwordless sudo and the given SSH public
# key (matching ~/.ssh/twin_efi on the boxd host).
# Usage: build-efi-seed.sh <ssh-pubkey-file> <out.iso>
set -euo pipefail

PUB=${1:?ssh public key file}
OUT=${2:?output iso}
[ -f "$PUB" ] || { echo "build-efi-seed: missing public key $PUB" >&2; exit 1; }
command -v genisoimage >/dev/null 2>&1 || {
  echo "build-efi-seed: genisoimage not found (apt-get install -y genisoimage)" >&2
  exit 1
}

KEY=$(tr -d '\r\n' < "$PUB")
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/user-data" <<EOF
#cloud-config
hostname: p1
users:
  - name: twin
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys:
      - $KEY
disable_root: true
ssh_pwauth: false
EOF

cat > "$TMP/meta-data" <<EOF
instance-id: p1-twin-1
local-hostname: p1
EOF

genisoimage -quiet -output "$OUT" -volid cidata -joliet -rock \
  "$TMP/user-data" "$TMP/meta-data"
echo "build-efi-seed: wrote $OUT ($(stat -c %s "$OUT") bytes, sha256 $(sha256sum "$OUT" | cut -d' ' -f1))"
