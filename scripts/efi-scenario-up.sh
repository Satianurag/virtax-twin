#!/usr/bin/env bash
# Bring up the controlled EFI scenario on a single-node virtax 0.1.26/0.1.27 host
# from a public HTTP location serving the customized Debian 13 EFI image +
# cloud-init seed:
#
#   debian-13-efi.raw  (scripts/build-efi-image.sh from Debian 13
#                       genericcloud; the sha256 is build-dependent — it
#                       depends on the baked AVML binary, efi-collector.sh and
#                       the Debian snapshot/toolchain — so measure it after
#                       each build. Measured: b874a1a2... on the fresh
#                       2026-12-30 build; earlier builds gave 7da0709b...
#                       (2026-12-29) and a15d9740... (2026-12-30))
#   seed.iso           (scripts/build-efi-seed.sh: user `twin`, passwordless
#                       sudo, SSH key matching ~/.ssh/twin_efi; the sha256
#                       depends on your key)
#
# `vx disk from-url` only dials public addresses, so serve the two files on a
# public URL (e.g. a boxd raw proxy to an HTTP server on the boxd host) and pass
# it as IMAGE_BASE_URL. Run this on the boxd host; it creates:
#   network p1-open
#   machine p1-c2     (EFI, 2 vCPU / 2 GiB, egress none)  -> 10.64.0.2
#   machine p1-victim (EFI, 2 vCPU / 2 GiB, egress all)   -> 10.64.0.3
# and writes ~/p1/state.env. Then run scripts/p1-setup-scenario.sh.
# Full from-zero steps: docs/fresh-host-quickstart.md.
#
# Usage: VIRTAX_API=<host-ip> IMAGE_BASE_URL=http://host:port scripts/efi-scenario-up.sh
# Requires: vx on PATH, VIRTAX_API, VIRTAX_API_KEY (or ~/.virtax-api-key),
#           ~/.ssh/twin_efi matching the seed's authorized key.
set -euo pipefail

URL="${IMAGE_BASE_URL:?set IMAGE_BASE_URL to the public base URL serving debian-13-efi.raw and seed.iso}"
P1="${P1:-$HOME/p1}"
mkdir -p "$P1/out/logs"
LOG="$P1/out/logs/create-machines.log"
: > "$LOG"
say() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*" | tee -a "$LOG"; }
export PATH="$HOME/.local/bin:$PATH"
if [ -z "${VIRTAX_API:-}" ]; then
  echo "efi-scenario-up: set VIRTAX_API to the host's address (e.g. 10.45.223.14); see docs/fresh-host-quickstart.md" >&2
  exit 1
fi
if [ -z "${VIRTAX_API_KEY:-}" ] && [ -f "$HOME/.virtax-api-key" ]; then
  export VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
fi

say "creating base disks from $URL"
BASE=$(vx disk from-url "$URL/debian-13-efi.raw" --name p1-efi-base --json | jq -r .id)
vx disk wait "$BASE"
vx disk grow "$BASE" 6G
BASE_SEED=$(vx disk from-url "$URL/seed.iso" --name p1-efi-seed-base --json | jq -r .id)
vx disk wait "$BASE_SEED"
say "base=$BASE base_seed=$BASE_SEED"

V_BOOT=$(vx disk copy "$BASE" --name p1-victim-boot --json | jq -r .id)
C2_BOOT=$(vx disk copy "$BASE" --name p1-c2-boot --json | jq -r .id)
vx disk wait "$V_BOOT"; vx disk wait "$C2_BOOT"
V_SEED=$(vx disk copy "$BASE_SEED" --name p1-victim-seed --json | jq -r .id)
C2_SEED=$(vx disk copy "$BASE_SEED" --name p1-c2-seed --json | jq -r .id)
vx disk wait "$V_SEED"; vx disk wait "$C2_SEED"

NET_OPEN=$(vx network create --name p1-open --json | jq -r .id)
say "V_BOOT=$V_BOOT C2_BOOT=$C2_BOOT V_SEED=$V_SEED C2_SEED=$C2_SEED NET_OPEN=$NET_OPEN"

C2=$(vx machine create "$C2_BOOT" --kind efi --name p1-c2 --cpus 2 --memory 2G \
  --block "seed=$C2_SEED" --net "eth0=$NET_OPEN" --egress eth0=none --wait --json | jq -r .id)
C2IP=$(vx machine get "$C2" --json | jq -r '.shape.devices[]|select(.kind=="net")|.address')
V=$(vx machine create "$V_BOOT" --kind efi --name p1-victim --cpus 2 --memory 2G \
  --block "seed=$V_SEED" --net "eth0=$NET_OPEN" --egress eth0=all --wait --json | jq -r .id)
VIP=$(vx machine get "$V" --json | jq -r '.shape.devices[]|select(.kind=="net")|.address')
say "C2=$C2 ip=$C2IP V=$V ip=$VIP"

cat > "$P1/state.env" <<EOV
NET_OPEN=$NET_OPEN
C2=$C2
C2IP=$C2IP
V=$V
VIP=$VIP
C2_BOOT=$C2_BOOT
C2_SEED=$C2_SEED
V_BOOT=$V_BOOT
V_SEED=$V_SEED
EOV
cat "$P1/state.env"

SSH=(ssh -n -i "$HOME/.ssh/twin_efi" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR)
for ip in "$C2IP" "$VIP"; do
  ok=0
  for _ in $(seq 1 80); do
    if "${SSH[@]}" "twin@$ip" true 2>/dev/null; then ok=1; break; fi
    sleep 1
  done
  say "ssh $ip ok=$ok"
  "${SSH[@]}" "twin@$ip" 'hostname; cat /proc/cmdline' 2>&1 | tee -a "$LOG"
  [ "$ok" = 1 ] || { echo "SSH to $ip failed" >&2; exit 1; }
done
say "EFI scenario machines ready; now run scripts/p1-setup-scenario.sh"
