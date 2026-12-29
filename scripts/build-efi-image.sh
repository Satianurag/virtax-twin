#!/bin/bash
# Build the T-F5 EFI Debian 13 image: no5lvl on the GRUB cmdline, AVML v0.21.0,
# the twin collector, and DHCP on every Ethernet adapter (for EFI forks).
# Run on a Linux host with root (loop mount + chroot update-grub).
# Usage: build-efi-image.sh <debian.raw> <avml> <collector.sh>
set -euo pipefail
IMG=${1:?debian raw image}
AVML=${2:?avml binary}
COLLECTOR=${3:?collector script}
MNT=/mnt/efiroot
mkdir -p "$MNT"
LOOP=$(losetup -Pf --show "$IMG")
partx -u "$LOOP" || true
cleanup() {
  for d in dev proc sys; do umount "$MNT/$d" 2>/dev/null || true; done
  umount "$MNT" 2>/dev/null || true
  losetup -d "$LOOP" 2>/dev/null || true
}
trap cleanup EXIT
mount "${LOOP}p1" "$MNT"
install -m 0755 "$AVML" "$MNT/usr/local/bin/avml"
install -m 0755 "$COLLECTOR" "$MNT/usr/local/bin/twin-collector"
cat > "$MNT/etc/systemd/network/10-all-ether.network" <<'EOF'
[Match]
Type=ether
[Network]
DHCP=ipv4
EOF
cat > "$MNT/etc/default/grub.d/99-no5lvl.cfg" <<'EOF'
GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX no5lvl"
EOF
for d in dev proc sys; do mount --bind "/$d" "$MNT/$d"; done
chroot "$MNT" update-grub
PARTUUID=$(blkid -s PARTUUID -o value "${LOOP}p1")
sed -i -E "s#root=/dev/[^ ]+#root=PARTUUID=${PARTUUID}#g" "$MNT/boot/grub/grub.cfg"
echo "--- generated linux lines ---"
grep -n '^[[:space:]]*linux' "$MNT/boot/grub/grub.cfg" | head -4
echo "--- installed files ---"
ls -l "$MNT/usr/local/bin/avml" "$MNT/usr/local/bin/twin-collector" "$MNT/etc/systemd/network/10-all-ether.network" "$MNT/etc/default/grub.d/99-no5lvl.cfg"
echo "build-efi-image: done"
