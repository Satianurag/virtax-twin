#!/bin/bash
# twin EFI collector — runs inside the EFI Linux guest (as root) for T-F5.
# Records boot/paging facts and acquires memory with AVML v0.21.0 from /proc/kcore.
# Usage: twin-collector [OUTDIR]   (default /var/tmp/tf5)
set -u
OUT="${1:-/var/tmp/tf5}"
AVML="${AVML:-/usr/local/bin/avml}"
mkdir -p "$OUT"
LOG="$OUT/collector.log"
: > "$LOG"
exec > >(tee -a "$LOG") 2>&1
TS() { date -u +%Y-%m-%dT%H:%M:%SZ; }

echo "=== twin-collector start $(TS) ==="
echo "--- identity ---"
hostname
id
uname -a
cat /proc/version
head -4 /etc/os-release
echo "--- firmware ---"
[ -d /sys/firmware/efi ] && echo "efi=yes" || echo "efi=no"
cat /sys/firmware/efi/fw_platform_size 2>/dev/null || true
cat /sys/class/dmi/id/product_name 2>/dev/null || true
echo "--- cmdline ---"
cat /proc/cmdline
echo "--- cpuinfo la57 ---"
echo "processors=$(grep -c ^processor /proc/cpuinfo) la57_lines=$(grep -c '\bla57\b' /proc/cpuinfo)"
grep -m1 '^flags' /proc/cpuinfo | tr ' ' '\n' | grep -x la57 || echo "la57 flag absent in /proc/cpuinfo"
echo "--- paging evidence ---"
echo "vmallocinfo head:"
head -3 /proc/vmallocinfo 2>/dev/null || true
echo "kallsyms l5 symbols:"
grep -E 'l5_enabled|pgtable_l5' /proc/kallsyms 2>/dev/null | head -10 || true
python3 - <<'PYEOF'
import struct, sys

def segs():
    f = open('/proc/kcore', 'rb')
    eh = f.read(64)
    if eh[:4] != b'\x7fELF':
        raise SystemExit('kcore: not ELF')
    e_phoff = struct.unpack_from('<Q', eh, 32)[0]
    e_phentsize = struct.unpack_from('<H', eh, 54)[0]
    e_phnum = struct.unpack_from('<H', eh, 56)[0]
    out = []
    for i in range(e_phnum):
        f.seek(e_phoff + i * e_phentsize)
        ph = f.read(56)
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack('<IIQQQQQQ', ph)
        if p_type == 1 and p_memsz:
            out.append((p_vaddr, p_memsz, p_offset))
    return f, out

try:
    f, S = segs()
except Exception as e:
    print('kcore_read: error', e)
    sys.exit(0)
print('kcore_pt_load_segments:', len(S))
for v, sz, off in S[:8]:
    print('  kcore_seg vaddr=%#x memsz=%#x' % (v, sz))

def kread(addr, n):
    for v, sz, off in S:
        if v <= addr < v + sz:
            f.seek(off + (addr - v))
            return f.read(min(n, v + sz - addr))
    return None

want = {'__pgtable_l5_enabled', 'pgtable_l5_enabled', 'page_offset_base', 'vmalloc_base', 'vmemmap_base', 'phys_base'}
syms = {}
for line in open('/proc/kallsyms'):
    parts = line.split()
    if len(parts) >= 3 and parts[2] in want:
        try:
            syms[parts[2]] = int(parts[0], 16)
        except ValueError:
            pass
for name in sorted(want):
    addr = syms.get(name)
    if not addr:
        print('sym %s: absent' % name)
        continue
    raw = kread(addr, 8)
    if raw is None:
        print('sym %s @ %#x: unreadable' % (name, addr))
    else:
        print('sym %s @ %#x value=%#x' % (name, addr, int.from_bytes(raw, 'little')))
PYEOF
echo "--- dmesg paging ---"
dmesg 2>/dev/null | grep -i -E '5-level|la57|paging|Memory: ' | head -15 || true
echo "--- kcore ---"
ls -l /proc/kcore
echo "kcore_head_sha256=$(head -c 1048576 /proc/kcore 2>/dev/null | sha256sum | cut -d' ' -f1)"
echo "--- iomem system ram ---"
grep -c 'System RAM' /proc/iomem
grep 'System RAM' /proc/iomem | head -5
echo "--- net ---"
ip -br addr 2>/dev/null || ifconfig 2>/dev/null || true
ip route 2>/dev/null | head -5 || true
cat /sys/class/net/eth0/address 2>/dev/null || true
echo "--- avml ---"
"$AVML" --version 2>&1 | head -1
echo "avml_sha256=$(sha256sum "$AVML" | cut -d' ' -f1)"
T0=$(date +%s.%N)
"$AVML" acquire --source /proc/kcore "$OUT/mem.lime"
RC=$?
T1=$(date +%s.%N)
echo "avml_rc=$RC"
if [ -f "$OUT/mem.lime" ]; then
  SIZE=$(stat -c %s "$OUT/mem.lime")
  SHA=$(sha256sum "$OUT/mem.lime" | cut -d' ' -f1)
  WALLMS=$(python3 -c "print(int(round(($T1-$T0)*1000)))")
  echo "dump_size_bytes=$SIZE"
  echo "dump_sha256=$SHA"
  echo "avml_wall_ms=$WALLMS"
  python3 - "$OUT" "$SIZE" "$SHA" "$WALLMS" "$RC" <<'PYEOF'
import json, os, platform, sys, time
out, size, sha, wall, rc = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
def rd(p):
    try: return open(p).read().strip()
    except Exception: return ''
cpu = rd('/proc/cpuinfo')
cmdline = rd('/proc/cmdline')
d = {
    'hostname': platform.node(),
    'kernel': rd('/proc/version'),
    'cmdline': cmdline,
    'no5lvl': 'no5lvl' in cmdline.split(),
    'la57_lines': sum(1 for l in cpu.splitlines() if 'la57' in l.split()),
    'proc_version': rd('/proc/version'),
    'avml_sha256': os.popen("sha256sum /usr/local/bin/avml").read().split()[0],
    'avml_rc': rc,
    'dump_size_bytes': size,
    'dump_sha256': sha,
    'avml_wall_ms': wall,
    'finished_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
}
open(os.path.join(out, 'acquisition.json'), 'w').write(json.dumps(d, indent=2) + '\n')
print(json.dumps(d))
PYEOF
fi
echo "=== twin-collector end $(TS) ==="
