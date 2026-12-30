# twin-memcap 1.0.0

Small static Linux x86-64 full-zero LiME memory acquisition helper for
Virtax Twin. It reads the same kernel sources as Microsoft AVML 0.22.0
(`/proc/iomem` System RAM ranges and `/proc/kcore` ELF `PT_LOAD` physical
segments) and writes a LiME v1 image with **no zero-page elision**: every
byte of every System RAM range is emitted, including all-zero pages.

## Build

```sh
./build.sh            # produces ./twin-memcap, static, gcc -O2 -Wall -Wextra -Werror
```

The committed source is `twin_memcap.c`; the binary is not committed
(installed at `~/bin/twin-memcap` on the evidence hosts). Measured binary
sha256 for the build used in HOME-135: `1507377d85f362a92abaf0942c07bc4ad43813c1a2bdaf2eeed8f0746923f74f`
(929,160 bytes, static ELF x86-64).

## Modes

- `twin-memcap --version` — prints `twin-memcap 1.0.0`.
- `twin-memcap inspect` — JSON manifest of `/proc/iomem` System RAM ranges,
  `/proc/kcore` PT_LOAD physical ranges, records to be emitted, `/dev/mem`
  fallback ranges, unreadable ranges, byte counts and expected image size.
- `twin-memcap acquire <out.lime>` — write the full-zero LiME image. Fails
  closed if any System RAM range is readable through neither `/proc/kcore`
  nor `/dev/mem` (low 1 MiB under `CONFIG_STRICT_DEVMEM`).
- `twin-memcap check-zero <start> <end> [...]` — read omitted System RAM
  ranges through `/proc/kcore` (or `/dev/mem` for low-memory gaps) and print
  `ZERO=1 ...` (exit 0) or `NONZERO=1 ...` (exit 3).

## Coverage semantics

- LiME v1 header: 32 bytes little-endian — magic `LiME`, version 1, inclusive
  start/end physical addresses, zero padding.
- `twin-memcap` emits one record per contiguous System RAM piece covered by a
  `/proc/kcore` PT_LOAD segment (choosing the segment with the largest end
  when kcore segments overlap), plus a record for any System RAM gap readable
  through `/dev/mem` (the measured OCI guest has a 3,072-byte kcore gap at
  `0x9f000-0x9fbff` that `/dev/mem` reads as all zeros).
- Output size is deterministic: `sum(System RAM bytes) + 32 * record_count`.
- On the measured 2 GiB OCI guest: System RAM `2,147,085,312` bytes, 3
  records, 96 header bytes, image `2,147,085,408` bytes, coverage
  `every_byte_of_system_ram_including_zero_pages`.
- On the measured EFI Debian guest: `/proc/kcore` segments cover all three
  System RAM ranges (including the overlapping kernel-text segment), with no
  duplicates and no `/dev/mem` fallback needed.

## Limits (true, keep wording)

- In-guest acquisition trusts the running guest kernel and `/proc/kcore`
  (a kernel rootkit could lie or hide); kernel lockdown blocks kcore.
- The image is a fork-acquired replica, not a bit-exact image of the original
  at capture time; the point is retained as primary evidence.
- Non-System-RAM MMIO/reserved holes are not RAM and are not captured.
- `/dev/mem` fallback depends on kernel policy; with `CONFIG_STRICT_DEVMEM`
  only the low 1 MiB is readable. Unreadable System RAM fails closed.
