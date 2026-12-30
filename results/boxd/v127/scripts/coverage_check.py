#!/usr/bin/env python3
"""Independent System-RAM coverage check for a twin-memcap / AVML LiME dump.

Does not import twin code: parses the LiME v1 headers itself, re-hashes the dump,
cross-checks coverage.json / inspect.json / acquire JSON / ledger acquisition entry.
Exits 0 only when every check passes.
"""
import argparse
import hashlib
import json
import os
import struct
import sys

LIME_MAGIC = 0x4C694D45  # same 32-bit magic as LiME / twin-memcap (bytes 45 4d 69 4c)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(8 * 1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def parse_lime(path):
    size = os.path.getsize(path)
    records = []
    off = 0
    payload = 0
    with open(path, "rb") as f:
        while off < size:
            f.seek(off)
            hdr = f.read(32)
            if len(hdr) != 32:
                raise ValueError(f"truncated LiME header at {off}")
            magic, ver, start, end, pad = struct.unpack("<IIQQQ", hdr)
            if magic != LIME_MAGIC:
                raise ValueError(f"bad magic 0x{magic:08x} at {off}")
            if ver != 1:
                raise ValueError(f"bad version {ver} at {off}")
            if pad != 0:
                raise ValueError(f"non-zero padding {pad} at {off}")
            if start > end:
                raise ValueError(f"inverted range 0x{start:x}-0x{end:x}")
            if records and start <= records[-1]["end"]:
                raise ValueError(f"overlapping/unsorted range 0x{start:x} after 0x{records[-1]['end']:x}")
            nbytes = end - start + 1
            nxt = off + 32 + nbytes
            if nxt > size:
                raise ValueError(f"truncated payload for 0x{start:x}-0x{end:x}")
            records.append({"start": start, "end": end, "bytes": nbytes, "header_offset": off})
            payload += nbytes
            off = nxt
    if not records:
        raise ValueError("no records")
    if payload + 32 * len(records) != size:
        raise ValueError("file size != payload + headers")
    return records, payload, 32 * len(records), size


def in_ranges(start, end, ranges):
    return any(start >= s and end <= e for s, e in ranges)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dump", required=True)
    ap.add_argument("--coverage", required=True)
    ap.add_argument("--inspect", default=None)
    ap.add_argument("--acq", required=True)
    ap.add_argument("--ledger", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    checks = {}
    failures = []

    def check(name, cond, detail=""):
        checks[name] = {"ok": bool(cond), "detail": detail}
        if not cond:
            failures.append(f"{name}: {detail}")

    cov = json.load(open(args.coverage))
    acq = json.load(open(args.acq))
    insp = json.load(open(args.inspect)) if args.inspect and os.path.exists(args.inspect) else None

    records, payload, headers, size = parse_lime(args.dump)
    dump_sha = sha256_file(args.dump)
    cov_sha = sha256_file(args.coverage)

    ram = cov.get("system_ram_ranges") or []
    ram_pairs = [(int(r[0]), int(r[1])) for r in ram]
    check("records_inside_system_ram",
          len(records) > 0 and all(in_ranges(r["start"], r["end"], ram_pairs) for r in records),
          f"{len(records)} records vs {len(ram_pairs)} System RAM ranges")
    if insp is not None:
        iram = [(int(r[0]), int(r[1])) for r in (insp.get("system_ram_ranges") or [])]
        check("inspect_ranges_match_coverage", iram == ram_pairs, f"inspect={len(iram)} coverage={len(ram_pairs)}")
        check("records_inside_inspect_ram", all(in_ranges(r["start"], r["end"], iram) for r in records))

    cov_records = cov.get("lime_records") or []
    parsed_simple = [{"start": r["start"], "end": r["end"], "bytes": r["bytes"]} for r in records]
    cov_simple = [{"start": int(r["start"]), "end": int(r["end"]), "bytes": int(r["bytes"])} for r in cov_records]
    check("coverage_lime_records_match", parsed_simple == cov_simple,
          f"parsed={len(parsed_simple)} coverage={len(cov_simple)}")

    check("record_count", int(cov.get("record_count", -1)) == len(records), f"{cov.get('record_count')} vs {len(records)}")
    check("bytes_emitted", int(cov.get("bytes_emitted", -1)) == payload, f"{cov.get('bytes_emitted')} vs {payload}")
    check("headers_bytes", int(cov.get("headers_bytes", -1)) == headers, f"{cov.get('headers_bytes')} vs {headers}")
    sys_bytes = int(cov.get("system_ram_bytes", -1))
    sum_ram = sum(e - s + 1 for s, e in ram_pairs)
    check("system_ram_bytes_sum", sys_bytes == sum_ram, f"{sys_bytes} vs {sum_ram}")
    check("dump_size_bytes", int(cov.get("dump_size_bytes", -1)) == size, f"{cov.get('dump_size_bytes')} vs {size}")

    full_zero = cov.get("coverage") == "every_byte_of_system_ram_including_zero_pages"
    if full_zero:
        check("omitted_ranges_empty", cov.get("omitted_ranges") == [], str(cov.get("omitted_ranges")))
        check("zero_chunks_elided_empty", cov.get("zero_chunks_elided") == [], str(cov.get("zero_chunks_elided")))
        check("bytes_emitted_eq_system_ram", payload == sys_bytes, f"{payload} vs {sys_bytes}")
        check("size_eq_ram_plus_headers", size == sys_bytes + 32 * len(records), f"{size} vs {sys_bytes + 32*len(records)}")
    else:
        check("coverage_kind_known", cov.get("coverage") == "all_system_ram_nonzero_chunks", str(cov.get("coverage")))
        check("zero_chunks_elided_listed", cov.get("zero_chunks_elided") == cov.get("omitted_ranges"))
    check("omitted_nonzero_false", cov.get("omitted_nonzero") is False, str(cov.get("omitted_nonzero")))
    check("coverage_ok", cov.get("coverage_ok") is True, str(cov.get("coverage_ok")))

    check("acq_coverage_ok", acq.get("coverage_ok") is True)
    ac = acq.get("coverage") or {}
    check("acq_coverage_kind", ac.get("coverage") == cov.get("coverage"), str(ac.get("coverage")))
    check("acq_omitted_ranges_count", ac.get("omitted_ranges_count") == len(cov.get("omitted_ranges") or []))
    check("acq_zero_chunks_elided_count", ac.get("zero_chunks_elided_count") == len(cov.get("zero_chunks_elided") or []))
    check("acq_omitted_nonzero_false", ac.get("omitted_nonzero") is False)
    check("coverage_sha256_matches_file", acq.get("coverage_sha256") == cov_sha, f"{acq.get('coverage_sha256')} vs {cov_sha}")
    check("hash_match", acq.get("hash_match") is True)
    check("sha256_out_matches_dump", acq.get("sha256_out_of_fork") == dump_sha, f"{acq.get('sha256_out_of_fork')} vs {dump_sha}")
    check("sha256_in_eq_out", acq.get("sha256_in_fork") == acq.get("sha256_out_of_fork"))
    check("size_matches_dump", int(acq.get("size_bytes", -1)) == size and int(acq.get("size_in_fork_bytes", -1)) == size)
    check("provenance_marker_ok", acq.get("provenance_marker_ok") is True)
    check("marker_occurrences_ge_1", int(acq.get("marker_occurrences", 0)) >= 1, str(acq.get("marker_occurrences")))
    check("other_marker_occurrences_0", int(acq.get("other_marker_occurrences", -1)) == 0, str(acq.get("other_marker_occurrences")))
    check("tool_recorded", bool(acq.get("tool")) and bool(acq.get("tool_version")) and bool(acq.get("tool_sha256")),
          f"{acq.get('tool')} {acq.get('tool_version')} {acq.get('tool_sha256')}")

    ledger_entry = None
    with open(args.ledger) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except Exception:
                continue
            if e.get("kind") == "acquisition":
                ledger_entry = e
    if ledger_entry is None:
        check("ledger_acquisition_entry", False, "no acquisition entry")
    else:
        pl = ledger_entry.get("payload") or {}
        check("ledger_coverage_sha256", pl.get("coverage_sha256") == acq.get("coverage_sha256"),
              f"{pl.get('coverage_sha256')} vs {acq.get('coverage_sha256')}")
        check("ledger_tool_fields",
              pl.get("tool") == acq.get("tool") and pl.get("tool_version") == acq.get("tool_version")
              and pl.get("tool_sha256") == acq.get("tool_sha256")
              and pl.get("memcap_sha256") == acq.get("memcap_sha256"))
        check("ledger_marker_ok", pl.get("provenance_marker_ok") is True and int(pl.get("marker_occurrences", 0)) >= 1)

    result = {
        "ok": not failures,
        "failures": failures,
        "checks": checks,
        "dump_sha256": dump_sha,
        "dump_size_bytes": size,
        "coverage_sha256": cov_sha,
        "record_count": len(records),
        "records": parsed_simple,
        "system_ram_ranges": ram,
        "system_ram_bytes": sys_bytes,
        "coverage": cov.get("coverage"),
        "marker_occurrences": acq.get("marker_occurrences"),
    }
    with open(args.out, "w") as f:
        json.dump(result, f, indent=1)
    for k, v in checks.items():
        print(f"{'PASS' if v['ok'] else 'FAIL'} {k} {v['detail']}")
    print(f"independent-coverage-check: {'PASS' if result['ok'] else 'FAIL'} records={len(records)} size={size} ram={sys_bytes} sha={dump_sha[:16]}...")
    sys.exit(0 if result["ok"] else 1)


if __name__ == "__main__":
    main()
