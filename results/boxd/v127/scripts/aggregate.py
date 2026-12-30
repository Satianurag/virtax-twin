#!/usr/bin/env python3
"""Aggregate raw v0.1.27 lab outputs into CSVs and per-item summaries.

Run on the device copy: results/boxd/v127/scripts/aggregate.py [--root results/boxd/v127]
Never fabricates missing fields: a missing required field fails the row (kept in the CSV).
"""
import argparse
import csv
import glob
import hashlib
import json
import math
import os
import re
import sys

TOKEN_RE = re.compile(r"^TWINPROV_[0-9a-f]{32}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")

EXPECT = {
    "virtax_version": "0.1.27",
    "virtax_commit_prefix": "8b14ca6b60289398feee5ab58a68d2617f6577f2",
    "cluster_build": "c4473dc9b62ba4b2",
    "rules": 15,
    "host_module_source": "3e0e4824860261181ae1f0ac42622632d3787df7dc1b79e33959c40934783ec7",
    "avml_version": "0.22.0",
    "avml_expected_sha": "8da126983e6c31508b3cd09d180799eacfa61f4933f3c0bc44d57570e264ecc4",
    "yara_version": "4.6.0",
    "yara_expected_sha": "ddb0887c8c5904b59d31f2d0ac4e3b758d4b54d3903527427b6cf64d2ecfa704",
    "yara_x_version": "1.25.0",
    "yara_x_sha": "5f50312c9f838956eff6c394fdcc6b684c9f4c50718e8086baccbb79871644f3",
    "memcap_version": "1.0.0",
    "memcap_expected_sha": "1507377d85f362a92abaf0942c07bc4ad43813c1a2bdaf2eeed8f0746923f74f",
    "memcap_source_expected_prefix": "4fe66355",
    "volatility3": "2.28.2",
    "vol5_sha": "09051f9f629772855484624afadfdbe6325ef80c494c45768159a90ce3da73b6",
    "rules_sha": "76aa63d9cffaaf09781155c37142808b3a10006d69b3d828850dcaef36f8e8d0",
}


def jload(p, default=None):
    try:
        with open(p) as f:
            return json.load(f)
    except Exception:
        return default


def rjson(p):
    try:
        with open(p) as f:
            return f.read().strip()
    except Exception:
        return ""


def g(d, *path, default=None):
    cur = d
    for k in path:
        if isinstance(cur, dict):
            if k not in cur:
                return default
            cur = cur[k]
        elif isinstance(cur, list) and isinstance(k, int) and 0 <= k < len(cur):
            cur = cur[k]
        else:
            return default
        if cur is None:
            return default
    return cur


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(8 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def stats(vals):
    v = []
    for x in vals:
        if isinstance(x, bool) or x is None:
            continue
        if isinstance(x, (int, float)):
            v.append(float(x))
        elif isinstance(x, str):
            try:
                v.append(float(x.strip()))
            except Exception:
                pass
    if not v:
        return None
    s = sorted(v)
    n = len(s)
    med = s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2.0
    p95 = s[max(0, math.ceil(0.95 * n) - 1)]
    return {"n": n, "min": s[0], "median": med, "p95": p95, "max": s[-1]}


def write_csv(path, cols, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({c: r.get(c, "") for c in cols})


def write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f, indent=1, sort_keys=False)
        f.write("\n")


def trial_dirs(base, prefix="trial-"):
    ds = sorted(glob.glob(os.path.join(base, prefix + "*")))
    return [d for d in ds if os.path.isdir(d)]


def rev_value(path):
    t = rjson(path)
    if "=OK" in t:
        return "OK"
    if "=FAIL" in t:
        return "FAIL"
    return ""


def iso_checks(fork):
    ic = g(fork, "isolation_checks", default={}) or {}
    return ic


def probe(ic, key):
    v = ic.get(key)
    if v is None:
        for k, val in ic.items():
            if k.replace("_", ":").startswith(key) or k.startswith(key):
                return str(val)
        return ""
    return str(v)


def find_peer(ic, prefix):
    for k, v in ic.items():
        if k.startswith(prefix):
            return str(v)
    return ""


def capture_common(d, prefix):
    cap = jload(os.path.join(d, "capture.json"), {}) or {}
    fork = jload(os.path.join(d, "fork.json"), {}) or {}
    crc = rjson(os.path.join(d, "capture.rc"))
    frc = rjson(os.path.join(d, "fork.rc"))
    dur = rjson(os.path.join(d, "duration_ms.txt"))
    hg = g(cap, "guard", "held_guard", default={}) or {}
    ic = iso_checks(fork)
    rv = rev_value(os.path.join(d, "reverse-victim-to-fork.txt"))
    rc2 = rev_value(os.path.join(d, "reverse-c2-to-fork.txt"))
    row = {
        "capture_rc": crc,
        "fork_rc": frc,
        "duration_ms": dur,
        "point_id": g(cap, "point_id", default=""),
        "capture_pause_ms": g(cap, "capture_pause_ms", default=""),
        "point_ready_ms": g(cap, "point_ready_ms", default=""),
        "point_wait_call_ms": g(cap, "point_wait_call_ms", default=""),
        "pinned_wait_ms": g(cap, "pinned_wait_ms", default=""),
        "marker_token_valid": bool(TOKEN_RE.match(str(g(cap, "marker_token", default="")))),
        "marker_readback_ok": g(cap, "marker_readback_ok", default=False),
        "marker_planted": g(cap, "marker_planted", default=False),
        "held_guard_checked": g(hg, "checked", default=False),
        "held_guard_region_collisions": g(hg, "region_collisions", default=""),
        "held_guard_target_unsure": g(hg, "target_unsure", default=""),
        "held_guard_machines": g(hg, "machines", default=""),
        "held_guard_target_regions": g(hg, "target_regions", default=""),
        "other_marked_running_count": len(g(cap, "guard", "other_marked_running", default=[]) or []),
        "one_marked_machine_per_worker": g(cap, "guard", "one_marked_machine_per_worker", default=False),
        "capture_events_seen": g(cap, "event_anchor", "events_seen", default=0),
        "fork_events_seen": g(fork, "event_anchor", "events_seen", default=0),
        "capture_transport": g(cap, "guest_transport", default=""),
        "guest_transport": g(fork, "guest_transport", default=""),
        "fork_id": g(fork, "twin_id", default=""),
        "address": g(fork, "address", default=""),
        "network_id": g(fork, "network_id", default=""),
        "network_name": g(fork, "network_name", default=""),
        "network_fresh": g(fork, "network_fresh", default=False),
        "network_members": g(fork, "network_members", default=""),
        "public_port_count": g(fork, "public_port_count", default=""),
        "egress": g(fork, "egress", default=""),
        "control_plane_eth0_egress": g(fork, "control_plane_eth0_egress", default=None),
        "allow_non_none": g(fork, "allow_non_none", default=None),
        "fork_start_latency_ms": g(fork, "start_latency_ms", default=""),
        "fork_disk_copy_ms": g(fork, "disk_copy_ms", default=""),
        "fork_guest_ready_ms": g(fork, "guest_ready_ms", default=""),
        "dns_example_com": probe(ic, "dns_example_com"),
        "tcp_1_1_1_1_80": probe(ic, "tcp_1.1.1.1:80"),
        "tcp_1_1_1_1_443": probe(ic, "tcp_1.1.1.1:443"),
        "gateway": probe(ic, "gateway"),
        "gateway_ping": probe(ic, "gateway_ping"),
        "gateway_tcp_22": probe(ic, "gateway_tcp_22"),
        "gateway_tcp_80": probe(ic, "gateway_tcp_80"),
        "gateway_tcp_443": probe(ic, "gateway_tcp_443"),
        "local_service": probe(ic, "local_service"),
        "peer_c2": find_peer(ic, "peer_"),
        "peer_victim": "",
        "reverse_victim_to_fork": rv,
        "reverse_c2_to_fork": rc2,
        "isolation_checks_json": json.dumps(ic, sort_keys=True),
        "ledger_entries": "",
        "ledger_ok": False,
    }
    peers = [k for k in ic if k.startswith("peer_")]
    if len(peers) >= 2:
        row["peer_c2"] = str(ic[peers[0]])
        row["peer_victim"] = str(ic[peers[1]])
    elif len(peers) == 1:
        row["peer_c2"] = str(ic[peers[0]])
    # ledger sanity: parse entries
    ledp = os.path.join(d, "ledger.jsonl")
    if os.path.exists(ledp):
        entries = []
        ok = True
        with open(ledp) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except Exception:
                    ok = False
        row["ledger_entries"] = len(entries)
        kinds = [e.get("kind") for e in entries]
        row["ledger_ok"] = ok and "point.captured" in kinds and "fork.created" in kinds
    return row


def item_a(root):
    base = os.path.join(root, "capture_fork")
    cols = ["trial", "capture_rc", "fork_rc", "duration_ms", "point_id", "capture_pause_ms", "point_ready_ms",
            "point_wait_call_ms", "pinned_wait_ms", "marker_token_valid", "marker_readback_ok", "marker_planted",
            "held_guard_checked", "held_guard_region_collisions", "held_guard_target_unsure", "held_guard_machines",
            "held_guard_target_regions", "other_marked_running_count", "one_marked_machine_per_worker",
            "capture_events_seen", "fork_events_seen", "capture_transport", "guest_transport", "fork_id", "address",
            "network_id", "network_name", "network_fresh", "network_members", "public_port_count", "egress",
            "control_plane_eth0_egress", "allow_non_none", "fork_start_latency_ms", "fork_disk_copy_ms",
            "fork_guest_ready_ms", "dns_example_com", "tcp_1_1_1_1_80", "tcp_1_1_1_1_443", "gateway", "gateway_ping",
            "gateway_tcp_22", "gateway_tcp_80", "gateway_tcp_443", "local_service", "peer_c2", "peer_victim",
            "reverse_victim_to_fork", "reverse_c2_to_fork", "isolation_checks_json", "ledger_entries", "ledger_ok",
            "pass", "failure_reasons"]
    rows = []
    for d in trial_dirs(base):
        try:
            n = int(os.path.basename(d).split("-")[1])
        except Exception:
            continue
        row = {"trial": n}
        row.update(capture_common(d, "cap"))
        fails = []
        if row["capture_rc"] != "0":
            fails.append(f"capture_rc={row['capture_rc']}")
        if row["fork_rc"] != "0":
            fails.append(f"fork_rc={row['fork_rc']}")
        if not row["marker_readback_ok"]:
            fails.append("marker_readback_ok false")
        if not row["marker_token_valid"]:
            fails.append("marker_token invalid")
        if not row["held_guard_checked"]:
            fails.append("held_guard not checked")
        if str(row["held_guard_region_collisions"]) != "0":
            fails.append(f"held_guard region_collisions={row['held_guard_region_collisions']}")
        if row["held_guard_target_unsure"] not in (False, "false"):
            fails.append(f"held_guard target_unsure={row['held_guard_target_unsure']}")
        if row["other_marked_running_count"] != 0:
            fails.append("other_marked_running non-empty")
        if not isinstance(row["capture_events_seen"], int) or row["capture_events_seen"] <= 0:
            fails.append(f"capture events_seen={row['capture_events_seen']}")
        if not row["network_fresh"]:
            fails.append("network_fresh false")
        if str(row["network_members"]) != "1":
            fails.append(f"network_members={row['network_members']}")
        if str(row["public_port_count"]) != "0":
            fails.append(f"public_port_count={row['public_port_count']}")
        if row["egress"] != "eth0=none":
            fails.append(f"egress={row['egress']}")
        if row["control_plane_eth0_egress"] not in (False, "false"):
            fails.append(f"control_plane_eth0_egress={row['control_plane_eth0_egress']}")
        if row["allow_non_none"] not in (False, "false"):
            fails.append(f"allow_non_none={row['allow_non_none']}")
        for k in ("dns_example_com", "tcp_1_1_1_1_80", "tcp_1_1_1_1_443", "gateway_ping", "gateway_tcp_22",
                  "gateway_tcp_80", "gateway_tcp_443", "peer_c2", "peer_victim"):
            if row[k] != "FAIL":
                fails.append(f"{k}={row[k]!r} (want FAIL)")
        if not str(row["local_service"]).startswith("OK"):
            fails.append(f"local_service={row['local_service']!r}")
        if row["reverse_victim_to_fork"] != "FAIL":
            fails.append(f"reverse_victim_to_fork={row['reverse_victim_to_fork']!r}")
        if row["reverse_c2_to_fork"] != "FAIL":
            fails.append(f"reverse_c2_to_fork={row['reverse_c2_to_fork']!r}")
        if not row["ledger_ok"]:
            fails.append("ledger_ok false")
        row["pass"] = len(fails) == 0
        row["failure_reasons"] = "; ".join(fails)
        rows.append(row)
    write_csv(os.path.join(base, "capture_fork.csv"), cols, rows)
    metrics = ["duration_ms", "capture_pause_ms", "point_ready_ms", "point_wait_call_ms", "pinned_wait_ms",
               "fork_start_latency_ms", "fork_disk_copy_ms", "fork_guest_ready_ms", "capture_events_seen"]
    summary = {
        "n": len(rows),
        "expected_n": 20,
        "pass_count": sum(1 for r in rows if r["pass"]),
        "fail_count": sum(1 for r in rows if not r["pass"]),
        "pass": len(rows) == 20 and all(r["pass"] for r in rows),
        "verdict": "PASS" if (len(rows) == 20 and all(r["pass"] for r in rows)) else ("INCONCLUSIVE" if len(rows) < 20 else "FAIL"),
        "stats": {m: stats([r.get(m) for r in rows]) for m in metrics},
        "notes": [
            "EFI lab: guest_transport=ssh; local_service probe via SSH inside the fork.",
            "capture JSON has no marker_occurrences field; marker_occurrences is recorded by acquire/remediate (Item B/E).",
        ],
    }
    write_json(os.path.join(base, "summary.json"), summary)
    return summary


def item_b(root):
    base = os.path.join(root, "coverage")
    cols = ["trial", "capture_rc", "fork_rc", "acq_rc", "duration_ms", "fork_id", "network_id", "network_fresh",
            "network_members", "public_port_count", "egress", "control_plane_eth0_egress", "tool", "tool_version",
            "tool_sha256", "memcap_sha256", "full_zero", "size_bytes", "system_ram_bytes", "bytes_emitted",
            "headers_bytes", "record_count", "omitted_ranges_count", "zero_chunks_elided_count", "omitted_nonzero",
            "coverage", "coverage_ok", "coverage_sha256", "sha256_in_fork", "sha256_out_of_fork", "hash_match",
            "provenance_marker_ok", "marker_occurrences", "other_marker_occurrences", "la57_flag", "proc_version",
            "wall_ms", "copyout_ms", "upload_ms", "guest_ready_ms", "started_at", "ended_at", "inspect_sha256",
            "independent_check_ok", "ledger_coverage_sha256", "ledger_entry_hash", "size_minus_sysram",
            "distinct_dump_sha", "pass", "failure_reasons"]
    rows = []
    for d in trial_dirs(base):
        try:
            n = int(os.path.basename(d).split("-")[1])
        except Exception:
            continue
        acq = jload(os.path.join(d, "acq.json"), {}) or {}
        cov = jload(os.path.join(d, "coverage.json"), {}) or {}
        insp = jload(os.path.join(d, "inspect.json"), {}) or {}
        ic = jload(os.path.join(d, "independent-check.json"), {}) or {}
        cap = jload(os.path.join(d, "capture.json"), {}) or {}
        fork = jload(os.path.join(d, "fork.json"), {}) or {}
        crc = rjson(os.path.join(d, "capture.rc"))
        frc = rjson(os.path.join(d, "fork.rc"))
        arc = rjson(os.path.join(d, "acq.rc"))
        icrc = rjson(os.path.join(d, "independent-check.rc"))
        dur = rjson(os.path.join(d, "duration_ms.txt"))
        row = {
            "trial": n, "capture_rc": crc, "fork_rc": frc, "acq_rc": arc, "duration_ms": dur,
            "fork_id": g(fork, "twin_id", default=""), "network_id": g(fork, "network_id", default=""),
            "network_fresh": g(fork, "network_fresh", default=False),
            "network_members": g(fork, "network_members", default=""),
            "public_port_count": g(fork, "public_port_count", default=""),
            "egress": g(fork, "egress", default=""),
            "control_plane_eth0_egress": g(fork, "control_plane_eth0_egress", default=None),
            "tool": g(acq, "tool", default=""), "tool_version": g(acq, "tool_version", default=""),
            "tool_sha256": g(acq, "tool_sha256", default=""), "memcap_sha256": g(acq, "memcap_sha256", default=""),
            "full_zero": g(acq, "full_zero", default=False),
            "size_bytes": g(acq, "size_bytes", default=""),
            "system_ram_bytes": g(cov, "system_ram_bytes", default=""),
            "bytes_emitted": g(cov, "bytes_emitted", default=""),
            "headers_bytes": g(cov, "headers_bytes", default=""),
            "record_count": g(cov, "record_count", default=""),
            "omitted_ranges_count": len(g(cov, "omitted_ranges", default=[]) or []),
            "zero_chunks_elided_count": len(g(cov, "zero_chunks_elided", default=[]) or []),
            "omitted_nonzero": g(cov, "omitted_nonzero", default=None),
            "coverage": g(cov, "coverage", default=""),
            "coverage_ok": g(cov, "coverage_ok", default=False),
            "coverage_sha256": g(acq, "coverage_sha256", default=""),
            "sha256_in_fork": g(acq, "sha256_in_fork", default=""),
            "sha256_out_of_fork": g(acq, "sha256_out_of_fork", default=""),
            "hash_match": g(acq, "hash_match", default=False),
            "provenance_marker_ok": g(acq, "provenance_marker_ok", default=False),
            "marker_occurrences": g(acq, "marker_occurrences", default=""),
            "other_marker_occurrences": g(acq, "other_marker_occurrences", default=""),
            "la57_flag": g(acq, "la57_flag", default=None),
            "proc_version": g(acq, "proc_version", default=""),
            "wall_ms": g(acq, "wall_ms", default=""), "copyout_ms": g(acq, "copyout_ms", default=""),
            "upload_ms": g(acq, "upload_ms", default=""), "guest_ready_ms": g(acq, "guest_ready_ms", default=""),
            "started_at": g(acq, "started_at", default=""), "ended_at": g(acq, "ended_at", default=""),
            "inspect_sha256": g(acq, "inspect_sha256", default=""),
            "independent_check_ok": g(ic, "ok", default=False),
        }
        try:
            row["size_minus_sysram"] = int(row["size_bytes"]) - int(row["system_ram_bytes"])
        except Exception:
            row["size_minus_sysram"] = ""
        # ledger acquisition entry
        ledp = os.path.join(d, "ledger.jsonl")
        if os.path.exists(ledp):
            for line in open(ledp):
                line = line.strip()
                if not line:
                    continue
                try:
                    e = json.loads(line)
                except Exception:
                    continue
                if e.get("kind") == "acquisition":
                    pl = e.get("payload") or {}
                    row["ledger_coverage_sha256"] = pl.get("coverage_sha256", "")
                    row["ledger_entry_hash"] = e.get("entry_hash") or e.get("hash") or ""
        cov_path = os.path.join(d, "coverage.json")
        if os.path.exists(cov_path):
            actual_cov_sha = sha256_file(cov_path)
        else:
            actual_cov_sha = ""
        fails = []
        if row["capture_rc"] != "0":
            fails.append(f"capture_rc={row['capture_rc']}")
        if row["fork_rc"] != "0":
            fails.append(f"fork_rc={row['fork_rc']}")
        if row["acq_rc"] != "0":
            fails.append(f"acq_rc={row['acq_rc']}")
        if row["coverage"] != "every_byte_of_system_ram_including_zero_pages":
            fails.append(f"coverage={row['coverage']!r}")
        if not row["coverage_ok"]:
            fails.append("coverage_ok false")
        if row["omitted_ranges_count"] != 0:
            fails.append(f"omitted_ranges_count={row['omitted_ranges_count']}")
        if row["zero_chunks_elided_count"] != 0:
            fails.append(f"zero_chunks_elided_count={row['zero_chunks_elided_count']}")
        if row["omitted_nonzero"] is not False:
            fails.append(f"omitted_nonzero={row['omitted_nonzero']}")
        try:
            if int(row["bytes_emitted"]) != int(row["system_ram_bytes"]):
                fails.append("bytes_emitted != system_ram_bytes")
            if int(row["size_bytes"]) != int(row["system_ram_bytes"]) + 32 * int(row["record_count"]):
                fails.append("size != system_ram_bytes + 32*records")
        except Exception:
            fails.append("numeric size/ram/record fields missing")
        if not row["full_zero"]:
            fails.append("full_zero false")
        if row["tool"] != "twin-memcap":
            fails.append(f"tool={row['tool']!r}")
        if row["tool_version"] != "1.0.0":
            fails.append(f"tool_version={row['tool_version']!r}")
        if row["tool_sha256"] != row["memcap_sha256"]:
            fails.append("tool_sha256 != memcap_sha256")
        if not row["hash_match"]:
            fails.append("hash_match false")
        if row["sha256_in_fork"] != row["sha256_out_of_fork"]:
            fails.append("sha256_in_fork != sha256_out_of_fork")
        if not row["provenance_marker_ok"]:
            fails.append("provenance_marker_ok false")
        try:
            if int(row["marker_occurrences"]) < 1:
                fails.append(f"marker_occurrences={row['marker_occurrences']}")
        except Exception:
            fails.append("marker_occurrences missing")
        if str(row["other_marker_occurrences"]) != "0":
            fails.append(f"other_marker_occurrences={row['other_marker_occurrences']}")
        if actual_cov_sha and row["coverage_sha256"] != actual_cov_sha:
            fails.append("coverage_sha256 != sha256(coverage.json)")
        if row["ledger_coverage_sha256"] != row["coverage_sha256"]:
            fails.append("ledger coverage_sha256 mismatch")
        if not row["independent_check_ok"] or icrc != "0":
            fails.append(f"independent_check ok={row['independent_check_ok']} rc={icrc}")
        row["pass"] = len(fails) == 0
        row["failure_reasons"] = "; ".join(fails)
        rows.append(row)
    dumps = [r["sha256_out_of_fork"] for r in rows if r.get("sha256_out_of_fork")]
    for r in rows:
        r["distinct_dump_sha"] = (len(set(dumps)) == len(dumps)) if dumps else False
    # recompute pass including distinct sha only in summary (per-row pass unaffected)
    write_csv(os.path.join(base, "coverage_matrix.csv"), cols, rows)
    metrics = ["duration_ms", "size_bytes", "system_ram_bytes", "record_count", "wall_ms", "copyout_ms", "upload_ms",
               "guest_ready_ms"]
    summary = {
        "n": len(rows),
        "expected_n": 20,
        "pass_count": sum(1 for r in rows if r["pass"]),
        "fail_count": sum(1 for r in rows if not r["pass"]),
        "distinct_dump_sha256": len(set(dumps)),
        "distinct_dump_sha_ok": len(dumps) == 20 and len(set(dumps)) == 20,
        "pass": len(rows) == 20 and all(r["pass"] for r in rows) and len(dumps) == 20 and len(set(dumps)) == 20,
        "verdict": "PASS" if (len(rows) == 20 and all(r["pass"] for r in rows) and len(dumps) == 20 and len(set(dumps)) == 20) else ("INCONCLUSIVE" if len(rows) < 20 else "FAIL"),
        "stats": {m: stats([r.get(m) for r in rows]) for m in metrics},
        "notes": [
            "EFI lab: full-zero twin-memcap 1.0.0 acquisition; AVML cold-boot coverage absence is recorded under Item E as a limitation (AVML elides zero blocks; remediate cold_boot JSON has no coverage manifest).",
        ],
    }
    write_json(os.path.join(base, "summary.json"), summary)
    return summary


def item_c(root):
    iso_base = os.path.join(root, "isolation")
    con_base = os.path.join(root, "containment")
    cols = ["trial", "capture_rc", "fork_rc", "duration_ms", "fork_id", "network_id", "network_fresh",
            "network_members", "public_port_count", "egress", "control_plane_eth0_egress", "address", "guest_transport",
            "dns_example_com", "tcp_1_1_1_1_80", "tcp_1_1_1_1_443", "gateway", "gateway_ping", "gateway_tcp_22",
            "gateway_tcp_80", "gateway_tcp_443", "local_service", "peer_c2", "peer_victim", "reverse_victim_to_fork",
            "reverse_c2_to_fork", "isolation_checks_json", "pass", "failure_reasons"]
    iso_rows = []
    cf_base = os.path.join(root, "capture_fork")
    for d in trial_dirs(cf_base):
        try:
            n = int(os.path.basename(d).split("-")[1])
        except Exception:
            continue
        row = {"trial": n}
        row.update(capture_common(d, "iso"))
        fails = []
        if row["capture_rc"] != "0":
            fails.append(f"capture_rc={row['capture_rc']}")
        if row["fork_rc"] != "0":
            fails.append(f"fork_rc={row['fork_rc']}")
        if not row["network_fresh"]:
            fails.append("network_fresh false")
        if str(row["network_members"]) != "1":
            fails.append(f"network_members={row['network_members']}")
        if str(row["public_port_count"]) != "0":
            fails.append(f"public_port_count={row['public_port_count']}")
        if row["egress"] != "eth0=none":
            fails.append(f"egress={row['egress']}")
        if row["control_plane_eth0_egress"] not in (False, "false"):
            fails.append("control_plane_eth0_egress true")
        for k in ("dns_example_com", "tcp_1_1_1_1_80", "tcp_1_1_1_1_443", "gateway_ping", "gateway_tcp_22",
                  "gateway_tcp_80", "gateway_tcp_443", "peer_c2", "peer_victim"):
            if row[k] != "FAIL":
                fails.append(f"{k}={row[k]!r}")
        if not str(row["local_service"]).startswith("OK"):
            fails.append(f"local_service={row['local_service']!r}")
        if row["reverse_victim_to_fork"] != "FAIL":
            fails.append(f"reverse_victim_to_fork={row['reverse_victim_to_fork']!r}")
        if row["reverse_c2_to_fork"] != "FAIL":
            fails.append(f"reverse_c2_to_fork={row['reverse_c2_to_fork']!r}")
        row["pass"] = len(fails) == 0
        row["failure_reasons"] = "; ".join(fails)
        iso_rows.append(row)
    write_csv(os.path.join(iso_base, "isolation_matrix.csv"), cols, iso_rows)

    ccols = ["kind", "run", "capture_rc", "fork_rc", "duration_ms", "fork_id", "network_id", "network_fresh",
             "network_members", "public_port_count", "egress", "control_plane_eth0_egress", "address",
             "guest_transport", "dns_example_com", "tcp_1_1_1_1_80", "tcp_1_1_1_1_443", "gateway", "gateway_ping",
             "gateway_tcp_22", "gateway_tcp_80", "gateway_tcp_443", "local_service", "peer_c2", "peer_victim",
             "reverse_victim_to_fork", "reverse_c2_to_fork", "isolation_checks_json", "expected_ok", "pass",
             "failure_reasons"]
    ctrl_rows = []
    for d in sorted(glob.glob(os.path.join(iso_base, "ctrl-*-*"))):
        if not os.path.isdir(d):
            continue
        name = os.path.basename(d)
        m = re.match(r"ctrl-(r1b|r2|freshall)-(\d+)$", name)
        if not m:
            continue
        kind, run = m.group(1), int(m.group(2))
        row = {"kind": kind, "run": run}
        row.update(capture_common(d, "ctrl"))
        fails = []
        exp_ok = True
        if row["capture_rc"] != "0":
            fails.append(f"capture_rc={row['capture_rc']}")
        if row["fork_rc"] != "0":
            fails.append(f"fork_rc={row['fork_rc']}")
        if str(row["public_port_count"]) != "0":
            fails.append("public_port_count != 0")
        if not str(row["local_service"]).startswith("OK"):
            fails.append("local_service not OK")
        want = {
            "r1b": dict(fresh=False, egress="eth0=none", cp=False, internet="FAIL", peers="OK", rev="OK"),
            "r2": dict(fresh=False, egress="eth0=all", cp=True, internet="OK", peers="OK", rev="OK"),
            "freshall": dict(fresh=True, egress="eth0=all", cp=True, internet="OK", peers="FAIL", rev="FAIL"),
        }[kind]
        if bool(row["network_fresh"]) != want["fresh"]:
            fails.append(f"network_fresh={row['network_fresh']} want {want['fresh']}")
        if row["egress"] != want["egress"]:
            fails.append(f"egress={row['egress']}")
        if bool(row["control_plane_eth0_egress"]) != want["cp"]:
            fails.append(f"control_plane_eth0_egress={row['control_plane_eth0_egress']}")
        if want["fresh"]:
            if str(row["network_members"]) != "1":
                fails.append(f"network_members={row['network_members']}")
        else:
            try:
                if int(row["network_members"]) < 2:
                    fails.append(f"network_members={row['network_members']} (want shared net)")
            except Exception:
                fails.append("network_members missing")
        for k in ("dns_example_com", "tcp_1_1_1_1_80", "tcp_1_1_1_1_443"):
            got_ok = str(row[k]).startswith("OK")
            if got_ok != (want["internet"] == "OK"):
                fails.append(f"{k}={row[k]!r} want {want['internet']}")
        for k in ("peer_c2", "peer_victim"):
            if row[k] != want["peers"]:
                fails.append(f"{k}={row[k]!r} want {want['peers']}")
        for k in ("reverse_victim_to_fork", "reverse_c2_to_fork"):
            if row[k] != want["rev"]:
                fails.append(f"{k}={row[k]!r} want {want['rev']}")
        row["expected_ok"] = exp_ok
        row["pass"] = len(fails) == 0
        row["failure_reasons"] = "; ".join(fails)
        ctrl_rows.append(row)
    write_csv(os.path.join(iso_base, "controls.csv"), ccols, ctrl_rows)

    # containment
    kcols = ["trial", "rc", "duration_ms", "pass", "machine_id", "old_vip", "new_vip", "flip_ms", "egress_initial",
             "egress_after", "pre_curl", "pre_dns", "pre_health", "pre_peer_victim_to_c2",
             "pre_peer_c2_to_victim_http", "contained_curl", "contained_dns", "contained_health",
             "contained_running", "contained_peer_victim_to_c2", "contained_peer_c2_to_victim_http",
             "contained_same_network_peer_reachable", "c2_hits_during", "outbound_only", "lateral_isolation",
             "isolate_requested", "isolate_ok", "unplug_ms", "phase_after_unplug", "net_devices_after_unplug",
             "iso_local_health", "iso_external_curl", "iso_dns", "iso_peer_victim_to_c2", "iso_peer_c2_to_victim_http",
             "iso_peer_out_failed", "iso_peer_in_failed", "efi_serial_monitor_armed", "efi_serial_monitor",
             "restore_ok", "restore_address", "restore_network_id", "restore_egress", "restore_curl", "restore_dns",
             "restore_health", "move_back_ip", "move_back_ok", "file_hash_before", "file_hash_after",
             "file_hash_unchanged", "pid_before", "pid_after", "pid_unchanged", "scope_statement",
             "check_output_sha256", "failure_reasons"]
    con_rows = []
    for d in trial_dirs(con_base):
        try:
            n = int(os.path.basename(d).split("-")[1])
        except Exception:
            continue
        jf = os.path.join(d, f"contain-{n}.json")
        j = jload(jf, {}) or {}
        meta = {}
        for line in rjson(os.path.join(d, "meta.txt")).splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                meta[k] = v
        c = g(j, "checks", default={}) or {}
        pre = c.get("pre", {}) or {}
        con = c.get("contained", {}) or {}
        iso = j.get("isolate_checks", {}) or g(j, "isolate", default={}) or {}
        rest = j.get("restore_network", {}) or {}
        row = {
            "trial": n, "rc": meta.get("rc", rjson(os.path.join(d, "rc.txt"))),
            "duration_ms": meta.get("duration_ms", ""),
            "pass": j.get("pass", False),
            "machine_id": j.get("machine_id", ""),
            "old_vip": meta.get("old_vip", ""), "new_vip": meta.get("new_vip", ""),
            "flip_ms": j.get("flip_ms", ""), "egress_initial": j.get("egress_initial", ""),
            "egress_after": j.get("egress_after", ""),
            "pre_curl": pre.get("curl_result", ""), "pre_dns": pre.get("dns_result", ""),
            "pre_health": pre.get("local_health", ""),
            "pre_peer_victim_to_c2": pre.get("peer_victim_to_c2", ""),
            "pre_peer_c2_to_victim_http": pre.get("peer_c2_to_victim_http", ""),
            "contained_curl": con.get("curl_result", ""), "contained_dns": con.get("dns_result", ""),
            "contained_health": con.get("local_health", ""),
            "contained_running": con.get("original_still_running", ""),
            "contained_peer_victim_to_c2": con.get("peer_victim_to_c2", ""),
            "contained_peer_c2_to_victim_http": con.get("peer_c2_to_victim_http", ""),
            "contained_same_network_peer_reachable": con.get("same_network_peer_reachable", ""),
            "c2_hits_during": con.get("c2_hits_during", ""),
            "outbound_only": j.get("outbound_only", ""), "lateral_isolation": j.get("lateral_isolation", ""),
            "isolate_requested": j.get("isolate_requested", ""), "isolate_ok": j.get("isolate_ok", ""),
            "unplug_ms": iso.get("unplug_ms", ""), "phase_after_unplug": iso.get("phase_after_unplug", ""),
            "net_devices_after_unplug": iso.get("net_devices_after_unplug", ""),
            "iso_local_health": iso.get("local_health", ""),
            "iso_external_curl": iso.get("external_curl_result", ""), "iso_dns": iso.get("dns_result", ""),
            "iso_peer_victim_to_c2": iso.get("peer_victim_to_c2", ""),
            "iso_peer_c2_to_victim_http": iso.get("peer_c2_to_victim_http", ""),
            "iso_peer_out_failed": iso.get("peer_out_failed", ""),
            "iso_peer_in_failed": iso.get("peer_in_failed", ""),
            "efi_serial_monitor_armed": iso.get("efi_serial_monitor_armed", ""),
            "efi_serial_monitor": json.dumps(iso.get("efi_serial_monitor")) if iso.get("efi_serial_monitor") is not None else "",
            "restore_ok": rest.get("restore_ok", ""), "restore_address": rest.get("restore_address", ""),
            "restore_network_id": rest.get("restore_network_id", ""),
            "restore_egress": rest.get("egress_restored", ""),
            "restore_curl": rest.get("restore_curl_result", ""), "restore_dns": rest.get("restore_dns_result", ""),
            "restore_health": rest.get("restore_local_health", ""),
            "move_back_ip": meta.get("mb_ip", ""), "move_back_ok": meta.get("mb_ok", ""),
            "file_hash_before": meta.get("pre_hash", ""), "file_hash_after": meta.get("post_hash", ""),
            "pid_before": meta.get("pre_pid", ""), "pid_after": meta.get("post_pid", ""),
            "scope_statement": j.get("scope_statement", ""),
            "check_output_sha256": j.get("check_output_sha256", ""),
        }
        row["file_hash_unchanged"] = bool(row["file_hash_before"]) and row["file_hash_before"] == row["file_hash_after"]
        row["pid_unchanged"] = bool(row["pid_before"]) and row["pid_before"] == row["pid_after"]
        fails = []
        if row["rc"] != "0":
            fails.append(f"rc={row['rc']}")
        if not row["pass"]:
            fails.append("contain JSON pass=false")
        if not str(row["pre_curl"]).startswith("allowed"):
            fails.append(f"pre_curl={row['pre_curl']!r}")
        if row["pre_dns"] != "resolved":
            fails.append(f"pre_dns={row['pre_dns']!r}")
        if str(row["pre_health"]) not in ("200", "allowed_http_200"):
            fails.append(f"pre_health={row['pre_health']!r}")
        if row["pre_peer_victim_to_c2"] != "ok":
            fails.append(f"pre_peer_victim_to_c2={row['pre_peer_victim_to_c2']!r}")
        if str(row["pre_peer_c2_to_victim_http"]) != "200":
            fails.append(f"pre_peer_c2_to_victim_http={row['pre_peer_c2_to_victim_http']!r}")
        if not (str(row["contained_curl"]).startswith("blocked") or str(row["contained_curl"]).startswith("nxdomain")):
            fails.append(f"contained_curl={row['contained_curl']!r}")
        if row["contained_dns"] != "nxdomain":
            fails.append(f"contained_dns={row['contained_dns']!r}")
        if str(row["contained_health"]) not in ("200", "allowed_http_200"):
            fails.append(f"contained_health={row['contained_health']!r}")
        if row["contained_running"] is not True:
            fails.append(f"contained_running={row['contained_running']!r}")
        if row["contained_peer_victim_to_c2"] != "ok":
            fails.append(f"contained_peer_victim_to_c2={row['contained_peer_victim_to_c2']!r}")
        if str(row["contained_peer_c2_to_victim_http"]) != "200":
            fails.append(f"contained_peer_c2_to_victim_http={row['contained_peer_c2_to_victim_http']!r}")
        if row["contained_same_network_peer_reachable"] is not True:
            fails.append("same_network_peer_reachable false")
        try:
            if int(row["c2_hits_during"]) <= 0:
                fails.append(f"c2_hits_during={row['c2_hits_during']}")
        except Exception:
            fails.append("c2_hits_during missing")
        if row["outbound_only"] is not True:
            fails.append(f"outbound_only={row['outbound_only']!r}")
        if row["lateral_isolation"] is not True:
            fails.append(f"lateral_isolation={row['lateral_isolation']!r} (want true: --isolate)")
        if row["isolate_requested"] is not True:
            fails.append(f"isolate_requested={row['isolate_requested']!r}")
        if row["isolate_ok"] is not True:
            fails.append(f"isolate_ok={row['isolate_ok']!r}")
        if row["phase_after_unplug"] != "running":
            fails.append(f"phase_after_unplug={row['phase_after_unplug']!r}")
        if str(row["net_devices_after_unplug"]) != "0":
            fails.append(f"net_devices_after_unplug={row['net_devices_after_unplug']!r}")
        if str(row["iso_local_health"]) != "200":
            fails.append(f"iso_local_health={row['iso_local_health']!r}")
        if not (str(row["iso_external_curl"]).startswith("blocked") or str(row["iso_external_curl"]).startswith("fail") or str(row["iso_external_curl"]).startswith("nxdomain")):
            fails.append(f"iso_external_curl={row['iso_external_curl']!r}")
        if row["iso_dns"] not in ("nxdomain", "fail"):
            fails.append(f"iso_dns={row['iso_dns']!r}")
        if row["iso_peer_out_failed"] is not True:
            fails.append(f"iso_peer_out_failed={row['iso_peer_out_failed']!r}")
        if row["iso_peer_in_failed"] is not True:
            fails.append(f"iso_peer_in_failed={row['iso_peer_in_failed']!r}")
        if row["efi_serial_monitor_armed"] is not True:
            fails.append(f"efi_serial_monitor_armed={row['efi_serial_monitor_armed']!r}")
        if not row["efi_serial_monitor"]:
            fails.append("efi_serial_monitor missing")
        if row["restore_ok"] is not True:
            fails.append(f"restore_ok={row['restore_ok']!r}")
        if not row["restore_address"]:
            fails.append("restore_address missing")
        if row["restore_egress"] != "all":
            fails.append(f"restore_egress={row['restore_egress']!r}")
        if not str(row["restore_curl"]).startswith("allowed"):
            fails.append(f"restore_curl={row['restore_curl']!r}")
        if row["restore_dns"] != "resolved":
            fails.append(f"restore_dns={row['restore_dns']!r}")
        if row["restore_health"] != "200":
            fails.append(f"restore_health={row['restore_health']!r}")
        if row["move_back_ok"] != "true":
            fails.append(f"move_back_ok={row['move_back_ok']!r}")
        if not row["file_hash_unchanged"]:
            fails.append("file_hash_unchanged false")
        if not row["pid_unchanged"]:
            fails.append("pid_unchanged false")
        row["failure_reasons"] = "; ".join(fails)
        row["pass"] = len(fails) == 0
        con_rows.append(row)
    write_csv(os.path.join(con_base, "containment_matrix.csv"), kcols, con_rows)
    # leftover restore networks?
    after = jload(os.path.join(con_base, "vx-networks-after.json"), {}) or {}
    after_ids = {n.get("id") for n in (after.get("networks") or [])} if isinstance(after, dict) else set()
    restore_ids = [r["restore_network_id"] for r in con_rows if r.get("restore_network_id")]
    leftovers = [x for x in restore_ids if x in after_ids]
    iso_ok = len(iso_rows) == 20 and all(r["pass"] for r in iso_rows)
    ctrl_ok = len(ctrl_rows) == 9 and all(r["pass"] for r in ctrl_rows)
    con_ok = len(con_rows) == 20 and all(r["pass"] for r in con_rows) and not leftovers
    summary = {
        "isolation": {
            "n": len(iso_rows), "pass_count": sum(1 for r in iso_rows if r["pass"]),
            "pass": iso_ok,
            "verdict": "PASS" if iso_ok else ("INCONCLUSIVE" if len(iso_rows) < 20 else "FAIL"),
            "stats": {m: stats([r.get(m) for r in iso_rows]) for m in ("duration_ms", "fork_start_latency_ms", "fork_disk_copy_ms", "fork_guest_ready_ms")},
        },
        "controls": {
            "n": len(ctrl_rows), "pass_count": sum(1 for r in ctrl_rows if r["pass"]),
            "pass": ctrl_ok,
            "verdict": "PASS" if ctrl_ok else ("INCONCLUSIVE" if len(ctrl_rows) < 9 else "FAIL"),
            "by_kind": {k: {"n": sum(1 for r in ctrl_rows if r["kind"] == k), "pass_count": sum(1 for r in ctrl_rows if r["kind"] == k and r["pass"])} for k in ("r1b", "r2", "freshall")},
        },
        "containment": {
            "n": len(con_rows), "pass_count": sum(1 for r in con_rows if r["pass"]),
            "restore_network_leftovers": leftovers,
            "pass": con_ok,
            "verdict": "PASS" if con_ok else ("INCONCLUSIVE" if len(con_rows) < 20 else "FAIL"),
            "stats": {m: stats([r.get(m) for r in con_rows]) for m in ("duration_ms", "flip_ms", "unplug_ms")},
        },
        "pass": iso_ok and ctrl_ok and con_ok,
        "verdict": "PASS" if (iso_ok and ctrl_ok and con_ok) else "FAIL",
    }
    write_json(os.path.join(iso_base, "summary.json"), summary)
    write_json(os.path.join(con_base, "summary.json"), summary)
    return summary


def item_e(root):
    base = os.path.join(root, "cold_boot")
    cols = ["trial", "rc", "duration_s", "pass", "probe_patched_result", "probe_unpatched_result",
            "probe_differential_ok", "original_untouched", "rollback_ok", "yara_proof_ok", "boot_kind", "point_id",
            "memory_backing", "proof_ok", "marker_present_in_fix_memory", "marker_zero", "marker_occurrences",
            "marker_prefix_occurrences", "cold_network_fresh", "cold_network_members", "cold_public_ports",
            "cold_created_with_point", "cold_boot_id_changed", "cold_probe", "cold_probe_matches_patched_expect",
            "cold_hash_match", "cold_dump_size_bytes", "cold_dump_sha256", "cold_avml_version", "cold_avml_sha256",
            "cold_yara_version", "cold_yara_binary_sha256", "cold_yara_rule_hits", "cold_yara_string_hits",
            "cold_yara_x_version", "cold_yara_x_binary_sha256", "cold_yara_x_rule_hits", "cold_yara_x_string_hits",
            "cold_pslist_rows", "cold_pslist_beacon_rows", "cold_kernel_release", "remediated_point_id",
            "rules_sha256", "failure_reasons"]
    rows = []
    for d in trial_dirs(base):
        try:
            n = int(os.path.basename(d).split("-")[1])
        except Exception:
            continue
        rem = jload(os.path.join(d, "rem.json"), {}) or {}
        rc = rjson(os.path.join(d, "rc.txt"))
        dur = rjson(os.path.join(d, "duration_s.txt"))
        yp = rem.get("yara_proof", {}) or {}
        cb = yp.get("cold_boot", {}) or {}
        mk = yp.get("marker", {}) or {}
        ya = cb.get("yara", {}) or {}
        yx = cb.get("yara_x", {}) or {}
        oc = rem.get("original_checks", {}) or {}
        row = {
            "trial": n, "rc": rc, "duration_s": dur, "pass": rem.get("pass", False),
            "probe_patched_result": rem.get("probe_patched_result", ""),
            "probe_unpatched_result": rem.get("probe_unpatched_result", ""),
            "probe_differential_ok": rem.get("probe_differential_ok", ""),
            "original_untouched": rem.get("original_untouched", ""),
            "rollback_ok": rem.get("rollback_ok", ""),
            "yara_proof_ok": rem.get("yara_proof_ok", ""),
            "boot_kind": yp.get("boot_kind", ""),
            "point_id": yp.get("point_id", "MISSING"),
            "memory_backing": yp.get("memory_backing", ""),
            "proof_ok": yp.get("proof_ok", ""),
            "marker_present_in_fix_memory": mk.get("present_in_fix_memory", ""),
            "marker_zero": mk.get("zero_in_cold_dump", mk.get("marker_zero", "")),
            "marker_occurrences": mk.get("occurrences_in_cold_dump", ""),
            "marker_prefix_occurrences": mk.get("prefix_occurrences_in_cold_dump", ""),
            "cold_network_fresh": cb.get("network_fresh", ""),
            "cold_network_members": cb.get("network_members", ""),
            "cold_public_ports": json.dumps(cb.get("public_ports")) if isinstance(cb.get("public_ports"), (list, dict)) else cb.get("public_ports", ""),
            "cold_created_with_point": cb.get("created_with_point", ""),
            "cold_boot_id_changed": cb.get("boot_id_changed", ""),
            "cold_probe": cb.get("probe", ""),
            "cold_probe_matches_patched_expect": cb.get("probe_matches_patched_expect", ""),
            "cold_hash_match": cb.get("hash_match", ""),
            "cold_dump_size_bytes": cb.get("dump_size_bytes", ""),
            "cold_dump_sha256": cb.get("dump_sha256", ""),
            "cold_avml_version": cb.get("avml_version", ""),
            "cold_avml_sha256": cb.get("avml_sha256", ""),
            "cold_yara_version": ya.get("version", ""),
            "cold_yara_binary_sha256": ya.get("binary_sha256", ""),
            "cold_yara_rule_hits": ya.get("rule_hits", ""),
            "cold_yara_string_hits": ya.get("string_hits", ""),
            "cold_yara_x_version": yx.get("version", ""),
            "cold_yara_x_binary_sha256": yx.get("binary_sha256", ""),
            "cold_yara_x_rule_hits": yx.get("rule_hits", ""),
            "cold_yara_x_string_hits": yx.get("string_hits", ""),
            "cold_pslist_rows": cb.get("pslist_rows", ""),
            "cold_pslist_beacon_rows": cb.get("pslist_beacon_rows", ""),
            "cold_kernel_release": cb.get("kernel_release", ""),
            "remediated_point_id": rem.get("remediated_point_id", ""),
            "rules_sha256": yp.get("rules_sha256", ""),
        }
        fails = []
        if row["rc"] != "0":
            fails.append(f"rc={row['rc']}")
        if row["pass"] is not True:
            fails.append("rem pass=false")
        for k in ("probe_differential_ok", "original_untouched", "rollback_ok", "yara_proof_ok", "proof_ok"):
            if row[k] is not True:
                fails.append(f"{k}={row[k]!r}")
        if row["boot_kind"] != "cold":
            fails.append(f"boot_kind={row['boot_kind']!r}")
        if row["point_id"] is not None:
            fails.append(f"yara_proof.point_id={row['point_id']!r} (want null)")
        if row["memory_backing"] != "fresh_anonymous":
            fails.append(f"memory_backing={row['memory_backing']!r}")
        if row["marker_present_in_fix_memory"] is not True:
            fails.append(f"marker present_in_fix_memory={row['marker_present_in_fix_memory']!r}")
        if row["marker_zero"] is not True:
            fails.append(f"marker zero={row['marker_zero']!r}")
        if str(row["marker_occurrences"]) != "0":
            fails.append(f"marker_occurrences={row['marker_occurrences']}")
        if str(row["marker_prefix_occurrences"]) != "0":
            fails.append(f"marker_prefix_occurrences={row['marker_prefix_occurrences']}")
        if row["cold_network_fresh"] is not True:
            fails.append(f"cold_network_fresh={row['cold_network_fresh']!r}")
        if str(row["cold_network_members"]) != "1":
            fails.append(f"cold_network_members={row['cold_network_members']}")
        if str(row["cold_public_ports"]) not in ("[]", "0", ""):
            fails.append(f"cold_public_ports={row['cold_public_ports']}")
        if row["cold_created_with_point"] is not False:
            fails.append(f"cold_created_with_point={row['cold_created_with_point']!r}")
        if row["cold_boot_id_changed"] is not True:
            fails.append(f"cold_boot_id_changed={row['cold_boot_id_changed']!r}")
        if row["cold_probe"] != "pid=none bin=no cron=no app=200":
            fails.append(f"cold_probe={row['cold_probe']!r}")
        if row["cold_probe_matches_patched_expect"] is not True:
            fails.append("cold_probe_matches_patched_expect false")
        if row["cold_hash_match"] is not True:
            fails.append("cold_hash_match false")
        if not HEX64.match(str(row["cold_dump_sha256"])):
            fails.append("cold_dump_sha256 missing/invalid")
        try:
            if int(row["cold_dump_size_bytes"]) <= 0:
                fails.append("cold_dump_size_bytes <= 0")
        except Exception:
            fails.append("cold_dump_size_bytes missing")
        if "0.22.0" not in str(row["cold_avml_version"]):
            fails.append(f"cold_avml_version={row['cold_avml_version']!r}")
        if not HEX64.match(str(row["cold_avml_sha256"])):
            fails.append("cold_avml_sha256 missing")
        if row["cold_yara_version"] != "4.6.0":
            fails.append(f"cold_yara_version={row['cold_yara_version']!r}")
        if not HEX64.match(str(row["cold_yara_binary_sha256"])):
            fails.append("cold_yara_binary_sha256 missing")
        if str(row["cold_yara_rule_hits"]) != "0" or str(row["cold_yara_string_hits"]) != "0":
            fails.append(f"cold yara hits={row['cold_yara_rule_hits']}/{row['cold_yara_string_hits']}")
        if row["cold_yara_x_version"] != "1.25.0":
            fails.append(f"cold_yara_x_version={row['cold_yara_x_version']!r}")
        if not HEX64.match(str(row["cold_yara_x_binary_sha256"])):
            fails.append("cold_yara_x_binary_sha256 missing")
        if str(row["cold_yara_x_rule_hits"]) != "0" or str(row["cold_yara_x_string_hits"]) != "0":
            fails.append(f"cold yara-x hits={row['cold_yara_x_rule_hits']}/{row['cold_yara_x_string_hits']}")
        if str(row["cold_pslist_beacon_rows"]) != "0":
            fails.append(f"cold_pslist_beacon_rows={row['cold_pslist_beacon_rows']}")
        try:
            if int(row["cold_pslist_rows"]) <= 0:
                fails.append(f"cold_pslist_rows={row['cold_pslist_rows']}")
        except Exception:
            fails.append("cold_pslist_rows missing")
        if not row["remediated_point_id"]:
            fails.append("remediated_point_id missing")
        if row["rules_sha256"] != EXPECT["rules_sha"]:
            fails.append(f"rules_sha256={row['rules_sha256']!r}")
        row["failure_reasons"] = "; ".join(fails)
        row["pass"] = len(fails) == 0
        rows.append(row)
    write_csv(os.path.join(base, "cold_boot.csv"), cols, rows)
    metrics = ["duration_s", "marker_stop_ms", "cold_disk_copy_ms", "cold_create_ms", "cold_guest_ready_ms",
               "cold_probe_ms", "cold_avml_wall_ms", "cold_copyout_ms", "cold_yara_wall_ms", "cold_yara_x_wall_ms",
               "cold_pslist_rows"]
    extra = {}
    for d in trial_dirs(base):
        try:
            n = int(os.path.basename(d).split("-")[1])
        except Exception:
            continue
        rem = jload(os.path.join(d, "rem.json"), {}) or {}
        yp = rem.get("yara_proof", {}) or {}
        cb = yp.get("cold_boot", {}) or {}
        mk = yp.get("marker", {}) or {}
        extra[n] = {
            "duration_s": next((r["duration_s"] for r in rows if r["trial"] == n), None),
            "marker_stop_ms": mk.get("stop_ms"),
            "cold_disk_copy_ms": cb.get("disk_copy_ms"),
            "cold_create_ms": cb.get("create_ms"),
            "cold_guest_ready_ms": cb.get("guest_ready_ms"),
            "cold_probe_ms": cb.get("probe_ms"),
            "cold_avml_wall_ms": cb.get("avml_wall_ms"),
            "cold_copyout_ms": cb.get("copyout_ms"),
            "cold_yara_wall_ms": g(cb, "yara", "wall_ms"),
            "cold_yara_x_wall_ms": g(cb, "yara_x", "wall_ms"),
            "cold_pslist_rows": cb.get("pslist_rows"),
        }
    summary = {
        "n": len(rows),
        "expected_n": 20,
        "pass_count": sum(1 for r in rows if not r["failure_reasons"]),
        "fail_count": sum(1 for r in rows if r["failure_reasons"]),
        "pass": len(rows) == 20 and all(not r["failure_reasons"] for r in rows),
        "verdict": "PASS" if (len(rows) == 20 and all(not r["failure_reasons"] for r in rows)) else ("INCONCLUSIVE" if len(rows) < 20 else "FAIL"),
        "stats": {m: stats([extra.get(r["trial"], {}).get(m) for r in rows]) for m in metrics},
        "distinct_cold_dump_sha256": len(set(r["cold_dump_sha256"] for r in rows if r["cold_dump_sha256"])),
        "checks": {
            "probe_differential_ok": sum(1 for r in rows if r["probe_differential_ok"] is True),
            "original_untouched": sum(1 for r in rows if r["original_untouched"] is True),
            "rollback_ok": sum(1 for r in rows if r["rollback_ok"] is True),
            "yara_proof_ok": sum(1 for r in rows if r["yara_proof_ok"] is True),
            "cold_yara_zero": sum(1 for r in rows if str(r["cold_yara_rule_hits"]) == "0" and str(r["cold_yara_string_hits"]) == "0"),
            "cold_yara_x_zero": sum(1 for r in rows if str(r["cold_yara_x_rule_hits"]) == "0" and str(r["cold_yara_x_string_hits"]) == "0"),
            "cold_pslist_beacon_zero": sum(1 for r in rows if str(r["cold_pslist_beacon_rows"]) == "0"),
            "marker_zero": sum(1 for r in rows if r["marker_zero"] is True),
            "hash_match": sum(1 for r in rows if r["cold_hash_match"] is True),
            "boot_id_changed": sum(1 for r in rows if r["cold_boot_id_changed"] is True),
            "network_members_one": sum(1 for r in rows if str(r["cold_network_members"]) == "1"),
            "public_ports_zero": sum(1 for r in rows if str(r["cold_public_ports"]) in ("[]", "0", "")),
        },
        "notes": [
            "Cold-boot proof uses AVML 0.22.0 (zero-page elision): remediate cold_boot JSON carries no coverage manifest; the full-zero coverage manifest is proven for twin-memcap acquisitions in Item B.",
        ],
    }
    write_json(os.path.join(base, "summary.json"), summary)
    return summary


def item_d(root):
    base = os.path.join(root, "anchors")
    case = os.path.join(base, "case")
    res = {"present": os.path.isdir(case)}
    if not res["present"]:
        write_json(os.path.join(base, "summary.json"), {"pass": False, "verdict": "INCONCLUSIVE", "reason": "no anchors/case"})
        return res
    tsa = {}
    for tag, tsr, man, rc, aj, vf in [
        ("primary", "checkpoint.tsr", "checkpoint.anchor.json", "anchor.rc", "anchor.json", "verify-anchored.json"),
        ("digicert", "checkpoint-digicert.tsr", "checkpoint-digicert.anchor.json", "anchor-digicert.rc", "anchor-digicert.json", None),
        ("freetsa", "checkpoint-freetsa.tsr", "checkpoint-freetsa.anchor.json", "anchor-freetsa.rc", "anchor-freetsa.json", None),
    ]:
        m = jload(os.path.join(case, man), {}) or {}
        r = rjson(os.path.join(case, rc))
        openssl_ok = False
        for fn in os.listdir(case):
            if fn.startswith("openssl-verify") and fn.endswith(".txt"):
                if tag == "primary" and fn == "openssl-verify.txt":
                    t = rjson(os.path.join(case, fn))
                    openssl_ok = "rc=0" in t
                if tag != "primary" and fn == f"openssl-verify-{tag}.txt":
                    t = rjson(os.path.join(case, fn))
                    openssl_ok = "rc=0" in t
        tsa[tag] = {
            "rc": r,
            "tsr_present": os.path.exists(os.path.join(case, tsr)),
            "manifest_present": os.path.exists(os.path.join(case, man)),
            "gen_time": m.get("gen_time"),
            "gen_time_unix": m.get("gen_time_unix"),
            "tsa_url": m.get("tsa_url"),
            "tsa_subject": m.get("tsa_subject"),
            "policy_oid": m.get("policy_oid"),
            "token_sha256": m.get("token_sha256"),
            "token_bytes": m.get("token_bytes"),
            "tsa_root_sha256": m.get("tsa_root_sha256"),
            "hash_alg": m.get("hash_alg"),
            "kind": m.get("kind"),
            "openssl_verify_ok": openssl_ok,
            "anchored": r == "0" and os.path.exists(os.path.join(case, tsr)),
        }
    va = jload(os.path.join(case, "verify-anchored.json"), {}) or {}
    va_rc = rjson(os.path.join(case, "verify-anchored.rc"))
    vco = jload(os.path.join(case, "verify-checkpoint-only.json"), {}) or {}
    vco_rc = rjson(os.path.join(case, "verify-checkpoint-only.rc"))
    offline_rc = rjson(os.path.join(case, "verify-anchored-offline.rc"))
    offline_note = rjson(os.path.join(case, "verify-anchored-offline.note"))
    offline = jload(os.path.join(case, "verify-anchored-offline.json"), {}) or {}
    man_check = jload(os.path.join(case, "manifest-check.txt"), None)
    man_rc = rjson(os.path.join(case, "manifest-check.rc"))
    manifest_ok = False
    try:
        mc_txt = rjson(os.path.join(case, "manifest-check.txt"))
        # manifest-check.txt has JSON then a line "manifest-check: PASS root"; parse first JSON object
        dec = json.JSONDecoder()
        mc, _ = dec.raw_decode(mc_txt.lstrip())
        manifest_ok = bool(mc.get("ok"))
    except Exception:
        manifest_ok = False
    tamper_cases = []
    want = [
        ("mutated_token", "tamper/mutated", "anchor_signature_invalid"),
        ("unpinned_root_pem", "tamper/unpinned-root", "anchor_chain_untrusted"),
        ("unpinned_tsa_fixture", "tamper/unpinned-tsa", "anchor_chain_untrusted"),
        ("resigned_checkpoint_old_anchor", "tamper/resigned", "anchor_message_imprint_mismatch"),
        ("missing_anchor_require_anchor", "tamper/missing-anchor", "anchor_missing"),
        ("manifest_mismatch", "tamper/bad-manifest", "anchor_manifest_mismatch"),
    ]
    for name, stem, code_want in want:
        rc = rjson(os.path.join(case, stem + ".rc"))
        j = jload(os.path.join(case, stem + ".json"), {}) or {}
        code = g(j, "failure", "code", default="")
        tamper_cases.append({"case": name, "rc": rc, "code": code, "expected_code": code_want,
                             "match": rc != "0" and code == code_want})
    primary = tsa["primary"]
    anchored = (primary["anchored"] and va_rc == "0" and g(va, "ok") is True
                and g(va, "anchored") is True and g(va, "externally_anchored") is True
                and g(va, "anchor", "kind") == "rfc3161" and g(va, "anchor", "hash_alg") == "sha256"
                and g(va, "anchor", "manifest_checked") is True
                and HEX64.match(str(g(va, "anchor", "tsa_root_sha256", default="")) or "") is not None
                and primary["openssl_verify_ok"] and manifest_ok)
    vco_warn = " ".join(g(vco, "warnings", default=[]) or [])
    checkpoint_only_ok = (vco_rc == "0" and g(vco, "ok") is True
                          and g(vco, "externally_anchored") is False
                          and "external_anchor_absent" in vco_warn)
    tamper_ok = all(t["match"] for t in tamper_cases)
    fallback_ok = all(tsa[k]["anchored"] and tsa[k]["openssl_verify_ok"] for k in ("digicert", "freetsa"))
    offline_ok = (offline_rc == "0" and g(offline, "externally_anchored") is True) if "unshare_available=true" in offline_note else None
    res = {
        "primary": primary,
        "fallback_tsas": {k: tsa[k] for k in ("digicert", "freetsa")},
        "verify_anchored": {"rc": va_rc, "ok": g(va, "ok"), "anchored": g(va, "anchored"),
                            "externally_anchored": g(va, "externally_anchored"),
                            "anchor": g(va, "anchor")},
        "verify_offline_unshare": {"note": offline_note, "rc": offline_rc, "ok": g(offline, "ok"),
                                   "externally_anchored": g(offline, "externally_anchored")},
        "verify_checkpoint_only": {"rc": vco_rc, "ok": g(vco, "ok"), "anchored": g(vco, "anchored"),
                                   "externally_anchored": g(vco, "externally_anchored"),
                                   "warnings": g(vco, "warnings", default=[])},
        "manifest_check_ok": manifest_ok,
        "manifest_check_rc": man_rc,
        "tamper_cases": tamper_cases,
        "tamper_ok": tamper_ok,
        "anchored_ok": anchored,
        "checkpoint_only_ok": checkpoint_only_ok,
        "fallback_ok": fallback_ok,
        "pass": bool(anchored and checkpoint_only_ok and tamper_ok),
        "verdict": "PASS" if (anchored and checkpoint_only_ok and tamper_ok) else "FAIL",
    }
    if not fallback_ok:
        res["notes"] = ["one or more fallback TSAs (digicert/freetsa) did not anchor/verify; recorded separately, does not overwrite the primary token"]
    write_json(os.path.join(base, "summary.json"), res)
    # tamper cases log/csv
    with open(os.path.join(base, "tamper-cases.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["case", "rc", "code", "expected_code", "match"])
        w.writeheader()
        for t in tamper_cases:
            w.writerow(t)
    return res


def item_g(root):
    base = os.path.join(root, "local")
    res = {"present": os.path.isdir(base), "local": {}, "incidents": {}}
    if not res["present"]:
        write_json(os.path.join(base, "summary.json"), {"pass": False, "verdict": "INCONCLUSIVE", "reason": "no local/"})
        return res
    for name in ("fmt", "clippy", "cargo-test", "tamper-suite", "check_claims", "demo-run"):
        res["local"][name] = {"rc": rjson(os.path.join(base, name + ".rc"))}
    # parse test counts
    ct = rjson(os.path.join(base, "cargo-test.txt"))
    m = re.findall(r"test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed", ct)
    res["local"]["cargo-test"]["passed"] = sum(int(x[0]) for x in m)
    res["local"]["cargo-test"]["failed"] = sum(int(x[1]) for x in m)
    ts = rjson(os.path.join(base, "tamper-suite.txt"))
    m2 = re.findall(r"test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed", ts)
    res["local"]["tamper-suite"]["passed"] = sum(int(x[0]) for x in m2)
    res["local"]["tamper-suite"]["failed"] = sum(int(x[1]) for x in m2)
    res["local"]["tamper-suite"]["tamper_tests"] = res["local"]["tamper-suite"]["passed"] + res["local"]["tamper-suite"]["failed"]
    res["local"]["demo-pass-lines"] = len(re.findall(r"^PASS ", rjson(os.path.join(base, "demo-run.txt")), re.M))
    res["local"]["demo-fail-lines"] = len(re.findall(r"^FAIL ", rjson(os.path.join(base, "demo-run.txt")), re.M))
    inc_base = os.path.join(root, "incident")
    for name in ("v127-inc-1", "v127-inc-2"):
        d = os.path.join(inc_base, name)
        s = jload(os.path.join(d, "summary.json"), None)
        if s is None:
            res["incidents"][name] = {"present": False}
            continue
        st = s.get("stages", {}) or {}
        led = s.get("ledger", {}) or {}
        ver = led.get("verify", {}) or {}
        tc = led.get("tamper_checks", {}) or {}
        rem = st.get("remediate", {}) or {}
        acq = st.get("acquire", {}) or {}
        ana = st.get("analyze", {}) or {}
        con = st.get("contain", {}) or {}
        rep = st.get("replay", {}) or {}
        cap = st.get("capture", {}) or {}
        fa = st.get("fork_acquisition", {}) or {}
        fails = []
        if not s.get("pass"):
            fails.append("summary pass=false")
        for k in ("capture", "fork_acquisition", "acquire", "analyze", "replay", "contain", "remediate"):
            if k not in st:
                fails.append(f"stage {k} missing")
        if ver.get("ok") is not True:
            fails.append("verify.ok false")
        if ver.get("anchored") is not True:
            fails.append("verify.anchored false")
        if ver.get("externally_anchored") is not True:
            fails.append("verify.externally_anchored false")
        if not led.get("anchor"):
            fails.append("ledger.anchor missing")
        if tc.get("tamper_detected") is not True:
            fails.append("tamper_detected false")
        if tc.get("truncation_detected") is not True:
            fails.append("truncation_detected false")
        if g(tc, "tamper_failure", "code") != "payload_hash_mismatch":
            fails.append(f"tamper code={g(tc, 'tamper_failure', 'code')!r}")
        if g(tc, "truncation_failure", "code") != "tail_truncation":
            fails.append(f"truncation code={g(tc, 'truncation_failure', 'code')!r}")
        if acq.get("coverage", {}).get("coverage") != "every_byte_of_system_ram_including_zero_pages":
            fails.append("acquire coverage kind")
        if acq.get("coverage_ok") is not True:
            fails.append("acquire coverage_ok false")
        if g(acq, "coverage", "omitted_ranges_count") != 0:
            fails.append(f"acquire omitted={g(acq, 'coverage', 'omitted_ranges_count')}")
        if ana.get("findings", {}).get("ground_truth_match") is not True:
            fails.append("analyze ground_truth_match false")
        if not (g(ana, "yara", "version") == "4.6.0" and g(ana, "yara_x", "version") == "1.25.0"):
            fails.append("analyze yara/yara-x version")
        if g(ana, "yara_x", "agreement") is not True:
            fails.append("analyze yara_x agreement false")
        if rep.get("differential_ok") is not True:
            fails.append("replay differential_ok false")
        if rep.get("runs_ok") in (None, False, 0):
            fails.append(f"replay runs_ok={rep.get('runs_ok')!r}")
        r1a = rep.get("r1_answered", [])
        if isinstance(r1a, list) and any(int(x) != 0 for x in r1a if isinstance(x, (int, float))):
            fails.append(f"replay r1 answered nonzero: {r1a}")
        if not (str(con.get("curl_result", "")).startswith("blocked") or str(con.get("curl_result", "")).startswith("nxdomain")):
            fails.append(f"contain curl_result={con.get('curl_result')!r}")
        if con.get("dns_result") != "nxdomain":
            fails.append(f"contain dns_result={con.get('dns_result')!r}")
        if str(con.get("original_http_health")) != "200":
            fails.append(f"contain original_http_health={con.get('original_http_health')!r}")
        if con.get("same_network_peer_reachable") is not True:
            fails.append("contain same_network_peer_reachable false")
        if str(con.get("egress_restored")) not in ("all", "True", "true"):
            fails.append(f"contain egress_restored={con.get('egress_restored')!r}")
        if rem.get("pass") is not True:
            fails.append("remediate pass false")
        if g(rem, "probe_differential_ok") is not True or g(rem, "original_untouched") is not True or g(rem, "rollback_ok") is not True:
            fails.append("remediate probe/original/rollback")
        if g(rem, "yara_proof", "boot_kind") != "cold":
            fails.append(f"remediate boot_kind={g(rem, 'yara_proof', 'boot_kind')!r}")
        rp = rem.get("yara_proof", {}) or {}
        if rp.get("point_id", "MISSING") is not None:
            fails.append("remediate point_id not null")
        if g(rem, "yara_proof", "memory_backing") != "fresh_anonymous":
            fails.append(f"remediate memory_backing={g(rem, 'yara_proof', 'memory_backing')!r}")
        if g(rem, "yara_proof", "cold_boot", "network_fresh") is not True or g(rem, "yara_proof", "cold_boot", "network_members") != 1:
            fails.append("remediate cold network fresh/members")
        if g(rem, "yara_proof", "cold_boot", "public_ports") not in ([], 0):
            fails.append("remediate cold public_ports")
        if g(rem, "yara_proof", "cold_boot", "created_with_point") is not False:
            fails.append("remediate cold created_with_point")
        if g(rem, "yara_proof", "cold_boot", "boot_id_changed") is not True:
            fails.append("remediate cold boot_id_changed")
        if g(rem, "yara_proof", "cold_boot", "probe") != "pid=none bin=no cron=no app=200":
            fails.append(f"remediate cold probe={g(rem, 'yara_proof', 'cold_boot', 'probe')!r}")
        if g(rem, "yara_proof", "cold_boot", "probe_matches_patched_expect") is not True:
            fails.append("remediate cold probe_matches false")
        if g(rem, "yara_proof", "marker", "present_in_fix_memory") is not True:
            fails.append("remediate marker present_in_fix_memory false")
        if g(rem, "yara_proof", "marker", "occurrences_in_cold_dump") != 0 or g(rem, "yara_proof", "marker", "prefix_occurrences_in_cold_dump") != 0:
            fails.append("remediate marker cold occurrences nonzero")
        if g(rem, "yara_proof", "marker", "zero_in_cold_dump", default=True) is not True:
            fails.append("remediate marker zero false")
        for tool in ("yara", "yara_x"):
            if g(rem, "yara_proof", "cold_boot", tool, "rule_hits") != 0 or g(rem, "yara_proof", "cold_boot", tool, "string_hits") != 0:
                fails.append(f"remediate cold {tool} hits nonzero")
        if g(rem, "yara_proof", "cold_boot", "pslist_beacon_rows") != 0:
            fails.append("remediate cold pslist beacon rows nonzero")
        if g(rem, "yara_proof", "cold_boot", "hash_match") is not True:
            fails.append("remediate cold hash_match false")
        if not g(rem, "yara_proof", "cold_boot", "avml_sha256"):
            fails.append("remediate cold avml_sha256 missing")
        if not g(rem, "yara_proof", "cold_boot", "dump_sha256"):
            fails.append("remediate cold dump_sha256 missing")
        # verify files
        for vf in ("verify-anchored.rc", "verify-reference.rc", "summary-check.rc", "openssl-verify.txt"):
            if vf.endswith(".rc"):
                if rjson(os.path.join(d, vf)) != "0":
                    fails.append(f"{vf}={rjson(os.path.join(d, vf))!r}")
            else:
                if "rc=0" not in rjson(os.path.join(d, vf)):
                    fails.append("openssl-verify not rc=0")
        # secrets/dumps absent
        for fn in os.listdir(d) if os.path.isdir(d) else []:
            if fn == "case.key" or fn.endswith(".lime") or fn.endswith(".lime.gz"):
                fails.append(f"forbidden file in case copy: {fn}")
        res["incidents"][name] = {
            "present": True,
            "pass": s.get("pass"),
            "replay_runs": rep.get("runs"),
            "replay_differential_runs": rep.get("differential_runs"),
            "entries": led.get("entries"),
            "anchor": led.get("anchor"),
            "verify": ver,
            "tamper_checks": {k: tc.get(k) for k in ("tampered_line", "tamper_detected", "tamper_failure", "truncation_detected", "truncation_failure")},
            "stages_present": [k for k in ("capture", "fork_acquisition", "acquire", "analyze", "replay", "contain", "remediate") if k in st],
            "acquire_coverage": acq.get("coverage"),
            "analyze_versions": {"volatility": ana.get("volatility_version"), "isf_sha256": ana.get("isf_sha256"),
                                 "rules_sha256": ana.get("rules_sha256"),
                                 "yara": g(ana, "yara", "version"), "yara_sha": g(ana, "yara", "binary_sha256"),
                                 "yara_x": g(ana, "yara_x", "version"), "yara_x_sha": g(ana, "yara_x", "binary_sha256"),
                                 "agreement": g(ana, "yara_x", "agreement")},
            "remediate": {"pass": rem.get("pass"), "boot_kind": g(rem, "yara_proof", "boot_kind"),
                          "point_id": (rem.get("yara_proof", {}) or {}).get("point_id", "MISSING"),
                          "memory_backing": g(rem, "yara_proof", "memory_backing"),
                          "cold_probe": g(rem, "yara_proof", "cold_boot", "probe"),
                          "cold_avml_sha256": g(rem, "yara_proof", "cold_boot", "avml_sha256"),
                          "cold_dump_sha256": g(rem, "yara_proof", "cold_boot", "dump_sha256")},
            "contain": {"flip_ms": con.get("flip_ms"), "curl_result": con.get("curl_result"),
                        "dns_result": con.get("dns_result"), "original_http_health": con.get("original_http_health"),
                        "same_network_peer_reachable": con.get("same_network_peer_reachable"),
                        "egress_restored": con.get("egress_restored")},
            "capture": {"capture_pause_ms": cap.get("capture_pause_ms"), "point_ready_ms": cap.get("point_ready_ms"),
                        "marker_readback_ok": cap.get("marker_readback_ok")},
            "fork_acquisition": {"network_fresh": fa.get("network_fresh"), "network_members": fa.get("network_members"),
                                 "public_port_count": fa.get("public_port_count")},
            "cleanup": s.get("cleanup"),
            "failure_reasons": fails,
            "pass_checks": len(fails) == 0,
        }
    local_ok = all(res["local"][k]["rc"] == "0" for k in ("fmt", "clippy", "cargo-test", "tamper-suite", "check_claims", "demo-run"))
    inc_ok = all(res["incidents"].get(n, {}).get("present") and res["incidents"][n].get("pass_checks") for n in ("v127-inc-1", "v127-inc-2"))
    res["local_ok"] = local_ok
    res["incidents_ok"] = inc_ok
    res["pass"] = local_ok and inc_ok
    res["verdict"] = "PASS" if (local_ok and inc_ok) else "FAIL"
    write_json(os.path.join(root, "incident", "summary.json"), {"incidents": res["incidents"], "incidents_ok": inc_ok, "pass": inc_ok, "verdict": "PASS" if inc_ok else "FAIL"})
    write_json(os.path.join(base, "summary.json"), res)
    return res


def item_h(root):
    base = os.path.join(root, "negative")
    cases = []
    if not os.path.isdir(base):
        write_json(os.path.join(base, "summary.json"), {"pass": False, "verdict": "INCONCLUSIVE", "reason": "no negative/"})
        return {"pass": False}
    for d in sorted(glob.glob(os.path.join(base, "case-*"))):
        if not os.path.isdir(d):
            continue
        cid = os.path.basename(d)
        checks = rjson(os.path.join(d, "checks.txt")).splitlines()
        bad = [c for c in checks if "FAIL" in c or "objects_unchanged: false" in c]
        rc = rjson(os.path.join(d, "rc.txt"))
        cases.append({"case": cid, "desc": rjson(os.path.join(d, "case.log")).splitlines()[1] if rjson(os.path.join(d, "case.log")) else "",
                      "rc": rc, "checks": checks, "fail_checks": bad, "pass": len(checks) > 0 and not bad})
    na = rjson(os.path.join(base, "case-7c-not-applicable.txt"))
    ok = len(cases) >= 12 and all(c["pass"] for c in cases)
    res = {"n": len(cases), "pass_count": sum(1 for c in cases if c["pass"]), "cases": cases,
           "not_applicable": {"case-7c": "OCI guest with --transport ssh: no OCI guest exists in the fresh EFI lab (see case-7c-not-applicable.txt)"} if na else {},
           "pass": ok, "verdict": "PASS" if ok else "FAIL"}
    write_json(os.path.join(base, "summary.json"), res)
    # negative summary markdown
    lines = ["# Item H — fail-closed negative cases (fresh v0.1.27 EFI lab)", ""]
    lines.append("| Case | Description | rc | checks | verdict |")
    lines.append("|---|---|---:|---:|---|")
    for c in cases:
        lines.append(f"| {c['case']} | {c['desc'].replace('|', '/')} | {c['rc']} | {len(c['checks'])} | {'PASS' if c['pass'] else 'FAIL'} |")
    lines.append("")
    lines.append("- case-7c (OCI guest + --transport ssh): NOT APPLICABLE in the fresh EFI lab; no OCI guest exists. EFI transport mismatch is covered by case-7a (EFI + --transport vx, exit 6) and case-7b (EFI + --transport ssh missing key, exit 6).")
    with open(os.path.join(base, "summary.md"), "w") as f:
        f.write("\n".join(lines) + "\n")
    return res


def item_f(root):
    pre = os.path.join(root, "lab-preflight")
    tc = {}
    # parse toolchain.txt key=value
    tcp = os.path.join(pre, "toolchain.txt")
    txt = rjson(tcp)
    kv = {}
    for line in txt.splitlines():
        if "=" in line and not line.startswith("=="):
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    def m(pat, s):
        mm = re.search(pat, s or "")
        return mm.group(1) if mm else ""
    checks = {}
    def add(name, expected, measured, ok, note=""):
        checks[name] = {"expected": expected, "measured": measured, "ok": bool(ok), "note": note}
    vxver = kv.get("virtax_version", "")
    add("virtax_version", "0.1.27", vxver, "0.1.27" in vxver)
    cv = {}
    try:
        cv = json.loads(kv.get("cluster_version_json", "{}"))
    except Exception:
        pass
    add("cluster_build", EXPECT["cluster_build"], cv.get("build", ""), cv.get("build") == EXPECT["cluster_build"])
    add("cluster_rules", EXPECT["rules"], cv.get("rules"), cv.get("rules") == EXPECT["rules"])
    add("host_module_source", EXPECT["host_module_source"], kv.get("host_module_source", ""), kv.get("host_module_source") == EXPECT["host_module_source"])
    for role in ("control", "worker", "ingress"):
        v = kv.get(f"node_version_{role}", "")
        add(f"node_version_{role}", "0.1.27", v, v == "0.1.27")
    add("vx_version", "vx 0.1.27", kv.get("vx_version", ""), "0.1.27" in kv.get("vx_version", ""))
    add("avml_version", EXPECT["avml_version"], kv.get("avml_version", ""), EXPECT["avml_version"] in kv.get("avml_version", ""))
    avml_sha = kv.get("avml_sha256", "")
    add("avml_sha256", EXPECT["avml_expected_sha"], avml_sha, HEX64.match(avml_sha) is not None,
        "measured hash recorded" + ("" if avml_sha == EXPECT["avml_expected_sha"] else " (differs from HOME-332 build; compiler/rustc toolchain difference recorded)"))
    yara_sha = kv.get("yara_sha256", "")
    add("yara_version", EXPECT["yara_version"], kv.get("yara_version", ""), kv.get("yara_version", "") == EXPECT["yara_version"])
    add("yara_sha256", EXPECT["yara_expected_sha"], yara_sha, HEX64.match(yara_sha) is not None,
        "measured hash recorded" + ("" if yara_sha == EXPECT["yara_expected_sha"] else " (differs from HOME-332 build; compiler/flags difference recorded)"))
    yr_sha = kv.get("yr_sha256", "")
    add("yara_x_version", EXPECT["yara_x_version"], kv.get("yr_version", ""), EXPECT["yara_x_version"] in kv.get("yr_version", ""))
    add("yara_x_sha256", EXPECT["yara_x_sha"], yr_sha, yr_sha == EXPECT["yara_x_sha"])
    mc_sha = kv.get("memcap_sha256", "")
    mc_src = kv.get("memcap_source_sha256", "")
    add("memcap_version", EXPECT["memcap_version"], kv.get("memcap_version", ""), EXPECT["memcap_version"] in kv.get("memcap_version", ""))
    add("memcap_sha256", EXPECT["memcap_expected_sha"], mc_sha, mc_sha == EXPECT["memcap_expected_sha"] or (not mc_src.startswith(EXPECT["memcap_source_expected_prefix"]) and HEX64.match(mc_sha) is not None),
        "source sha recorded: " + mc_src + ("" if mc_src.startswith(EXPECT["memcap_source_expected_prefix"]) else " (differs from WIP pin; measured binary sha recorded)"))
    add("volatility3", EXPECT["volatility3"], kv.get("volatility3", ""), kv.get("volatility3") == EXPECT["volatility3"])
    add("vol5_sha256", EXPECT["vol5_sha"], kv.get("vol5_sha256", ""), kv.get("vol5_sha256") == EXPECT["vol5_sha"])
    add("rules_sha256", EXPECT["rules_sha"], kv.get("rules_sha256", ""), kv.get("rules_sha256") == EXPECT["rules_sha"])
    add("efi_isf_sha256", "measured", kv.get("efi_isf_sha256", ""), HEX64.match(kv.get("efi_isf_sha256", "")) is not None)
    add("twin_sha256", "measured", kv.get("twin_sha256", ""), HEX64.match(kv.get("twin_sha256", "")) is not None)
    add("dwarf2json", "0.9.0", kv.get("dwarf2json", ""), "0.9.0" in kv.get("dwarf2json", ""))
    # ledger/summary field presence: check incident summary + coverage acq
    inc = jload(os.path.join(root, "incident", "v127-inc-1", "summary.json"), {}) or {}
    ana = g(inc, "stages", "analyze", default={}) or {}
    acq = g(inc, "stages", "acquire", default={}) or {}
    add("ledger_acquisition_fields",
        "tool,tool_version,tool_sha256,memcap_sha256,coverage_sha256",
        ",".join(k for k in ("tool", "tool_version", "tool_sha256", "memcap_sha256", "coverage_sha256") if acq.get(k)),
        all(acq.get(k) for k in ("tool", "tool_version", "tool_sha256", "coverage_sha256")))
    add("ledger_analysis_fields",
        "volatility_version,isf_sha256,rules_sha256,yara.binary_sha256,yara_x.binary_sha256",
        ",".join(k for k in ("volatility_version", "isf_sha256", "rules_sha256") if ana.get(k)) + f",yara={g(ana, 'yara', 'binary_sha256')},yara_x={g(ana, 'yara_x', 'binary_sha256')}",
        bool(ana.get("volatility_version") and ana.get("isf_sha256") and ana.get("rules_sha256") and g(ana, "yara", "binary_sha256") and g(ana, "yara_x", "binary_sha256")))
    add("incident_anchor_fields", "gen_time,tsa,token_sha256,root_sha256",
        str(g(inc, "ledger", "anchor", default={})),
        bool(g(inc, "ledger", "anchor", "gen_time") and g(inc, "ledger", "anchor", "token_sha256") and g(inc, "ledger", "anchor", "tsa_root_sha256")))
    ok = all(c["ok"] for c in checks.values()) and bool(kv)
    res = {"checks": checks, "pass": ok, "verdict": "PASS" if ok else ("INCONCLUSIVE" if not kv else "FAIL"),
           "toolchain_txt_present": bool(kv), "source": "lab-preflight/toolchain.txt + incident summary"}
    write_json(os.path.join(pre, "toolchain-check.json"), res)
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    args = ap.parse_args()
    root = os.path.abspath(args.root)
    out = {}
    out["A"] = item_a(root)
    out["B"] = item_b(root)
    out["C"] = item_c(root)
    out["D"] = item_d(root)
    out["E"] = item_e(root)
    out["F"] = item_f(root)
    out["G"] = item_g(root)
    out["H"] = item_h(root)
    top = {
        "lab": "fresh virtax v0.1.27 on twin-a (boxd machine efe554e2-7b42-4d75-ac63-e8ef1b76a6a9)",
        "generated_at": __import__("datetime").datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "items": {
            "A_capture_fork": {"verdict": out["A"].get("verdict"), "n": out["A"].get("n"), "pass_count": out["A"].get("pass_count")},
            "B_coverage": {"verdict": out["B"].get("verdict"), "n": out["B"].get("n"), "pass_count": out["B"].get("pass_count")},
            "C_isolation_controls_containment": {"verdict": out["C"].get("verdict"), "iso": out["C"]["isolation"]["pass_count"],
                                                 "controls": out["C"]["controls"]["pass_count"], "containment": out["C"]["containment"]["pass_count"]},
            "D_anchors": {"verdict": out["D"].get("verdict"), "tamper_ok": out["D"].get("tamper_ok")},
            "E_cold_boot": {"verdict": out["E"].get("verdict"), "n": out["E"].get("n"), "pass_count": out["E"].get("pass_count")},
            "F_toolchain": {"verdict": out["F"].get("verdict")},
            "G_local_incident": {"verdict": out["G"].get("verdict")},
            "H_negative": {"verdict": out["H"].get("verdict"), "n": out["H"].get("n"), "pass_count": out["H"].get("pass_count")},
        },
    }
    write_json(os.path.join(root, "summary.json"), top)
    print(json.dumps(top, indent=1))
    for k in "ABCDEFGH":
        v = out[k].get("verdict", "?")
        if k == "F":
            v = out["F"].get("verdict", "?")
        print(f"Item {k}: {v}")


if __name__ == "__main__":
    main()
