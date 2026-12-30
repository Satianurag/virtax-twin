#!/usr/bin/env python3
"""Aggregate HOME-348 final-binary top-up evidence on twin-a into CSVs/summaries.

Reads raw per-trial JSON written by the run-*.sh scripts under ~/v127-final and
writes cold_boot/cold_boot.csv + cold_boot/summary.json,
containment/containment_matrix.csv + containment/summary.json,
rel/c1_summary.json, rel/d2_witness.csv + rel/d2_summary.json,
rel/matched_summary.json.  Pure stdlib; no twin imports.
"""
import csv
import json
import os
import re
import statistics
import sys

FINAL = os.path.expanduser(os.environ.get("FINAL", "~/v127-final"))
HEX64 = re.compile(r"^[0-9a-f]{64}$")
RULES_SHA = "76aa63d9cffaaf09781155c37142808b3a10006d69b3d828850dcaef36f8e8d0"


def jload(path, default=None):
    try:
        with open(path) as fh:
            return json.load(fh)
    except Exception:
        return default


def rtext(path):
    try:
        with open(path) as fh:
            return fh.read().strip()
    except Exception:
        return ""


def g(d, *path, default=None):
    cur = d
    for k in path:
        if not isinstance(cur, dict) or k not in cur:
            return default
        cur = cur[k]
    return cur


def stats(vals):
    vals = sorted(float(v) for v in vals if v not in (None, "", "None"))
    if not vals:
        return None
    def pct(p):
        if len(vals) == 1:
            return vals[0]
        k = (len(vals) - 1) * p
        f = int(k)
        c = min(f + 1, len(vals) - 1)
        return vals[f] + (vals[c] - vals[f]) * (k - f)
    return {"n": len(vals), "min": vals[0], "median": statistics.median(vals), "p95": pct(0.95), "worst": vals[-1]}


def write_csv(path, cols, rows):
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: ("" if r.get(k) is None else r.get(k)) for k in cols})


def write_json(path, obj):
    with open(path, "w") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True)
        fh.write("\n")


def trial_dirs(base):
    if not os.path.isdir(base):
        return []
    out = []
    for name in sorted(os.listdir(base)):
        if name.startswith("trial-"):
            p = os.path.join(base, name)
            if os.path.isdir(p):
                out.append(p)
    return out


def cold_boot(base):
    cols = ["trial", "rc", "duration_s", "pass", "probe_patched_result", "probe_unpatched_result",
            "probe_differential_ok", "original_untouched", "rollback_ok", "yara_proof_ok", "boot_kind", "point_id",
            "memory_backing", "proof_ok", "marker_present_in_fix_memory", "marker_zero", "marker_occurrences",
            "marker_prefix_occurrences", "cold_network_fresh", "cold_network_members", "cold_public_ports",
            "cold_created_with_point", "cold_boot_id_changed", "cold_probe", "cold_probe_matches_patched_expect",
            "cold_hash_match", "cold_dump_size_bytes", "cold_dump_sha256", "cold_avml_version", "cold_avml_sha256",
            "cold_yara_version", "cold_yara_binary_sha256", "cold_yara_rule_hits", "cold_yara_string_hits",
            "cold_yara_x_version", "cold_yara_x_binary_sha256", "cold_yara_x_rule_hits", "cold_yara_x_string_hits",
            "cold_pslist_rows", "cold_pslist_beacon_rows", "cold_kernel_release", "remediated_point_id",
            "rules_sha256", "failure_reasons",
            "cold_create_request", "cold_boot_id_changed_note", "cold_egress", "cold_network_id",
            "cold_source_boot_disk_id", "cold_source_boot_disk_size_bytes", "cold_disk_copy_ms", "cold_create_ms",
            "cold_guest_ready_ms", "cold_probe_ms", "cold_avml_wall_ms", "cold_copyout_ms", "marker_stop_ms",
            "cold_fix_stopped"]
    rows = []
    for d in trial_dirs(base):
        try:
            n = int(os.path.basename(d).split("-")[1])
        except Exception:
            continue
        rem = jload(os.path.join(d, "rem.json"), {}) or {}
        rc = rtext(os.path.join(d, "rc.txt"))
        dur = rtext(os.path.join(d, "duration_s.txt"))
        yp = rem.get("yara_proof", {}) or {}
        cb = yp.get("cold_boot", {}) or {}
        mk = yp.get("marker", {}) or {}
        ya = cb.get("yara", {}) or {}
        yx = cb.get("yara_x", {}) or {}
        creq = cb.get("create_request")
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
            "cold_create_request": json.dumps(creq) if creq is not None else "",
            "cold_boot_id_changed_note": cb.get("boot_id_changed_note", ""),
            "cold_egress": cb.get("egress", ""),
            "cold_network_id": cb.get("network_id", ""),
            "cold_source_boot_disk_id": cb.get("source_boot_disk_id", ""),
            "cold_source_boot_disk_size_bytes": cb.get("source_boot_disk_size_bytes", ""),
            "cold_disk_copy_ms": cb.get("disk_copy_ms", ""),
            "cold_create_ms": cb.get("create_ms", ""),
            "cold_guest_ready_ms": cb.get("guest_ready_ms", ""),
            "cold_probe_ms": cb.get("probe_ms", ""),
            "cold_avml_wall_ms": cb.get("avml_wall_ms", ""),
            "cold_copyout_ms": cb.get("copyout_ms", ""),
            "marker_stop_ms": mk.get("stop_ms", ""),
            "cold_fix_stopped": mk.get("fix_stopped", ""),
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
        if row["rules_sha256"] != RULES_SHA:
            fails.append(f"rules_sha256={row['rules_sha256']!r}")
        # F-10: provenance derived from the recorded create request; create_request must exist,
        # name a machine create, and carry no --point.
        if not isinstance(creq, list) or not creq:
            fails.append("cold_boot.create_request missing")
        else:
            if "machine" not in creq or "create" not in creq:
                fails.append(f"create_request not a machine create: {creq}")
            if "--point" in creq:
                fails.append("create_request carries --point")
        if not row["cold_boot_id_changed_note"]:
            fails.append("cold_boot.boot_id_changed_note missing")
        if row["cold_egress"] not in ("eth0=none",):
            fails.append(f"cold_egress={row['cold_egress']!r}")
        row["failure_reasons"] = "; ".join(fails)
        row["pass"] = len(fails) == 0
        rows.append(row)
    write_csv(os.path.join(base, "cold_boot.csv"), cols, rows)
    metrics = ["duration_s", "marker_stop_ms", "cold_disk_copy_ms", "cold_create_ms", "cold_guest_ready_ms",
               "cold_probe_ms", "cold_avml_wall_ms", "cold_copyout_ms", "cold_pslist_rows"]
    summary = {
        "n": len(rows),
        "expected_n": 20,
        "pass_count": sum(1 for r in rows if r["pass"]),
        "fail_count": sum(1 for r in rows if not r["pass"]),
        "pass": len(rows) == 20 and all(r["pass"] for r in rows),
        "verdict": "PASS" if (len(rows) == 20 and all(r["pass"] for r in rows)) else ("INCONCLUSIVE" if len(rows) < 20 else "FAIL"),
        "stats": {m: stats([r.get(m) for r in rows]) for m in metrics},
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
            "create_request_present_no_point": sum(1 for r in rows if r["cold_create_request"] and r["cold_create_request"] != "null" and "--point" not in r["cold_create_request"]),
            "boot_id_changed_note_present": sum(1 for r in rows if r["cold_boot_id_changed_note"]),
        },
        "notes": [
            "Cold-boot proof uses AVML 0.22.0 (zero-page elision): remediate cold_boot JSON carries no coverage manifest; full-zero coverage is proven for twin-memcap acquisitions in Item B.",
            "F-10: cold_boot.create_request records the actual vx machine create argv; created_with_point/boot_kind/memory_backing/network_fresh/egress are derived from it; boot_id_changed is supporting evidence only (boot_id_changed_note).",
        ],
    }
    write_json(os.path.join(base, "summary.json"), summary)
    return summary


def containment(base):
    cols = ["trial", "rc", "duration_ms", "pass", "machine_id", "old_vip", "new_vip", "flip_ms", "egress_initial",
            "egress_after", "pre_curl", "pre_dns", "pre_health", "pre_peer_victim_to_c2",
            "pre_peer_c2_to_victim_http", "contained_curl", "contained_dns", "contained_health",
            "contained_running", "contained_peer_victim_to_c2", "contained_peer_c2_to_victim_http",
            "contained_same_network_peer_reachable", "c2_hits_during", "outbound_only", "lateral_isolation",
            "isolate_requested", "isolate_ok", "unplug_ms", "phase_after_unplug", "net_devices_before_unplug",
            "net_devices_after_unplug", "iso_local_health", "iso_external_curl", "iso_dns",
            "iso_peer_victim_to_c2", "iso_peer_c2_to_victim_http", "iso_peer_out_failed", "iso_peer_in_failed",
            "efi_serial_monitor_armed", "efi_serial_monitor", "restore_ok", "restore_address",
            "restore_network_id", "restore_egress", "restore_curl", "restore_dns", "restore_health",
            "move_back_ip", "move_back_ok", "file_hash_before", "file_hash_after", "file_hash_unchanged",
            "pid_before", "pid_after", "pid_unchanged", "scope_statement", "check_output_sha256",
            "failure_reasons"]
    rows = []
    for d in trial_dirs(base):
        try:
            n = int(os.path.basename(d).split("-")[1])
        except Exception:
            continue
        jf = os.path.join(d, f"contain-{n}.json")
        j = jload(jf, {}) or {}
        meta = {}
        for line in rtext(os.path.join(d, "meta.txt")).splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                meta[k] = v
        c = j.get("checks", {}) or {}
        pre = c.get("pre", {}) or {}
        con = c.get("contained", {}) or {}
        iso = j.get("isolate_checks", {}) or j.get("isolate", {}) or {}
        rest = j.get("restore_network", {}) or {}
        row = {
            "trial": n, "rc": meta.get("rc", rtext(os.path.join(d, "rc.txt"))),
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
            "net_devices_before_unplug": iso.get("net_devices_before_unplug", "MISSING"),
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
        try:
            if int(row["net_devices_before_unplug"]) < 1:
                fails.append(f"net_devices_before_unplug={row['net_devices_before_unplug']!r}")
        except Exception:
            fails.append(f"net_devices_before_unplug={row['net_devices_before_unplug']!r} missing")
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
        rows.append(row)
    write_csv(os.path.join(base, "containment_matrix.csv"), cols, rows)
    after = jload(os.path.join(base, "vx-networks-after.json"), {}) or {}
    after_ids = {n.get("id") for n in (after.get("networks") or [])} if isinstance(after, dict) else set()
    restore_ids = [r["restore_network_id"] for r in rows if r.get("restore_network_id")]
    leftovers = [x for x in restore_ids if x in after_ids]
    ok = len(rows) == 20 and all(r["pass"] for r in rows) and not leftovers
    summary = {
        "containment": {
            "n": len(rows), "pass_count": sum(1 for r in rows if r["pass"]),
            "restore_network_leftovers": leftovers,
            "pass": ok,
            "verdict": "PASS" if ok else ("INCONCLUSIVE" if len(rows) < 20 else "FAIL"),
            "stats": {m: stats([r.get(m) for r in rows]) for m in ("duration_ms", "flip_ms", "unplug_ms")},
            "net_devices_before_unplug_values": sorted({str(r.get("net_devices_before_unplug")) for r in rows}),
        },
        "pass": ok,
        "verdict": "PASS" if ok else ("INCONCLUSIVE" if len(rows) < 20 else "FAIL"),
    }
    write_json(os.path.join(base, "summary.json"), summary)
    return summary


def rel(base):
    out = {}
    # --- C1 ---
    case = os.path.expanduser("~/cases/v127f-lab-c1")
    run_dirs = sorted([d for d in os.listdir(base) if d.startswith("run-") and os.path.isdir(os.path.join(base, d))],
                      key=lambda d: os.path.getmtime(os.path.join(base, d)))
    c1_run = None
    for d in reversed(run_dirs):
        if os.path.exists(os.path.join(base, d, "proof-1.json")):
            c1_run = os.path.join(base, d)
            break
    cap = {}
    if c1_run:
        cap = jload(os.path.join(c1_run, "capture.json"), {}) or {}
    if not cap:
        cap = jload(os.path.join(case, "capture.json"), {}) or {}
    point_id = rtext(os.path.join(case, "rel.point"))
    cap_marker = cap.get("marker_sha256", "")
    cap_boot = cap.get("boot_id", "")
    cap_uptime = cap.get("uptime_s")
    c1_rows = []
    csv_rc = {}
    try:
        with open(os.path.join(base, "point_proof.csv"), newline="") as fh:
            for row in csv.DictReader(fh):
                csv_rc[row.get("trial")] = row
    except Exception:
        pass
    if c1_run:
        for i in range(1, 11):
            p = jload(os.path.join(c1_run, f"proof-{i}.json"), {}) or {}
            rc = rtext(os.path.join(c1_run, f"proof-{i}.rc"))
            if not rc:
                rc = (csv_rc.get(str(i), {}) or {}).get("rc", "")
            row = {
                "trial": i,
                "rc": rc if rc else ("0" if p else ""),
                "point_id": p.get("point_id", ""),
                "memory_resumed": p.get("memory_resumed"),
                "cold_fallback": p.get("cold_fallback"),
                "cold_fallback_authorized": p.get("cold_fallback_authorized"),
                "marker_present": p.get("marker_present"),
                "marker_sha256": p.get("marker_sha256", ""),
                "marker_sha256_matches_capture": p.get("marker_sha256", "") == cap_marker and bool(cap_marker),
                "boot_id": p.get("boot_id", ""),
                "point_boot_id": p.get("point_boot_id", ""),
                "boot_id_matches": p.get("boot_id_matches"),
                "boot_id_matches_capture": p.get("boot_id", "") == cap_boot and bool(cap_boot),
                "uptime_s": p.get("uptime_s"),
                "point_uptime_s": p.get("point_uptime_s"),
                "uptime_ok": p.get("uptime_ok"),
                "proof_ok": p.get("proof_ok"),
                "teardown_ok": p.get("teardown_ok"),
                "proof_fork_removed": p.get("proof_fork_removed"),
                "disk_copies_removed": p.get("disk_copies_removed"),
                "network_removed": p.get("network_removed"),
                "fork_ms": p.get("fork_ms"),
                "proof_ms": p.get("proof_ms"),
                "network_fresh": p.get("network_fresh"),
                "network_members": p.get("network_members"),
                "public_port_count": p.get("public_port_count"),
                "egress": p.get("egress"),
                "egress_probe_ok": p.get("egress_probe_ok"),
                "guest_transport": p.get("guest_transport"),
                "failure_reason": p.get("failure_reason", ""),
            }
            fails = []
            if str(row["rc"]) != "0":
                fails.append(f"rc={row['rc']}")
            if row["memory_resumed"] is not True:
                fails.append(f"memory_resumed={row['memory_resumed']!r}")
            if row["cold_fallback"] is not False or row["cold_fallback_authorized"] is not False:
                fails.append("cold_fallback set")
            if row["marker_present"] is not True:
                fails.append("marker_present false")
            if not row["marker_sha256_matches_capture"]:
                fails.append("marker_sha256 != capture marker_sha256")
            if not row["boot_id_matches_capture"] or row["boot_id_matches"] is not True:
                fails.append("boot_id mismatch")
            if row["uptime_ok"] is not True:
                fails.append("uptime_ok false")
            if row["proof_ok"] is not True or row["teardown_ok"] is not True:
                fails.append("proof_ok/teardown_ok false")
            for k in ("proof_fork_removed", "disk_copies_removed", "network_removed"):
                if row[k] is not True:
                    fails.append(f"{k}={row[k]!r}")
            if row["network_fresh"] is not True or row["network_members"] != 1 or row["public_port_count"] != 0:
                fails.append("isolation fields")
            if row["egress"] != "eth0=none" or row["egress_probe_ok"] is not True:
                fails.append("egress fields")
            row["failure_reasons"] = "; ".join(fails)
            row["pass"] = len(fails) == 0
            c1_rows.append(row)
    c1_cols = ["trial", "rc", "pass", "point_id", "memory_resumed", "cold_fallback", "cold_fallback_authorized",
               "marker_present", "marker_sha256", "marker_sha256_matches_capture", "boot_id", "point_boot_id",
               "boot_id_matches", "boot_id_matches_capture", "uptime_s", "point_uptime_s", "uptime_ok",
               "proof_ok", "teardown_ok", "proof_fork_removed", "disk_copies_removed", "network_removed",
               "fork_ms", "proof_ms", "network_fresh", "network_members", "public_port_count", "egress",
               "egress_probe_ok", "guest_transport", "failure_reason", "failure_reasons"]
    write_csv(os.path.join(base, "c1_point_proof.csv"), c1_cols, c1_rows)
    c1_ver = jload(os.path.join(base, "c1-verify-anchored.json"), {}) or {}
    neg = {
        "wrong_marker_rc": rtext(os.path.join(base, "negatives", "wrong-marker.rc")),
        "wrong_marker_err": rtext(os.path.join(base, "negatives", "wrong-marker.err"))[:300],
        "existing_net_rc": rtext(os.path.join(base, "negatives", "existing-net.rc")),
        "existing_net_err": rtext(os.path.join(base, "negatives", "existing-net.err"))[:300],
        "fork_without_proof_rc": rtext(os.path.join(base, "negatives", "no-proof-case", "fork-no-proof.rc")),
        "fork_without_proof_err": rtext(os.path.join(base, "negatives", "no-proof-case", "fork-no-proof.err"))[:300],
        "acquire_without_proof_rc": rtext(os.path.join(base, "negatives", "no-proof-case", "acquire-no-proof.rc")),
        "acquire_without_proof_err": rtext(os.path.join(base, "negatives", "no-proof-case", "acquire-no-proof.err"))[:300],
        "acquire_without_proof_entries": rtext(os.path.join(base, "negatives", "no-proof-case", "acquire-no-proof.entries")),
    }
    c1_pass = len(c1_rows) == 10 and all(r["pass"] for r in c1_rows)
    out["c1"] = {
        "n": len(c1_rows), "pass_count": sum(1 for r in c1_rows if r["pass"]),
        "pass": c1_pass,
        "verdict": "PASS" if c1_pass else ("INCONCLUSIVE" if len(c1_rows) < 10 else "FAIL"),
        "point_id": point_id, "capture_marker_sha256": cap_marker, "capture_boot_id": cap_boot,
        "ledger_verify_anchored_rc": rtext(os.path.join(base, "c1-verify-anchored.rc")),
        "ledger_verify_anchored": {k: c1_ver.get(k) for k in ("ok", "anchored", "externally_anchored", "entries")},
        "ledger_verify_anchor": g(c1_ver, "anchor", default={}),
        "reference_verify_rc": rtext(os.path.join(base, "c1-verify-reference.rc")),
        "anchor_rc": rtext(os.path.join(base, "c1-anchor.rc")),
        "checkpoint_rc": rtext(os.path.join(base, "c1-checkpoint.rc")),
        "negatives": neg,
        "stats": {m: stats([r.get(m) for r in c1_rows]) for m in ("fork_ms", "proof_ms")},
    }
    # --- D2 ---
    dcase = os.path.expanduser("~/cases/v127f-lab-d2")
    d2_rows = []
    if os.path.isdir(dcase):
        for i in range(1, 21):
            T = os.path.join(dcase, f"trial-{i:02d}")
            if not os.path.isdir(T):
                continue
            capj = jload(os.path.join(T, "capture.json"), {}) or {}
            pr = jload(os.path.join(T, "proof.json"), {}) or {}
            fk = jload(os.path.join(T, "fork.json"), {}) or {}
            ac = jload(os.path.join(T, "acquire.json"), {}) or {}
            row = {
                "trial": i,
                "capture_rc": rtext(os.path.join(T, "capture.rc")),
                "proof_rc": rtext(os.path.join(T, "proof.rc")),
                "fork_rc": rtext(os.path.join(T, "fork.rc")),
                "acquire_rc": rtext(os.path.join(T, "acquire.rc")),
                "point_id": capj.get("point_id", ""),
                "marker_sha256": capj.get("marker_sha256", ""),
                "pre_marker_sha256": capj.get("pre_marker_sha256", ""),
                "post_marker_sha256": capj.get("post_marker_sha256", ""),
                "marker_fstype": capj.get("marker_fstype", ""),
                "pre_marker_planted": capj.get("pre_marker_planted"),
                "post_marker_planted": capj.get("post_marker_planted"),
                "point_proof_memory_resumed": pr.get("memory_resumed"),
                "point_proof_proof_ok": pr.get("proof_ok"),
                "point_proof_teardown_ok": pr.get("teardown_ok"),
                "branch_token_unique": fk.get("branch_token_unique"),
                "branch_token_found_in_fork": fk.get("branch_token_found_in_fork"),
                "branch_token_found_in_original": fk.get("branch_token_found_in_original"),
                "sibling_discovery_ok": fk.get("sibling_discovery_ok"),
                "siblings_checked": fk.get("siblings_checked"),
                "point_proof_ok_fork": fk.get("point_proof_ok"),
                "pre_marker_ok": ac.get("pre_marker_ok"),
                "post_marker_absent": ac.get("post_marker_absent"),
                "point_in_time_ok": ac.get("point_in_time_ok"),
                "pre_marker_occurrences": ac.get("pre_marker_occurrences"),
                "post_marker_occurrences": ac.get("post_marker_occurrences"),
                "marker_occurrences": ac.get("marker_occurrences"),
                "other_marker_occurrences": ac.get("other_marker_occurrences"),
                "provenance_marker_ok": ac.get("provenance_marker_ok"),
                "acquire_tool": ac.get("tool", ""),
                "acquire_tool_version": ac.get("tool_version", ""),
                "acquire_size_bytes": ac.get("size_bytes", ""),
                "acquire_hash_match": ac.get("hash_match"),
                "acquire_coverage_ok": ac.get("coverage_ok"),
                "acquire_point_id": ac.get("point_id", ""),
                "fork_branch_token_sha256": fk.get("branch_token_sha256", ""),
                "acquire_branch_token_sha256": ac.get("branch_token_sha256", ""),
            }
            fails = []
            if row["capture_rc"] != "0":
                fails.append(f"capture_rc={row['capture_rc']}")
            if row["proof_rc"] != "0":
                fails.append(f"proof_rc={row['proof_rc']}")
            if row["fork_rc"] != "0":
                fails.append(f"fork_rc={row['fork_rc']}")
            if row["acquire_rc"] != "0":
                fails.append(f"acquire_rc={row['acquire_rc']}")
            if row["point_proof_memory_resumed"] is not True:
                fails.append("proof not memory_resumed")
            if row["branch_token_unique"] is not True:
                fails.append("branch_token_unique false")
            if row["branch_token_found_in_fork"] is not True or row["branch_token_found_in_original"] is not False:
                fails.append("branch token presence wrong")
            if row["sibling_discovery_ok"] is not True:
                fails.append("sibling_discovery_ok false")
            if row["pre_marker_ok"] is not True:
                fails.append("pre_marker_ok false")
            if row["post_marker_absent"] is not True:
                fails.append("post_marker_absent false")
            if row["point_in_time_ok"] is not True:
                fails.append("point_in_time_ok false")
            try:
                if int(row["pre_marker_occurrences"]) < 1:
                    fails.append(f"pre_marker_occurrences={row['pre_marker_occurrences']}")
                if int(row["post_marker_occurrences"]) != 0:
                    fails.append(f"post_marker_occurrences={row['post_marker_occurrences']}")
            except Exception:
                fails.append("witness occurrence counts missing")
            if row["other_marker_occurrences"] not in (0, None):
                fails.append(f"other_marker_occurrences={row['other_marker_occurrences']}")
            if row["pre_marker_sha256"] != ac.get("pre_marker_sha256") or row["post_marker_sha256"] != ac.get("post_marker_sha256"):
                fails.append("acquire witness sha != capture witness sha")
            if row["marker_fstype"] not in ("tmpfs", "ramfs"):
                fails.append(f"marker_fstype={row['marker_fstype']!r}")
            if row["acquire_coverage_ok"] is not True:
                fails.append("coverage_ok false")
            if row["acquire_hash_match"] is not True:
                fails.append("acquire hash_match false")
            row["failure_reasons"] = "; ".join(fails)
            row["pass"] = len(fails) == 0
            d2_rows.append(row)
    d2_cols = ["trial", "capture_rc", "proof_rc", "fork_rc", "acquire_rc", "pass", "point_id", "marker_sha256",
               "pre_marker_sha256", "post_marker_sha256", "marker_fstype", "pre_marker_planted", "post_marker_planted",
               "point_proof_memory_resumed", "point_proof_proof_ok", "point_proof_teardown_ok",
               "branch_token_unique", "branch_token_found_in_fork", "branch_token_found_in_original",
               "sibling_discovery_ok", "siblings_checked", "point_proof_ok_fork", "pre_marker_ok",
               "post_marker_absent", "point_in_time_ok", "pre_marker_occurrences", "post_marker_occurrences",
               "marker_occurrences", "other_marker_occurrences", "provenance_marker_ok", "acquire_tool",
               "acquire_tool_version", "acquire_size_bytes", "acquire_hash_match", "acquire_coverage_ok",
               "acquire_point_id", "fork_branch_token_sha256", "acquire_branch_token_sha256", "failure_reasons"]
    write_csv(os.path.join(base, "d2_witness.csv"), d2_cols, d2_rows)
    d2_ver = jload(os.path.join(base, "d2-verify-anchored.json"), {}) or {}
    d2_pass = len(d2_rows) == 20 and all(r["pass"] for r in d2_rows)
    out["d2"] = {
        "n": len(d2_rows), "pass_count": sum(1 for r in d2_rows if r["pass"]),
        "pass": d2_pass,
        "verdict": "PASS" if d2_pass else ("INCONCLUSIVE" if len(d2_rows) < 20 else "FAIL"),
        "checks": {
            "pre_marker_ok": sum(1 for r in d2_rows if r["pre_marker_ok"] is True),
            "post_marker_absent": sum(1 for r in d2_rows if r["post_marker_absent"] is True),
            "point_in_time_ok": sum(1 for r in d2_rows if r["point_in_time_ok"] is True),
            "branch_token_unique": sum(1 for r in d2_rows if r["branch_token_unique"] is True),
            "sibling_discovery_ok": sum(1 for r in d2_rows if r["sibling_discovery_ok"] is True),
            "zero_other_markers": sum(1 for r in d2_rows if r["other_marker_occurrences"] == 0),
        },
        "ledger_verify_anchored_rc": rtext(os.path.join(base, "d2-verify-anchored.rc")),
        "ledger_verify_anchored": {k: d2_ver.get(k) for k in ("ok", "anchored", "externally_anchored", "entries")},
        "anchor_rc": rtext(os.path.join(base, "d2-anchor.rc")),
        "stats": {m: stats([r.get(m) for r in d2_rows]) for m in ("acquire_size_bytes",)},
    }
    # --- matched ---
    matched = jload(os.path.join(base, "matched-summary.json"), {}) or {}
    if not matched:
        for d in reversed(run_dirs):
            cand = os.path.join(base, d, "fork_vs_cold_summary.json")
            if os.path.exists(cand):
                matched = jload(cand, {}) or {}
                break
    arms = matched.get("arms", {}) or {}
    fork_arm = arms.get("fork", {}) or {}
    cold_arm = arms.get("cold", {}) or {}
    m_pass = fork_arm.get("n") == 20 and fork_arm.get("ok") == 20 and cold_arm.get("n") == 20 and cold_arm.get("ok") == 20
    out["matched"] = {
        "n": {"fork": fork_arm.get("n"), "cold": cold_arm.get("n")},
        "ok": {"fork": fork_arm.get("ok"), "cold": cold_arm.get("ok")},
        "pass": m_pass,
        "verdict": "PASS" if m_pass else ("INCONCLUSIVE" if (fork_arm.get("n") or 0) + (cold_arm.get("n") or 0) < 40 else "FAIL"),
        "fork": fork_arm, "cold": cold_arm,
        "run_rc": rtext(os.path.join(base, "matched-run.rc")),
        "source": matched.get("csv", ""),
    }
    write_json(os.path.join(base, "rel_summary.json"), out)
    return out


def main():
    what = sys.argv[1] if len(sys.argv) > 1 else "all"
    res = {}
    if what in ("all", "cold"):
        res["cold_boot"] = cold_boot(os.path.join(FINAL, "cold_boot"))
    if what in ("all", "containment"):
        res["containment"] = containment(os.path.join(FINAL, "containment"))
    if what in ("all", "rel"):
        res["rel"] = rel(os.path.join(FINAL, "rel"))
    print(json.dumps(res, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
