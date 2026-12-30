#!/usr/bin/env python3
"""Independent recomputation of headline numbers from raw artifacts (FINAL-AUDIT).

Reads only committed raw artifacts under results/, evidence/ and viewer/dist and
checks the numbers quoted in docs/claims.md, docs/evidence-program.md, README.md
and docs/submission.md. Writes results/boxd/final-audit/recompute.json.
"""
import csv
import json
import math
import os
import statistics
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def path(*parts):
    return os.path.join(ROOT, *parts)


def rows(p):
    with open(path(p), newline="") as f:
        return list(csv.DictReader(f))


def p95_nearest(vals):
    vals = sorted(float(v) for v in vals)
    if not vals:
        return None
    k = max(1, math.ceil(0.95 * len(vals)))
    return vals[k - 1]


def stats(vals):
    vals = [float(v) for v in vals if v not in ("", None, "None")]
    if not vals:
        return None
    return {
        "n": len(vals),
        "min": min(vals),
        "median": statistics.median(vals),
        "p95": p95_nearest(vals),
        "max": max(vals),
    }


def truthy(v):
    return str(v).strip().lower() in ("true", "1", "yes")


out = {"checks": [], "computed": {}}


def check(section, name, got, expected, note=""):
    ok = got == expected
    out["checks"].append(
        {"section": section, "name": name, "got": got, "expected": expected, "ok": ok, "note": note}
    )
    return ok


# ---------------------------------------------------------------------------
# twin-a OCI evidence (v0.1.26, results/boxd/*.csv)
# ---------------------------------------------------------------------------
cf = rows("results/boxd/capture_fork.csv")
cf_ep = [r for r in cf if r["trial_id"].startswith("ep-cf-")]
cf_cap = [r for r in cf_ep if r["run_kind"] == "capture"]
cf_fork = [r for r in cf_ep if r["run_kind"] == "fork"]
out["computed"]["capture_fork"] = {
    "ep_rows": len(cf_ep),
    "captures": len(cf_cap),
    "forks": len(cf_fork),
    "capture_pause_ms": stats([r["capture_pause_ms"] for r in cf_cap]),
    "point_ready_ms": stats([r["point_ready_ms"] for r in cf_cap]),
    "fork_start_ms": stats([r["fork_start_ms"] for r in cf_fork]),
    "steal": sorted(set(r["cpu_steal_pct"] for r in cf_cap)),
}
s = out["computed"]["capture_fork"]
check("C1", "captures", s["captures"], 100)
check("C1", "forks", s["forks"], 100)
check("C1", "capture_pause median/p95/max", (s["capture_pause_ms"]["median"], s["capture_pause_ms"]["p95"], s["capture_pause_ms"]["max"]), (5, 8, 9))
check("C1", "point_ready median/p95/max", (s["point_ready_ms"]["median"], s["point_ready_ms"]["p95"], s["point_ready_ms"]["max"]), (41, 70, 596))
check("C3", "fork_start median/p95/max", (s["fork_start_ms"]["median"], s["fork_start_ms"]["p95"], s["fork_start_ms"]["max"]), (98, 121, 141))

acq = rows("results/boxd/acquisition.csv")
aa = [r for r in acq if r["trial_id"].startswith("ep-aa-")]
out["computed"]["acquisition_legacy"] = {
    "rows": len(aa),
    "hash_match_true": sum(1 for r in aa if truthy(r["hash_match"])),
    "marker_ok_true": sum(1 for r in aa if truthy(r["provenance_marker_ok"])),
    "wall_ms": stats([r["wall_ms"] for r in aa]),
    "sizes": sorted(set(r["dump_size_bytes"] for r in aa)),
    "tools": sorted(set(r["tool"] + " " + r["tool_version"] for r in aa)),
}
s = out["computed"]["acquisition_legacy"]
check("C2-legacy", "rows", s["rows"], 20)
check("C2-legacy", "hash_match", s["hash_match_true"], 20)
check("C2-legacy", "marker_ok", s["marker_ok_true"], 20)
check("C2-legacy", "size", s["sizes"], ["2147086368"])
check("C2-legacy", "wall median/p95/max", (round(s["wall_ms"]["median"]), s["wall_ms"]["p95"], s["wall_ms"]["max"]), (30666, 33571, 33995), "median 30665.5 rounded to 30,666")

an = rows("results/boxd/analysis.csv")
an_ep = [r for r in an if r["trial_id"].startswith("ep-aa-")]
out["computed"]["analysis_legacy"] = {
    "rows": len(an_ep),
    "gt_true": sum(1 for r in an_ep if truthy(r["ground_truth_match"])),
    "banner": sum(1 for r in an_ep if truthy(r["banner_match"])),
    "pslist": sum(1 for r in an_ep if truthy(r["pslist_match"])),
    "bash": sum(1 for r in an_ep if truthy(r["bash_match"])),
    "sockstat": sum(1 for r in an_ep if truthy(r["sockstat_match"])),
    "malfind": sum(1 for r in an_ep if r["malfind_expected"] == "empty"),
    "yara": sum(1 for r in an_ep if int(float(r["yara_hits"] or 0)) >= 1),
    "failed_sockstat": sorted(r["trial_id"] for r in an_ep if not truthy(r["sockstat_match"])),
    "wall_ms": stats([r["wall_ms"] for r in an_ep]),
    "peak_rss_kb": stats([r["peak_rss_kb"] for r in an_ep]),
}
s = out["computed"]["analysis_legacy"]
check("C4-legacy", "rows", s["rows"], 20)
check("C4-legacy", "ground_truth_match", s["gt_true"], 15)
check("C4-legacy", "banner/pslist/bash/malfind/yara", (s["banner"], s["pslist"], s["bash"], s["malfind"], s["yara"]), (20, 20, 20, 20, 20))
check("C4-legacy", "failed sockstat rows", s["failed_sockstat"], ["ep-aa-004", "ep-aa-005", "ep-aa-016", "ep-aa-017", "ep-aa-019"])
check("C4-legacy", "wall median s", round(s["wall_ms"]["median"] / 1000.0, 1), 70.6)
check("C4-legacy", "peak RSS MiB max", round(s["peak_rss_kb"]["max"] / 1024.0, 1), 2061.9)

rp = rows("results/boxd/replay.csv")
out["computed"]["replay"] = {
    "runs": len(rp),
    "r1_attempts": sum(int(r["r1_attempts"]) for r in rp),
    "r1_answered": sum(int(r["r1_answered"]) for r in rp),
    "r2_attempts": sum(int(r["r2_attempts"]) for r in rp),
    "r2_answered": sum(int(r["r2_answered"]) for r in rp),
    "r1b_attempts": sum(int(r["r1b_attempts"]) for r in rp),
    "r1b_answered": sum(int(r["r1b_answered"]) for r in rp),
    "differential_ok": sum(1 for r in rp if truthy(r["differential_ok"])),
    "conntrack": sorted(set(r["conntrack_method"] for r in rp)),
    "r2_attempts_range": (min(int(r["r2_attempts"]) for r in rp), max(int(r["r2_attempts"]) for r in rp)),
    "r1b_attempts_range": (min(int(r["r1b_attempts"]) for r in rp), max(int(r["r1b_attempts"]) for r in rp)),
}
s = out["computed"]["replay"]
check("C5", "runs", s["runs"], 20)
check("C5", "differential_ok", s["differential_ok"], 20)
check("C5", "R1 attempts/answered", (s["r1_attempts"], s["r1_answered"]), (60, 0))
check("C5", "R2 attempts/answered", (s["r2_attempts"], s["r2_answered"]), (123, 129))
check("C5", "R1b attempts/answered", (s["r1b_attempts"], s["r1b_answered"]), (122, 126))

ct = rows("results/boxd/containment.csv")
out["computed"]["containment_legacy"] = {
    "runs": len(ct),
    "curl_blocked": sum(1 for r in ct if r["curl_internet"] == "blocked_timeout"),
    "dns_nxdomain": sum(1 for r in ct if r["dns_result"] == "nxdomain"),
    "health_200": sum(1 for r in ct if r["original_http_health"] == "200"),
    "peer_reachable": sum(1 for r in ct if truthy(r["same_network_peer_reachable"])),
    "running": sum(1 for r in ct if truthy(r["original_still_running"])),
}
s = out["computed"]["containment_legacy"]
check("C6-legacy", "runs", s["runs"], 20)
check("C6-legacy", "curl/dns/health/peer/running", (s["curl_blocked"], s["dns_nxdomain"], s["health_200"], s["peer_reachable"], s["running"]), (20, 20, 20, 20, 20))

rm = rows("results/boxd/remediation.csv")
out["computed"]["remediation_legacy"] = {
    "runs": len(rm),
    "differential": sum(1 for r in rm if truthy(r["probe_differential_ok"])),
    "original_untouched": sum(1 for r in rm if truthy(r["original_untouched"])),
    "rollback": sum(1 for r in rm if truthy(r["rollback_ok"])),
    "probe_pairs": sorted(set(r["probe_patched_result"] + "/" + r["probe_unpatched_result"] for r in rm)),
}
s = out["computed"]["remediation_legacy"]
check("C7-legacy", "differential/untouched/rollback", (s["differential"], s["original_untouched"], s["rollback"]), (20, 20, 20))
check("C7-legacy", "probe pairs", s["probe_pairs"], ["beacon_absent_app_200/beacon_present_app_200"])

# ---------------------------------------------------------------------------
# hardening evidence (twin-a OCI + twin-b EFI, 2026-12-30)
# ---------------------------------------------------------------------------
hc = rows("results/boxd/hardening/coverage/coverage_matrix.csv")
out["computed"]["hardening_coverage"] = {
    "n": len(hc),
    "distinct_sha": len(set(r["sha256_in_fork"] for r in hc)),
    "full_zero": sum(1 for r in hc if r["coverage"] == "every_byte_of_system_ram_including_zero_pages"),
    "omitted_zero": sum(1 for r in hc if int(r["omitted_ranges_count"]) == 0),
    "elided_zero": sum(1 for r in hc if int(r["zero_chunks_elided_count"]) == 0),
    "sizes": sorted(set(r["size_bytes"] for r in hc)),
    "sysram": sorted(set(r["system_ram_bytes"] for r in hc)),
    "records": sorted(set(r["record_count"] for r in hc)),
    "wall_ms": stats([r["wall_ms"] for r in hc]),
    "copyout_ms": stats([r["copyout_ms"] for r in hc]),
    "marker_occ": stats([r["marker_occurrences"] for r in hc]),
    "other_marker": stats([r["other_marker_occurrences"] for r in hc]),
}
s = out["computed"]["hardening_coverage"]
check("C2", "n/full_zero/distinct", (s["n"], s["full_zero"], s["distinct_sha"]), (20, 20, 20))
check("C2", "size = sysram + 96", (s["sizes"], s["sysram"]), (["2147085408"], ["2147085312"]))
check("C2", "records", s["records"], ["3"])
check("C2", "wall min/median/p95/max", (s["wall_ms"]["min"], s["wall_ms"]["median"], s["wall_ms"]["p95"], s["wall_ms"]["max"]), (40093, 41635, 59652, 59820))
check("C2", "copyout min/median/p95/max", (s["copyout_ms"]["min"], s["copyout_ms"]["median"], s["copyout_ms"]["p95"], s["copyout_ms"]["max"]), (5880, 7257, 18971, 19073))
check("C2", "marker range", (s["marker_occ"]["min"], s["marker_occ"]["max"], s["other_marker"]["max"]), (29, 170, 0))

hcb = rows("results/boxd/hardening/cold_boot/cold_boot.csv")
out["computed"]["hardening_cold_boot"] = {
    "n": len(hcb),
    "pass": sum(1 for r in hcb if truthy(r["pass"])),
    "cold_yara_zero": sum(1 for r in hcb if int(r["cold_yara_rule_hits"]) == 0),
    "cold_yara_x_zero": sum(1 for r in hcb if int(r["cold_yara_x_rule_hits"]) == 0),
    "pslist_beacon_zero": sum(1 for r in hcb if int(r["cold_pslist_beacon_rows"]) == 0),
    "marker_zero": sum(1 for r in hcb if truthy(r["marker_zero"])),
    "hash_match": sum(1 for r in hcb if truthy(r["cold_hash_match"])),
    "boot_id_changed": sum(1 for r in hcb if truthy(r["cold_boot_id_changed"])),
    "duration_s": stats([r["duration_s"] for r in hcb]),
    "dump_size": stats([r["cold_dump_size_bytes"] for r in hcb]),
    "yara_wall": stats([r["cold_yara_wall_ms"] for r in hcb]),
    "yara_x_wall": stats([r["cold_yara_x_wall_ms"] for r in hcb]),
    "pslist_rows": stats([r["cold_pslist_rows"] for r in hcb]),
    "created_with_point_values": sorted(set(r["cold_created_with_point"] for r in hcb)),
    "boot_kind_values": sorted(set(r["boot_kind"] for r in hcb)),
    "memory_backing_values": sorted(set(r["memory_backing"] for r in hcb)),
    "point_id_values": sorted(set(r["point_id"] for r in hcb)),
}
s = out["computed"]["hardening_cold_boot"]
check("C7", "cold n/pass/yara0/yarax0/pslist0/marker0/hash/bootid", (s["n"], s["pass"], s["cold_yara_zero"], s["cold_yara_x_zero"], s["pslist_beacon_zero"], s["marker_zero"], s["hash_match"], s["boot_id_changed"]), (20, 20, 20, 20, 20, 20, 20, 20))
check("C7", "cold duration min/median/max", (s["duration_s"]["min"], s["duration_s"]["median"], s["duration_s"]["max"]), (105, 112, 117))
check("C7", "cold dump size min/median/max", (s["dump_size"]["min"], s["dump_size"]["median"], s["dump_size"]["max"]), (885044928, 1002485664, 1103149152))
check("C7", "yara median", s["yara_wall"]["median"], 1176.5)
check("C7", "yara_x median", s["yara_x_wall"]["median"], 145.0)
check("C7", "pslist rows min/max", (s["pslist_rows"]["min"], s["pslist_rows"]["max"]), (100, 109))
check("C7", "provenance values", (s["created_with_point_values"], s["boot_kind_values"], s["memory_backing_values"], s["point_id_values"]), (["False"], ["cold"], ["fresh_anonymous"], [""]))

hct = rows("results/boxd/hardening/containment/containment_matrix.csv")
out["computed"]["hardening_containment"] = {
    "n": len(hct),
    "pass": sum(1 for r in hct if truthy(r["pass"])),
    "flip_ms": stats([r["flip_ms"] for r in hct]),
    "unplug_ms": stats([r["unplug_ms"] for r in hct]),
    "net_devices_after_unplug": sorted(set(r["net_devices_after_unplug"] for r in hct)),
    "restore_distinct": len(set(r["restore_network_id"] for r in hct)),
    "restore_ok": sum(1 for r in hct if truthy(r["restore_ok"])),
    "file_hash_unchanged": sum(1 for r in hct if truthy(r["file_hash_unchanged"])),
    "pid_unchanged": sum(1 for r in hct if truthy(r["pid_unchanged"])),
    "c2_hits_during": stats([r["c2_hits_during"] for r in hct]),
}
s = out["computed"]["hardening_containment"]
check("C6", "contain n/pass/restore/hash/pid", (s["n"], s["pass"], s["restore_ok"], s["file_hash_unchanged"], s["pid_unchanged"]), (20, 20, 20, 20, 20))
check("C6", "flip min/max", (s["flip_ms"]["min"], s["flip_ms"]["max"]), (4, 7))
check("C6", "unplug min/max", (s["unplug_ms"]["min"], s["unplug_ms"]["max"]), (4, 8))
check("C6", "net devices after unplug", s["net_devices_after_unplug"], ["0"])
check("C6", "restore distinct networks", s["restore_distinct"], 20)
check("C6", "c2 hits during min/max", (s["c2_hits_during"]["min"], s["c2_hits_during"]["max"]), (7, 11))

hi = rows("results/boxd/hardening/isolation/isolation_matrix.csv")
hctl = rows("results/boxd/hardening/isolation/controls.csv")
out["computed"]["hardening_isolation"] = {
    "n": len(hi),
    "network_fresh": sum(1 for r in hi if truthy(r["network_fresh"])),
    "members_one": sum(1 for r in hi if r["network_members"] == "1"),
    "ports_zero": sum(1 for r in hi if r["public_port_count"] == "0"),
    "egress_none": sum(1 for r in hi if r["egress"] == "eth0=none"),
    "dns_fail": sum(1 for r in hi if r["dns_example_com"] == "FAIL"),
    "local_200": sum(1 for r in hi if "200" in r["local_service"]),
    "controls_n": len(hctl),
    "controls_kinds": sorted(set(r["kind"] for r in hctl)),
}
s = out["computed"]["hardening_isolation"]
check("C13", "n/fresh/members/ports/egress/dns/local", (s["n"], s["network_fresh"], s["members_one"], s["ports_zero"], s["egress_none"], s["dns_fail"], s["local_200"]), (20, 20, 20, 20, 20, 20, 20))
check("C13", "controls n/kinds", (s["controls_n"], s["controls_kinds"]), (9, ["freshall", "r1b", "r2"]))

# ---------------------------------------------------------------------------
# v0.1.27 fresh lab evidence (results/boxd/v127)
# ---------------------------------------------------------------------------
v = "results/boxd/v127"
vcf = rows(f"{v}/capture_fork/capture_fork.csv")
out["computed"]["v127_capture_fork"] = {
    "n": len(vcf),
    "pass": sum(1 for r in vcf if truthy(r["pass"])),
    "pause": stats([r["capture_pause_ms"] for r in vcf]),
    "point_ready": stats([r["point_ready_ms"] for r in vcf]),
    "pinned_wait": stats([r["pinned_wait_ms"] for r in vcf]),
    "fork_start": stats([r["fork_start_latency_ms"] for r in vcf]),
    "disk_copy": stats([r["fork_disk_copy_ms"] for r in vcf]),
    "guest_ready": stats([r["fork_guest_ready_ms"] for r in vcf]),
    "events": stats([r["capture_events_seen"] for r in vcf]),
    "network_fresh": sum(1 for r in vcf if truthy(r["network_fresh"])),
    "members_one": sum(1 for r in vcf if r["network_members"] == "1"),
    "ports_zero": sum(1 for r in vcf if r["public_port_count"] == "0"),
    "egress_none": sum(1 for r in vcf if r["egress"] == "eth0=none"),
    "collisions": sum(int(r["held_guard_region_collisions"]) for r in vcf),
    "target_unsure": sum(1 for r in vcf if truthy(r["held_guard_target_unsure"])),
    "guard_checked": sum(1 for r in vcf if truthy(r["held_guard_checked"])),
    "readback_ok": sum(1 for r in vcf if truthy(r["marker_readback_ok"])),
    "local_200": sum(1 for r in vcf if "200" in r["local_service"]),
}
s = out["computed"]["v127_capture_fork"]
check("C22-A", "n/pass", (s["n"], s["pass"]), (20, 20))
check("C22-A", "pause median/max", (s["pause"]["median"], s["pause"]["max"]), (5, 8))
check("C22-A", "point_ready median", s["point_ready"]["median"], 56.5)
check("C22-A", "pinned_wait median", s["pinned_wait"]["median"], 827.5)
check("C22-A", "fork_start median", s["fork_start"]["median"], 138.5)
check("C22-A", "disk_copy median", s["disk_copy"]["median"], 14.5)
check("C22-A", "guest_ready median", s["guest_ready"]["median"], 1441.5)
check("C22-A", "guard", (s["collisions"], s["target_unsure"], s["guard_checked"], s["readback_ok"]), (0, 0, 20, 20))

vco = rows(f"{v}/coverage/coverage_matrix.csv")
out["computed"]["v127_coverage"] = {
    "n": len(vco),
    "pass": sum(1 for r in vco if truthy(r["pass"])),
    "distinct": len(set(r["sha256_in_fork"] for r in vco)),
    "sizes": sorted(set(r["size_bytes"] for r in vco)),
    "sysram": sorted(set(r["system_ram_bytes"] for r in vco)),
    "records": sorted(set(r["record_count"] for r in vco)),
    "omitted": sorted(set(r["omitted_ranges_count"] for r in vco)),
    "elided": sorted(set(r["zero_chunks_elided_count"] for r in vco)),
    "coverage": sorted(set(r["coverage"] for r in vco)),
    "independent_check": sum(1 for r in vco if truthy(r["independent_check_ok"])),
    "wall_ms": stats([r["wall_ms"] for r in vco]),
    "copyout_ms": stats([r["copyout_ms"] for r in vco]),
    "duration_ms": stats([r["duration_ms"] for r in vco]),
    "tool": sorted(set(r["tool"] + " " + r["tool_version"] for r in vco)),
}
s = out["computed"]["v127_coverage"]
check("C22-B", "n/pass/distinct/indep", (s["n"], s["pass"], s["distinct"], s["independent_check"]), (20, 20, 20, 20))
check("C22-B", "size/sysram/records", (s["sizes"], s["sysram"], s["records"]), (["2143334496"], ["2143334400"], ["3"]))
check("C22-B", "coverage/omitted/elided", (s["coverage"], s["omitted"], s["elided"]), (["every_byte_of_system_ram_including_zero_pages"], ["0"], ["0"]))
check("C22-B", "wall min/median/p95/max", (s["wall_ms"]["min"], s["wall_ms"]["median"], s["wall_ms"]["p95"], s["wall_ms"]["max"]), (38146, 39843, 40600, 40856))
check("C22-B", "copyout min/median/p95/max", (s["copyout_ms"]["min"], s["copyout_ms"]["median"], s["copyout_ms"]["p95"], s["copyout_ms"]["max"]), (8556, 9392.5, 10373, 10450))

viso = rows(f"{v}/isolation/isolation_matrix.csv")
vctl = rows(f"{v}/isolation/controls.csv")
vcon = rows(f"{v}/containment/containment_matrix.csv")
out["computed"]["v127_isolation"] = {
    "iso_n": len(viso),
    "iso_pass": sum(1 for r in viso if truthy(r["pass"])),
    "ctl_n": len(vctl),
    "ctl_pass": sum(1 for r in vctl if truthy(r["pass"])),
    "con_n": len(vcon),
    "con_pass": sum(1 for r in vcon if truthy(r["pass"])),
    "flip_ms": stats([r["flip_ms"] for r in vcon]),
    "unplug_ms": stats([r["unplug_ms"] for r in vcon]),
    "con_duration_ms": stats([r["duration_ms"] for r in vcon]),
    "net_devices": sorted(set(r["net_devices_after_unplug"] for r in vcon)),
    "isolate_ok": sum(1 for r in vcon if truthy(r["isolate_ok"])),
    "restore_distinct": len(set(r["restore_network_id"] for r in vcon)),
    "file_hash_unchanged": sum(1 for r in vcon if truthy(r["file_hash_unchanged"])),
    "pid_unchanged": sum(1 for r in vcon if truthy(r["pid_unchanged"])),
}
s = out["computed"]["v127_isolation"]
check("C22-C", "iso/ctl/con", (s["iso_n"], s["iso_pass"], s["ctl_n"], s["ctl_pass"], s["con_n"], s["con_pass"]), (20, 20, 9, 9, 20, 20))
check("C22-C", "flip median/max", (s["flip_ms"]["median"], s["flip_ms"]["max"]), (6, 8))
check("C22-C", "unplug median/max", (s["unplug_ms"]["median"], s["unplug_ms"]["max"]), (5, 6))
check("C22-C", "contain duration min/median/p95/max", (s["con_duration_ms"]["min"], s["con_duration_ms"]["median"], s["con_duration_ms"]["p95"], s["con_duration_ms"]["max"]), (24090, 24258.5, 24484, 24648))
check("C22-C", "containment invariants", (s["net_devices"], s["isolate_ok"], s["restore_distinct"], s["file_hash_unchanged"], s["pid_unchanged"]), (["0"], 20, 20, 20, 20))

vcb = rows(f"{v}/cold_boot/cold_boot.csv")
vcb_trials = []
for i in range(1, len(vcb) + 1):
    rp = path(f"{v}/cold_boot/trial-{i:02d}/rem.json")
    if os.path.exists(rp):
        vcb_trials.append(json.load(open(rp)))
out["computed"]["v127_cold_boot"] = {
    "n": len(vcb),
    "pass": sum(1 for r in vcb if truthy(r["pass"])),
    "duration_s": stats([r["duration_s"] for r in vcb]),
    "marker_stop_ms": stats([t["yara_proof"]["marker"]["stop_ms"] for t in vcb_trials]),
    "guest_ready_ms": stats([t["yara_proof"]["cold_boot"]["guest_ready_ms"] for t in vcb_trials]),
    "avml_ms": stats([t["yara_proof"]["cold_boot"]["avml_wall_ms"] for t in vcb_trials]),
    "yara_ms": stats([t["yara_proof"]["cold_boot"]["yara"]["wall_ms"] for t in vcb_trials]),
    "yara_x_ms": stats([t["yara_proof"]["cold_boot"]["yara_x"]["wall_ms"] for t in vcb_trials]),
    "pslist_rows": stats([t["yara_proof"]["cold_boot"]["pslist_rows"] for t in vcb_trials]),
    "distinct_sha": len(set(r["cold_dump_sha256"] for r in vcb)),
    "yara_zero": sum(1 for r in vcb if int(r["cold_yara_rule_hits"]) == 0 and int(r["cold_yara_string_hits"]) == 0),
    "yara_x_zero": sum(1 for r in vcb if int(r["cold_yara_x_rule_hits"]) == 0 and int(r["cold_yara_x_string_hits"]) == 0),
    "pslist_beacon_zero": sum(1 for r in vcb if int(r["cold_pslist_beacon_rows"]) == 0),
    "marker_zero": sum(1 for r in vcb if truthy(r["marker_zero"])),
    "hash_match": sum(1 for r in vcb if truthy(r["cold_hash_match"])),
    "boot_id_changed": sum(1 for r in vcb if truthy(r["cold_boot_id_changed"])),
    "boot_kind": sorted(set(r["boot_kind"] for r in vcb)),
    "point_id": sorted(set(r["point_id"] for r in vcb)),
    "memory_backing": sorted(set(r["memory_backing"] for r in vcb)),
    "created_with_point": sorted(set(r["cold_created_with_point"] for r in vcb)),
    "network_fresh": sum(1 for r in vcb if truthy(r["cold_network_fresh"])),
    "members_one": sum(1 for r in vcb if r["cold_network_members"] == "1"),
    "public_ports": sorted(set(r["cold_public_ports"] for r in vcb)),
    "probe_pairs": sorted(set(r["probe_patched_result"] + "/" + r["probe_unpatched_result"] for r in vcb)),
}
s = out["computed"]["v127_cold_boot"]
check("C22-E", "n/pass/distinct", (s["n"], s["pass"], s["distinct_sha"]), (20, 20, 20))
check("C22-E", "duration min/median/p95/max", (s["duration_s"]["min"], s["duration_s"]["median"], s["duration_s"]["p95"], s["duration_s"]["max"]), (93, 108, 113, 113))
check("C22-E", "marker_stop min/median/p95/max", (s["marker_stop_ms"]["min"], s["marker_stop_ms"]["median"], s["marker_stop_ms"]["p95"], s["marker_stop_ms"]["max"]), (3867, 4274.5, 4900, 4982))
check("C22-E", "guest_ready min/median/p95/max", (s["guest_ready_ms"]["min"], s["guest_ready_ms"]["median"], s["guest_ready_ms"]["p95"], s["guest_ready_ms"]["max"]), (11515, 12540, 12935, 13136))
check("C22-E", "avml min/median/p95/max", (s["avml_ms"]["min"], s["avml_ms"]["median"], s["avml_ms"]["p95"], s["avml_ms"]["max"]), (29352, 42258, 43549, 44177))
check("C22-E", "yara median", s["yara_ms"]["median"], 1203.5)
check("C22-E", "yara_x median", s["yara_x_ms"]["median"], 139.5)
check("C22-E", "yara/yara_x/pslist/marker/hash/bootid", (s["yara_zero"], s["yara_x_zero"], s["pslist_beacon_zero"], s["marker_zero"], s["hash_match"], s["boot_id_changed"]), (20, 20, 20, 20, 20, 20))
check("C22-E", "provenance", (s["boot_kind"], s["point_id"], s["memory_backing"], s["created_with_point"], s["network_fresh"], s["members_one"], s["public_ports"]), (["cold"], [""], ["fresh_anonymous"], ["False"], 20, 20, ["0"]))
check("C22-E", "probe pairs", s["probe_pairs"], ["beacon_absent_app_200/beacon_present_app_200"])

vanc = json.load(open(path(f"{v}/anchors/summary.json")))
vt = rows(f"{v}/anchors/tamper-cases.csv")
out["computed"]["v127_anchors"] = {
    "primary": {k: vanc["primary"][k] for k in ("gen_time", "tsa_subject", "policy_oid", "token_sha256", "token_bytes", "tsa_root_sha256", "openssl_verify_ok")},
    "fallback": {k: {"gen_time": v["gen_time"], "token_bytes": v["token_bytes"], "anchored": v["anchored"], "openssl_verify_ok": v["openssl_verify_ok"]} for k, v in vanc["fallback_tsas"].items()},
    "verify_anchored": vanc["verify_anchored"],
    "verify_offline_unshare": vanc["verify_offline_unshare"],
    "verify_checkpoint_only": {k: vanc["verify_checkpoint_only"][k] for k in ("rc", "ok", "anchored", "externally_anchored", "warnings")},
    "tamper": [dict(r) for r in vt],
    "tamper_all_match": all(truthy(r["match"]) for r in vt),
}
s = out["computed"]["v127_anchors"]
check("C22-D", "primary genTime/token/root/bytes", (s["primary"]["gen_time"], s["primary"]["token_sha256"], s["primary"]["tsa_root_sha256"], s["primary"]["token_bytes"]), ("2026-12-30T10:28:48Z", "fc83b395d64ba7240e880f93099644543feb245ff1caf5d584f1ed03a3db0078", "e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2", 6637))
check("C22-D", "3 TSAs anchored+openssl", (len(s["fallback"]) + 1, all(x["anchored"] and x["openssl_verify_ok"] for x in s["fallback"].values())), (3, True))
check("C22-D", "tamper 6/6", (len(s["tamper"]), s["tamper_all_match"]), (6, True))
check("C22-D", "offline unshare rc0 ext", (s["verify_offline_unshare"]["rc"], s["verify_offline_unshare"]["externally_anchored"]), ("0", True))
check("C22-D", "checkpoint-only", (s["verify_checkpoint_only"]["rc"], s["verify_checkpoint_only"]["externally_anchored"]), ("0", False))

vtc = json.load(open(path(f"{v}/lab-preflight/toolchain-check.json")))
out["computed"]["v127_toolchain"] = {k: v["measured"] for k, v in vtc["checks"].items()}
check("C22-F", "checks ok", sum(1 for c in vtc["checks"].values() if c["ok"]), 25)
check("C22-F", "checks total", len(vtc["checks"]), 25)
check("C22-F", "avml measured", vtc["checks"]["avml_sha256"]["measured"], "6a8d375bf4d72046cdf40a9f81412b177f316d1f2197fcc2da81dae8d61931e5")
check("C22-F", "yara/yara_x/memcap", (vtc["checks"]["yara_sha256"]["measured"], vtc["checks"]["yara_x_sha256"]["measured"], vtc["checks"]["memcap_sha256"]["measured"]), ("ddb0887c8c5904b59d31f2d0ac4e3b758d4b54d3903527427b6cf64d2ecfa704", "5f50312c9f838956eff6c394fdcc6b684c9f4c50718e8086baccbb79871644f3", "1507377d85f362a92abaf0942c07bc4ad43813c1a2bdaf2eeed8f0746923f74f"))
check("C22-F", "efi_isf", vtc["checks"]["efi_isf_sha256"]["measured"], "dff0c8ea8c075b4502d333caa4f2687e3250f7c83ec25c32c00bfefc730670b3")
check("C22-F", "twin binary", vtc["checks"]["twin_sha256"]["measured"], "5573fb929de1e0fa864273c5918340d13aba9db443d846274faf8e7109dcc92a")

vloc = json.load(open(path(f"{v}/local/summary.json")))
vinc = json.load(open(path(f"{v}/incident/summary.json")))
out["computed"]["v127_local_incident"] = {
    "local": vloc["local"],
    "incidents": {k: {"pass": x["pass"], "entries": x["entries"], "replay_runs": x["replay_runs"], "gen_time": x["anchor"]["gen_time"], "token_sha256": x["anchor"]["token_sha256"], "token_bytes": x["anchor"]["token_bytes"], "verify_ok": x["verify"]["ok"], "externally_anchored": x["verify"]["externally_anchored"], "tamper": x["tamper_checks"]["tamper_detected"], "truncation": x["tamper_checks"]["truncation_detected"]} for k, x in vinc["incidents"].items()},
}
s = out["computed"]["v127_local_incident"]
check("C22-G", "cargo test 75/76", (vloc["local"]["cargo-test"]["passed"], vloc["local"]["cargo-test"]["failed"]), (75, 1))
check("C22-G", "tamper 26/27", (vloc["local"]["tamper-suite"]["passed"], vloc["local"]["tamper-suite"]["failed"]), (26, 1))
check("C22-G", "fmt/clippy/claims/demo rc0", (vloc["local"]["fmt"]["rc"], vloc["local"]["clippy"]["rc"], vloc["local"]["check_claims"]["rc"], vloc["local"]["demo-run"]["rc"]), ("0", "0", "0", "0"))
check("C22-G", "incidents", (len(s["incidents"]), all(x["pass"] and x["entries"] == 8 and x["verify_ok"] and x["externally_anchored"] and x["tamper"] and x["truncation"] for x in s["incidents"].values())), (2, True))

# ---------------------------------------------------------------------------
# fixtures (E-FIX-1..6) on twin-b EFI
# ---------------------------------------------------------------------------
fx = "results/boxd/fixtures"
e1 = json.load(open(path(f"{fx}/efix1/results.json")))
e1_rows = [json.load(open(path(f"{fx}/efix1/seed-{i:02d}.json"))) for i in range(1, 11)]
out["computed"]["efix1"] = {
    "n": e1["n_seeds"], "pass": e1["n_pass"], "fail": e1["n_fail"],
    "neg_controls": sum(1 for r in e1_rows for k, v in r["checks"].items() if k.startswith("nc_") and v) * 10 // 6 if all(sum(1 for k in r["checks"] if k.startswith("nc_") and r["checks"][k]) == 6 for r in e1_rows) else -1,
    "neg_controls_5": sum(1 for r in e1_rows if len(r["negative_controls"]) == 5) * 5,
    "neg_control_names": sorted({k for r in e1_rows for k in r["negative_controls"]}),
    "witness_steps": sorted(set(r["comparisons"]["witness_vs_orig"]["steps_compared"] for r in e1_rows)),
    "patched_steps": sorted(set(r["comparisons"]["patched_vs_benign"]["steps_compared"] for r in e1_rows)),
    "blind_idx": sorted(set(r["blind_step_index"] for r in e1_rows)),
    "blind_label": sorted(set(r["blind_label"] for r in e1_rows)),
    "orig_records": sorted(set(r["original"]["records"] for r in e1_rows)),
    "benign_records": sorted(set(r["runs"]["benign"]["records"] for r in e1_rows)),
    "patched_records": sorted(set(r["runs"]["patched"]["records"] for r in e1_rows)),
    "witness_records": sorted(set(r["runs"]["witness"]["records"] for r in e1_rows)),
    "checks_true": sum(1 for r in e1_rows for v in r["checks"].values() if v),
    "checks_total": sum(len(r["checks"]) for r in e1_rows),
    "capture_ms": stats([r["timings_ms"]["capture_ms"] for r in e1_rows]),
}
s = out["computed"]["efix1"]
check("E-FIX-1", "n/pass", (s["n"], s["pass"]), (10, 10))
check("E-FIX-1", "blind idx/label prefix", (s["blind_idx"], all(x.startswith("blind-retry-") for x in s["blind_label"])), ([5], True))
check("E-FIX-1", "witness/patched steps", (s["witness_steps"], s["patched_steps"]), ([12], [12]))
check("E-FIX-1", "records orig/witness/benign/patched", (s["orig_records"], s["witness_records"], s["benign_records"], s["patched_records"]), ([6], [6], [5], [5]))
check("E-FIX-1", "neg controls 50/50", s["neg_controls_5"], 50, "5 controls x 10 seeds; 6 nc_* sub-checks true per seed")

e2 = json.load(open(path(f"{fx}/efix2/results.json")))
e2_rows = [json.load(open(path(f"{fx}/efix2/seed-{i:02d}.json"))) for i in range(1, 11)]
out["computed"]["efix2"] = {
    "n": e2["n_seeds"], "pass": e2["n_pass"], "controls": e2["controls"],
    "checks_true": sum(1 for r in e2_rows for v in r["checks"].values() if v),
    "checks_total": sum(len(r["checks"]) for r in e2_rows),
    "warm_boot_id_same": sum(1 for r in e2_rows if r["identities"]["warm"]["boot_id"] == r["identities"]["victim"]["boot_id"]),
    "cold_boot_id_diff": sum(1 for r in e2_rows if r["identities"]["cold"]["boot_id"] != r["identities"]["victim"]["boot_id"]),
    "capture_ms": stats([r["timings_ms"]["capture_ms"] for r in e2_rows]),
    "warm_ready_ms": stats([r["timings_ms"]["warm_ready_ms"] for r in e2_rows]),
    "cold_ready_ms": stats([r["timings_ms"]["cold_ready_ms"] for r in e2_rows]),
}
s = out["computed"]["efix2"]
check("E-FIX-2", "n/pass/controls", (s["n"], s["pass"], s["controls"]["n_pass"]), (10, 10, 3))
check("E-FIX-2", "checks all true", (s["checks_true"], s["checks_total"]), (s["checks_total"], s["checks_total"]))
check("E-FIX-2", "boot ids", (s["warm_boot_id_same"], s["cold_boot_id_diff"]), (10, 10))
check("E-FIX-2", "capture range", (s["capture_ms"]["min"], s["capture_ms"]["max"]), (86, 204), "claims: 86-204 ms")
check("E-FIX-2", "warm ready range", (s["warm_ready_ms"]["min"], s["warm_ready_ms"]["max"]), (1601, 1764), "claims: 1.60-1.76 s")
check("E-FIX-2", "cold ready range", (s["cold_ready_ms"]["min"], s["cold_ready_ms"]["max"]), (11744, 12841), "claims: 11.7-12.8 s")
check("E-FIX-2", "cold ready median", s["cold_ready_ms"]["median"], 12237.5, "claims: median 12.2 s")

e3 = json.load(open(path(f"{fx}/efix3/results.json")))
e3_rows = [json.load(open(path(f"{fx}/efix3/seed-{i:02d}.json"))) for i in range(1, 11)]
out["computed"]["efix3"] = {
    "n": e3["n_seeds"], "pass": e3["n_pass"],
    "cross_seed": e3["cross_seed_different_request"]["n_pass"],
    "cross_seed_n": e3["cross_seed_different_request"]["n"],
    "cross_seed_step": sorted(set(r["first_divergence"]["step_index"] for r in e3["cross_seed_different_request"]["rows"])),
    "cross_seed_field": sorted(set(r["first_divergence"]["field"] for r in e3["cross_seed_different_request"]["rows"])),
    "preseed_step": sorted(set(r["diffs"]["a_vs_c_preseed"]["first_divergence"]["step_index"] for r in e3_rows)),
    "patched_step": sorted(set(r["diffs"]["a_vs_d_patched"]["first_divergence"]["step_index"] for r in e3_rows)),
    "patched_field": sorted(set(r["diffs"]["a_vs_d_patched"]["first_divergence"]["field"] for r in e3_rows)),
    "ab_identical": sum(1 for r in e3_rows if r["checks"]["a_b_identical"]),
}
s = out["computed"]["efix3"]
check("E-FIX-3", "n/pass/cross", (s["n"], s["pass"], s["cross_seed"]), (10, 10, 9))
check("E-FIX-3", "steps", (s["preseed_step"], s["patched_step"], s["cross_seed_step"], s["cross_seed_field"]), ([0], [5], [1], ["request"]))
check("E-FIX-3", "a/b identical", s["ab_identical"], 10)

e4 = json.load(open(path(f"{fx}/efix4/results.json")))
out["computed"]["efix4"] = {
    "n_rows": e4["n_rows"], "pass": e4["n_pass"], "fail": e4["n_fail"],
    "controls_n": e4["controls"]["n"], "controls_pass": e4["controls"]["n_pass"],
    "verdicts": sorted(set(r["verdict"] for r in e4["rows"])),
    "kinds": e4["kinds"],
    "replays_min": min(r["replays_used"] for r in e4["rows"]),
    "replays_max": max(r["replays_used"] for r in e4["rows"]),
    "budget": e4["budget"],
    "subsets_equal": sum(1 for r in e4["rows"] if r["proper_valid_subsets_tested"] == r["proper_valid_subsets_total"]),
    "cand_eq_intended": sum(1 for r in e4["rows"] if r["candidate"] == r["intended_minimal_event_ids"]),
    "control_verdicts": {r["control"]: (r.get("verdict") or ("dependency_closed=%s" % r.get("dependency_closed"))) for r in e4["controls"]["rows"]},
    "controls_expectation_ok": sum(1 for r in e4["controls"]["rows"] if r.get("expectation_ok")),
}
s = out["computed"]["efix4"]
check("E-FIX-4", "rows/pass/controls", (s["n_rows"], s["pass"], s["controls_pass"]), (20, 20, 7))
check("E-FIX-4", "all 1-minimal", s["verdicts"], ["1-minimal"])
check("E-FIX-4", "replays 28-54 of 200", (s["replays_min"], s["replays_max"], s["budget"]), (28, 54, 200))
check("E-FIX-4", "subsets/candidate", (s["subsets_equal"], s["cand_eq_intended"]), (20, 20))

e6 = json.load(open(path(f"{fx}/efix6/results.json")))
e6_rows = [json.load(open(path(f"{fx}/efix6/seed-{i:02d}.json"))) for i in range(1, 11)]
out["computed"]["efix6"] = {
    "n": e6["n_seeds"], "pass": e6["n_pass"], "controls": e6["controls"],
    "identity": e6["identity_observations"],
    "probes": {k: sorted(set(r["network_probes"][k] for r in e6_rows)) for k in e6_rows[0]["network_probes"]},
}
s = out["computed"]["efix6"]
check("E-FIX-6", "n/pass/controls", (s["n"], s["pass"], s["controls"]["n_pass"]), (10, 10, 3))
check("E-FIX-6", "identity", (s["identity"]["addresses_distinct"], s["identity"]["macs_distinct"], s["identity"]["hostnames_distinct"], s["identity"]["machine_ids_distinct"]), (10, 10, 0, 0))
check("E-FIX-6", "probes b->a/c->a/a->b 0, b->self 200", (s["probes"]["b_to_a_http"], s["probes"]["c_to_a_http"], s["probes"]["a_to_b_http"], s["probes"]["b_self_http"]), ([0], [0], [0], [200]))

# ---------------------------------------------------------------------------
# incident runs + quickstart
# ---------------------------------------------------------------------------
for name in ["inc-2", "inc-3", "inc-4", "inc-5"]:
    p = path(f"results/boxd/incident/{name}/summary.json")
    if not os.path.exists(p):
        out["computed"][f"incident_{name}"] = None
        continue
    s = json.load(open(p))
    led = [json.loads(l) for l in open(path(f"results/boxd/incident/{name}/ledger.jsonl")) if l.strip()]
    kinds = [e.get("kind") for e in led]
    out["computed"][f"incident_{name}"] = {
        "case": s.get("case"), "pass": s.get("pass"), "entries": len(led), "kinds": kinds,
        "anchor": (s.get("anchor") or {}).get("gen_time") if isinstance(s.get("anchor"), dict) else None,
        "verify": s.get("ledger", {}).get("verify", {}).get("externally_anchored") if isinstance(s.get("ledger"), dict) else None,
    }
    check("C21", f"{name} entries", len(led), 8)
    check("C21", f"{name} kinds has no point.proof", "point.proof" in kinds, False)

qs = json.load(open(path("results/boxd/quickstart/summary.json")))
qs_led = [json.loads(l) for l in open(path("results/boxd/quickstart/ledger.jsonl")) if l.strip()]
out["computed"]["quickstart"] = {
    "case": qs.get("case"), "pass": qs.get("pass"), "entries": len(qs_led),
    "kinds": [e.get("kind") for e in qs_led],
    "anchor": (qs.get("anchor") or {}).get("gen_time") if isinstance(qs.get("anchor"), dict) else None,
    "verify": qs.get("ledger", {}).get("verify") if isinstance(qs.get("ledger"), dict) else None,
}
check("E14", "quickstart entries", len(qs_led), 8)
check("E14", "quickstart kinds no point.proof", "point.proof" in out["computed"]["quickstart"]["kinds"], False)

# ---------------------------------------------------------------------------
# prior-art field scan
# ---------------------------------------------------------------------------
scan_path = path("results/prior-art/virtax-repos-scan-2026-12-30.json")
if os.path.exists(scan_path):
    scan = json.load(open(scan_path))
    out["computed"]["prior_art"] = {
        "total_count": scan.get("total_count"),
        "fetched": len(scan.get("repos") or scan.get("items") or scan.get("repositories") or []),
        "keys": list(scan.keys()),
    }
    check("C-headline", "prior-art total_count 155", scan.get("total_count"), 155)

# ---------------------------------------------------------------------------
# viewer dist cases
# ---------------------------------------------------------------------------
viewer = {}
for bundle in sorted(os.listdir(path("viewer/dist"))):
    if bundle.endswith(".bundle.json"):
        b = json.load(open(path("viewer/dist", bundle)))
        led = (b.get("ledger") or {}).get("entries") or (b.get("ledger") or {}).get("records") or []
        viewer[bundle] = {
            "entries": len(led),
            "case_id": b.get("case", {}).get("id") or b.get("case_id"),
            "verification": (b.get("verification") or {}).get("status") or (b.get("verification") or {}).get("state"),
        }
out["computed"]["viewer_dist"] = viewer

# ---------------------------------------------------------------------------
# P0 anchors (C8) and incident details (C21)
# ---------------------------------------------------------------------------
for tsa, exp in [
    ("p0", ("2026-12-30T07:42:56Z", 6637, "b3d1bfb48b1d2668fc3fd21dd6e523be2b11b618907e882f54f4f9a5e1240fdc")),
    ("digicert", ("2026-12-30T07:43:01Z", 6007, "a73ae5e596e0289b335ae2db384e61e34874756892e2b3fd677dbd1f3c1c0506")),
    ("freetsa", ("2026-12-30T07:43:02Z", 4662, "338fc5bb16cde17414d121520132f025d93b5d9c9a3e4b55700b77bf0ece2fe7")),
]:
    m = json.load(open(path(f"results/boxd/hardening/anchors/{tsa}/checkpoint.anchor.json")))
    out["computed"][f"p0_anchor_{tsa}"] = m
    check("C8", f"{tsa} gen_time/bytes/token", (m["gen_time"], m["token_bytes"], m["token_sha256"]), exp)
    check("C8", f"{tsa} checkpoint c7cd6af1", m["checkpoint_hash"], "c7cd6af113ffb8e90ad08267b0c73cf315eff5d72ef8d5cf1122e3a9f5499f90")
check("C8", "openssl ts verify 3/3", all("Verification: OK" in open(path(f"results/boxd/hardening/anchors/{t}/openssl-verify.txt")).read() for t in ("p0", "digicert", "freetsa")), True)

for name, exp in {
    "inc-4": {"pause": 4, "fork": 251, "guest": 1463, "dump_size": 2143334496, "dump_sha_prefix": "51517f21", "dump_sha_suffix": "7fff01", "wall": 45827, "copyout": 10263, "cov_prefix": "5170461f", "ana_wall": 71025, "pslist": 111, "bash": 8, "sockstat": 231, "malfind": 0, "yara_rules": 1, "yara_strings": 10816, "replay_runs": 1, "flip": 8, "cold_dump": 985708416, "cold_avml": 30366, "cold_copyout": 5390, "cold_pslist": 106, "gen_time": "2026-12-30T08:25:08Z", "token_bytes": 6635, "head": "e4e6fdba", "root": "a1fdc872", "key_fp": "9c9b786f1f584d45"},
    "inc-5": {"pause": 6, "fork": 219, "guest": 1429, "dump_size": 2143334496, "dump_sha_prefix": "a3abaeea", "dump_sha_suffix": "2e2a8f", "wall": 46463, "copyout": 12937, "cov_prefix": "ac48c2f3", "ana_wall": 72185, "pslist": 112, "bash": 8, "sockstat": 231, "malfind": 0, "yara_rules": 1, "yara_strings": 10623, "replay_runs": 2, "flip": 5, "cold_dump": 1019262912, "cold_avml": 30993, "cold_copyout": 6781, "cold_pslist": 104, "gen_time": "2026-12-30T08:30:58Z", "token_bytes": 6636, "head": "f929c25f", "root": "c8583f22", "key_fp": "723f6586daef3e4f"},
}.items():
    s = json.load(open(path(f"results/boxd/incident/{name}/summary.json")))
    st = s["stages"]
    an = st["analyze"]
    f = an["findings"]
    rm = st["remediate"]
    yp = rm.get("yara_proof") or {}
    cb = yp.get("cold_boot") or {}
    acq = st["acquire"]
    got = {
        "pause": st["capture"]["capture_pause_ms"], "fork": st["fork_acquisition"]["start_latency_ms"],
        "guest": st["fork_acquisition"]["guest_ready_ms"], "dump_size": an["dump_size_bytes"],
        "dump_sha_prefix": an["dump_sha256"][:8], "dump_sha_suffix": an["dump_sha256"][-6:],
        "wall": acq["wall_ms"], "copyout": acq["copyout_ms"], "cov_prefix": acq["coverage_sha256"][:8],
        "ana_wall": an["wall_ms"], "pslist": f["pslist_rows"], "bash": f["bash_rows"],
        "sockstat": f["sockstat_rows"], "malfind": f["malfind_rows"],
        "yara_rules": f["yara_rule_hits"], "yara_strings": f["yara_string_hits"],
        "replay_runs": int(st["replay"]["differential_runs"].split("/")[0]),
        "flip": st["contain"]["flip_ms"], "cold_dump": cb.get("dump_size_bytes"),
        "cold_avml": cb.get("avml_wall_ms"), "cold_copyout": cb.get("copyout_ms"),
        "cold_pslist": cb.get("pslist_rows"), "gen_time": s["ledger"]["anchor"]["gen_time"],
        "token_bytes": s["ledger"]["anchor"]["token_bytes"],
        "head": s["ledger"]["verify"]["head_hash"][:8], "root": s["ledger"]["verify"]["merkle_root"][:8],
        "key_fp": s["ledger"]["verify"]["key_fp"],
    }
    out["computed"][f"incident_{name}_detail"] = got
    for k, v in exp.items():
        check("C21", f"{name} {k}", got[k], v)
    check("C21", f"{name} verify ok/anchored/external/entries", (s["ledger"]["verify"]["ok"], s["ledger"]["verify"]["anchored"], s["ledger"]["verify"]["externally_anchored"], s["ledger"]["verify"]["entries"]), (True, True, True, 8))
    check("C21", f"{name} cold provenance", (cb.get("created_with_point"), cb.get("boot_id_changed"), cb.get("pslist_beacon_rows"), cb.get("marker_occurrences"), cb.get("network_members"), cb.get("public_ports")), (False, True, 0, 0, 1, 0))
    check("C21", f"{name} yara/x cold zero", (cb.get("yara", {}).get("rule_hits"), cb.get("yara", {}).get("string_hits"), cb.get("yara_x", {}).get("rule_hits"), cb.get("yara_x", {}).get("string_hits")), (0, 0, 0, 0))
    check("C21", f"{name} cleanup 2m/1n/1p", (s["cleanup"]["machines_left"], s["cleanup"]["networks_left"], s["cleanup"]["points_left"]), (2, 1, 1))
    check("C21", f"{name} tamper/trunc", (s["ledger"]["tamper_checks"]["tamper_detected"], s["ledger"]["tamper_checks"]["truncation_detected"]), (True, True))

qs2 = json.load(open(path("results/boxd/quickstart/summary.json")))
qst = qs2["stages"]
out["computed"]["quickstart_detail"] = {
    "capture_pause_ms": qst["capture"]["capture_pause_ms"],
    "fork_start_ms": qst["fork_acquisition"]["start_latency_ms"],
    "guest_ready_ms": qst["fork_acquisition"]["guest_ready_ms"],
    "avml_wall_ms": qst["acquire"]["wall_ms"],
    "copyout_ms": qst["acquire"]["copyout_ms"],
    "marker_occurrences": qst["acquire"]["marker_occurrences"],
    "dump_size": qst["analyze"]["dump_size_bytes"],
    "dump_sha256": qst["analyze"]["dump_sha256"],
    "analyze_wall_ms": qst["analyze"]["wall_ms"],
    "pslist_rows": qst["analyze"]["findings"]["pslist_rows"],
    "bash_rows": qst["analyze"]["findings"]["bash_rows"],
    "sockstat_rows": qst["analyze"]["findings"]["sockstat_rows"],
    "malfind_rows": qst["analyze"]["findings"]["malfind_rows"],
    "yara_rule_hits": qst["analyze"]["findings"]["yara_rule_hits"],
    "yara_string_hits": qst["analyze"]["findings"]["yara_string_hits"],
    "contain_flip_ms": qst["contain"]["flip_ms"],
    "patch_sha": qst["remediate"]["patch_diff_sha256"],
}
s = out["computed"]["quickstart_detail"]
check("E14", "quickstart capture/fork/guest", (s["capture_pause_ms"], s["fork_start_ms"], s["guest_ready_ms"]), (8, 193, 1442))
check("E14", "quickstart avml/copyout/marker", (s["avml_wall_ms"], s["copyout_ms"], s["marker_occurrences"]), (51616, 9053, 8))
check("E14", "quickstart dump", (s["dump_size"], s["dump_sha256"]), (2109784032, "1e3cda0014113cadfa50229b756cd483efe2a326d5737a9c0a5652f873360f45"))
check("E14", "quickstart analysis", (s["analyze_wall_ms"], s["pslist_rows"], s["bash_rows"], s["sockstat_rows"], s["malfind_rows"], s["yara_rule_hits"], s["yara_string_hits"]), (77001, 110, 8, 231, 0, 1, 160))
check("E14", "quickstart contain flip 6", s["contain_flip_ms"], 6)
check("E14", "quickstart ledger head/root", (qs2["ledger"]["verify"]["head_hash"][:8], qs2["ledger"]["verify"]["merkle_root"][:8], qs2["ledger"]["verify"]["key_fp"]), ("d5edef1b", "301372e6", "4b207ba0aa267c3b"))

# ---------------------------------------------------------------------------
# media / docs counts / viewer
# ---------------------------------------------------------------------------
import hashlib

def sha_file(p):
    return hashlib.sha256(open(path(p), "rb").read()).hexdigest()

check("E15", "video sha256", sha_file("docs/media/virtax-twin-demo.mp4"), "733cb1da21aca3c000cf86aa4b5922e820f37f76f5103cd9182e3841396adf01")
check("E15", "poster sha256", sha_file("docs/media/poster.png"), "9faded69fd89b9eef4e805c51cae924720f064fdd5444f7fbaabf233cc5248f3")
check("E15", "video bytes", os.path.getsize(path("docs/media/virtax-twin-demo.mp4")), 2327713)
check("prior-art", "scan sha256", sha_file("results/prior-art/virtax-repos-scan-2026-12-30.json"), "a5039b6a2f8fe9d1e3bf18e73e894d70878aeae45a1e14c36ec3e45ca389dce0")

viewer_entries = {}
for bundle in sorted(os.listdir(path("viewer/dist"))):
    if bundle.endswith(".bundle.json"):
        b = json.load(open(path("viewer/dist", bundle)))
        vl = (b.get("verification") or {}).get("ledger") or {}
        content = vl.get("content") or ""
        viewer_entries[bundle] = len([l for l in content.splitlines() if l.strip()])
check("viewer", "bundle entry counts", viewer_entries, {
    "dvwa-beacon-1798592155.bundle.json": 8, "dvwa-beacon-1798592588.bundle.json": 8,
    "dvwa-beacon-1798618788.bundle.json": 8, "dvwa-beacon-1798619110.bundle.json": 8,
    "p0-1229215503-279870.bundle.json": 7,
})

# ---------------------------------------------------------------------------
# docs / test counts
# ---------------------------------------------------------------------------
tests = {}
for f in os.listdir(path("tests")):
    if f.endswith(".rs"):
        tests[f] = open(path("tests", f)).read().count("#[test]")
unit = open(path("src/lib.rs")).read().count("#[test]")
for f in os.listdir(path("src")):
    if f.endswith(".rs") and f != "lib.rs":
        unit += open(path("src", f)).read().count("#[test]")
out["computed"]["tests"] = {"unit": unit, "integration": tests, "total": unit + sum(tests.values())}
check("README", "make test total 121", out["computed"]["tests"]["total"], 121, "README.md:86 claims 121 tests (62 unit + 5 CLI/ledger roundtrip + 2 Merkle vectors + 19 rel + 33 tamper)")

# Docs counts that disagree with the current tree (recorded as findings, not pass/fail)
out["computed"]["docs_counts"] = {
    "readme_make_test_claimed": 121,
    "actual_tests": out["computed"]["tests"]["total"],
    "readme_viewer_checks_claimed": 736,
    "viewer_readme_checks_claimed": 736,
    "submission_viewer_checks_claimed": 736,
    "results_local_viewer_tests_committed": open(path("results/local/viewer-tests.txt")).read().strip().splitlines()[-1] if os.path.exists(path("results/local/viewer-tests.txt")) else None,
}

out["all_ok"] = all(c["ok"] for c in out["checks"])
os.makedirs(path("results/boxd/final-audit"), exist_ok=True)
with open(path("results/boxd/final-audit/recompute.json"), "w") as f:
    json.dump(out, f, indent=1, sort_keys=True)
failed = [c for c in out["checks"] if not c["ok"]]
print(f"checks: {len(out['checks'])} total, {len(failed)} mismatch")
for c in failed:
    print(f"MISMATCH [{c['section']}] {c['name']}: got={c['got']!r} expected={c['expected']!r} {c['note']}")
sys.exit(0)
