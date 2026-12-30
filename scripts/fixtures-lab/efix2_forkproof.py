#!/usr/bin/env python3
"""E-FIX-2 (ForkProof): memory-warm fork vs cold-restored disk copy on journal_app.

Per seed:
  1. victim runs journal_app with 3 keyed ops on disk;
  2. POST /hold queues a reply in RAM only (journal bytes unchanged, token absent on disk);
  3. capture point P_hold; fork warm (from P_hold) + warm-restart (from P_hold) on fresh
     egress-none networks; cold-boot a machine from copies of the victim's live disks with
     NO --point on its own fresh network;
  4. checks: warm /held == [hold], warm /flush persists the hold record, keyed retry is
     idempotent, cold /held == [], cold /journal == warm pre-flush journal, cold keyed retry
     duplicate:true no new record, cold blind retry duplicate:false + one new record, warm
     in-place restart loses /held exactly like cold, original victim untouched.
Negative controls (separate seeds): hold + flush BEFORE capture -> cold /held == [] and the
hold record IS in the journal (the loss is RAM-only + unflushed, not a broken cold restore).

Writes results under $EFIX_RESULTS/efix2 (default ~/fixtures-lab/results/efix2):
  seed-NN.json, control-NN.json, results.json, summary.csv, summary.md, run.log
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from efix_common import Lab, canonical, http_json, now_ms, utc_now  # noqa: E402

OPS = ["charge:10", "reserve:2", "note:hello"]


def baseline_ops(lab: Lab, ip: str):
    responses = []
    for i, op in enumerate(OPS):
        status, body = http_json(ip, "POST", "/op", {"id": "op-%d" % i, "key": "k-%d" % i, "op": op})
        responses.append({"status": status, "body": body})
    return responses


def get_journal(ip: str):
    status, body = http_json(ip, "GET", "/journal")
    if status != 200 or not isinstance(body.get("records"), list):
        raise RuntimeError("GET /journal failed status=%s body=%r" % (status, body))
    return body["records"]


def get_held(ip: str):
    status, body = http_json(ip, "GET", "/held")
    if status != 200 or not isinstance(body.get("held"), list):
        raise RuntimeError("GET /held failed status=%s body=%r" % (status, body))
    return body["held"]


def run_seed(lab: Lab, seed: int, victim: dict) -> dict:
    vip = victim["ip"]
    vm = victim["machine"]
    row: dict = {"seed": seed, "started_utc": utc_now()}
    checks: dict[str, bool] = {}
    timings: dict[str, int] = {}
    created = {"machines": [], "points": [], "networks": []}
    try:
        lab.reset_victim_journal(vip)
        t0 = now_ms()
        baseline_responses = baseline_ops(lab, vip)
        baseline_records = get_journal(vip)
        baseline_sha = lab.journal_sha(vip)
        victim_ident = lab.guest_identity(vip)
        timings["baseline_ms"] = now_ms() - t0
        checks["baseline_3_ops_ok"] = (
            len(baseline_records) == 3
            and all(r["status"] == 200 and r["body"].get("duplicate") is False for r in baseline_responses)
        )

        hold_id = "hold-e2-%d" % seed
        t0 = now_ms()
        hold_status, hold_body = http_json(vip, "POST", "/hold", {"id": hold_id})
        sha_after_hold = lab.journal_sha(vip)
        token = hold_body.get("result", {}).get("token", "")
        token_in_journal = lab.journal_contains(vip, token) if token else True
        timings["hold_ms"] = now_ms() - t0
        row["hold"] = {
            "id": hold_id,
            "status": hold_status,
            "response": hold_body,
            "sha_before": baseline_sha,
            "sha_after": sha_after_hold,
            "token_in_journal": token_in_journal,
        }
        checks["hold_ram_only"] = (
            hold_status == 200
            and hold_body.get("queued") is True
            and sha_after_hold == baseline_sha
            and not token_in_journal
        )

        t0 = now_ms()
        cap = lab.capture(vm, "efix2-p%02d" % seed)
        created["points"].append(cap["point"])
        timings["capture_ms"] = now_ms() - t0
        timings["point_ready_ms"] = cap["ready_ms"]
        live_disks = lab.machine_disks(vm)

        # warm fork from P_hold
        t0 = now_ms()
        net_warm = lab.make_net("efix2-warm-%02d" % seed)
        created["networks"].append(net_warm)
        warm = lab.fork(cap["point"], cap["disks"], "efix2-warm-%02d" % seed, net_warm, "none")
        created["machines"].append(warm)
        if not lab.guest_ready(warm["ip"]):
            raise RuntimeError("warm fork %s not ready" % warm["ip"])
        timings["warm_ready_ms"] = now_ms() - t0

        # warm-restart fork from P_hold (negative control: restart in place)
        t0 = now_ms()
        net_wr = lab.make_net("efix2-warmrestart-%02d" % seed)
        created["networks"].append(net_wr)
        warm_restart = lab.fork(cap["point"], cap["disks"], "efix2-warmrestart-%02d" % seed, net_wr, "none")
        created["machines"].append(warm_restart)
        if not lab.guest_ready(warm_restart["ip"]):
            raise RuntimeError("warm-restart fork %s not ready" % warm_restart["ip"])
        timings["warm_restart_ready_ms"] = now_ms() - t0

        # cold fork: new machine from copies of the victim's live disks, NO --point
        t0 = now_ms()
        net_cold = lab.make_net("efix2-cold-%02d" % seed)
        created["networks"].append(net_cold)
        cold = lab.create_cold(live_disks["boot"], live_disks["seed"], "efix2-cold-%02d" % seed, net_cold, "none")
        created["machines"].append(cold)
        if not lab.guest_ready(cold["ip"]):
            raise RuntimeError("cold fork %s not ready" % cold["ip"])
        timings["cold_ready_ms"] = now_ms() - t0

        # ---- warm branch checks ----
        warm_held = get_held(warm["ip"])
        warm_preflush_records = get_journal(warm["ip"])
        warm_preflush_sha = lab.journal_sha(warm["ip"])
        warm_ident = lab.guest_identity(warm["ip"])
        cold_ident = lab.guest_identity(cold["ip"])
        wr_ident = lab.guest_identity(warm_restart["ip"])
        row["identities"] = {
            "victim": victim_ident,
            "warm": warm_ident,
            "warm_restart": wr_ident,
            "cold": cold_ident,
        }
        checks["warm_held_ok"] = warm_held == [hold_id]
        checks["warm_preflush_journal_eq_baseline"] = canonical(warm_preflush_records) == canonical(baseline_records)
        checks["warm_memory_continues_boot_id"] = warm_ident.get("boot_id") == victim_ident.get("boot_id")
        checks["cold_fresh_boot_id"] = cold_ident.get("boot_id") != victim_ident.get("boot_id")

        keyed_status, keyed_resp = http_json(warm["ip"], "POST", "/op", {"id": "op-0", "key": "k-0", "op": OPS[0]})
        warm_after_keyed_sha = lab.journal_sha(warm["ip"])
        checks["warm_keyed_retry_idempotent"] = (
            keyed_status == 200
            and keyed_resp.get("duplicate") is True
            and canonical(keyed_resp.get("result")) == canonical(baseline_records[0]["result"])
            and warm_after_keyed_sha == warm_preflush_sha
        )

        flush_status, flush_resp = http_json(warm["ip"], "POST", "/flush", {})
        warm_after_flush_records = get_journal(warm["ip"])
        warm_after_flush_sha = lab.journal_sha(warm["ip"])
        expected_hold_record = {
            "seq": 4,
            "id": hold_id,
            "key": None,
            "op": "hold",
            "result": hold_body.get("result"),
            "status": "ok",
        }
        checks["warm_flush_ok"] = (
            flush_status == 200
            and flush_resp.get("flushed") == 1
            and flush_resp.get("ids") == [hold_id]
            and len(warm_after_flush_records) == 4
            and canonical(warm_after_flush_records[:3]) == canonical(baseline_records)
            and canonical(warm_after_flush_records[3]) == canonical(expected_hold_record)
            and warm_after_flush_sha["sha256"] != warm_preflush_sha["sha256"]
        )
        row["warm"] = {
            "machine": warm["machine"],
            "ip": warm["ip"],
            "net": warm["net"],
            "held": warm_held,
            "preflush_journal": warm_preflush_records,
            "preflush_journal_sha": warm_preflush_sha,
            "keyed_retry_status": keyed_status,
            "keyed_retry_response": keyed_resp,
            "sha_after_keyed": warm_after_keyed_sha,
            "flush_status": flush_status,
            "flush_response": flush_resp,
            "after_flush_records": warm_after_flush_records,
            "after_flush_sha": warm_after_flush_sha,
        }

        # ---- warm-restart in-place control ----
        wr_held_before = get_held(warm_restart["ip"])
        lab.restart_journal(warm_restart["ip"])
        wr_held_after = get_held(warm_restart["ip"])
        wr_records_after = get_journal(warm_restart["ip"])
        wr_sha_after = lab.journal_sha(warm_restart["ip"])
        checks["warm_restart_held_before_ok"] = wr_held_before == [hold_id]
        checks["warm_restart_loses_held"] = wr_held_after == []
        checks["warm_restart_keeps_journal"] = (
            canonical(wr_records_after) == canonical(baseline_records)
            and wr_sha_after["sha256"] == baseline_sha["sha256"]
        )
        row["warm_restart"] = {
            "machine": warm_restart["machine"],
            "ip": warm_restart["ip"],
            "net": warm_restart["net"],
            "held_before": wr_held_before,
            "held_after": wr_held_after,
            "journal_after": wr_records_after,
            "journal_after_sha": wr_sha_after,
        }

        # ---- cold branch checks ----
        cold_held = get_held(cold["ip"])
        cold_records = get_journal(cold["ip"])
        cold_sha = lab.journal_sha(cold["ip"])
        cold_ps = lab.gssh_ok(cold["ip"], "ps -eo args | grep '[j]ournal_app.py' || true\n")
        checks["cold_held_ok"] = cold_held == []
        checks["cold_journal_eq_warm_preflush"] = (
            canonical(cold_records) == canonical(warm_preflush_records)
            and canonical(cold_records) == canonical(baseline_records)
        )
        checks["cold_journal_byte_identical"] = cold_sha["sha256"] == baseline_sha["sha256"]

        c_keyed_status, c_keyed_resp = http_json(cold["ip"], "POST", "/op", {"id": "op-0", "key": "k-0", "op": OPS[0]})
        c_after_keyed_sha = lab.journal_sha(cold["ip"])
        c_after_keyed_count = len(get_journal(cold["ip"]))
        checks["cold_keyed_retry_idempotent"] = (
            c_keyed_status == 200
            and c_keyed_resp.get("duplicate") is True
            and canonical(c_keyed_resp.get("result")) == canonical(baseline_records[0]["result"])
            and c_after_keyed_sha == cold_sha
            and c_after_keyed_count == 3
        )

        c_blind_status, c_blind_resp = http_json(cold["ip"], "POST", "/op", {"id": "op-1", "op": OPS[1]})
        c_after_blind_records = get_journal(cold["ip"])
        c_after_blind_sha = lab.journal_sha(cold["ip"])
        new_records = c_after_blind_records[3:]
        expected_blind_record = {
            "seq": 4,
            "id": "op-1",
            "key": None,
            "op": OPS[1],
            "result": baseline_records[1]["result"],
            "status": "ok",
        }
        checks["cold_blind_retry_duplicates"] = (
            c_blind_status == 200
            and c_blind_resp.get("duplicate") is False
            and c_blind_resp.get("id") == "op-1"
            and canonical(c_blind_resp.get("result")) == canonical(baseline_records[1]["result"])
            and len(c_after_blind_records) == 4
            and canonical(c_after_blind_records[:3]) == canonical(baseline_records)
            and len(new_records) == 1
            and canonical(new_records[0]) == canonical(expected_blind_record)
            and c_after_blind_sha["sha256"] != cold_sha["sha256"]
        )
        row["cold"] = {
            "machine": cold["machine"],
            "ip": cold["ip"],
            "net": cold["net"],
            "created_without_point": True,
            "held": cold_held,
            "journal": cold_records,
            "journal_sha": cold_sha,
            "process_cmdline": cold_ps.strip(),
            "keyed_retry_status": c_keyed_status,
            "keyed_retry_response": c_keyed_resp,
            "sha_after_keyed": c_after_keyed_sha,
            "journal_count_after_keyed": c_after_keyed_count,
            "blind_retry_status": c_blind_status,
            "blind_retry_response": c_blind_resp,
            "after_blind_records": c_after_blind_records,
            "after_blind_sha": c_after_blind_sha,
        }

        # ---- original victim untouched ----
        orig_health_status, orig_health_body = http_json(vip, "GET", "/health")
        orig_sha_after = lab.journal_sha(vip)
        orig_held_after = get_held(vip)
        orig_ident_after = lab.guest_identity(vip)
        checks["original_untouched"] = (
            orig_health_status == 200
            and orig_health_body.get("ok") is True
            and orig_sha_after == baseline_sha
            and orig_held_after == [hold_id]
            and orig_ident_after.get("pid") == victim_ident.get("pid")
            and orig_ident_after.get("pid") not in ("", "0", "none")
        )
        row["original"] = {
            "http_status": orig_health_status,
            "journal_sha_before": baseline_sha,
            "journal_sha_after": orig_sha_after,
            "held": orig_held_after,
            "pid_before": victim_ident.get("pid"),
            "pid_after": orig_ident_after.get("pid"),
        }
        row["baseline"] = {"responses": baseline_responses, "records": baseline_records, "sha": baseline_sha}
        row["point"] = {"id": cap["point"], "capture_ms": cap["capture_ms"], "ready_ms": cap["ready_ms"]}
    except Exception as exc:  # noqa: BLE001
        checks["exception_free"] = False
        row["error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        teardown_errors = []
        for rec in created["machines"]:
            res = lab.teardown_machine(rec)
            teardown_errors.extend(res["errors"])
        for pid in created["points"]:
            lab.teardown_point(pid)
        for nid in created["networks"]:
            lab.teardown_net(nid)
        row["teardown_errors"] = teardown_errors
        checks.setdefault("exception_free", True)

    failed = sorted(k for k, v in checks.items() if not v)
    row["checks"] = checks
    row["failed_checks"] = failed
    row["verdict"] = "pass" if not failed else "fail"
    row["timings_ms"] = timings
    row["finished_utc"] = utc_now()
    return row


def run_control(lab: Lab, cseed: int, victim: dict) -> dict:
    """Negative control: hold + flush BEFORE capture -> cold /held == [] but hold record on disk."""
    vip = victim["ip"]
    vm = victim["machine"]
    row: dict = {"control_seed": cseed, "started_utc": utc_now()}
    checks: dict[str, bool] = {}
    created = {"machines": [], "points": [], "networks": []}
    try:
        lab.reset_victim_journal(vip)
        baseline_ops(lab, vip)
        hold_id = "hold-flush-%d" % cseed
        hs, hb = http_json(vip, "POST", "/hold", {"id": hold_id})
        fs, fb = http_json(vip, "POST", "/flush", {})
        flushed_records = get_journal(vip)
        flushed_sha = lab.journal_sha(vip)
        checks["control_hold_flush_ok"] = (
            hs == 200 and fs == 200 and fb.get("flushed") == 1 and len(flushed_records) == 4
            and flushed_records[3]["id"] == hold_id and flushed_records[3]["op"] == "hold"
        )
        cap = lab.capture(vm, "efix2-ctl%02d" % cseed)
        created["points"].append(cap["point"])
        live_disks = lab.machine_disks(vm)
        net_w = lab.make_net("efix2-ctl-warm-%02d" % cseed)
        created["networks"].append(net_w)
        warm = lab.fork(cap["point"], cap["disks"], "efix2-ctl-warm-%02d" % cseed, net_w, "none")
        created["machines"].append(warm)
        if not lab.guest_ready(warm["ip"]):
            raise RuntimeError("control warm not ready")
        net_c = lab.make_net("efix2-ctl-cold-%02d" % cseed)
        created["networks"].append(net_c)
        cold = lab.create_cold(live_disks["boot"], live_disks["seed"], "efix2-ctl-cold-%02d" % cseed, net_c, "none")
        created["machines"].append(cold)
        if not lab.guest_ready(cold["ip"]):
            raise RuntimeError("control cold not ready")

        warm_held = get_held(warm["ip"])
        warm_records = get_journal(warm["ip"])
        cold_held = get_held(cold["ip"])
        cold_records = get_journal(cold["ip"])
        cold_sha = lab.journal_sha(cold["ip"])
        checks["control_warm_held_empty"] = warm_held == []
        checks["control_cold_held_empty"] = cold_held == []
        checks["control_hold_record_on_disk_both"] = (
            canonical(warm_records) == canonical(flushed_records)
            and canonical(cold_records) == canonical(flushed_records)
            and any(r.get("id") == hold_id and r.get("op") == "hold" for r in cold_records)
        )
        checks["control_cold_journal_byte_identical"] = cold_sha["sha256"] == flushed_sha["sha256"]
        row.update({
            "hold_id": hold_id,
            "flushed_journal": flushed_records,
            "flushed_sha": flushed_sha,
            "warm": {"machine": warm["machine"], "ip": warm["ip"], "held": warm_held, "records": warm_records},
            "cold": {"machine": cold["machine"], "ip": cold["ip"], "held": cold_held, "records": cold_records, "sha": cold_sha},
        })
    except Exception as exc:  # noqa: BLE001
        checks["exception_free"] = False
        row["error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        teardown_errors = []
        for rec in created["machines"]:
            teardown_errors.extend(lab.teardown_machine(rec)["errors"])
        for pid in created["points"]:
            lab.teardown_point(pid)
        for nid in created["networks"]:
            lab.teardown_net(nid)
        row["teardown_errors"] = teardown_errors
        checks.setdefault("exception_free", True)
    failed = sorted(k for k, v in checks.items() if not v)
    row["checks"] = checks
    row["failed_checks"] = failed
    row["verdict"] = "pass" if not failed else "fail"
    row["finished_utc"] = utc_now()
    return row


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="E-FIX-2 ForkProof warm-vs-cold lab")
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--seed-start", type=int, default=1)
    ap.add_argument("--controls", type=int, default=3)
    ap.add_argument("--cleanup-victim", action="store_true")
    args = ap.parse_args(argv)

    lab = Lab("efix2")
    lab.log("E-FIX-2 start seeds=%d start=%d controls=%d" % (args.seeds, args.seed_start, args.controls))
    victim = lab.ensure_victim(reset=True)
    lab.log("victim %s ip=%s" % (victim["machine"], victim["ip"]))
    rows = []
    controls = []
    try:
        for i in range(args.seeds):
            seed = args.seed_start + i
            row = run_seed(lab, seed, victim)
            rows.append(row)
            lab.write_json("seed-%02d.json" % seed, row)
            lab.log("seed %d verdict=%s failed=%s" % (seed, row["verdict"], ",".join(row["failed_checks"]) or "none"))
            print("seed %d: %s %s" % (seed, row["verdict"], row["failed_checks"]), flush=True)
        for i in range(args.controls):
            cseed = args.seed_start + i
            row = run_control(lab, cseed, victim)
            controls.append(row)
            lab.write_json("control-%02d.json" % cseed, row)
            lab.log("control %d verdict=%s failed=%s" % (cseed, row["verdict"], ",".join(row["failed_checks"]) or "none"))
            print("control %d: %s %s" % (cseed, row["verdict"], row["failed_checks"]), flush=True)
    finally:
        if args.cleanup_victim:
            lab.teardown_machine({"machine": victim["machine"], "boot_disk": victim.get("boot_disk"), "seed_disk": victim.get("seed_disk")})
            if victim.get("net_created"):
                lab.teardown_net(victim["net"])

    n_pass = sum(1 for r in rows if r["verdict"] == "pass")
    n_fail = sum(1 for r in rows if r["verdict"] == "fail")
    c_pass = sum(1 for r in controls if r["verdict"] == "pass")
    summary = {
        "experiment": "E-FIX-2",
        "schema": "twin-efix2-summary-v1",
        "generated_utc": utc_now(),
        "n_seeds": len(rows),
        "n_pass": n_pass,
        "n_fail": n_fail,
        "verdict": "pass" if rows and n_fail == 0 and c_pass == len(controls) else ("fail" if rows else "inconclusive"),
        "controls": {"n": len(controls), "n_pass": c_pass, "n_fail": len(controls) - c_pass},
        "rows": rows,
        "control_rows": controls,
    }
    lab.write_json("results.json", summary)
    with open(os.path.join(lab.results_dir, "summary.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["kind", "seed", "verdict", "failed_checks", "warm_ready_ms", "cold_ready_ms", "capture_ms", "point_ready_ms"])
        for r in rows:
            t = r.get("timings_ms", {})
            w.writerow(["pair", r["seed"], r["verdict"], ";".join(r["failed_checks"]), t.get("warm_ready_ms", ""), t.get("cold_ready_ms", ""), t.get("capture_ms", ""), t.get("point_ready_ms", "")])
        for r in controls:
            w.writerow(["control_flush_before_capture", r["control_seed"], r["verdict"], ";".join(r["failed_checks"]), "", "", "", ""])
    md = [
        "# E-FIX-2 ForkProof — warm vs cold (twin-b EFI lab)",
        "",
        "- Generated: %s" % summary["generated_utc"],
        "- Pairs: N=%d, pass=%d, fail=%d; verdict **%s**" % (len(rows), n_pass, n_fail, summary["verdict"]),
        "- Negative controls (flush-before-capture): N=%d, pass=%d" % (len(controls), c_pass),
        "",
        "| Seed | Verdict | Failed checks | warm ready ms | cold ready ms | capture ms |",
        "|---:|---|---|---:|---:|---:|",
    ]
    for r in rows:
        t = r.get("timings_ms", {})
        md.append("| %d | %s | %s | %s | %s | %s |" % (r["seed"], r["verdict"], ", ".join(r["failed_checks"]) or "-", t.get("warm_ready_ms", ""), t.get("cold_ready_ms", ""), t.get("capture_ms", "")))
    md.append("")
    md.append("| Control seed | Verdict | Failed checks |")
    md.append("|---:|---|---|")
    for r in controls:
        md.append("| %d | %s | %s |" % (r["control_seed"], r["verdict"], ", ".join(r["failed_checks"]) or "-"))
    lab.write_text("summary.md", "\n".join(md) + "\n")
    lab.log("E-FIX-2 done verdict=%s pass=%d/%d controls_pass=%d/%d" % (summary["verdict"], n_pass, len(rows), c_pass, len(controls)))
    return 0 if summary["verdict"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
