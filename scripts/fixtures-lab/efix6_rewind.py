#!/usr/bin/env python3
"""E-FIX-6 (Rewind): sibling isolation and source-point immutability on journal_app.

Per seed:
  1. victim runs journal_app with a 2-record baseline journal; capture P_base;
  2. fork A (mutator) and B (observer) from P_base on separate fresh egress-none networks;
  3. A mutates: new op, hold + flush, marker file /var/tmp/sibling-a-marker; then a
     hold + in-place restart loses only the RAM-only held reply, not the journal;
  4. B observes: journal/held/marker equal the baseline (no record/held/marker from A);
  5. fork C from the same P_base AFTER A and B ran: journal/held/marker equal the baseline
     (the point is immutable);
  6. cross-network isolation: B/C cannot reach A's HTTP endpoint and A cannot reach B;
  7. original victim untouched (journal hash, /held, HTTP 200, pid).
Negative controls (separate seeds): A and B on the SAME network -> B can reach A's HTTP
endpoint and see A's mutation, while B's own journal/held/marker stay at baseline.

Identity is measured separately: distinct addresses and MACs are expected; hostname and
/etc/machine-id are copied unchanged by a disk fork (recorded as an honest deviation from
the fixture doc's "distinct hostnames" wording).

Writes results under $EFIX_RESULTS/efix6: seed-NN.json, control-NN.json, results.json,
summary.csv, summary.md, run.log
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from efix_common import JOURNAL_PORT, Lab, canonical, http_json, now_ms, utc_now  # noqa: E402

BASE_OPS = ["charge:5", "note:base"]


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


def baseline(lab: Lab, ip: str):
    lab.reset_victim_journal(ip)
    for i, op in enumerate(BASE_OPS):
        http_json(ip, "POST", "/op", {"id": "op-%d" % i, "key": "k-%d" % i, "op": op})
    return get_journal(ip), lab.journal_sha(ip)


def run_seed(lab: Lab, seed: int, victim: dict) -> dict:
    vip = victim["ip"]
    vm = victim["machine"]
    row: dict = {"seed": seed, "started_utc": utc_now()}
    checks: dict[str, bool] = {}
    timings: dict[str, int] = {}
    created = {"machines": [], "points": [], "networks": []}
    try:
        baseline_records, baseline_sha = baseline(lab, vip)
        victim_ident_before = lab.guest_identity(vip)
        checks["baseline_2_ops_ok"] = len(baseline_records) == 2 and get_held(vip) == []
        t0 = now_ms()
        cap = lab.capture(vm, "efix6-pbase-%02d" % seed)
        created["points"].append(cap["point"])
        timings["capture_ms"] = now_ms() - t0
        timings["point_ready_ms"] = cap["ready_ms"]

        t0 = now_ms()
        net_a = lab.make_net("efix6-a-%02d" % seed)
        created["networks"].append(net_a)
        a = lab.fork(cap["point"], cap["disks"], "efix6-a-%02d" % seed, net_a, "none")
        created["machines"].append(a)
        net_b = lab.make_net("efix6-b-%02d" % seed)
        created["networks"].append(net_b)
        b = lab.fork(cap["point"], cap["disks"], "efix6-b-%02d" % seed, net_b, "none")
        created["machines"].append(b)
        for rec in (a, b):
            if not lab.guest_ready(rec["ip"]):
                raise RuntimeError("fork %s not ready" % rec["ip"])
        timings["ab_ready_ms"] = now_ms() - t0

        ident = {"victim": victim_ident_before, "a": lab.guest_identity(a["ip"]), "b": lab.guest_identity(b["ip"])}

        # A mutations
        m_status, m_resp = http_json(a["ip"], "POST", "/op", {"id": "sib-a-op", "key": "k-a-%d" % seed, "op": "charge:7"})
        a_after_op = get_journal(a["ip"])
        h_status, h_resp = http_json(a["ip"], "POST", "/hold", {"id": "sib-a-hold-%d" % seed})
        f_status, f_resp = http_json(a["ip"], "POST", "/flush", {})
        marker_path = "/var/tmp/sibling-a-marker"
        lab.gssh_ok(a["ip"], "printf 'sibling-a-%d' > %s && echo MARKER_OK\n" % (seed, marker_path))
        a_journal = get_journal(a["ip"])
        a_held = get_held(a["ip"])
        a_marker = lab.guest_file_exists(a["ip"], marker_path)
        checks["a_mutations_ok"] = (
            m_status == 200 and m_resp.get("duplicate") is False
            and len(a_after_op) == 3
            and h_status == 200 and f_status == 200 and f_resp.get("flushed") == 1
            and len(a_journal) == 4
            and canonical(a_journal[:2]) == canonical(baseline_records)
            and a_journal[2]["id"] == "sib-a-op" and a_journal[3]["id"] == "sib-a-hold-%d" % seed
            and a_held == [] and a_marker is True
        )
        # A restart: loses only the RAM-only held reply, keeps journal
        hs2, hb2 = http_json(a["ip"], "POST", "/hold", {"id": "sib-a-lost-hold-%d" % seed})
        a_held_before_restart = get_held(a["ip"])
        lab.restart_journal(a["ip"])
        a_held_after_restart = get_held(a["ip"])
        a_journal_after_restart = get_journal(a["ip"])
        checks["a_restart_loses_only_held"] = (
            hs2 == 200 and a_held_before_restart == ["sib-a-lost-hold-%d" % seed]
            and a_held_after_restart == []
            and canonical(a_journal_after_restart) == canonical(a_journal)
        )

        # B observer checks
        b_health = http_json(b["ip"], "GET", "/health")
        b_journal = get_journal(b["ip"])
        b_held = get_held(b["ip"])
        b_marker = lab.guest_file_exists(b["ip"], marker_path)
        checks["b_isolated_from_a"] = (
            b_health[0] == 200
            and canonical(b_journal) == canonical(baseline_records)
            and b_held == []
            and b_marker is False
        )

        # C: fork from P_base AFTER A and B ran -> source point immutability
        t0 = now_ms()
        net_c = lab.make_net("efix6-c-%02d" % seed)
        created["networks"].append(net_c)
        c = lab.fork(cap["point"], cap["disks"], "efix6-c-%02d" % seed, net_c, "none")
        created["machines"].append(c)
        if not lab.guest_ready(c["ip"]):
            raise RuntimeError("fork C not ready")
        timings["c_ready_ms"] = now_ms() - t0
        ident["c"] = lab.guest_identity(c["ip"])
        c_health = http_json(c["ip"], "GET", "/health")
        c_journal = get_journal(c["ip"])
        c_held = get_held(c["ip"])
        c_marker = lab.guest_file_exists(c["ip"], marker_path)
        checks["c_source_point_immutable"] = (
            c_health[0] == 200
            and canonical(c_journal) == canonical(baseline_records)
            and c_held == []
            and c_marker is False
        )

        # cross-network isolation
        b_to_a = lab.guest_curl_code(b["ip"], "http://%s:%d/health" % (a["ip"], JOURNAL_PORT))
        c_to_a = lab.guest_curl_code(c["ip"], "http://%s:%d/health" % (a["ip"], JOURNAL_PORT))
        a_to_b = lab.guest_curl_code(a["ip"], "http://%s:%d/health" % (b["ip"], JOURNAL_PORT))
        b_self = lab.guest_curl_code(b["ip"], "http://%s:%d/health" % (b["ip"], JOURNAL_PORT))
        checks["cross_network_unreachable"] = b_to_a == 0 and c_to_a == 0 and a_to_b == 0 and b_self == 200

        # original untouched
        orig_health = http_json(vip, "GET", "/health")
        orig_sha_after = lab.journal_sha(vip)
        orig_held = get_held(vip)
        orig_records = get_journal(vip)
        victim_ident_after = lab.guest_identity(vip)
        checks["original_untouched"] = (
            orig_health[0] == 200
            and orig_sha_after == baseline_sha
            and orig_held == []
            and canonical(orig_records) == canonical(baseline_records)
            and victim_ident_after.get("pid") == victim_ident_before.get("pid")
        )

        # identity observations
        ips = [victim["ip"], a["ip"], b["ip"], c["ip"]]
        macs = [ident[k].get("mac") for k in ("victim", "a", "b", "c")]
        hostnames = [ident[k].get("hostname") for k in ("victim", "a", "b", "c")]
        mids = [ident[k].get("machine_id") for k in ("victim", "a", "b", "c")]
        identity = {
            "ips": ips,
            "macs": macs,
            "hostnames": hostnames,
            "machine_ids": mids,
            "addresses_distinct": len(set(ips)) == 4,
            "macs_distinct": len(set(macs)) == 4,
            "hostnames_distinct": len(set(hostnames)) == 4,
            "machine_ids_distinct": len(set(mids)) == 4,
        }
        checks["identity_addresses_macs_distinct"] = identity["addresses_distinct"] and identity["macs_distinct"]
        row.update({
            "point": {"id": cap["point"], "capture_ms": cap["capture_ms"], "ready_ms": cap["ready_ms"]},
            "forks": {
                "a": {"machine": a["machine"], "ip": a["ip"], "net": a["net"]},
                "b": {"machine": b["machine"], "ip": b["ip"], "net": b["net"]},
                "c": {"machine": c["machine"], "ip": c["ip"], "net": c["net"]},
            },
            "baseline": {"records": baseline_records, "sha": baseline_sha},
            "a": {
                "op_response": m_resp, "hold_response": h_resp, "flush_response": f_resp,
                "journal": a_journal, "held": a_held, "marker": a_marker,
                "held_before_restart": a_held_before_restart, "held_after_restart": a_held_after_restart,
                "journal_after_restart": a_journal_after_restart,
            },
            "b": {"journal": b_journal, "held": b_held, "marker": b_marker, "health": b_health[0]},
            "c": {"journal": c_journal, "held": c_held, "marker": c_marker, "health": c_health[0]},
            "network_probes": {"b_to_a_http": b_to_a, "c_to_a_http": c_to_a, "a_to_b_http": a_to_b, "b_self_http": b_self},
            "identity": identity,
            "identity_details": ident,
            "original": {"journal_sha_before": baseline_sha, "journal_sha_after": orig_sha_after, "held": orig_held,
                         "http_status": orig_health[0], "pid_before": victim_ident_before.get("pid"), "pid_after": victim_ident_after.get("pid")},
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
    row["timings_ms"] = timings
    row["finished_utc"] = utc_now()
    return row


def run_same_net_control(lab: Lab, cseed: int, victim: dict) -> dict:
    vip = victim["ip"]
    vm = victim["machine"]
    row: dict = {"control_seed": cseed, "started_utc": utc_now()}
    checks: dict[str, bool] = {}
    created = {"machines": [], "points": [], "networks": []}
    try:
        baseline_records, _ = baseline(lab, vip)
        cap = lab.capture(vm, "efix6-ctl-p-%02d" % cseed)
        created["points"].append(cap["point"])
        net_same = lab.make_net("efix6-ctl-same-%02d" % cseed)
        created["networks"].append(net_same)
        a2 = lab.fork(cap["point"], cap["disks"], "efix6-ctl-a-%02d" % cseed, net_same, "none")
        created["machines"].append(a2)
        b2 = lab.fork(cap["point"], cap["disks"], "efix6-ctl-b-%02d" % cseed, net_same, "none")
        created["machines"].append(b2)
        for rec in (a2, b2):
            if not lab.guest_ready(rec["ip"]):
                raise RuntimeError("same-net fork %s not ready" % rec["ip"])
        # A2 mutates
        ms, mr = http_json(a2["ip"], "POST", "/op", {"id": "sib-same-op", "key": "k-same-%d" % cseed, "op": "charge:9"})
        a2_journal = get_journal(a2["ip"])
        marker_path = "/var/tmp/sibling-a-marker"
        lab.gssh_ok(a2["ip"], "printf 'sibling-same-%d' > %s && echo MARKER_OK\n" % (cseed, marker_path))
        # B2 reaches A2 over the shared network and sees A2's mutation
        b2_to_a2 = lab.guest_curl_code(b2["ip"], "http://%s:%d/journal" % (a2["ip"], JOURNAL_PORT), timeout_s=4)
        # B2's own state stays at baseline
        b2_journal = get_journal(b2["ip"])
        b2_held = get_held(b2["ip"])
        b2_marker = lab.guest_file_exists(b2["ip"], marker_path)
        checks["same_net_b2_reaches_a2"] = ms == 200 and mr.get("duplicate") is False and len(a2_journal) == 3 and b2_to_a2 == 200
        checks["same_net_b2_state_unchanged"] = (
            canonical(b2_journal) == canonical(baseline_records) and b2_held == [] and b2_marker is False
        )
        row.update({
            "a2": {"machine": a2["machine"], "ip": a2["ip"], "journal": a2_journal, "marker": True},
            "b2": {"machine": b2["machine"], "ip": b2["ip"], "journal": b2_journal, "held": b2_held, "marker": b2_marker},
            "network": net_same,
            "b2_to_a2_http": b2_to_a2,
            "baseline_records": baseline_records,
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
    ap = argparse.ArgumentParser(description="E-FIX-6 Rewind sibling isolation lab")
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--seed-start", type=int, default=1)
    ap.add_argument("--same-net-controls", type=int, default=3)
    ap.add_argument("--cleanup-victim", action="store_true")
    args = ap.parse_args(argv)
    lab = Lab("efix6")
    lab.log("E-FIX-6 start seeds=%d start=%d same_net_controls=%d" % (args.seeds, args.seed_start, args.same_net_controls))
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
        for i in range(args.same_net_controls):
            cseed = args.seed_start + i
            row = run_same_net_control(lab, cseed, victim)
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
    id_obs = {
        "addresses_distinct": sum(1 for r in rows if r.get("identity", {}).get("addresses_distinct")),
        "macs_distinct": sum(1 for r in rows if r.get("identity", {}).get("macs_distinct")),
        "hostnames_distinct": sum(1 for r in rows if r.get("identity", {}).get("hostnames_distinct")),
        "machine_ids_distinct": sum(1 for r in rows if r.get("identity", {}).get("machine_ids_distinct")),
        "n": len(rows),
    }
    summary = {
        "experiment": "E-FIX-6",
        "schema": "twin-efix6-summary-v1",
        "generated_utc": utc_now(),
        "n_seeds": len(rows),
        "n_pass": n_pass,
        "n_fail": n_fail,
        "verdict": "pass" if rows and n_fail == 0 and c_pass == len(controls) else ("fail" if rows else "inconclusive"),
        "controls": {"n": len(controls), "n_pass": c_pass},
        "identity_observations": id_obs,
        "rows": rows,
        "control_rows": controls,
    }
    lab.write_json("results.json", summary)
    with open(os.path.join(lab.results_dir, "summary.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["kind", "seed", "verdict", "failed_checks", "a_mutations", "b_isolated", "c_immutable", "cross_net_unreachable", "orig_untouched", "hostnames_distinct"])
        for r in rows:
            ch = r.get("checks", {})
            w.writerow(["triple", r["seed"], r["verdict"], ";".join(r["failed_checks"]), ch.get("a_mutations_ok"), ch.get("b_isolated_from_a"),
                        ch.get("c_source_point_immutable"), ch.get("cross_network_unreachable"), ch.get("original_untouched"),
                        r.get("identity", {}).get("hostnames_distinct")])
        for r in controls:
            w.writerow(["control_same_network", r["control_seed"], r["verdict"], ";".join(r["failed_checks"]), "", "", "", "", "", ""])
    md = [
        "# E-FIX-6 Rewind sibling isolation and source immutability (twin-b EFI lab)",
        "",
        "- Generated: %s" % summary["generated_utc"],
        "- Triples: N=%d, pass=%d, fail=%d; verdict **%s**" % (len(rows), n_pass, n_fail, summary["verdict"]),
        "- Same-network negative controls: N=%d, pass=%d" % (len(controls), c_pass),
        "- Identity observations: addresses distinct %d/%d, MACs distinct %d/%d, hostnames distinct %d/%d, machine-ids distinct %d/%d" % (
            id_obs["addresses_distinct"], id_obs["n"], id_obs["macs_distinct"], id_obs["n"],
            id_obs["hostnames_distinct"], id_obs["n"], id_obs["machine_ids_distinct"], id_obs["n"]),
        "",
        "| Seed | Verdict | Failed checks | hostnames distinct | MACs | IPs |",
        "|---:|---|---|---|---|---|",
    ]
    for r in rows:
        ident = r.get("identity", {})
        md.append("| %d | %s | %s | %s | %s | %s |" % (
            r["seed"], r["verdict"], ", ".join(r["failed_checks"]) or "-",
            ident.get("hostnames_distinct"), ",".join(str(m) for m in ident.get("macs", [])), ",".join(ident.get("ips", []))))
    md += ["", "| Control seed | Verdict | Failed checks |", "|---:|---|---|"]
    for r in controls:
        md.append("| %d | %s | %s |" % (r["control_seed"], r["verdict"], ", ".join(r["failed_checks"]) or "-"))
    lab.write_text("summary.md", "\n".join(md) + "\n")
    lab.log("E-FIX-6 done verdict=%s pass=%d/%d controls=%d/%d identity=%s" % (summary["verdict"], n_pass, len(rows), c_pass, len(controls), id_obs))
    return 0 if summary["verdict"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
