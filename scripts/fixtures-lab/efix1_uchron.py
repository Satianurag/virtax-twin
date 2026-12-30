#!/usr/bin/env python3
"""E-FIX-1 (Uchron): three-branch exact record-ID/response oracle on journal_app.

Per seed:
  1. victim journal reset to empty; capture baseline point P0 (app running, empty journal);
  2. client.py --scenario full --ops 3 against the ORIGINAL victim -> run-orig.json (J_attack,
     includes a blind retry that duplicates the id on disk);
  3. fork witness / never-attacked / patched from P0 on fresh egress-none networks;
  4. witness replays J_attack; compare vs run-orig with --check-requests -> must PASS;
  5. derive J_benign from run-orig (blind retry replaced by a keyed retry) and replay on the
     never-attacked fork -> run-benign.json (unique ids, keyed retry duplicate:true);
  6. patched fork restarts journal_app with --dedupe-by-id and replays J_attack;
     compare vs run-benign -> must PASS (responses, new record IDs, journal counts, final
     journal/held equal);
  7. negative controls (must fail / behave): unpatched replaying J_attack vs never-attacked
     reference fails at the blind-retry step; witness vs never-attacked --check-requests fails;
     request-body tamper detected only with --check-requests; omitted step detected; tampered
     final journal detected; original victim untouched.

Writes results under $EFIX_RESULTS/efix1: seed-NN/ (run-orig, run-witness, run-benign-requests,
run-benign, run-patched, comparisons, tampered copies), seed-NN.json, results.json,
summary.csv, summary.md, run.log
"""

from __future__ import annotations

import argparse
import copy
import csv
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from efix_common import FIXTURES_DIR, JOURNAL_PORT, Lab, canonical, http_json, now_ms, utc_now  # noqa: E402

CLIENT = os.path.join(FIXTURES_DIR, "journal_app", "client.py")
REPLAY = os.path.join(FIXTURES_DIR, "journal_app", "replay_oracle.py")


def run_py(args: list[str], timeout: int = 90):
    return subprocess.run([sys.executable, *args], capture_output=True, text=True, timeout=timeout)


def load_json(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path: str, obj) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=False)
        fh.write("\n")


def replay_oracle(lab: Lab, cmd: str, base_url: str | None, run_path: str | None, out_path: str,
                  reference: str | None = None, candidate: str | None = None, check_requests: bool = False):
    args = [REPLAY, cmd]
    if cmd == "replay":
        args += ["--base-url", base_url, "--run", run_path, "--out", out_path]
    else:
        args += ["--reference", reference, "--candidate", candidate, "--out", out_path]
        if check_requests:
            args.append("--check-requests")
    proc = run_py(args)
    result = load_json(out_path) if os.path.exists(out_path) else None
    return {"rc": proc.returncode, "stdout": proc.stdout.strip(), "stderr": proc.stderr.strip(), "result": result}


def derive_benign(run_orig: dict, blind_step_index: int) -> tuple[dict, str]:
    blind_body = run_orig["steps"][blind_step_index]["request"]["body"]
    target_id = blind_body["id"]
    key = None
    for step in run_orig["steps"]:
        body = step.get("request", {}).get("body")
        if isinstance(body, dict) and body.get("id") == target_id and body.get("key"):
            key = body["key"]
            break
    if not key:
        raise RuntimeError("could not find original key for blind retry id %s" % target_id)
    steps = []
    for i, step in enumerate(run_orig["steps"]):
        req = copy.deepcopy(step["request"])
        if i == blind_step_index:
            req["body"] = dict(req["body"])
            req["body"]["key"] = key
        steps.append({"label": step.get("label"), "request": req})
    return {
        "schema": "twin-uchron-benign-requests-v1",
        "derived_from": "run-orig.json",
        "blind_step_index": blind_step_index,
        "blind_target_id": target_id,
        "added_key": key,
        "steps": steps,
    }, key


def run_seed(lab: Lab, seed: int, victim: dict) -> dict:
    vip = victim["ip"]
    vm = victim["machine"]
    sdir = os.path.join(lab.results_dir, "seed-%02d" % seed)
    os.makedirs(sdir, exist_ok=True)
    row: dict = {"seed": seed, "started_utc": utc_now()}
    checks: dict[str, bool] = {}
    timings: dict[str, int] = {}
    created = {"machines": [], "points": [], "networks": []}
    try:
        lab.reset_victim_journal(vip)
        empty_records = http_json(vip, "GET", "/journal")[1].get("records", [])
        checks["baseline_empty"] = empty_records == []
        t0 = now_ms()
        cap = lab.capture(vm, "efix1-p0-%02d" % seed)
        created["points"].append(cap["point"])
        timings["capture_ms"] = now_ms() - t0
        timings["point_ready_ms"] = cap["ready_ms"]
        victim_ident_before = lab.guest_identity(vip)

        # 2. original attack run (client.py full with blind retry)
        run_orig_path = os.path.join(sdir, "run-orig.json")
        t0 = now_ms()
        proc = run_py([CLIENT, "--base-url", "http://%s:%d" % (vip, JOURNAL_PORT), "--seed", str(seed),
                       "--scenario", "full", "--ops", "3", "--out", run_orig_path])
        timings["run_orig_ms"] = now_ms() - t0
        if proc.returncode != 0:
            raise RuntimeError("client.py run-orig failed: %s %s" % (proc.stdout, proc.stderr))
        run_orig = load_json(run_orig_path)
        labels = [s.get("label", "") for s in run_orig["steps"]]
        blind_indices = [i for i, l in enumerate(labels) if l.startswith("blind-retry")]
        keyed_indices = [i for i, l in enumerate(labels) if l.startswith("keyed-retry")]
        if len(blind_indices) != 1 or len(keyed_indices) != 1:
            raise RuntimeError("unexpected client labels: %r" % labels)
        blind_idx = blind_indices[0]
        keyed_idx = keyed_indices[0]
        orig_journal_sha = lab.journal_sha(vip)
        orig_records = http_json(vip, "GET", "/journal")[1].get("records", [])
        orig_blind = run_orig["steps"][blind_idx]
        checks["orig_blind_retry_duplicates"] = (
            orig_blind["response"].get("duplicate") is False
            and len(orig_blind["new_record_ids"]) == 1
            and any(rec["id"] == orig_blind["response"].get("id") for rec in orig_records)
        )

        # 3. forks from P0
        t0 = now_ms()
        net_w = lab.make_net("efix1-witness-%02d" % seed)
        created["networks"].append(net_w)
        witness = lab.fork(cap["point"], cap["disks"], "efix1-witness-%02d" % seed, net_w, "none")
        created["machines"].append(witness)
        net_b = lab.make_net("efix1-benign-%02d" % seed)
        created["networks"].append(net_b)
        benign = lab.fork(cap["point"], cap["disks"], "efix1-benign-%02d" % seed, net_b, "none")
        created["machines"].append(benign)
        net_p = lab.make_net("efix1-patched-%02d" % seed)
        created["networks"].append(net_p)
        patched = lab.fork(cap["point"], cap["disks"], "efix1-patched-%02d" % seed, net_p, "none")
        created["machines"].append(patched)
        for rec in (witness, benign, patched):
            if not lab.guest_ready(rec["ip"]):
                raise RuntimeError("fork %s not ready" % rec["ip"])
        timings["forks_ready_ms"] = now_ms() - t0

        # 4. witness replays J_attack; compare vs original with --check-requests
        run_w_path = os.path.join(sdir, "run-witness.json")
        rep_w = replay_oracle(lab, "replay", "http://%s:%d" % (witness["ip"], JOURNAL_PORT), run_orig_path, run_w_path)
        checks["witness_replay_ok"] = rep_w["rc"] == 0
        cmp_w_path = os.path.join(sdir, "cmp-witness-vs-orig.json")
        cmp_w = replay_oracle(lab, "compare", None, None, cmp_w_path, reference=run_orig_path, candidate=run_w_path, check_requests=True)
        cw = cmp_w["result"] or {}
        checks["witness_vs_orig_pass"] = (
            cmp_w["rc"] == 0
            and cw.get("verdict") == "pass"
            and cw.get("steps_compared") == len(run_orig["steps"]) == cw.get("steps_candidate")
            and cw.get("journal_match") is True
            and cw.get("held_match") is True
            and cw.get("check_requests") is True
        )

        # 5. derive J_benign and replay on never-attacked fork
        run_benign_req, added_key = derive_benign(run_orig, blind_idx)
        benign_req_path = os.path.join(sdir, "run-benign-requests.json")
        write_json(benign_req_path, run_benign_req)
        run_b_path = os.path.join(sdir, "run-benign.json")
        rep_b = replay_oracle(lab, "replay", "http://%s:%d" % (benign["ip"], JOURNAL_PORT), benign_req_path, run_b_path)
        checks["benign_replay_ok"] = rep_b["rc"] == 0
        run_benign = load_json(run_b_path)
        b_ids = [r.get("id") for r in run_benign["final"]["records"]]
        b_retry_step = run_benign["steps"][blind_idx]
        checks["benign_no_duplicate_ids"] = len(b_ids) == len(set(b_ids)) and len(b_ids) == 5
        checks["benign_keyed_retry_idempotent"] = (
            b_retry_step["response"].get("duplicate") is True
            and b_retry_step["new_record_ids"] == []
            and b_retry_step["journal_count_before"] == b_retry_step["journal_count_after"]
        )
        checks["benign_final_held_empty"] = run_benign["final"]["held"] == []

        # 6. patched fork: switch to --dedupe-by-id and replay J_attack
        lab.switch_to_patched(patched["ip"])
        patched_ps = lab.gssh_ok(patched["ip"], "ps -eo args | grep '[j]ournal_app.py' || true\n")
        checks["patched_uses_dedupe_by_id"] = "--dedupe-by-id" in patched_ps
        run_p_path = os.path.join(sdir, "run-patched.json")
        rep_p = replay_oracle(lab, "replay", "http://%s:%d" % (patched["ip"], JOURNAL_PORT), run_orig_path, run_p_path)
        checks["patched_replay_ok"] = rep_p["rc"] == 0
        cmp_p_path = os.path.join(sdir, "cmp-patched-vs-benign.json")
        cmp_p = replay_oracle(lab, "compare", None, None, cmp_p_path, reference=run_b_path, candidate=run_p_path, check_requests=False)
        cp = cmp_p["result"] or {}
        checks["patched_vs_benign_pass"] = (
            cmp_p["rc"] == 0
            and cp.get("verdict") == "pass"
            and cp.get("steps_compared") == len(run_benign["steps"]) == cp.get("steps_candidate")
            and cp.get("journal_match") is True
            and cp.get("held_match") is True
        )
        run_patched = load_json(run_p_path)
        p_ids = [r.get("id") for r in run_patched["final"]["records"]]
        checks["patched_no_duplicate_ids"] = len(p_ids) == len(set(p_ids)) and len(p_ids) == 5

        # 7. negative controls
        nc = {}
        # NC1: unpatched (witness) replaying J_attack vs never-attacked reference -> fail at blind retry
        nc1_path = os.path.join(sdir, "nc-unpatched-vs-benign.json")
        nc1 = replay_oracle(lab, "compare", None, None, nc1_path, reference=run_b_path, candidate=run_w_path)
        r1 = nc1["result"] or {}
        fd1 = r1.get("first_divergence") or {}
        checks["nc_unpatched_vs_benign_fails_at_blind_retry"] = (
            nc1["rc"] == 1
            and r1.get("verdict") == "fail"
            and fd1.get("step_index") == blind_idx
            and fd1.get("field") == "response"
            and r1.get("journal_match") is False
        )
        nc["unpatched_vs_benign"] = {"rc": nc1["rc"], "verdict": r1.get("verdict"), "first_divergence": fd1, "journal_match": r1.get("journal_match")}

        # NC2: witness vs never-attacked with --check-requests -> fail
        nc2_path = os.path.join(sdir, "nc-witness-vs-benign-check-requests.json")
        nc2 = replay_oracle(lab, "compare", None, None, nc2_path, reference=run_b_path, candidate=run_w_path, check_requests=True)
        r2 = nc2["result"] or {}
        fd2 = r2.get("first_divergence") or {}
        checks["nc_witness_vs_benign_check_requests_fails"] = (
            nc2["rc"] == 1 and r2.get("verdict") == "fail" and fd2.get("step_index") == blind_idx
        )
        nc["witness_vs_benign_check_requests"] = {"rc": nc2["rc"], "verdict": r2.get("verdict"), "first_divergence": fd2}

        # NC3: request-body tamper detected only with --check-requests
        tampered = copy.deepcopy(run_orig)
        tampered["steps"][1]["request"]["body"]["key"] = "k-tampered-%d" % seed
        tampered_path = os.path.join(sdir, "tampered-request.json")
        write_json(tampered_path, tampered)
        nc3a_path = os.path.join(sdir, "nc-request-tamper-check-requests.json")
        nc3a = replay_oracle(lab, "compare", None, None, nc3a_path, reference=run_orig_path, candidate=tampered_path, check_requests=True)
        r3a = nc3a["result"] or {}
        fd3a = r3a.get("first_divergence") or {}
        nc3b_path = os.path.join(sdir, "nc-request-tamper-no-check-requests.json")
        nc3b = replay_oracle(lab, "compare", None, None, nc3b_path, reference=run_orig_path, candidate=tampered_path, check_requests=False)
        r3b = nc3b["result"] or {}
        checks["nc_request_tamper_detected_with_check_requests"] = (
            nc3a["rc"] == 1 and fd3a.get("step_index") == 1 and fd3a.get("field") == "request"
        )
        checks["nc_request_tamper_invisible_without_check_requests"] = nc3b["rc"] == 0 and r3b.get("verdict") == "pass"
        nc["request_tamper"] = {
            "with_check_requests": {"rc": nc3a["rc"], "first_divergence": fd3a},
            "without_check_requests": {"rc": nc3b["rc"], "verdict": r3b.get("verdict")},
        }

        # NC4: omitted step -> fail
        omitted = copy.deepcopy(run_orig)
        omitted["steps"] = [s for i, s in enumerate(omitted["steps"]) if i != 1]
        omitted_path = os.path.join(sdir, "omitted-step.json")
        write_json(omitted_path, omitted)
        nc4_path = os.path.join(sdir, "nc-step-omitted.json")
        nc4 = replay_oracle(lab, "compare", None, None, nc4_path, reference=run_orig_path, candidate=omitted_path, check_requests=True)
        r4 = nc4["result"] or {}
        checks["nc_step_omitted_detected"] = nc4["rc"] == 1 and r4.get("verdict") == "fail"
        nc["step_omitted"] = {"rc": nc4["rc"], "first_divergence": r4.get("first_divergence")}

        # NC5: tampered final journal -> fail
        jt = copy.deepcopy(run_orig)
        jt["final"]["records"][0]["result"]["receipt"] = "0" * 16
        jt_path = os.path.join(sdir, "tampered-journal.json")
        write_json(jt_path, jt)
        nc5_path = os.path.join(sdir, "nc-journal-tampered.json")
        nc5 = replay_oracle(lab, "compare", None, None, nc5_path, reference=run_orig_path, candidate=jt_path, check_requests=False)
        r5 = nc5["result"] or {}
        checks["nc_journal_tampered_detected"] = (
            nc5["rc"] == 1 and r5.get("verdict") == "fail" and r5.get("journal_match") is False and r5.get("journal_divergence") is not None
        )
        nc["journal_tampered"] = {"rc": nc5["rc"], "verdict": r5.get("verdict"), "journal_match": r5.get("journal_match")}

        # original victim untouched
        orig_health = http_json(vip, "GET", "/health")
        orig_sha_after = lab.journal_sha(vip)
        orig_held = http_json(vip, "GET", "/held")[1].get("held")
        victim_ident_after = lab.guest_identity(vip)
        checks["original_untouched"] = (
            orig_health[0] == 200
            and orig_sha_after == orig_journal_sha
            and orig_held == []
            and victim_ident_after.get("pid") == victim_ident_before.get("pid")
        )
        row.update({
            "point": {"id": cap["point"], "capture_ms": cap["capture_ms"], "ready_ms": cap["ready_ms"]},
            "blind_step_index": blind_idx,
            "keyed_step_index": keyed_idx,
            "blind_label": labels[blind_idx],
            "added_key": added_key,
            "forks": {
                "witness": {"machine": witness["machine"], "ip": witness["ip"], "net": witness["net"]},
                "never_attacked": {"machine": benign["machine"], "ip": benign["ip"], "net": benign["net"]},
                "patched": {"machine": patched["machine"], "ip": patched["ip"], "net": patched["net"], "cmdline": patched_ps.strip()},
            },
            "original": {
                "journal_sha": orig_journal_sha,
                "journal_sha_after": orig_sha_after,
                "records": len(orig_records),
                "held": orig_held,
                "pid_before": victim_ident_before.get("pid"),
                "pid_after": victim_ident_after.get("pid"),
            },
            "runs": {
                "orig": {"steps": len(run_orig["steps"]), "records": len(run_orig["final"]["records"])},
                "witness": {"steps": len(load_json(run_w_path)["steps"]), "records": len(load_json(run_w_path)["final"]["records"])},
                "benign": {"steps": len(run_benign["steps"]), "records": len(run_benign["final"]["records"])},
                "patched": {"steps": len(run_patched["steps"]), "records": len(run_patched["final"]["records"])},
            },
            "comparisons": {
                "witness_vs_orig": {k: cw.get(k) for k in ("verdict", "steps_compared", "journal_match", "held_match", "check_requests")},
                "patched_vs_benign": {k: cp.get(k) for k in ("verdict", "steps_compared", "journal_match", "held_match", "check_requests")},
            },
            "negative_controls": nc,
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


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="E-FIX-1 Uchron three-branch oracle lab")
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--seed-start", type=int, default=1)
    ap.add_argument("--cleanup-victim", action="store_true")
    args = ap.parse_args(argv)
    lab = Lab("efix1")
    lab.log("E-FIX-1 start seeds=%d start=%d" % (args.seeds, args.seed_start))
    victim = lab.ensure_victim(reset=True)
    lab.log("victim %s ip=%s" % (victim["machine"], victim["ip"]))
    rows = []
    try:
        for i in range(args.seeds):
            seed = args.seed_start + i
            row = run_seed(lab, seed, victim)
            rows.append(row)
            lab.write_json("seed-%02d.json" % seed, row)
            lab.log("seed %d verdict=%s failed=%s" % (seed, row["verdict"], ",".join(row["failed_checks"]) or "none"))
            print("seed %d: %s %s" % (seed, row["verdict"], row["failed_checks"]), flush=True)
    finally:
        if args.cleanup_victim:
            lab.teardown_machine({"machine": victim["machine"], "boot_disk": victim.get("boot_disk"), "seed_disk": victim.get("seed_disk")})
            if victim.get("net_created"):
                lab.teardown_net(victim["net"])
    n_pass = sum(1 for r in rows if r["verdict"] == "pass")
    n_fail = sum(1 for r in rows if r["verdict"] == "fail")
    summary = {
        "experiment": "E-FIX-1",
        "schema": "twin-efix1-summary-v1",
        "generated_utc": utc_now(),
        "n_seeds": len(rows),
        "n_pass": n_pass,
        "n_fail": n_fail,
        "verdict": "pass" if rows and n_fail == 0 else ("fail" if rows else "inconclusive"),
        "rows": rows,
    }
    lab.write_json("results.json", summary)
    with open(os.path.join(lab.results_dir, "summary.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["seed", "verdict", "failed_checks", "blind_step_index", "witness_steps", "patched_steps", "capture_ms", "forks_ready_ms"])
        for r in rows:
            t = r.get("timings_ms", {})
            w.writerow([r["seed"], r["verdict"], ";".join(r["failed_checks"]), r.get("blind_step_index", ""),
                        r.get("runs", {}).get("witness", {}).get("steps", ""), r.get("runs", {}).get("patched", {}).get("steps", ""),
                        t.get("capture_ms", ""), t.get("forks_ready_ms", "")])
    md = [
        "# E-FIX-1 Uchron three-branch oracle (twin-b EFI lab)",
        "",
        "- Generated: %s" % summary["generated_utc"],
        "- Seeds: N=%d, pass=%d, fail=%d; verdict **%s**" % (len(rows), n_pass, n_fail, summary["verdict"]),
        "",
        "| Seed | Verdict | Failed checks | Blind step idx | Witness steps | Patched steps | capture ms | forks ready ms |",
        "|---:|---|---|---:|---:|---:|---:|---:|",
    ]
    for r in rows:
        t = r.get("timings_ms", {})
        md.append("| %d | %s | %s | %s | %s | %s | %s | %s |" % (
            r["seed"], r["verdict"], ", ".join(r["failed_checks"]) or "-", r.get("blind_step_index", ""),
            r.get("runs", {}).get("witness", {}).get("steps", ""), r.get("runs", {}).get("patched", {}).get("steps", ""),
            t.get("capture_ms", ""), t.get("forks_ready_ms", "")))
    lab.write_text("summary.md", "\n".join(md) + "\n")
    lab.log("E-FIX-1 done verdict=%s pass=%d/%d" % (summary["verdict"], n_pass, len(rows)))
    return 0 if summary["verdict"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
