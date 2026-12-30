#!/usr/bin/env python3
"""E-FIX-3 (ForkDiff): deterministic trace comparison and first divergence across forks.

Per seed:
  1. victim journal reset; capture P0; fork A, B, C, D from P0 on fresh egress-none networks;
  2. run the same seeded client.py sequence (--scenario full --ops 3) on A and B ->
     trace_diff must report identical (deterministic traces, no timing/port noise);
  3. C is preseeded with one extra op before the sequence -> trace_diff(A, C) must be
     divergent at step 0 (journal_count_before);
  4. D is switched to --dedupe-by-id -> trace_diff(A, D) must be divergent at the blind-retry
     step (field response: duplicate false vs true);
  5. original victim untouched.
Across seeds: run-A(S) vs run-A(S+1) must diverge at the first differing request (step 1,
field request) because the seeded keys differ.

Writes results under $EFIX_RESULTS/efix3: seed-NN/ (run-a/b/c/d.json, diffs), seed-NN.json,
results.json, summary.csv, summary.md, run.log
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from efix_common import FIXTURES_DIR, JOURNAL_PORT, Lab, canonical, http_json, now_ms, utc_now  # noqa: E402

CLIENT = os.path.join(FIXTURES_DIR, "journal_app", "client.py")
TRACE_DIFF = os.path.join(FIXTURES_DIR, "journal_app", "trace_diff.py")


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


def trace_digest(run: dict) -> str:
    """Hash of the deterministic trace fields trace_diff compares (no timestamps/ports/paths)."""
    steps = []
    for s in run.get("steps", []):
        steps.append({
            "request": s.get("request"),
            "http_status": s.get("http_status"),
            "response": s.get("response"),
            "new_record_ids": s.get("new_record_ids"),
            "journal_count_before": s.get("journal_count_before"),
            "journal_count_after": s.get("journal_count_after"),
        })
    final = run.get("final", {})
    payload = {"steps": steps, "final": {"records": final.get("records", []), "held": final.get("held", [])}}
    return hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()


def client_run(ip: str, seed: int, out_path: str) -> dict:
    proc = run_py([CLIENT, "--base-url", "http://%s:%d" % (ip, JOURNAL_PORT), "--seed", str(seed),
                   "--scenario", "full", "--ops", "3", "--out", out_path])
    if proc.returncode != 0:
        raise RuntimeError("client.py failed rc=%s %s %s" % (proc.returncode, proc.stdout, proc.stderr))
    return load_json(out_path)


def trace_diff(left_path: str, right_path: str, out_path: str) -> dict:
    proc = run_py([TRACE_DIFF, "--left", left_path, "--right", right_path, "--out", out_path])
    result = load_json(out_path) if os.path.exists(out_path) else None
    return {"rc": proc.returncode, "stdout": proc.stdout.strip(), "stderr": proc.stderr.strip(), "result": result}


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
        victim_sha_before = lab.journal_sha(vip)
        t0 = now_ms()
        cap = lab.capture(vm, "efix3-p0-%02d" % seed)
        created["points"].append(cap["point"])
        timings["capture_ms"] = now_ms() - t0
        timings["point_ready_ms"] = cap["ready_ms"]

        t0 = now_ms()
        forks = {}
        for role in ("a", "b", "c", "d"):
            net = lab.make_net("efix3-%s-%02d" % (role, seed))
            created["networks"].append(net)
            rec = lab.fork(cap["point"], cap["disks"], "efix3-%s-%02d" % (role, seed), net, "none")
            created["machines"].append(rec)
            forks[role] = rec
        for rec in forks.values():
            if not lab.guest_ready(rec["ip"]):
                raise RuntimeError("fork %s not ready" % rec["ip"])
        timings["forks_ready_ms"] = now_ms() - t0

        run_a_path = os.path.join(sdir, "run-a.json")
        run_b_path = os.path.join(sdir, "run-b.json")
        run_c_path = os.path.join(sdir, "run-c.json")
        run_d_path = os.path.join(sdir, "run-d.json")
        run_a = client_run(forks["a"]["ip"], seed, run_a_path)
        run_b = client_run(forks["b"]["ip"], seed, run_b_path)
        labels = [s.get("label", "") for s in run_a["steps"]]
        blind_idx = next(i for i, l in enumerate(labels) if l.startswith("blind-retry"))

        diff_ab = trace_diff(run_a_path, run_b_path, os.path.join(sdir, "diff-a-b.json"))
        rab = diff_ab["result"] or {}
        checks["a_b_identical"] = (
            diff_ab["rc"] == 0 and rab.get("verdict") == "identical" and rab.get("first_divergence") is None
            and rab.get("journal_identical") is True and rab.get("held_identical") is True
            and trace_digest(run_a) == trace_digest(run_b)
        )

        # C: preseed one extra op, then same seeded sequence
        pre_status, pre_body = http_json(forks["c"]["ip"], "POST", "/op", {"id": "pre-0", "key": "pre-k-%d" % seed, "op": "note:preseed"})
        checks["preseed_ok"] = pre_status == 200 and pre_body.get("duplicate") is False
        run_c = client_run(forks["c"]["ip"], seed, run_c_path)
        diff_ac = trace_diff(run_a_path, run_c_path, os.path.join(sdir, "diff-a-c.json"))
        rac = diff_ac["result"] or {}
        fd_ac = rac.get("first_divergence") or {}
        checks["preseed_diverges_at_step0"] = (
            diff_ac["rc"] == 1 and rac.get("verdict") == "divergent"
            and fd_ac.get("step_index") == 0 and fd_ac.get("field") == "journal_count_before"
        )

        # D: patched app replaying the same sequence
        lab.switch_to_patched(forks["d"]["ip"])
        run_d = client_run(forks["d"]["ip"], seed, run_d_path)
        diff_ad = trace_diff(run_a_path, run_d_path, os.path.join(sdir, "diff-a-d.json"))
        rad = diff_ad["result"] or {}
        fd_ad = rad.get("first_divergence") or {}
        checks["patched_diverges_at_blind_retry"] = (
            diff_ad["rc"] == 1 and rad.get("verdict") == "divergent"
            and fd_ad.get("step_index") == blind_idx and fd_ad.get("field") == "response"
            and fd_ad.get("left", {}).get("duplicate") is False and fd_ad.get("right", {}).get("duplicate") is True
        )

        orig_health = http_json(vip, "GET", "/health")
        victim_sha_after = lab.journal_sha(vip)
        checks["original_untouched"] = (
            orig_health[0] == 200 and victim_sha_after == victim_sha_before
        )
        row.update({
            "point": {"id": cap["point"], "capture_ms": cap["capture_ms"], "ready_ms": cap["ready_ms"]},
            "blind_step_index": blind_idx,
            "forks": {role: {"machine": rec["machine"], "ip": rec["ip"], "net": rec["net"]} for role, rec in forks.items()},
            "trace_digests": {
                "a": trace_digest(run_a),
                "b": trace_digest(run_b),
                "c": trace_digest(run_c),
                "d": trace_digest(run_d),
            },
            "diffs": {
                "a_vs_b": {"rc": diff_ab["rc"], "verdict": rab.get("verdict"), "first_divergence": rab.get("first_divergence"),
                           "journal_identical": rab.get("journal_identical"), "held_identical": rab.get("held_identical")},
                "a_vs_c_preseed": {"rc": diff_ac["rc"], "verdict": rac.get("verdict"), "first_divergence": rac.get("first_divergence")},
                "a_vs_d_patched": {"rc": diff_ad["rc"], "verdict": rad.get("verdict"), "first_divergence": rad.get("first_divergence")},
            },
            "original": {"journal_sha_before": victim_sha_before, "journal_sha_after": victim_sha_after, "http_status": orig_health[0]},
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
    ap = argparse.ArgumentParser(description="E-FIX-3 ForkDiff trace comparison lab")
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--seed-start", type=int, default=1)
    ap.add_argument("--cleanup-victim", action="store_true")
    args = ap.parse_args(argv)
    lab = Lab("efix3")
    lab.log("E-FIX-3 start seeds=%d start=%d" % (args.seeds, args.seed_start))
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

    # cross-seed different-request control: run-a(S) vs run-a(S+1) diverges at step 1 request
    cross = []
    for i in range(len(rows) - 1):
        s1, s2 = rows[i]["seed"], rows[i + 1]["seed"]
        p1 = os.path.join(lab.results_dir, "seed-%02d" % s1, "run-a.json")
        p2 = os.path.join(lab.results_dir, "seed-%02d" % s2, "run-a.json")
        if not (os.path.exists(p1) and os.path.exists(p2)):
            continue
        out = os.path.join(lab.results_dir, "diff-seed-%02d-vs-%02d.json" % (s1, s2))
        d = trace_diff(p1, p2, out)
        r = d["result"] or {}
        fd = r.get("first_divergence") or {}
        ok = d["rc"] == 1 and r.get("verdict") == "divergent" and fd.get("step_index") == 1 and fd.get("field") == "request"
        cross.append({"seed_left": s1, "seed_right": s2, "rc": d["rc"], "verdict": r.get("verdict"),
                      "first_divergence": fd, "expected_ok": ok})
    cross_pass = sum(1 for c in cross if c["expected_ok"])

    n_pass = sum(1 for r in rows if r["verdict"] == "pass")
    n_fail = sum(1 for r in rows if r["verdict"] == "fail")
    summary = {
        "experiment": "E-FIX-3",
        "schema": "twin-efix3-summary-v1",
        "generated_utc": utc_now(),
        "n_seeds": len(rows),
        "n_pass": n_pass,
        "n_fail": n_fail,
        "verdict": "pass" if rows and n_fail == 0 and cross and cross_pass == len(cross) else ("fail" if rows else "inconclusive"),
        "cross_seed_different_request": {"n": len(cross), "n_pass": cross_pass, "rows": cross},
        "rows": rows,
    }
    lab.write_json("results.json", summary)
    with open(os.path.join(lab.results_dir, "summary.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["seed", "verdict", "failed_checks", "blind_step_index", "forks_ready_ms", "capture_ms"])
        for r in rows:
            t = r.get("timings_ms", {})
            w.writerow([r["seed"], r["verdict"], ";".join(r["failed_checks"]), r.get("blind_step_index", ""),
                        t.get("forks_ready_ms", ""), t.get("capture_ms", "")])
    md = [
        "# E-FIX-3 ForkDiff trace comparison (twin-b EFI lab)",
        "",
        "- Generated: %s" % summary["generated_utc"],
        "- Seeds: N=%d, pass=%d, fail=%d; verdict **%s**" % (len(rows), n_pass, n_fail, summary["verdict"]),
        "- Cross-seed different-request control: %d/%d divergent at step 1 field=request" % (cross_pass, len(cross)),
        "",
        "| Seed | Verdict | Failed checks | A=B identical | preseed first divergence | patched first divergence |",
        "|---:|---|---|---|---|---|",
    ]
    for r in rows:
        d = r.get("diffs", {})
        md.append("| %d | %s | %s | %s | %s | %s |" % (
            r["seed"], r["verdict"], ", ".join(r["failed_checks"]) or "-",
            d.get("a_vs_b", {}).get("verdict", ""),
            canonical(d.get("a_vs_c_preseed", {}).get("first_divergence")),
            canonical(d.get("a_vs_d_patched", {}).get("first_divergence"))))
    lab.write_text("summary.md", "\n".join(md) + "\n")
    lab.log("E-FIX-3 done verdict=%s pass=%d/%d cross=%d/%d" % (summary["verdict"], n_pass, len(rows), cross_pass, len(cross)))
    return 0 if summary["verdict"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
