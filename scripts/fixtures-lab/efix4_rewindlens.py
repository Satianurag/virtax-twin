#!/usr/bin/env python3
"""E-FIX-4 (RewindLens): bounded causal reducer on generated 12-20 event traces.

Runs host-side on the twin-b lab host with the shipped fixture driver
(scenario/fixtures/causal/{gen_trace.py,replay.py}); the reducer spawns fresh
journal_app instances on loopback for every candidate replay.

Per kind (duplicate_id, lost_held) x N seeds:
  - generate a deterministic trace (same seed -> identical bytes);
  - run `replay.py reduce --repeats R --budget B`;
  - a row passes only if verdict == "1-minimal", candidate == intended minimal event ids,
    proper_valid_subsets_tested == proper_valid_subsets_total (every smaller dependency-closed
    candidate was tested), replays_used <= budget and the typed failure matches the predicate.
Negative controls: budget-limited runs (budget 1, 3, 4) must return inconclusive (never
1-minimal); a mismatched predicate must return not_reproduced; the blind retry alone is not
dependency-closed and does not fail; the full trace reproduces the typed failure.

Writes results under $EFIX_RESULTS/efix4: traces/, reductions/, controls/, results.json,
summary.csv, summary.md, run.log
"""

from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from efix_common import FIXTURES_DIR, Lab, canonical, utc_now  # noqa: E402

GEN = os.path.join(FIXTURES_DIR, "causal", "gen_trace.py")
REPLAY = os.path.join(FIXTURES_DIR, "causal", "replay.py")


def run_py(args: list[str], timeout: int = 600):
    return subprocess.run([sys.executable, *args], capture_output=True, text=True, timeout=timeout)


def load_json(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path: str, obj) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=False)
        fh.write("\n")


def file_sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        h.update(fh.read())
    return h.hexdigest()


def generate_trace(out_path: str, seed: int, kind: str, events: int | None = None) -> dict:
    args = [GEN, "--seed", str(seed), "--kind", kind, "--out", out_path]
    if events is not None:
        args += ["--events", str(events)]
    proc = run_py(args)
    if proc.returncode != 0:
        raise RuntimeError("gen_trace failed rc=%s %s %s" % (proc.returncode, proc.stdout, proc.stderr))
    return load_json(out_path)


def reduce_trace(trace_path: str, out_path: str, repeats: int, budget: int):
    t0 = time.time()
    proc = run_py([REPLAY, "reduce", "--trace", trace_path, "--repeats", str(repeats), "--budget", str(budget), "--out", out_path], timeout=900)
    elapsed_ms = int((time.time() - t0) * 1000)
    result = load_json(out_path) if os.path.exists(out_path) else None
    return {"rc": proc.returncode, "stdout": proc.stdout.strip(), "stderr": proc.stderr.strip(), "result": result, "wall_ms": elapsed_ms}


def subset_trace(trace_path: str, out_path: str, events: str | None, repeats: int):
    args = [REPLAY, "subset", "--trace", trace_path, "--repeats", str(repeats), "--out", out_path]
    if events is not None:
        args += ["--events", events]
    proc = run_py(args, timeout=300)
    result = load_json(out_path) if os.path.exists(out_path) else None
    return {"rc": proc.returncode, "stdout": proc.stdout.strip(), "stderr": proc.stderr.strip(), "result": result}


def failure_matches(failure, predicate) -> bool:
    if not isinstance(failure, dict) or not isinstance(predicate, dict):
        return False
    return failure.get("kind") == predicate.get("kind") and failure.get("id") == predicate.get("id")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="E-FIX-4 RewindLens bounded causal reducer lab")
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--seed-start", type=int, default=1)
    ap.add_argument("--repeats", type=int, default=2)
    ap.add_argument("--budget", type=int, default=200)
    ap.add_argument("--kinds", default="duplicate_id,lost_held")
    args = ap.parse_args(argv)

    lab = Lab("efix4")
    kinds = [k.strip() for k in args.kinds.split(",") if k.strip()]
    traces_dir = os.path.join(lab.results_dir, "traces")
    red_dir = os.path.join(lab.results_dir, "reductions")
    ctl_dir = os.path.join(lab.results_dir, "controls")
    for d in (traces_dir, red_dir, ctl_dir):
        os.makedirs(d, exist_ok=True)
    lab.log("E-FIX-4 start seeds=%d start=%d repeats=%d budget=%d kinds=%s" % (args.seeds, args.seed_start, args.repeats, args.budget, kinds))

    rows = []
    for kind in kinds:
        for i in range(args.seeds):
            seed = args.seed_start + i
            trace_path = os.path.join(traces_dir, "%s-seed-%02d.json" % (kind, seed))
            trace = generate_trace(trace_path, seed, kind)
            # determinism check: regenerate into a temp file and compare bytes
            tmp_path = trace_path + ".regen"
            generate_trace(tmp_path, seed, kind)
            deterministic = file_sha(trace_path) == file_sha(tmp_path)
            os.remove(tmp_path)
            out_path = os.path.join(red_dir, "%s-seed-%02d.json" % (kind, seed))
            red = reduce_trace(trace_path, out_path, args.repeats, args.budget)
            res = red["result"] or {}
            predicate = trace["failure_predicate"]
            intended = trace["intended_minimal_event_ids"]
            checks = {
                "deterministic_trace": deterministic,
                "rc_0": red["rc"] == 0,
                "verdict_1_minimal": res.get("verdict") == "1-minimal",
                "candidate_equals_intended": res.get("candidate") == intended,
                "all_smaller_subsets_tested": (
                    res.get("proper_valid_subsets_total") is not None
                    and res.get("proper_valid_subsets_tested") == res.get("proper_valid_subsets_total")
                ),
                "typed_failure_matches": failure_matches(res.get("candidate_failure"), predicate),
                "within_budget": isinstance(res.get("replays_used"), int) and res["replays_used"] <= args.budget,
                "repeat_agreement": bool(res.get("candidate_signature")),
                "uncertainty_none": res.get("uncertainty") is None,
            }
            failed = sorted(k for k, v in checks.items() if not v)
            row = {
                "kind": kind,
                "seed": seed,
                "n_events": trace["n_events"],
                "intended_minimal_event_ids": intended,
                "candidate": res.get("candidate"),
                "candidate_size": res.get("candidate_size"),
                "candidate_failure": res.get("candidate_failure"),
                "candidate_signature": res.get("candidate_signature"),
                "verdict": res.get("verdict"),
                "uncertainty": res.get("uncertainty"),
                "proper_valid_subsets_total": res.get("proper_valid_subsets_total"),
                "proper_valid_subsets_tested": res.get("proper_valid_subsets_tested"),
                "greedy_removals_tested": res.get("greedy_removals_tested"),
                "replays_used": res.get("replays_used"),
                "budget_remaining": res.get("budget_remaining"),
                "candidates_evaluated": res.get("candidates_evaluated"),
                "repeats": res.get("repeats"),
                "budget_replays": res.get("budget_replays"),
                "reducer_elapsed_ms": res.get("elapsed_ms"),
                "wall_ms": red["wall_ms"],
                "rc": red["rc"],
                "trace_sha256": file_sha(trace_path),
                "checks": checks,
                "failed_checks": failed,
                "row_verdict": "pass" if not failed else "fail",
                "finished_utc": utc_now(),
            }
            rows.append(row)
            lab.write_json(os.path.join("reductions", "%s-seed-%02d.row.json" % (kind, seed)), row)
            lab.log("%s seed %d n=%d verdict=%s candidate=%s subsets=%s/%s replays=%s failed=%s" % (
                kind, seed, trace["n_events"], res.get("verdict"), res.get("candidate"),
                res.get("proper_valid_subsets_tested"), res.get("proper_valid_subsets_total"),
                res.get("replays_used"), ",".join(failed) or "none"))
            print("%s seed %d: %s candidate=%s subsets=%s/%s" % (
                kind, seed, res.get("verdict"), res.get("candidate"),
                res.get("proper_valid_subsets_tested"), res.get("proper_valid_subsets_total")), flush=True)

    # ---- negative controls ----
    controls = []
    dup42_path = os.path.join(ctl_dir, "trace-duplicate_id-seed-42.json")
    dup42 = generate_trace(dup42_path, 42, "duplicate_id")
    held7_path = os.path.join(ctl_dir, "trace-lost_held-seed-7.json")
    held7 = generate_trace(held7_path, 7, "lost_held")

    def add_control(name, red, expect_fn, extra=None):
        res = red["result"] or {}
        ok = expect_fn(res, red)
        row = {
            "control": name,
            "rc": red["rc"],
            "verdict": res.get("verdict"),
            "uncertainty": res.get("uncertainty"),
            "candidate": res.get("candidate"),
            "candidate_failure": res.get("candidate_failure"),
            "replays_used": res.get("replays_used"),
            "budget_replays": res.get("budget_replays"),
            "proper_valid_subsets_total": res.get("proper_valid_subsets_total"),
            "proper_valid_subsets_tested": res.get("proper_valid_subsets_tested"),
            "expectation_ok": ok,
            "finished_utc": utc_now(),
        }
        if extra:
            row.update(extra)
        controls.append(row)
        lab.write_json(os.path.join("controls", name + ".json"), {"result": res, "control_row": row})
        lab.log("control %s verdict=%s uncertainty=%s ok=%s" % (name, res.get("verdict"), res.get("uncertainty"), ok))
        print("control %s: verdict=%s uncertainty=%s ok=%s" % (name, res.get("verdict"), res.get("uncertainty"), ok), flush=True)

    # budget 4 (R=2) -> inconclusive during greedy shrink, never 1-minimal
    out = os.path.join(ctl_dir, "reduce-budget-4.json")
    red = reduce_trace(dup42_path, out, args.repeats, 4)
    add_control("budget_4_dup42", red, lambda r, x: x["rc"] == 1 and r.get("verdict") == "inconclusive" and r.get("uncertainty") == "budget_exhausted_during_greedy_shrink")
    # budget 1 (R=2) -> inconclusive before full trace
    out = os.path.join(ctl_dir, "reduce-budget-1.json")
    red = reduce_trace(dup42_path, out, args.repeats, 1)
    add_control("budget_1_before_full_trace", red, lambda r, x: x["rc"] == 1 and r.get("verdict") == "inconclusive" and r.get("uncertainty") == "budget_exhausted_before_full_trace")
    # budget 3 (R=2) -> full trace uses 2, greedy first candidate needs 2 -> inconclusive during greedy shrink
    out = os.path.join(ctl_dir, "reduce-budget-3.json")
    red = reduce_trace(dup42_path, out, args.repeats, 3)
    add_control("budget_3_greedy_shrink", red, lambda r, x: x["rc"] == 1 and r.get("verdict") == "inconclusive" and r.get("uncertainty") == "budget_exhausted_during_greedy_shrink")
    # mismatched predicate -> not_reproduced
    mismatch_trace = copy.deepcopy(dup42)
    mismatch_trace["failure_predicate"] = {"kind": "duplicate_id", "id": "op-does-not-exist"}
    mismatch_path = os.path.join(ctl_dir, "trace-duplicate_id-seed-42-mismatch.json")
    write_json(mismatch_path, mismatch_trace)
    out = os.path.join(ctl_dir, "reduce-predicate-mismatch.json")
    red = reduce_trace(mismatch_path, out, args.repeats, args.budget)
    add_control("predicate_mismatch", red, lambda r, x: x["rc"] == 1 and r.get("verdict") == "not_reproduced" and r.get("uncertainty") == "full_trace_did_not_reproduce_target_failure")
    # lost_held seed 7 budget 4 -> inconclusive
    out = os.path.join(ctl_dir, "reduce-lost_held-seed-7-budget-4.json")
    red = reduce_trace(held7_path, out, args.repeats, 4)
    add_control("budget_4_lost_held_seed7", red, lambda r, x: x["rc"] == 1 and r.get("verdict") == "inconclusive")
    # blind retry alone: not dependency-closed, no failure
    blind_events = [ev for ev in dup42["events"] if ev["kind"] == "op" and ev["request"].get("key") is None and ev["request"].get("id") == dup42["failure_predicate"]["id"]]
    blind_id = blind_events[0]["event_id"] if blind_events else "e10"
    out = os.path.join(ctl_dir, "subset-blind-only.json")
    sub = subset_trace(dup42_path, out, blind_id, args.repeats)
    sres = sub["result"] or {}
    ok = sub["rc"] == 0 and sres.get("dependency_closed") is False and sres.get("failure") is None and len(sres.get("journal_records", [])) == 1
    controls.append({
        "control": "blind_retry_alone_subset",
        "subset": sres.get("subset"),
        "dependency_closed": sres.get("dependency_closed"),
        "failure": sres.get("failure"),
        "journal_records": len(sres.get("journal_records", [])),
        "expectation_ok": ok,
        "finished_utc": utc_now(),
    })
    lab.write_json(os.path.join("controls", "subset-blind-only.control.json"), controls[-1])
    lab.log("control blind_retry_alone_subset event=%s dependency_closed=%s failure=%s ok=%s" % (blind_id, sres.get("dependency_closed"), sres.get("failure"), ok))
    # full trace subset: dependency-closed, typed failure reproduced
    out = os.path.join(ctl_dir, "subset-full-trace.json")
    sub = subset_trace(dup42_path, out, None, args.repeats)
    sres = sub["result"] or {}
    ok = sub["rc"] == 0 and sres.get("dependency_closed") is True and failure_matches(sres.get("failure"), dup42["failure_predicate"])
    controls.append({
        "control": "full_trace_subset",
        "dependency_closed": sres.get("dependency_closed"),
        "failure": sres.get("failure"),
        "journal_records": len(sres.get("journal_records", [])),
        "expectation_ok": ok,
        "finished_utc": utc_now(),
    })
    lab.write_json(os.path.join("controls", "subset-full-trace.control.json"), controls[-1])
    lab.log("control full_trace_subset dependency_closed=%s failure=%s ok=%s" % (sres.get("dependency_closed"), sres.get("failure"), ok))

    n_pass = sum(1 for r in rows if r["row_verdict"] == "pass")
    n_fail = sum(1 for r in rows if r["row_verdict"] == "fail")
    c_pass = sum(1 for c in controls if c.get("expectation_ok"))
    summary = {
        "experiment": "E-FIX-4",
        "schema": "twin-efix4-summary-v1",
        "generated_utc": utc_now(),
        "repeats": args.repeats,
        "budget": args.budget,
        "kinds": kinds,
        "n_rows": len(rows),
        "n_pass": n_pass,
        "n_fail": n_fail,
        "verdict": "pass" if rows and n_fail == 0 and c_pass == len(controls) else ("fail" if rows else "inconclusive"),
        "controls": {"n": len(controls), "n_pass": c_pass, "rows": controls},
        "rows": rows,
    }
    lab.write_json("results.json", summary)
    with open(os.path.join(lab.results_dir, "summary.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["kind", "seed", "n_events", "verdict", "candidate", "intended", "subsets_tested", "subsets_total", "replays_used", "row_verdict", "failed_checks"])
        for r in rows:
            w.writerow([r["kind"], r["seed"], r["n_events"], r["verdict"], ";".join(r["candidate"] or []),
                        ";".join(r["intended_minimal_event_ids"]), r["proper_valid_subsets_tested"],
                        r["proper_valid_subsets_total"], r["replays_used"], r["row_verdict"], ";".join(r["failed_checks"])])
    md = [
        "# E-FIX-4 RewindLens bounded causal reducer (twin-b lab host)",
        "",
        "- Generated: %s" % summary["generated_utc"],
        "- Repeats R=%d, budget=%d; rows N=%d, pass=%d, fail=%d; verdict **%s**" % (args.repeats, args.budget, len(rows), n_pass, n_fail, summary["verdict"]),
        "- Negative controls: %d/%d as expected" % (c_pass, len(controls)),
        "",
        "| Kind | Seed | Events | Reducer verdict | Candidate | Intended | subsets tested/total | Replays used | Row verdict |",
        "|---|---:|---:|---|---|---|---:|---:|---|",
    ]
    for r in rows:
        md.append("| %s | %d | %d | %s | %s | %s | %s/%s | %s | %s |" % (
            r["kind"], r["seed"], r["n_events"], r["verdict"], ",".join(r["candidate"] or []),
            ",".join(r["intended_minimal_event_ids"]), r["proper_valid_subsets_tested"],
            r["proper_valid_subsets_total"], r["replays_used"], r["row_verdict"]))
    md += ["", "## Negative controls", "", "| Control | Verdict | Uncertainty | Expectation ok |", "|---|---|---|---|"]
    for c in controls:
        md.append("| %s | %s | %s | %s |" % (c["control"], c.get("verdict", c.get("failure")), c.get("uncertainty", c.get("dependency_closed")), c.get("expectation_ok")))
    lab.write_text("summary.md", "\n".join(md) + "\n")
    lab.log("E-FIX-4 done verdict=%s pass=%d/%d controls=%d/%d" % (summary["verdict"], n_pass, len(rows), c_pass, len(controls)))
    return 0 if summary["verdict"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
