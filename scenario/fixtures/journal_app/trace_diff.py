#!/usr/bin/env python3
"""ForkDiff-style deterministic trace comparison and first divergence (Virtax Twin).

Compares two recorded journal_app traces (client.py runs or replay_oracle.py replays)
and reports whether they are identical or the first divergence step with a typed diff.
Traces exclude timestamps/ports/paths, so replaying the same request sequence on two
forks of the same point must produce identical traces (determinism); known-different
branches (e.g. warm vs cold for held replies, patched vs unpatched for blind retries)
diverge at the expected step.

Usage:
  python3 trace_diff.py --left run-a.json --right run-b.json [--out diff.json]
Exit codes: 0 identical, 1 divergent, 3 error.
"""

from __future__ import annotations

import argparse
import json
import sys

SCHEMA = "twin-forkdiff-trace-diff-v1"


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def diff_traces(left: dict, right: dict) -> dict:
    ls = left.get("steps", [])
    rs = right.get("steps", [])
    differences = []
    first = None

    for i in range(max(len(ls), len(rs))):
        if i >= len(ls) or i >= len(rs):
            d = {
                "step_index": i,
                "step": i + 1,
                "field": "step_missing",
                "left": "present" if i < len(ls) else None,
                "right": "present" if i < len(rs) else None,
            }
            differences.append(d)
            if first is None:
                first = d
            break
        lstep = ls[i]
        rstep = rs[i]
        fields = [
            ("request", lstep.get("request"), rstep.get("request")),
            ("http_status", lstep.get("http_status"), rstep.get("http_status")),
            ("response", lstep.get("response"), rstep.get("response")),
            ("new_record_ids", lstep.get("new_record_ids"), rstep.get("new_record_ids")),
            ("journal_count_before", lstep.get("journal_count_before"), rstep.get("journal_count_before")),
            ("journal_count_after", lstep.get("journal_count_after"), rstep.get("journal_count_after")),
        ]
        for field, lv, rv in fields:
            if canonical(lv) != canonical(rv):
                d = {
                    "step_index": i,
                    "step": i + 1,
                    "label": lstep.get("label") or rstep.get("label"),
                    "field": field,
                    "left": lv,
                    "right": rv,
                }
                differences.append(d)
                if first is None:
                    first = d
                break

    lfinal = left.get("final", {})
    rfinal = right.get("final", {})
    journal_identical = canonical(lfinal.get("records", [])) == canonical(rfinal.get("records", []))
    held_identical = canonical(lfinal.get("held", [])) == canonical(rfinal.get("held", []))
    if not journal_identical and first is None:
        lr = lfinal.get("records", [])
        rr = rfinal.get("records", [])
        for i in range(max(len(lr), len(rr))):
            lv = lr[i] if i < len(lr) else None
            rv = rr[i] if i < len(rr) else None
            if canonical(lv) != canonical(rv):
                first = {"step_index": None, "field": "final_journal", "record_index": i, "left": lv, "right": rv}
                break
    if not held_identical and first is None:
        first = {
            "step_index": None,
            "field": "final_held",
            "left": lfinal.get("held", []),
            "right": rfinal.get("held", []),
        }
    if not journal_identical:
        differences.append({"field": "final_journal"})
    if not held_identical:
        differences.append({"field": "final_held"})

    identical = first is None and journal_identical and held_identical
    return {
        "schema": SCHEMA,
        "verdict": "identical" if identical else "divergent",
        "steps_left": len(ls),
        "steps_right": len(rs),
        "steps_compared": min(len(ls), len(rs)),
        "first_divergence": first,
        "journal_identical": journal_identical,
        "held_identical": held_identical,
        "differences": differences[:10],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic trace comparison and first divergence")
    parser.add_argument("--left", required=True)
    parser.add_argument("--right", required=True)
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)
    try:
        with open(args.left, "r", encoding="utf-8") as fh:
            left = json.load(fh)
        with open(args.right, "r", encoding="utf-8") as fh:
            right = json.load(fh)
        result = diff_traces(left, right)
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write("trace_diff: %s\n" % exc)
        return 3
    print(
        "TRACE-DIFF verdict=%s steps_compared=%d first_divergence=%s"
        % (
            result["verdict"],
            result["steps_compared"],
            canonical(result["first_divergence"]) if result["first_divergence"] else "none",
        )
    )
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2, sort_keys=False)
            fh.write("\n")
    return 0 if result["verdict"] == "identical" else 1


if __name__ == "__main__":
    raise SystemExit(main())
