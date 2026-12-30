#!/usr/bin/env python3
"""Score the existing 20 acquisition/analysis rows under the LEGACY oracle v1.

Read-only: reads results/boxd/analysis.csv (never rewrites it) and reproduces the
honest legacy ground-truth count from the recorded columns. The failed rows are kept
and reported; the held-out oracle v2 suite is scored separately by
scenario/fixtures/sentinels/score.py — never merge the two.

Legacy oracle v1 predicate (the one the 20 evidence-program rows were measured with):
  banner_match=true, pslist_match=true, bash_match=true, sockstat_match=true,
  malfind_expected=empty (and notes malfind_rows=0 when present),
  yara rule Twin_Benign_Beacon_Strings matched (yara_rule column + yara_rule_hits>=1
  in notes or yara_hits>=1).
A row with a missing/unparseable required field is inconclusive (never pass).

Usage:
  python3 score_legacy_analysis.py [--csv results/boxd/analysis.csv] [--prefix ep-aa-]
                                   [--out legacy-score.json] [--verbose]
"""

from __future__ import annotations

import argparse
import csv
import datetime
import hashlib
import json
import os
import sys

SCHEMA = "twin-legacy-oracle-v1"
DEFAULT_CSV = os.path.abspath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "results", "boxd", "analysis.csv")
)
CHECKS = ["banner", "pslist", "bash", "sockstat", "malfind", "yara"]
YARA_RULE = "Twin_Benign_Beacon_Strings"


def now_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_notes(notes: str) -> dict:
    out = {}
    for part in (notes or "").split(";"):
        part = part.strip()
        if "=" in part:
            key, value = part.split("=", 1)
            out[key.strip()] = value.strip()
    return out


def truthy(value: str) -> bool | None:
    v = str(value or "").strip().lower()
    if v == "true":
        return True
    if v == "false":
        return False
    return None


def score_row(row: dict) -> dict:
    notes = parse_notes(row.get("notes", ""))
    checks: dict[str, dict] = {}

    for name in ("banner", "pslist", "bash", "sockstat"):
        val = truthy(row.get("%s_match" % name, ""))
        if val is None:
            checks[name] = {"status": "inconclusive", "detail": "missing %s_match" % name}
        else:
            checks[name] = {"status": "pass" if val else "fail", "detail": "%s_match=%s" % (name, str(val).lower())}

    malfind_expected = (row.get("malfind_expected") or "").strip().lower()
    malfind_rows = notes.get("malfind_rows")
    if malfind_expected != "empty":
        checks["malfind"] = {"status": "inconclusive" if not malfind_expected else "fail",
                             "detail": "malfind_expected=%r" % malfind_expected}
    elif malfind_rows is not None and str(malfind_rows).strip() not in ("0", ""):
        checks["malfind"] = {"status": "fail", "detail": "malfind_rows=%s expected 0" % malfind_rows}
    else:
        checks["malfind"] = {"status": "pass", "detail": "malfind expected empty"}

    rule = (row.get("yara_rule") or "").strip()
    hits_raw = (row.get("yara_hits") or "").strip()
    rule_hits_raw = notes.get("yara_rule_hits")
    try:
        hits = int(hits_raw) if hits_raw != "" else None
    except ValueError:
        hits = None
    rule_hits = None
    if rule_hits_raw is not None:
        try:
            rule_hits = int(rule_hits_raw)
        except ValueError:
            rule_hits = None
    if rule == "":
        checks["yara"] = {"status": "inconclusive", "detail": "missing yara_rule"}
    elif rule != YARA_RULE:
        checks["yara"] = {"status": "fail", "detail": "yara_rule=%r expected %s" % (rule, YARA_RULE)}
    elif (rule_hits is not None and rule_hits >= 1) or (hits is not None and hits >= 1):
        checks["yara"] = {"status": "pass", "detail": "rule %s matched (%s)" % (rule, rule_hits if rule_hits is not None else hits)}
    else:
        checks["yara"] = {"status": "fail", "detail": "no yara rule/string hit recorded"}

    statuses = [c["status"] for c in checks.values()]
    if any(s == "fail" for s in statuses):
        verdict = "fail"
    elif any(s == "inconclusive" for s in statuses):
        verdict = "inconclusive"
    else:
        verdict = "pass"
    failed_checks = [name for name in CHECKS if checks[name]["status"] == "fail"]
    inconclusive_checks = [name for name in CHECKS if checks[name]["status"] == "inconclusive"]
    csv_gt = truthy(row.get("ground_truth_match", ""))
    computed_gt = True if verdict == "pass" else (False if verdict == "fail" else None)
    return {
        "trial_id": row.get("trial_id"),
        "run": row.get("run"),
        "verdict": verdict,
        "failed_checks": failed_checks,
        "inconclusive_checks": inconclusive_checks,
        "checks": checks,
        "csv_ground_truth_match": None if csv_gt is None else csv_gt,
        "computed_ground_truth_match": computed_gt,
        "csv_matches_computed": None if csv_gt is None or computed_gt is None else csv_gt == computed_gt,
        "notes": row.get("notes", ""),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score legacy analysis.csv rows (read-only, oracle v1)")
    parser.add_argument("--csv", default=DEFAULT_CSV)
    parser.add_argument("--prefix", default="ep-aa-", help="trial_id prefix selecting the 20 evidence-program rows")
    parser.add_argument("--out", default=None)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    if not os.path.isfile(args.csv):
        sys.stderr.write("score_legacy: CSV not found: %s\n" % args.csv)
        return 3
    with open(args.csv, "rb") as fh:
        csv_bytes = fh.read()
    csv_sha = hashlib.sha256(csv_bytes).hexdigest()
    text = csv_bytes.decode("utf-8", errors="replace")
    reader = csv.DictReader(text.splitlines())
    all_rows = list(reader)
    selected = [r for r in all_rows if (r.get("trial_id") or "").startswith(args.prefix)]
    excluded = [r.get("trial_id") for r in all_rows if not (r.get("trial_id") or "").startswith(args.prefix)]

    scored = [score_row(r) for r in selected]
    per_check = {name: {"pass": 0, "fail": 0, "inconclusive": 0} for name in CHECKS}
    for row in scored:
        for name in CHECKS:
            per_check[name][row["checks"][name]["status"]] += 1
    full = {"pass": 0, "fail": 0, "inconclusive": 0}
    for row in scored:
        full[row["verdict"]] += 1
    failed_rows = [
        {"trial_id": r["trial_id"], "failed_checks": r["failed_checks"]}
        for r in scored
        if r["verdict"] == "fail"
    ]
    mismatches = [r["trial_id"] for r in scored if r["csv_matches_computed"] is False]

    result = {
        "schema": SCHEMA,
        "oracle_version": "legacy-v1",
        "generated_utc": now_utc(),
        "csv": os.path.abspath(args.csv),
        "csv_sha256": csv_sha,
        "read_only": True,
        "selection": {"prefix": args.prefix, "rows": len(scored), "excluded_rows": len(excluded),
                      "excluded_trial_ids": excluded},
        "per_check": per_check,
        "full_match": full,
        "failed_rows": failed_rows,
        "csv_vs_computed_mismatches": mismatches,
        "rows": scored,
        "note": "Legacy oracle v1 rows are kept unchanged (failed rows included); the held-out oracle v2 suite is scored separately by scenario/fixtures/sentinels/score.py and must not be merged with this rate.",
    }

    total = len(scored)
    pct = (100.0 * full["pass"] / total) if total else 0.0
    print(
        "LEGACY-ORACLE-V1 rows=%d full_match=%d/%d (%.1f%%) banner=%d/%d pslist=%d/%d bash=%d/%d sockstat=%d/%d malfind=%d/%d yara=%d/%d"
        % (
            total,
            full["pass"],
            total,
            pct,
            per_check["banner"]["pass"], total,
            per_check["pslist"]["pass"], total,
            per_check["bash"]["pass"], total,
            per_check["sockstat"]["pass"], total,
            per_check["malfind"]["pass"], total,
            per_check["yara"]["pass"], total,
        )
    )
    if failed_rows:
        print("LEGACY-ORACLE-V1 failed_rows=%s" % ",".join(r["trial_id"] for r in failed_rows))
    if mismatches:
        print("LEGACY-ORACLE-V1 csv_vs_computed_mismatches=%s" % ",".join(mismatches))
    if args.verbose:
        for row in scored:
            print("  %s verdict=%s failed=%s csv_gt=%s" % (
                row["trial_id"], row["verdict"], ",".join(row["failed_checks"]) or "-", row["csv_ground_truth_match"]))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2, sort_keys=False)
            fh.write("\n")
        print("LEGACY-ORACLE-V1 json=%s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
