#!/usr/bin/env python3
"""Uchron-style exact record-ID/response oracle for journal_app (Virtax Twin fixture).

Two commands:
  replay  : replay the request sequence recorded in a client.py run JSON against a
            target journal_app (e.g. a witness/unmodified/patched fork) and record the
            responses + exact journal record IDs to a new run JSON.
  compare : compare a reference run JSON against a candidate run JSON step by step
            (http_status, response, new record IDs, journal counts) and on the final
            journal/held state; reports the first divergence and exits 1 on mismatch.

The oracle compares responses and record IDs, not request bodies by default (the
patched twin receives the attack journal while the never-attacked reference receives
the benign journal; their responses and final journals must match exactly). Use
--check-requests when the request sequences must also be identical (witness vs the
original recorded run).

Usage:
  python3 replay_oracle.py replay --base-url http://127.0.0.1:8787 --run run-orig.json --out run-witness.json
  python3 replay_oracle.py compare --reference run-orig.json --candidate run-witness.json [--check-requests]
  python3 replay_oracle.py compare --reference run-benign.json --candidate run-patched.json
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
import urllib.error
import urllib.request

SCHEMA_REPLAY = "twin-journal-replay-v1"
SCHEMA_ORACLE = "twin-uchron-oracle-v1"


def now_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def http_json(base_url: str, method: str, path: str, body=None, timeout: float = 10.0):
    url = base_url.rstrip("/") + path
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read().decode("utf-8", "replace")
        finally:
            exc.close()
        try:
            payload = json.loads(raw) if raw else {}
        except ValueError:
            payload = {"raw": raw}
        return exc.code, payload


def record_ids(records: list[dict]) -> list[dict]:
    return [{"seq": r.get("seq"), "id": r.get("id"), "key": r.get("key")} for r in records]


def replay_steps(base_url: str, requests: list[dict], labels: list[str] | None = None) -> dict:
    steps = []
    journal_cache: list[dict] = []
    for i, req in enumerate(requests):
        status_b, body_b = http_json(base_url, "GET", "/journal")
        before = body_b.get("records", []) if status_b == 200 else []
        method = req["method"]
        path = req["path"]
        body = req.get("body")
        status, response = http_json(base_url, method, path, body)
        status_a, body_a = http_json(base_url, "GET", "/journal")
        after = body_a.get("records", []) if status_a == 200 else []
        before_seqs = {r.get("seq") for r in before}
        new_records = [r for r in after if r.get("seq") not in before_seqs]
        steps.append(
            {
                "step": i + 1,
                "label": labels[i] if labels and i < len(labels) else "replay-%d" % (i + 1),
                "request": {"method": method, "path": path, "body": body},
                "http_status": status,
                "response": response,
                "journal_count_before": len(before),
                "journal_count_after": len(after),
                "record_ids_before": record_ids(before),
                "record_ids_after": record_ids(after),
                "new_records": new_records,
                "new_record_ids": record_ids(new_records),
            }
        )
        journal_cache = after
    status_h, held_body = http_json(base_url, "GET", "/held")
    held = held_body.get("held", []) if status_h == 200 else []
    return {
        "schema": SCHEMA_REPLAY,
        "base_url": base_url,
        "created_utc": now_utc(),
        "steps": steps,
        "final": {
            "records": journal_cache,
            "held": held,
            "record_ids": record_ids(journal_cache),
        },
    }


def replay_run(base_url: str, run: dict) -> dict:
    steps = run.get("steps", [])
    requests = [
        {"method": s["request"]["method"], "path": s["request"]["path"], "body": s["request"].get("body")}
        for s in steps
    ]
    labels = [s.get("label", "step-%d" % (i + 1)) for i, s in enumerate(steps)]
    return replay_steps(base_url, requests, labels)


def compare_runs(reference: dict, candidate: dict, check_requests: bool = False) -> dict:
    ref_steps = reference.get("steps", [])
    cand_steps = candidate.get("steps", [])
    first_divergence = None
    steps_compared = 0
    for i in range(max(len(ref_steps), len(cand_steps))):
        if i >= len(ref_steps) or i >= len(cand_steps):
            first_divergence = {
                "step_index": i,
                "step": i + 1,
                "field": "step_missing",
                "reference": "present" if i < len(ref_steps) else None,
                "candidate": "present" if i < len(cand_steps) else None,
            }
            break
        r = ref_steps[i]
        c = cand_steps[i]
        steps_compared += 1
        fields = [
            ("http_status", r.get("http_status"), c.get("http_status")),
            ("response", r.get("response"), c.get("response")),
            ("new_record_ids", r.get("new_record_ids"), c.get("new_record_ids")),
            ("journal_count_before", r.get("journal_count_before"), c.get("journal_count_before")),
            ("journal_count_after", r.get("journal_count_after"), c.get("journal_count_after")),
        ]
        if check_requests:
            fields.append(("request", r.get("request"), c.get("request")))
        for field, rv, cv in fields:
            if canonical(rv) != canonical(cv):
                first_divergence = {
                    "step_index": i,
                    "step": i + 1,
                    "label": r.get("label") or c.get("label"),
                    "field": field,
                    "reference": rv,
                    "candidate": cv,
                }
                break
        if first_divergence is not None:
            break

    ref_final = reference.get("final", {})
    cand_final = candidate.get("final", {})
    journal_match = canonical(ref_final.get("records", [])) == canonical(cand_final.get("records", []))
    held_match = canonical(ref_final.get("held", [])) == canonical(cand_final.get("held", []))
    journal_divergence = None
    if not journal_match:
        rr = ref_final.get("records", [])
        cr = cand_final.get("records", [])
        for i in range(max(len(rr), len(cr))):
            rv = rr[i] if i < len(rr) else None
            cv = cr[i] if i < len(cr) else None
            if canonical(rv) != canonical(cv):
                journal_divergence = {"record_index": i, "reference": rv, "candidate": cv}
                break
    passed = first_divergence is None and journal_match and held_match
    return {
        "schema": SCHEMA_ORACLE,
        "verdict": "pass" if passed else "fail",
        "steps_reference": len(ref_steps),
        "steps_candidate": len(cand_steps),
        "steps_compared": steps_compared,
        "check_requests": check_requests,
        "first_divergence": first_divergence,
        "journal_match": journal_match,
        "held_match": held_match,
        "journal_divergence": journal_divergence,
        "reference_final_records": len(ref_final.get("records", [])),
        "candidate_final_records": len(cand_final.get("records", [])),
        "reference_final_held": ref_final.get("held", []),
        "candidate_final_held": cand_final.get("held", []),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Uchron-style exact record-ID/response oracle")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_rep = sub.add_parser("replay")
    p_rep.add_argument("--base-url", required=True)
    p_rep.add_argument("--run", required=True, help="recorded client.py run JSON (request sequence)")
    p_rep.add_argument("--out", required=True)
    p_cmp = sub.add_parser("compare")
    p_cmp.add_argument("--reference", required=True)
    p_cmp.add_argument("--candidate", required=True)
    p_cmp.add_argument("--check-requests", action="store_true")
    p_cmp.add_argument("--out", default=None)
    args = parser.parse_args(argv)
    try:
        if args.cmd == "replay":
            with open(args.run, "r", encoding="utf-8") as fh:
                run = json.load(fh)
            result = replay_run(args.base_url, run)
            result["source_run"] = args.run
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump(result, fh, indent=2, sort_keys=False)
                fh.write("\n")
            print(
                "REPLAY steps=%d records=%d out=%s"
                % (len(result["steps"]), len(result["final"]["records"]), args.out)
            )
            return 0
        with open(args.reference, "r", encoding="utf-8") as fh:
            reference = json.load(fh)
        with open(args.candidate, "r", encoding="utf-8") as fh:
            candidate = json.load(fh)
        result = compare_runs(reference, candidate, check_requests=args.check_requests)
        print(
            "ORACLE verdict=%s steps_compared=%d journal_match=%s held_match=%s first_divergence=%s"
            % (
                result["verdict"],
                result["steps_compared"],
                result["journal_match"],
                result["held_match"],
                canonical(result["first_divergence"]) if result["first_divergence"] else "none",
            )
        )
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump(result, fh, indent=2, sort_keys=False)
                fh.write("\n")
        return 0 if result["verdict"] == "pass" else 1
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write("replay_oracle: %s\n" % exc)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
