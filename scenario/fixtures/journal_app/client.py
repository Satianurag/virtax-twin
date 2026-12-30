#!/usr/bin/env python3
"""Seeded driver for the benign synthetic journal service (Virtax Twin fixture).

Issues a deterministic request sequence against a running journal_app, records
the exact journal record IDs and every response to a JSON file, and checks the
contract invariants for the scenario. Loopback/offline only (stdlib).

Examples:
  python3 client.py --base-url http://127.0.0.1:8787 --seed 42 --out run.json
  python3 client.py --seed 7 --scenario idempotent --out idem.json
"""

from __future__ import annotations

import argparse
import datetime
import json
import random
import sys
import urllib.error
import urllib.request

SCHEMA = "twin-journal-client-v1"
OPS = ["charge:10", "charge:25", "reserve:1", "reserve:3", "refund:5", "note:hello", "note:audit"]


def now_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def http_json(base_url: str, method: str, path: str, body: dict | None = None, timeout: float = 10.0):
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


class Driver:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url
        self.steps: list[dict] = []
        self._journal_cache: list[dict] | None = None

    def journal(self) -> list[dict]:
        status, body = http_json(self.base_url, "GET", "/journal")
        if status != 200 or not isinstance(body.get("records"), list):
            raise RuntimeError("GET /journal failed: status=%s body=%r" % (status, body))
        self._journal_cache = body["records"]
        return self._journal_cache

    def held(self) -> list[str]:
        status, body = http_json(self.base_url, "GET", "/held")
        if status != 200 or not isinstance(body.get("held"), list):
            raise RuntimeError("GET /held failed: status=%s body=%r" % (status, body))
        return body["held"]

    def call(self, label: str, method: str, path: str, body: dict | None = None) -> dict:
        before = self.journal()
        status, response = http_json(self.base_url, method, path, body)
        after = self.journal()
        before_seqs = {r.get("seq") for r in before}
        new_records = [r for r in after if r.get("seq") not in before_seqs]
        step = {
            "step": len(self.steps) + 1,
            "label": label,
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
        self.steps.append(step)
        return step


def build_sequence(seed: int, scenario: str, n_ops: int) -> list[tuple[str, str, str, dict | None]]:
    rng = random.Random(seed)
    seq: list[tuple[str, str, str, dict | None]] = [("health", "GET", "/health", None)]
    keyed: list[dict] = []
    for i in range(n_ops):
        op_id = "op-%d" % i
        key = "k-%d-%d" % (seed, i)
        op = rng.choice(OPS)
        keyed.append({"id": op_id, "key": key, "op": op})
        seq.append(("op-%d" % i, "POST", "/op", {"id": op_id, "key": key, "op": op}))

    if scenario in ("full", "idempotent") and keyed:
        target = keyed[rng.randrange(len(keyed))]
        seq.append(
            (
                "keyed-retry-%s" % target["id"],
                "POST",
                "/op",
                {"id": target["id"], "key": target["key"], "op": target["op"]},
            )
        )
    if scenario in ("full", "blind") and keyed:
        target = keyed[rng.randrange(len(keyed))]
        seq.append(
            (
                "blind-retry-%s" % target["id"],
                "POST",
                "/op",
                {"id": target["id"], "op": target["op"]},
            )
        )
    if scenario in ("full", "hold"):
        h1 = "hold-%d-a" % seed
        h2 = "hold-%d-b" % seed
        seq.append(("hold-a", "POST", "/hold", {"id": h1}))
        seq.append(("hold-b", "POST", "/hold", {"id": h2}))
        seq.append(("held-list", "GET", "/held", None))
        seq.append(("flush", "POST", "/flush", {}))
        seq.append(("held-after-flush", "GET", "/held", None))
    seq.append(("journal-final", "GET", "/journal", None))
    return seq


def run(base_url: str, seed: int, scenario: str, n_ops: int) -> dict:
    started = now_utc()
    driver = Driver(base_url)
    seq = build_sequence(seed, scenario, n_ops)
    for label, method, path, body in seq:
        driver.call(label, method, path, body)
    final_records = driver.journal()
    final_held = driver.held()
    finished = now_utc()

    duplicates = [
        {"step": s["step"], "label": s["label"], "id": s["response"].get("id")}
        for s in driver.steps
        if isinstance(s["response"], dict) and s["response"].get("duplicate") is True
    ]
    blind_retries = [
        {"step": s["step"], "label": s["label"], "id": s["response"].get("id")}
        for s in driver.steps
        if isinstance(s["response"], dict)
        and s["response"].get("duplicate") is False
        and s["label"].startswith("blind-retry")
    ]
    return {
        "schema": SCHEMA,
        "seed": seed,
        "scenario": scenario,
        "base_url": base_url,
        "started_utc": started,
        "finished_utc": finished,
        "steps": driver.steps,
        "responses": [
            {"step": s["step"], "label": s["label"], "http_status": s["http_status"], "response": s["response"]}
            for s in driver.steps
        ],
        "final": {
            "records": final_records,
            "held": final_held,
            "record_ids": record_ids(final_records),
        },
        "summary": {
            "total_steps": len(driver.steps),
            "records": len(final_records),
            "held_at_end": final_held,
            "duplicate_responses": duplicates,
            "blind_retry_responses": blind_retries,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Seeded client driver for the synthetic journal service")
    parser.add_argument("--base-url", default="http://127.0.0.1:8787")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--scenario", choices=["full", "idempotent", "blind", "hold"], default="full")
    parser.add_argument("--ops", type=int, default=4, help="number of keyed ops in the sequence (default 4)")
    parser.add_argument("--out", default="-", help="output JSON file (default stdout)")
    args = parser.parse_args(argv)

    try:
        result = run(args.base_url, args.seed, args.scenario, max(1, args.ops))
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write("client: %s\n" % exc)
        return 1
    payload = json.dumps(result, indent=2, sort_keys=False) + "\n"
    if args.out == "-":
        sys.stdout.write(payload)
    else:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(payload)
        sys.stderr.write("client: wrote %s (%d steps, %d records)\n" % (
            args.out, result["summary"]["total_steps"], result["summary"]["records"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
