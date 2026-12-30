#!/usr/bin/env python3
"""Bounded causal replay driver and reducer for journal_app (Virtax Twin fixture).

Replays a chosen subset of a seeded causal trace against a fresh journal_app
instance and reports a deterministic typed outcome signature. The `reduce`
subcommand implements the bounded causal reducer specified in
docs/design/fixtures.md:

  - dependency-preserving: only dependency-closed subsequences are valid candidates;
  - repeat-agreement: a candidate is confirmed only if every repeat produces the
    same outcome signature and the same typed failure object;
  - typed failure outcomes: the failure is a typed object (e.g.
    {"kind":"duplicate_id","id":"op-target-7","count":2}), not a boolean;
  - budget/uncertainty: every replay costs one unit of a fixed replay budget; if
    the budget runs out the verdict is `inconclusive`, never `1-minimal`;
  - 1-minimal rule: claim `1-minimal` only when the candidate reproduces the
    typed failure on all repeats AND every dependency-closed proper subset of the
    candidate was tested and did not reproduce the failure; otherwise
    `inconclusive`.

Usage:
  python3 replay.py subset --trace trace.json --events e04,e11 [--repeats 3]
  python3 replay.py subset --trace trace.json            # full trace
  python3 replay.py reduce --trace trace.json [--repeats 3] [--budget 200] [--out result.json]
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import itertools
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_APP = os.path.normpath(os.path.join(HERE, "..", "journal_app", "journal_app.py"))
SCHEMA_SUBSET = "twin-causal-subset-v1"
SCHEMA_REDUCTION = "twin-causal-reduction-v1"


def now_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def http_json(base_url: str, method: str, path: str, body: dict | None = None, timeout: float = 10.0):
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(base_url + path, data=data, headers=headers, method=method)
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


class AppProc:
    def __init__(self, app_path: str, journal_path: str, port: int):
        self.app_path = app_path
        self.journal_path = journal_path
        self.port = port
        self.base_url = "http://127.0.0.1:%d" % port
        self.proc: subprocess.Popen | None = None

    def start(self) -> None:
        env = os.environ.copy()
        env["JOURNAL_PATH"] = self.journal_path
        self.proc = subprocess.Popen(
            [
                sys.executable,
                self.app_path,
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
                "--journal",
                self.journal_path,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        deadline = time.time() + 10.0
        while time.time() < deadline:
            if self.proc.poll() is not None:
                err = self.proc.stderr.read() if self.proc.stderr else ""
                raise RuntimeError("journal_app exited early rc=%s err=%s" % (self.proc.returncode, err))
            try:
                status, body = http_json(self.base_url, "GET", "/health", timeout=1.0)
                if status == 200 and body.get("ok") is True:
                    return
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.03)
        self.stop()
        raise RuntimeError("journal_app did not become healthy on port %d" % self.port)

    def stop(self) -> None:
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=5)
            if self.proc.stderr is not None:
                try:
                    self.proc.stderr.close()
                except OSError:
                    pass
            self.proc = None


def _event_request(event: dict) -> tuple[str, str, dict | None]:
    kind = event["kind"]
    if kind == "op":
        body = dict(event.get("request") or {})
        if body.get("key") is None:
            body.pop("key", None)
        return "POST", "/op", body
    if kind == "hold":
        return "POST", "/hold", dict(event.get("request") or {})
    if kind == "flush":
        return "POST", "/flush", {}
    if kind == "health":
        return "GET", "/health", None
    raise ValueError("unknown event kind %r" % kind)


def _evaluate_failure(predicate: dict, hold_ok_ids: list[str], records: list[dict], held: list[str]):
    kind = predicate.get("kind")
    target_id = predicate.get("id")
    journal_ids = [r.get("id") for r in records]
    if kind == "duplicate_id":
        count = sum(1 for jid in journal_ids if jid == target_id)
        if count >= 2:
            return {"kind": "duplicate_id", "id": target_id, "count": count}
        return None
    if kind == "lost_held":
        if target_id in hold_ok_ids and target_id not in journal_ids and target_id not in held:
            return {"kind": "lost_held", "id": target_id}
        return None
    raise ValueError("unknown failure predicate kind %r" % kind)


def replay_once(trace: dict, subset_ids: list[str], app_path: str) -> dict:
    """Replay one candidate subset on a fresh journal_app; return the typed outcome."""
    events_by_id = {ev["event_id"]: ev for ev in trace["events"]}
    order = [ev["event_id"] for ev in trace["events"]]
    selected = [eid for eid in order if eid in set(subset_ids)]
    tmpdir = tempfile.mkdtemp(prefix="twin-causal-")
    journal_path = os.path.join(tmpdir, "journal.log")
    app = AppProc(app_path, journal_path, free_port())
    results = []
    try:
        app.start()
        for eid in selected:
            event = events_by_id[eid]
            if event["kind"] == "restart":
                app.stop()
                app.start()
                results.append(
                    {"event_id": eid, "kind": "restart", "http_status": 200, "body": {"restarted": True}}
                )
                continue
            method, path, body = _event_request(event)
            status, payload = http_json(app.base_url, method, path, body)
            results.append(
                {"event_id": eid, "kind": event["kind"], "http_status": status, "body": payload}
            )
        status, journal_body = http_json(app.base_url, "GET", "/journal")
        records = journal_body.get("records", []) if status == 200 else []
        status_h, held_body = http_json(app.base_url, "GET", "/held")
        held = held_body.get("held", []) if status_h == 200 else []
    finally:
        app.stop()
        shutil.rmtree(tmpdir, ignore_errors=True)

    hold_ok_ids = [
        events_by_id[r["event_id"]].get("request", {}).get("id")
        for r in results
        if r["kind"] == "hold" and r["http_status"] == 200
    ]
    failure = _evaluate_failure(trace["failure_predicate"], hold_ok_ids, records, held)
    outcome = {"events": results, "journal": records, "held": held, "failure": failure}
    signature = "sha256:" + hashlib.sha256(canonical(outcome).encode("utf-8")).hexdigest()
    return {
        "outcome": outcome,
        "signature": signature,
        "failure": failure,
        "event_results": results,
        "journal_records": records,
        "held": held,
    }


class Budget:
    def __init__(self, total: int):
        self.total = int(total)
        self.used = 0

    @property
    def remaining(self) -> int:
        return self.total - self.used


class Evaluator:
    def __init__(self, trace: dict, app_path: str, repeats: int, budget: Budget):
        self.trace = trace
        self.app_path = app_path
        self.repeats = repeats
        self.budget = budget
        self.cache: dict[tuple[str, ...], dict] = {}
        self.candidates_evaluated = 0

    def evaluate(self, ids: list[str]) -> dict:
        order = [ev["event_id"] for ev in self.trace["events"]]
        selected = [eid for eid in order if eid in set(ids)]
        key = tuple(selected)
        if key in self.cache:
            return self.cache[key]
        if self.budget.remaining < self.repeats:
            return {
                "status": "budget_exhausted",
                "selected": selected,
                "failure": None,
                "signature": None,
                "agreement": False,
            }
        runs = []
        for _ in range(self.repeats):
            self.budget.used += 1
            runs.append(replay_once(self.trace, selected, self.app_path))
        self.candidates_evaluated += 1
        signatures = {r["signature"] for r in runs}
        failures = {canonical(r["failure"]) for r in runs}
        agreed = len(signatures) == 1 and len(failures) == 1
        result = {
            "status": "agreed" if agreed else "disagreed",
            "selected": selected,
            "failure": runs[0]["failure"] if agreed else None,
            "failure_candidates": [r["failure"] for r in runs],
            "signature": runs[0]["signature"] if agreed else None,
            "signatures": sorted(signatures),
            "agreement": agreed,
            "repeats": self.repeats,
        }
        self.cache[key] = result
        return result


def dependency_closed(trace: dict, ids: list[str]) -> bool:
    events = {ev["event_id"]: ev for ev in trace["events"]}
    chosen = set(ids)
    if not chosen.issubset(events.keys()):
        return False
    for eid in chosen:
        for dep in events[eid].get("deps", []):
            if dep not in chosen:
                return False
    return True


def cascade_remove(trace: dict, current: list[str], remove_id: str) -> list[str]:
    events = {ev["event_id"]: ev for ev in trace["events"]}
    chosen = set(current)
    dependents: dict[str, set[str]] = {eid: set() for eid in chosen}
    for eid in chosen:
        for dep in events[eid].get("deps", []):
            if dep in chosen:
                dependents[dep].add(eid)
    removed = {remove_id}
    stack = [remove_id]
    while stack:
        cur = stack.pop()
        for dep in dependents.get(cur, set()):
            if dep not in removed:
                removed.add(dep)
                stack.append(dep)
    return [eid for eid in current if eid not in removed]


def failure_matches(failure: dict | None, predicate: dict) -> bool:
    if not isinstance(failure, dict):
        return False
    return failure.get("kind") == predicate.get("kind") and failure.get("id") == predicate.get("id")


def _subset_order_key(trace: dict, ids: list[str]):
    order = {ev["event_id"]: i for i, ev in enumerate(trace["events"])}
    return (len(ids), tuple(order[i] for i in ids))


def _iter_valid_proper_subsets(trace: dict, current: list[str]):
    """Yield dependency-closed proper subsets of current, by size then trace order."""
    for k in range(0, len(current)):
        for combo in itertools.combinations(current, k):
            ids = list(combo)
            if dependency_closed(trace, ids):
                yield ids


def _count_valid_proper_subsets(trace: dict, current: list[str]) -> int | None:
    if len(current) > 18:
        return None
    return sum(1 for _ in _iter_valid_proper_subsets(trace, current))


def reduce_trace(trace: dict, app_path: str, repeats: int = 3, budget_total: int = 200, verbose: bool = False) -> dict:
    started_utc = now_utc()
    t0 = time.time()
    budget = Budget(budget_total)
    ev = Evaluator(trace, app_path, repeats, budget)
    predicate = trace["failure_predicate"]
    all_ids = [e["event_id"] for e in trace["events"]]

    def base_result() -> dict:
        return {
            "schema": SCHEMA_REDUCTION,
            "seed": trace.get("seed"),
            "kind": trace.get("kind"),
            "n_events": len(all_ids),
            "target_failure": predicate,
            "repeats": repeats,
            "budget_replays": budget_total,
            "started_utc": started_utc,
        }

    def finish(result: dict) -> dict:
        result.update(
            {
                "replays_used": budget.used,
                "budget_remaining": budget.remaining,
                "candidates_evaluated": ev.candidates_evaluated,
                "finished_utc": now_utc(),
                "elapsed_ms": int(round((time.time() - t0) * 1000)),
            }
        )
        return result

    full = ev.evaluate(all_ids)
    if full["status"] == "budget_exhausted":
        res = base_result()
        res.update(
            {
                "candidate": all_ids,
                "candidate_size": len(all_ids),
                "candidate_failure": None,
                "verdict": "inconclusive",
                "uncertainty": "budget_exhausted_before_full_trace",
                "proper_valid_subsets_total": None,
                "proper_valid_subsets_tested": 0,
                "smaller_failing_candidates": [],
            }
        )
        return finish(res)
    if full["status"] == "disagreed":
        res = base_result()
        res.update(
            {
                "candidate": all_ids,
                "candidate_size": len(all_ids),
                "candidate_failure": None,
                "verdict": "unstable",
                "uncertainty": "repeat_disagreement_on_full_trace",
                "proper_valid_subsets_total": None,
                "proper_valid_subsets_tested": 0,
                "smaller_failing_candidates": [],
            }
        )
        return finish(res)
    if not failure_matches(full["failure"], predicate):
        res = base_result()
        res.update(
            {
                "candidate": all_ids,
                "candidate_size": len(all_ids),
                "candidate_failure": full["failure"],
                "verdict": "not_reproduced",
                "uncertainty": "full_trace_did_not_reproduce_target_failure",
                "proper_valid_subsets_total": None,
                "proper_valid_subsets_tested": 0,
                "smaller_failing_candidates": [],
            }
        )
        return finish(res)

    current = list(all_ids)
    greedy_tests = 0
    budget_exhausted = False
    while True:
        changed = True
        while changed:
            changed = False
            for eid in list(current):
                if eid not in current:
                    continue
                cand = cascade_remove(trace, current, eid)
                if len(cand) == len(current):
                    continue
                result = ev.evaluate(cand)
                greedy_tests += 1
                if result["status"] == "budget_exhausted":
                    budget_exhausted = True
                    break
                if result["status"] == "agreed" and failure_matches(result["failure"], predicate):
                    if verbose:
                        sys.stderr.write(
                            "replay: greedy remove %s -> candidate %s (%d)\n"
                            % (eid, ",".join(cand), len(cand))
                        )
                    current = cand
                    changed = True
                    break
            if budget_exhausted:
                break
        if budget_exhausted:
            res = base_result()
            res.update(
                {
                    "candidate": current,
                    "candidate_events": [e for e in trace["events"] if e["event_id"] in set(current)],
                    "candidate_size": len(current),
                    "candidate_failure": None,
                    "candidate_signature": None,
                    "proper_valid_subsets_total": _count_valid_proper_subsets(trace, current),
                    "proper_valid_subsets_tested": 0,
                    "smaller_failing_candidates": [],
                    "greedy_removals_tested": greedy_tests,
                    "verdict": "inconclusive",
                    "uncertainty": "budget_exhausted_during_greedy_shrink",
                }
            )
            return finish(res)
        # Minimality verification: test every dependency-closed proper subset of the candidate.
        failing_subsets: list[list[str]] = []
        tested = 0
        exhausted = False
        for subset in _iter_valid_proper_subsets(trace, current):
            result = ev.evaluate(subset)
            if result["status"] == "budget_exhausted":
                exhausted = True
                break
            tested += 1
            if result["status"] == "agreed" and failure_matches(result["failure"], predicate):
                failing_subsets.append(subset)
        if failing_subsets:
            smallest = min(failing_subsets, key=lambda ids: _subset_order_key(trace, ids))
            if verbose:
                sys.stderr.write("replay: smaller failing subset found: %s\n" % ",".join(smallest))
            current = smallest
            continue
        total_subsets = _count_valid_proper_subsets(trace, current)
        if exhausted:
            budget_exhausted = True
            res = base_result()
            res.update(
                {
                    "candidate": current,
                    "candidate_events": [e for e in trace["events"] if e["event_id"] in set(current)],
                    "candidate_size": len(current),
                    "candidate_failure": ev.evaluate(current).get("failure"),
                    "candidate_signature": ev.evaluate(current).get("signature"),
                    "proper_valid_subsets_total": total_subsets,
                    "proper_valid_subsets_tested": tested,
                    "smaller_failing_candidates": [],
                    "greedy_removals_tested": greedy_tests,
                    "verdict": "inconclusive",
                    "uncertainty": "budget_exhausted_before_all_smaller_valid_candidates_tested",
                }
            )
            return finish(res)
        res = base_result()
        cand_eval = ev.evaluate(current)
        res.update(
            {
                "candidate": current,
                "candidate_events": [e for e in trace["events"] if e["event_id"] in set(current)],
                "candidate_size": len(current),
                "candidate_failure": cand_eval.get("failure"),
                "candidate_signature": cand_eval.get("signature"),
                "proper_valid_subsets_total": total_subsets,
                "proper_valid_subsets_tested": tested,
                "smaller_failing_candidates": [],
                "greedy_removals_tested": greedy_tests,
                "verdict": "1-minimal" if (total_subsets is not None and tested == total_subsets) else "inconclusive",
                "uncertainty": None if total_subsets is not None else "subset_enumeration_too_large",
            }
        )
        return finish(res)


def subset_report(trace: dict, ids: list[str] | None, app_path: str, repeats: int = 3) -> dict:
    started_utc = now_utc()
    t0 = time.time()
    order = [ev["event_id"] for ev in trace["events"]]
    events = {ev["event_id"]: ev for ev in trace["events"]}
    if ids is None:
        selected = list(order)
    else:
        unknown = [i for i in ids if i not in events]
        if unknown:
            raise ValueError("unknown event ids: %s" % ",".join(unknown))
        selected = [eid for eid in order if eid in set(ids)]
    closed = dependency_closed(trace, selected)
    runs = [replay_once(trace, selected, app_path) for _ in range(repeats)]
    signatures = {r["signature"] for r in runs}
    failures = {canonical(r["failure"]) for r in runs}
    agreement = len(signatures) == 1 and len(failures) == 1
    first = runs[0]
    return {
        "schema": SCHEMA_SUBSET,
        "seed": trace.get("seed"),
        "kind": trace.get("kind"),
        "failure_predicate": trace["failure_predicate"],
        "subset": selected,
        "subset_size": len(selected),
        "dependency_closed": closed,
        "repeats": repeats,
        "agreement": agreement,
        "outcome_signature": first["signature"] if agreement else None,
        "signatures": sorted(signatures),
        "failure": first["failure"] if agreement else None,
        "failure_candidates": [r["failure"] for r in runs],
        "event_results": first["event_results"],
        "journal_records": first["journal_records"],
        "held": first["held"],
        "replays_used": repeats,
        "started_utc": started_utc,
        "elapsed_ms": int(round((time.time() - t0) * 1000)),
    }


def load_trace(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        trace = json.load(fh)
    if trace.get("schema") != "twin-causal-trace-v1":
        raise ValueError("unexpected trace schema %r" % trace.get("schema"))
    seen: set[str] = set()
    for ev in trace["events"]:
        eid = ev["event_id"]
        for dep in ev.get("deps", []):
            if dep not in seen:
                raise ValueError("event %s depends on %s which is not an earlier event" % (eid, dep))
        seen.add(eid)
    return trace


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bounded causal replay driver/reducer for journal_app")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_sub = sub.add_parser("subset", help="replay a chosen subset and print the outcome signature")
    p_sub.add_argument("--trace", required=True)
    p_sub.add_argument("--events", default=None, help="comma-separated event ids (default: full trace)")
    p_sub.add_argument("--app", default=DEFAULT_APP)
    p_sub.add_argument("--repeats", type=int, default=3)
    p_sub.add_argument("--out", default="-")

    p_red = sub.add_parser("reduce", help="run the bounded causal reducer")
    p_red.add_argument("--trace", required=True)
    p_red.add_argument("--app", default=DEFAULT_APP)
    p_red.add_argument("--repeats", type=int, default=3)
    p_red.add_argument("--budget", type=int, default=200, help="replay budget (one unit per candidate replay)")
    p_red.add_argument("--out", default="-")
    p_red.add_argument("--verbose", action="store_true")

    args = parser.parse_args(argv)
    try:
        trace = load_trace(args.trace)
        if args.cmd == "subset":
            ids = None
            if args.events is not None:
                ids = [x.strip() for x in args.events.split(",") if x.strip()]
            result = subset_report(trace, ids, args.app, max(1, args.repeats))
            exit_code = 0 if result["agreement"] else 2
        else:
            result = reduce_trace(
                trace,
                args.app,
                repeats=max(1, args.repeats),
                budget_total=max(0, args.budget),
                verbose=args.verbose,
            )
            exit_code = 0 if result["verdict"] == "1-minimal" else 1
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write("replay: %s\n" % exc)
        return 3
    payload = json.dumps(result, indent=2, sort_keys=False) + "\n"
    if args.out == "-":
        sys.stdout.write(payload)
    else:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(payload)
        sys.stderr.write("replay: wrote %s\n" % args.out)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
