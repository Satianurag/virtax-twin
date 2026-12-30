#!/usr/bin/env python3
"""Deterministic consistent-cut model and checker for the 2-VM experiment (Virtax Twin).

Models two guest VMs A and B exchanging FIFO sequenced messages through an
external witness relay. The lab spec (docs/design/fixtures.md) uses this checker
on the counters read from the two captured points; this module also simulates
barrier-coordinated vs uncoordinated captures offline to validate the rule.

Consistency rule (no orphan receives):
  for channel A->B: B.recv_from_a <= A.sent_to_b
  for channel B->A: A.recv_from_b <= B.sent_to_a
Messages in flight (sent in the cut, not yet received) are allowed: they are the
channel state. A receive in the cut without its send in the cut is inconsistent
and must fail closed. The witness relay log must be contiguous per direction
(seq 1..max) and cover every receive claimed by the receiving VM.

Usage:
  python3 cut_check.py simulate --mode coordinated|coordinated_inflight|uncoordinated \
      --messages 12 --seed 1 --out result.json
  python3 cut_check.py check --counters counters.json --witness witness.jsonl
"""

from __future__ import annotations

import argparse
import json
import random
import sys

SCHEMA_SIM = "twin-consistent-cut-sim-v1"
SCHEMA_CHECK = "twin-consistent-cut-check-v1"


def load_witness(path: str) -> list[dict]:
    entries = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                entries.append(json.loads(line))
    return entries


def check_cut(counters: dict, witness: list[dict]) -> dict:
    violations: list[str] = []
    required = ("a_sent_to_b", "a_recv_from_b", "b_sent_to_a", "b_recv_from_a")
    missing = [k for k in required if counters.get(k) is None]
    if missing:
        violations.append("missing_counter:%s" % ",".join(missing))
        return {
            "schema": SCHEMA_CHECK,
            "consistent": False,
            "fail_closed": True,
            "violations": violations,
            "counters": counters,
            "in_flight": None,
        }
    a_sent = int(counters["a_sent_to_b"])
    a_recv = int(counters["a_recv_from_b"])
    b_sent = int(counters["b_sent_to_a"])
    b_recv = int(counters["b_recv_from_a"])

    if b_recv > a_sent:
        violations.append("orphan_receive_a_to_b:b_recv=%d>a_sent=%d" % (b_recv, a_sent))
    if a_recv > b_sent:
        violations.append("orphan_receive_b_to_a:a_recv=%d>b_sent=%d" % (a_recv, b_sent))

    directions = {("A", "B"): [], ("B", "A"): []}
    for entry in witness:
        key = (entry.get("from"), entry.get("to"))
        if key in directions and entry.get("forwarded", True):
            try:
                directions[key].append(int(entry.get("seq")))
            except (TypeError, ValueError):
                violations.append("witness_bad_seq:%r" % (entry,))
    for (src, dst), seqs in directions.items():
        if not seqs:
            if (src == "A" and b_recv > 0) or (src == "B" and a_recv > 0):
                violations.append("witness_missing_direction:%s->%s" % (src, dst))
            continue
        seqs_sorted = sorted(seqs)
        expected = list(range(1, seqs_sorted[-1] + 1))
        if seqs_sorted != expected:
            violations.append("witness_gap:%s->%s:%s" % (src, dst, seqs_sorted[:10]))
        claimed = b_recv if src == "A" else a_recv
        if claimed > seqs_sorted[-1]:
            violations.append("witness_does_not_cover_receives:%s->%s:claimed=%d>witness=%d"
                              % (src, dst, claimed, seqs_sorted[-1]))

    in_flight = {
        "a_to_b": a_sent - b_recv,
        "b_to_a": b_sent - a_recv,
    }
    return {
        "schema": SCHEMA_CHECK,
        "consistent": len(violations) == 0,
        "fail_closed": len(violations) > 0,
        "violations": violations,
        "counters": {
            "a_sent_to_b": a_sent,
            "a_recv_from_b": a_recv,
            "b_sent_to_a": b_sent,
            "b_recv_from_a": b_recv,
        },
        "in_flight": in_flight,
        "witness_messages": {
            "a_to_b": len(directions[("A", "B")]),
            "b_to_a": len(directions[("B", "A")]),
        },
        "rule": "consistent iff b_recv_from_a <= a_sent_to_b and a_recv_from_b <= b_sent_to_a, with contiguous witness coverage",
    }


def simulate(mode: str, messages: int, seed: int, cut_round: int | None = None) -> dict:
    if messages < 2:
        raise ValueError("messages must be >= 2")
    rng = random.Random(seed)
    if cut_round is None:
        cut_round = max(1, messages // 2)

    # Deterministic FIFO schedule per round i: A sends i -> witness -> B receives i;
    # B sends reply i -> witness -> A receives i. (seed only shuffles an inert note field
    # so repeated runs with the same seed are byte-identical.)
    witness = []
    a_events = []
    b_events = []
    step = 0
    for i in range(1, messages + 1):
        step += 1
        witness.append({"from": "A", "to": "B", "seq": i, "witness_recv_step": step, "forwarded": True})
        a_events.append({"vm": "A", "op": "send_to_b", "seq": i, "step": step})
        step += 1
        b_events.append({"vm": "B", "op": "recv_from_a", "seq": i, "step": step})
        step += 1
        witness.append({"from": "B", "to": "A", "seq": i, "witness_recv_step": step, "forwarded": True})
        b_events.append({"vm": "B", "op": "send_to_a", "seq": i, "step": step})
        step += 1
        a_events.append({"vm": "A", "op": "recv_from_b", "seq": i, "step": step})

    if mode == "coordinated":
        k = min(cut_round, messages)
        a_cut = {"a_sent_to_b": k, "a_recv_from_b": k, "b_sent_to_a": k, "b_recv_from_a": k}
        cut_desc = "barrier after round %d (both VMs quiesced, zero in flight)" % k
    elif mode == "coordinated_inflight":
        k = min(cut_round, messages)
        # Both paused while A's message k+1 is in flight to B (send in cut, receive not).
        a_cut = {
            "a_sent_to_b": k + 1,
            "a_recv_from_b": k,
            "b_sent_to_a": k,
            "b_recv_from_a": k,
        }
        cut_desc = "barrier while A->B message %d is in flight (allowed by consistency)" % (k + 1)
    elif mode == "uncoordinated":
        k = min(cut_round, messages - 1)
        # A captured after round k; B captured after receiving A's message k+1
        # (before B sends reply k+1). B's cut includes a receive whose send is not
        # in A's cut -> orphan receive -> inconsistent.
        a_cut = {"a_sent_to_b": k, "a_recv_from_b": k, "b_sent_to_a": k, "b_recv_from_a": k + 1}
        cut_desc = "A captured after round %d, B captured after receiving A->B message %d" % (k, k + 1)
    else:
        raise ValueError("unknown mode %r" % mode)

    check = check_cut(a_cut, witness)
    return {
        "schema": SCHEMA_SIM,
        "mode": mode,
        "seed": seed,
        "messages_per_direction": messages,
        "cut_round": cut_round,
        "cut_description": cut_desc,
        "schedule_note": "rng_note=%d" % rng.getrandbits(16),
        "witness": witness,
        "a_events": a_events,
        "b_events": b_events,
        "counters": a_cut,
        "check": check,
        "verdict": "consistent" if check["consistent"] else "inconsistent",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic 2-VM consistent-cut model/checker")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_sim = sub.add_parser("simulate")
    p_sim.add_argument("--mode", choices=["coordinated", "coordinated_inflight", "uncoordinated"], required=True)
    p_sim.add_argument("--messages", type=int, default=12)
    p_sim.add_argument("--seed", type=int, default=1)
    p_sim.add_argument("--cut-round", type=int, default=None)
    p_sim.add_argument("--out", default="-")

    p_chk = sub.add_parser("check")
    p_chk.add_argument("--counters", required=True, help="JSON file with a_sent_to_b, a_recv_from_b, b_sent_to_a, b_recv_from_a")
    p_chk.add_argument("--witness", required=True, help="witness JSONL relay log")
    p_chk.add_argument("--out", default="-")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "simulate":
            result = simulate(args.mode, args.messages, args.seed, args.cut_round)
            exit_code = 0 if result["check"]["consistent"] else 1
        else:
            with open(args.counters, "r", encoding="utf-8") as fh:
                counters = json.load(fh)
            witness = load_witness(args.witness)
            result = check_cut(counters, witness)
            exit_code = 0 if result["consistent"] else 1
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write("cut_check: %s\n" % exc)
        return 3
    payload = json.dumps(result, indent=2, sort_keys=False) + "\n"
    if args.out == "-":
        sys.stdout.write(payload)
    else:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(payload)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
