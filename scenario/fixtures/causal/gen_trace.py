#!/usr/bin/env python3
"""Seeded causal trace generator for the benign journal_app fixture (Virtax Twin).

Generates 12-20 ordered benign events with dependency hints and a typed failure
predicate that replays deterministically against scenario/fixtures/journal_app.
The trace is synthetic and offline; replay.py never reads
`intended_minimal_event_ids` (it is metadata for tests only).

Failure kinds:
  duplicate_id : a blind retry (same id, no key) after a keyed op creates a second
                 journal record with the same id. Minimal set = {original, blind retry}.
  lost_held    : a POST /hold reply queued in RAM only is lost because a restart
                 happens before any flush. Minimal set = {hold(target), restart}.

Usage:
  python3 gen_trace.py --seed 42 --kind duplicate_id [--events 14] [--out trace.json]
"""

from __future__ import annotations

import argparse
import json
import random
import sys

SCHEMA = "twin-causal-trace-v1"
KINDS = ("duplicate_id", "lost_held")
OPS = ["charge:10", "charge:25", "reserve:1", "reserve:3", "refund:5", "note:alpha", "note:beta"]


class Spec:
    """An event before final event_ids are assigned; deps are Spec objects."""

    __slots__ = ("kind", "request", "deps")

    def __init__(self, kind: str, request: dict, deps: list["Spec"] | None = None):
        self.kind = kind
        self.request = request
        self.deps = list(deps or [])


def _filler_op(rng: random.Random, index: int) -> Spec:
    return Spec(
        "op",
        {"id": "op-%d" % index, "key": "k-%d" % index, "op": rng.choice(OPS)},
    )


def _hold_group(rng: random.Random, label: str, n_holds: int = 1) -> list[Spec]:
    holds = [Spec("hold", {"id": "hold-%s-%d" % (label, i)}) for i in range(n_holds)]
    flush = Spec("flush", {}, deps=holds)
    return holds + [flush]


def _finalize(events: list[Spec], seed: int, kind: str, predicate: dict, intended: list[Spec]) -> dict:
    ids = {id(ev): "e%02d" % (i + 1) for i, ev in enumerate(events)}
    out_events = []
    for i, ev in enumerate(events):
        out_events.append(
            {
                "event_id": ids[id(ev)],
                "kind": ev.kind,
                "request": ev.request,
                "deps": [ids[id(d)] for d in ev.deps],
            }
        )
    return {
        "schema": SCHEMA,
        "seed": seed,
        "kind": kind,
        "n_events": len(out_events),
        "failure_predicate": predicate,
        "events": out_events,
        "intended_minimal_event_ids": [ids[id(ev)] for ev in intended],
        "notes": "synthetic benign trace for journal_app; intended_minimal_event_ids is test metadata only",
    }


def _build_duplicate_id(rng: random.Random, n: int, seed: int) -> dict:
    if n < 12:
        raise ValueError("events must be >= 12")
    target_id = "op-target-%d" % (seed % 1000)
    target_key = "k-target-%d" % (seed % 1000)
    target_op = rng.choice(OPS)
    original = Spec("op", {"id": target_id, "key": target_key, "op": target_op})
    blind = Spec("op", {"id": target_id, "op": target_op}, deps=[original])
    keyed_retry = Spec("op", {"id": target_id, "key": target_key, "op": target_op}, deps=[original])

    fillers: list[Spec] = []
    op_index = 0
    while len(fillers) < n - 3:
        remaining = (n - 3) - len(fillers)
        roll = rng.random()
        if remaining >= 2 and roll < 0.30:
            group = _hold_group(rng, "f%d" % (len(fillers)), n_holds=1)
            fillers.extend(group)
        elif remaining == 1:
            if roll < 0.5:
                fillers.append(Spec("hold", {"id": "hold-tail-%d" % len(fillers)}))
            else:
                fillers.append(_filler_op(rng, op_index))
                op_index += 1
        else:
            fillers.append(_filler_op(rng, op_index))
            op_index += 1
    fillers = fillers[: n - 3]

    # Choose 3 distinct slots for the target group: original first, then the two retries.
    slots = sorted(rng.sample(range(n), 3))
    target_at = {slots[0]: original, slots[1]: keyed_retry, slots[2]: blind}
    events: list[Spec] = []
    f_iter = iter(fillers)
    for pos in range(n):
        if pos in target_at:
            events.append(target_at[pos])
        else:
            events.append(next(f_iter))
    # The retries must come after the original; if sampling placed a retry earlier, swap.
    for i, ev in enumerate(events):
        if ev in (keyed_retry, blind):
            orig_idx = events.index(original)
            if i < orig_idx:
                events[i], events[orig_idx] = events[orig_idx], events[i]
    predicate = {"kind": "duplicate_id", "id": target_id}
    return _finalize(events, seed, "duplicate_id", predicate, [original, blind])


def _build_lost_held(rng: random.Random, n: int, seed: int) -> dict:
    if n < 12:
        raise ValueError("events must be >= 12")
    target_hold_id = "hold-target-%d" % (seed % 1000)
    target_hold = Spec("hold", {"id": target_hold_id})
    restart = Spec("restart", {})

    # Block A: filler ops + pre-target hold group + flush (before the target hold).
    block_a: list[Spec] = []
    op_index = 0
    n_pre_ops = rng.randint(2, 4)
    for _ in range(n_pre_ops):
        block_a.append(_filler_op(rng, op_index))
        op_index += 1
    pre_group = _hold_group(rng, "pre", n_holds=rng.randint(1, 2))
    block_a.extend(pre_group)

    # Block D: events after the restart (post hold group/flush + filler ops + an idempotent retry).
    block_d: list[Spec] = []
    post_group = _hold_group(rng, "post", n_holds=1)
    block_d.extend(post_group)
    if block_a and len(block_a) + 2 + len(block_d) < n:
        # idempotent keyed retry of the first filler op (negative control)
        first_op = next(ev for ev in block_a if ev.kind == "op")
        retry = Spec("op", dict(first_op.request), deps=[first_op])
        block_d.append(retry)
    while len(block_a) + 2 + len(block_d) < n:
        remaining = n - (len(block_a) + 2 + len(block_d))
        if remaining >= 3:
            block_d.extend(_hold_group(rng, "post%d" % len(block_d), n_holds=1))
        else:
            block_d.append(_filler_op(rng, op_index))
            op_index += 1
    # Trim block_d to exact length n - len(block_a) - 2, dropping a trailing flush first if needed.
    need_d = n - len(block_a) - 2
    if need_d < 0:
        # block_a too long: drop trailing ops from block_a (keep pre flush deps consistent)
        block_a = block_a[:n - 2]
        # if the pre flush was dropped but its holds remain, that is fine (deps only from flush->holds)
        need_d = n - len(block_a) - 2
    block_d = block_d[:need_d]
    # Keep dependency closure: drop events whose deps were trimmed away.
    kept = set(map(id, block_a + [target_hold, restart] + block_d))
    def _filter(events: list[Spec]) -> list[Spec]:
        out = []
        for ev in events:
            ev.deps = [d for d in ev.deps if id(d) in kept]
            out.append(ev)
        return out
    block_a = _filter(block_a)
    block_d = _filter(block_d)

    events = block_a + [target_hold, restart] + block_d
    if len(events) != n:
        raise AssertionError("internal error: built %d events, wanted %d" % (len(events), n))
    predicate = {"kind": "lost_held", "id": target_hold_id}
    return _finalize(events, seed, "lost_held", predicate, [target_hold, restart])


def build_trace(seed: int, kind: str = "duplicate_id", n_events: int | None = None) -> dict:
    if kind not in KINDS:
        raise ValueError("unknown kind %r (expected one of %s)" % (kind, ", ".join(KINDS)))
    rng = random.Random(seed)
    if n_events is None:
        n_events = 12 + rng.randrange(0, 9)
    if not (12 <= n_events <= 20):
        raise ValueError("events must be between 12 and 20 inclusive")
    if kind == "duplicate_id":
        return _build_duplicate_id(rng, n_events, seed)
    return _build_lost_held(rng, n_events, seed)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Seeded causal trace generator (benign, synthetic)")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--kind", choices=list(KINDS), default="duplicate_id")
    parser.add_argument("--events", type=int, default=None, help="12-20 events (default deterministic from seed)")
    parser.add_argument("--out", default="-", help="output trace JSON (default stdout)")
    args = parser.parse_args(argv)
    try:
        trace = build_trace(args.seed, args.kind, args.events)
    except ValueError as exc:
        sys.stderr.write("gen_trace: %s\n" % exc)
        return 2
    payload = json.dumps(trace, indent=2, sort_keys=False) + "\n"
    if args.out == "-":
        sys.stdout.write(payload)
    else:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(payload)
        sys.stderr.write(
            "gen_trace: wrote %s seed=%d kind=%s events=%d\n"
            % (args.out, args.seed, args.kind, trace["n_events"])
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
