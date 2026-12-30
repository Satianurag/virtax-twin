#!/usr/bin/env python3
"""Tests for the seeded causal trace generator, replay driver and bounded reducer."""

from __future__ import annotations

import json
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen_trace  # noqa: E402
import replay  # noqa: E402


class GeneratorTests(unittest.TestCase):
    def test_deterministic_for_same_seed(self):
        for kind in gen_trace.KINDS:
            a = gen_trace.build_trace(11, kind, 14)
            b = gen_trace.build_trace(11, kind, 14)
            self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))
            self.assertEqual(a["schema"], "twin-causal-trace-v1")
            self.assertEqual(a["n_events"], 14)

    def test_shape_dependencies_and_size_bounds(self):
        for seed in range(1, 13):
            for kind in gen_trace.KINDS:
                trace = gen_trace.build_trace(seed, kind)
                self.assertTrue(12 <= trace["n_events"] <= 20)
                events = trace["events"]
                self.assertEqual(len(events), trace["n_events"])
                self.assertEqual([e["event_id"] for e in events], ["e%02d" % (i + 1) for i in range(len(events))])
                seen = set()
                for ev in events:
                    self.assertIn(ev["kind"], ("op", "hold", "flush", "restart"))
                    for dep in ev["deps"]:
                        self.assertIn(dep, seen)
                    seen.add(ev["event_id"])
                intended = trace["intended_minimal_event_ids"]
                self.assertEqual(len(intended), 2)
                self.assertTrue(replay.dependency_closed(trace, intended))
                self.assertEqual(trace["failure_predicate"]["kind"], kind)
                # a blind retry carries no key; a keyed op carries a key
                for ev in events:
                    if ev["kind"] == "op":
                        self.assertIn("id", ev["request"])
                        self.assertIn("op", ev["request"])

    def test_event_count_validation(self):
        with self.assertRaises(ValueError):
            gen_trace.build_trace(1, "duplicate_id", 11)
        with self.assertRaises(ValueError):
            gen_trace.build_trace(1, "duplicate_id", 21)
        with self.assertRaises(ValueError):
            gen_trace.build_trace(1, "nope", 12)

    def test_duplicate_trace_has_keyed_and_blind_retry(self):
        trace = gen_trace.build_trace(42, "duplicate_id", 14)
        target = trace["failure_predicate"]["id"]
        target_events = [e for e in trace["events"] if e["kind"] == "op" and e["request"]["id"] == target]
        self.assertEqual(len(target_events), 3)
        keyed = [e for e in target_events if e["request"].get("key")]
        blind = [e for e in target_events if not e["request"].get("key")]
        self.assertEqual(len(keyed), 2)
        self.assertEqual(len(blind), 1)
        self.assertTrue(blind[0]["deps"])


class SubsetReplayTests(unittest.TestCase):
    def test_duplicate_subset_outcomes(self):
        trace = gen_trace.build_trace(42, "duplicate_id", 14)
        intended = trace["intended_minimal_event_ids"]
        events = {e["event_id"]: e for e in trace["events"]}
        target = trace["failure_predicate"]["id"]
        original = next(
            e["event_id"]
            for e in trace["events"]
            if e["kind"] == "op" and e["request"]["id"] == target and e["request"].get("key")
        )
        blind = next(
            e["event_id"]
            for e in trace["events"]
            if e["kind"] == "op" and e["request"]["id"] == target and not e["request"].get("key")
        )
        self.assertEqual(sorted(intended), sorted([original, blind]))

        positive = replay.subset_report(trace, intended, replay.DEFAULT_APP, repeats=2)
        self.assertTrue(positive["dependency_closed"])
        self.assertTrue(positive["agreement"])
        self.assertEqual(positive["failure"], {"kind": "duplicate_id", "id": target, "count": 2})
        self.assertEqual(positive["outcome_signature"], positive["signatures"][0])

        only_original = replay.subset_report(trace, [original], replay.DEFAULT_APP, repeats=2)
        self.assertTrue(only_original["dependency_closed"])
        self.assertIsNone(only_original["failure"])

        only_blind = replay.subset_report(trace, [blind], replay.DEFAULT_APP, repeats=1)
        self.assertFalse(only_blind["dependency_closed"])
        self.assertIsNone(only_blind["failure"])  # one record, no duplicate

        blind_no_key = replay.subset_report(trace, [original, blind], replay.DEFAULT_APP, repeats=2)
        self.assertEqual(blind_no_key["failure"], {"kind": "duplicate_id", "id": target, "count": 2})

        # deterministic: two separate subset runs give the same outcome signature
        again = replay.subset_report(trace, intended, replay.DEFAULT_APP, repeats=2)
        self.assertEqual(positive["outcome_signature"], again["outcome_signature"])
        self.assertTrue(all(isinstance(events[i], dict) for i in intended))

    def test_lost_held_subset_outcomes(self):
        trace = gen_trace.build_trace(7, "lost_held", 13)
        intended = trace["intended_minimal_event_ids"]
        target = trace["failure_predicate"]["id"]
        hold_id = next(
            e["event_id"]
            for e in trace["events"]
            if e["kind"] == "hold" and e["request"]["id"] == target
        )
        restart_id = next(e["event_id"] for e in trace["events"] if e["kind"] == "restart")
        self.assertEqual(sorted(intended), sorted([hold_id, restart_id]))

        positive = replay.subset_report(trace, intended, replay.DEFAULT_APP, repeats=2)
        self.assertTrue(positive["agreement"])
        self.assertEqual(positive["failure"], {"kind": "lost_held", "id": target})

        only_hold = replay.subset_report(trace, [hold_id], replay.DEFAULT_APP, repeats=1)
        self.assertIsNone(only_hold["failure"])
        self.assertEqual(only_hold["held"], [target])

        only_restart = replay.subset_report(trace, [restart_id], replay.DEFAULT_APP, repeats=1)
        self.assertIsNone(only_restart["failure"])

    def test_unknown_event_id_rejected(self):
        trace = gen_trace.build_trace(1, "duplicate_id", 12)
        with self.assertRaises(ValueError):
            replay.subset_report(trace, ["e99"], replay.DEFAULT_APP, repeats=1)


class ReducerTests(unittest.TestCase):
    def test_reduces_duplicate_trace_to_1_minimal(self):
        trace = gen_trace.build_trace(42, "duplicate_id", 14)
        result = replay.reduce_trace(trace, replay.DEFAULT_APP, repeats=2, budget_total=200)
        self.assertEqual(result["verdict"], "1-minimal", result)
        self.assertEqual(result["candidate"], trace["intended_minimal_event_ids"])
        self.assertEqual(
            result["candidate_failure"],
            {"kind": "duplicate_id", "id": trace["failure_predicate"]["id"], "count": 2},
        )
        self.assertEqual(result["proper_valid_subsets_tested"], result["proper_valid_subsets_total"])
        self.assertEqual(result["proper_valid_subsets_total"], 2)  # {} and {original}
        self.assertIsNone(result["uncertainty"])
        self.assertGreater(result["replays_used"], 0)

    def test_reduces_lost_held_trace_to_1_minimal(self):
        trace = gen_trace.build_trace(7, "lost_held", 13)
        result = replay.reduce_trace(trace, replay.DEFAULT_APP, repeats=2, budget_total=200)
        self.assertEqual(result["verdict"], "1-minimal", result)
        self.assertEqual(result["candidate"], trace["intended_minimal_event_ids"])
        self.assertEqual(result["candidate_failure"], {"kind": "lost_held", "id": trace["failure_predicate"]["id"]})
        self.assertEqual(result["proper_valid_subsets_tested"], result["proper_valid_subsets_total"])
        self.assertEqual(result["proper_valid_subsets_total"], 3)  # {}, {hold}, {restart}

    def test_budget_exhaustion_is_inconclusive_never_1_minimal(self):
        trace = gen_trace.build_trace(42, "duplicate_id", 14)
        result = replay.reduce_trace(trace, replay.DEFAULT_APP, repeats=2, budget_total=4)
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertIn("budget_exhausted", result["uncertainty"])
        self.assertNotEqual(result["verdict"], "1-minimal")

    def test_budget_exhaustion_during_minimality_check(self):
        trace = gen_trace.build_trace(42, "duplicate_id", 12)
        # Find a budget large enough to finish greedy shrink but not all subset replays:
        # greedy needs at most ~ (n candidates) * repeats; test with a small budget window.
        full = replay.reduce_trace(trace, replay.DEFAULT_APP, repeats=2, budget_total=200)
        needed = full["replays_used"]
        # With budget == needed - 1 the reducer cannot finish; it must not claim 1-minimal.
        result = replay.reduce_trace(trace, replay.DEFAULT_APP, repeats=2, budget_total=needed - 1)
        self.assertEqual(result["verdict"], "inconclusive", result)
        self.assertNotEqual(result["verdict"], "1-minimal")

    def test_not_reproduced_when_predicate_does_not_match(self):
        trace = gen_trace.build_trace(42, "duplicate_id", 12)
        trace["failure_predicate"] = {"kind": "duplicate_id", "id": "op-does-not-exist"}
        result = replay.reduce_trace(trace, replay.DEFAULT_APP, repeats=2, budget_total=50)
        self.assertEqual(result["verdict"], "not_reproduced")
        self.assertEqual(result["replays_used"], 2)

    def test_repeat_disagreement_is_unstable(self):
        trace = gen_trace.build_trace(42, "duplicate_id", 12)
        calls = {"n": 0}
        target = trace["failure_predicate"]
        good = {"kind": "duplicate_id", "id": target["id"], "count": 2}
        bad = {"kind": "duplicate_id", "id": target["id"], "count": 3}

        def fake_replay(trace_arg, subset, app_path):
            calls["n"] += 1
            failure = good if calls["n"] % 2 == 1 else bad
            return {
                "outcome": {"failure": failure},
                "signature": "sha256:" + json.dumps(failure, sort_keys=True),
                "failure": failure,
                "event_results": [],
                "journal_records": [],
                "held": [],
            }

        with mock.patch.object(replay, "replay_once", side_effect=fake_replay):
            result = replay.reduce_trace(trace, replay.DEFAULT_APP, repeats=3, budget_total=50)
        self.assertEqual(result["verdict"], "unstable")
        self.assertEqual(result["uncertainty"], "repeat_disagreement_on_full_trace")


if __name__ == "__main__":
    unittest.main(verbosity=2)
