#!/usr/bin/env python3
"""Tests for the deterministic 2-VM consistent-cut model and checker."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cut_check  # noqa: E402

SCRIPT = os.path.join(HERE, "cut_check.py")


class ConsistentCutTests(unittest.TestCase):
    def test_coordinated_cut_is_consistent_zero_in_flight(self):
        result = cut_check.simulate("coordinated", messages=12, seed=1)
        self.assertEqual(result["verdict"], "consistent")
        self.assertTrue(result["check"]["consistent"])
        self.assertEqual(result["check"]["in_flight"], {"a_to_b": 0, "b_to_a": 0})
        self.assertEqual(result["check"]["violations"], [])

    def test_coordinated_in_flight_cut_is_consistent(self):
        result = cut_check.simulate("coordinated_inflight", messages=12, seed=2)
        self.assertEqual(result["verdict"], "consistent")
        self.assertEqual(result["check"]["in_flight"], {"a_to_b": 1, "b_to_a": 0})
        self.assertEqual(result["counters"]["a_sent_to_b"], result["counters"]["b_recv_from_a"] + 1)

    def test_uncoordinated_cut_is_inconsistent_and_fails_closed(self):
        result = cut_check.simulate("uncoordinated", messages=12, seed=3)
        self.assertEqual(result["verdict"], "inconsistent")
        self.assertFalse(result["check"]["consistent"])
        self.assertTrue(result["check"]["fail_closed"])
        self.assertTrue(any(v.startswith("orphan_receive_a_to_b") for v in result["check"]["violations"]))
        self.assertLess(result["check"]["in_flight"]["a_to_b"], 0)

    def test_simulation_is_deterministic(self):
        for mode in ("coordinated", "coordinated_inflight", "uncoordinated"):
            a = cut_check.simulate(mode, messages=10, seed=7)
            b = cut_check.simulate(mode, messages=10, seed=7)
            self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))

    def test_missing_counter_fails_closed(self):
        result = cut_check.check_cut({"a_sent_to_b": 5, "a_recv_from_b": 5}, [])
        self.assertFalse(result["consistent"])
        self.assertTrue(result["fail_closed"])
        self.assertTrue(any(v.startswith("missing_counter") for v in result["violations"]))

    def test_witness_gap_is_inconsistent(self):
        witness = [
            {"from": "A", "to": "B", "seq": 1, "forwarded": True},
            {"from": "A", "to": "B", "seq": 3, "forwarded": True},
            {"from": "B", "to": "A", "seq": 1, "forwarded": True},
        ]
        counters = {"a_sent_to_b": 2, "a_recv_from_b": 1, "b_sent_to_a": 1, "b_recv_from_a": 2}
        result = cut_check.check_cut(counters, witness)
        self.assertFalse(result["consistent"])
        self.assertTrue(any(v.startswith("witness_gap") for v in result["violations"]))

    def test_witness_must_cover_claimed_receives(self):
        witness = [
            {"from": "A", "to": "B", "seq": 1, "forwarded": True},
            {"from": "B", "to": "A", "seq": 1, "forwarded": True},
        ]
        counters = {"a_sent_to_b": 2, "a_recv_from_b": 1, "b_sent_to_a": 1, "b_recv_from_a": 2}
        result = cut_check.check_cut(counters, witness)
        self.assertFalse(result["consistent"])
        self.assertTrue(any(v.startswith("witness_does_not_cover_receives") for v in result["violations"]))

    def test_cli_simulate_and_check_roundtrip(self):
        tmp = tempfile.mkdtemp(prefix="twin-cut-test-")
        try:
            sim = cut_check.simulate("coordinated", messages=8, seed=4)
            witness_path = os.path.join(tmp, "witness.jsonl")
            with open(witness_path, "w", encoding="utf-8") as fh:
                for entry in sim["witness"]:
                    fh.write(json.dumps(entry) + "\n")
            counters_path = os.path.join(tmp, "counters.json")
            with open(counters_path, "w", encoding="utf-8") as fh:
                json.dump(sim["counters"], fh)
            out = os.path.join(tmp, "check.json")
            r = subprocess.run(
                [sys.executable, SCRIPT, "check", "--counters", counters_path, "--witness", witness_path, "--out", out],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(out, "r", encoding="utf-8") as fh:
                check = json.load(fh)
            self.assertTrue(check["consistent"])

            r = subprocess.run(
                [sys.executable, SCRIPT, "simulate", "--mode", "uncoordinated", "--messages", "8",
                 "--seed", "4", "--out", os.path.join(tmp, "bad.json")],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 1)
            with open(os.path.join(tmp, "bad.json"), "r", encoding="utf-8") as fh:
                bad = json.load(fh)
            self.assertEqual(bad["verdict"], "inconsistent")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
