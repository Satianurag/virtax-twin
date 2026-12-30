#!/usr/bin/env python3
"""Loopback tests for the benign synthetic journal service (Virtax Twin fixture).

Run: python3 -m unittest -v test_journal_app   (or ./run-tests.sh)
"""

from __future__ import annotations

import copy
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, "journal_app.py")
sys.path.insert(0, HERE)
import client as client_mod  # noqa: E402
import replay_oracle  # noqa: E402
import trace_diff  # noqa: E402


def free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def request(base_url: str, method: str, path: str, body=None, timeout: float = 10.0):
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(base_url + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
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


class ServerProc:
    def __init__(self, journal_path: str, port: int | None = None, env_override: bool = True,
                 extra_env: dict | None = None, extra_args: list[str] | None = None):
        self.port = port or free_port()
        self.journal_path = journal_path
        self.base_url = "http://127.0.0.1:%d" % self.port
        env = os.environ.copy()
        env.pop("JOURNAL_DEDUPE_BY_ID", None)
        if env_override:
            env["JOURNAL_PATH"] = journal_path
        else:
            env.pop("JOURNAL_PATH", None)
        if extra_env:
            env.update(extra_env)
        args = [sys.executable, APP, "--host", "127.0.0.1", "--port", str(self.port)]
        if not env_override:
            args += ["--journal", journal_path]
        if extra_args:
            args += extra_args
        self.proc = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        deadline = time.time() + 10.0
        last_err = None
        while time.time() < deadline:
            if self.proc.poll() is not None:
                out, err = self.proc.communicate()
                raise RuntimeError("journal_app exited early rc=%s out=%s err=%s" % (
                    self.proc.returncode, out, err))
            try:
                status, body = request(self.base_url, "GET", "/health", timeout=1.0)
                if status == 200 and body.get("ok") is True:
                    return
            except Exception as exc:  # noqa: BLE001
                last_err = exc
            time.sleep(0.05)
        self.stop()
        raise RuntimeError("journal_app did not become healthy: %r" % (last_err,))

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        for stream in (self.proc.stdout, self.proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass


class JournalAppTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="twin-journal-test-")
        self.journal = os.path.join(self.tmp.name, "journal.log")
        self.server = ServerProc(self.journal)

    def tearDown(self) -> None:
        self.server.stop()
        self.tmp.cleanup()

    def op(self, op_id, op, key=None):
        body = {"id": op_id, "op": op}
        if key is not None:
            body["key"] = key
        return request(self.server.base_url, "POST", "/op", body)

    def journal_records(self):
        status, body = request(self.server.base_url, "GET", "/journal")
        self.assertEqual(status, 200)
        return body["records"]

    def read_journal_bytes(self) -> bytes:
        with open(self.journal, "rb") as fh:
            return fh.read()

    def test_health_contract(self):
        status, body = request(self.server.base_url, "GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(body, {"ok": True})

    def test_op_appends_exactly_one_fsynced_record(self):
        before = self.read_journal_bytes()
        status, body = self.op("op-1", "charge:10", key="key-1")
        self.assertEqual(status, 200)
        self.assertEqual(set(body.keys()), {"id", "result", "duplicate"})
        self.assertEqual(body["id"], "op-1")
        self.assertIs(body["duplicate"], False)
        self.assertEqual(body["result"]["kind"], "charge")
        self.assertEqual(body["result"]["amount"], 10)

        records = self.journal_records()
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(set(rec.keys()), {"seq", "id", "key", "op", "result", "status"})
        self.assertEqual(rec["seq"], 1)
        self.assertEqual(rec["id"], "op-1")
        self.assertEqual(rec["key"], "key-1")
        self.assertEqual(rec["op"], "charge:10")
        self.assertEqual(rec["result"], body["result"])
        self.assertEqual(rec["status"], "ok")

        after = self.read_journal_bytes()
        self.assertTrue(after.startswith(before))
        lines = [ln for ln in after.decode("utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0]), rec)

    def test_keyed_retry_is_idempotent(self):
        status, first = self.op("op-1", "charge:10", key="key-1")
        self.assertEqual(status, 200)
        before_bytes = self.read_journal_bytes()
        status, second = self.op("op-1", "charge:10", key="key-1")
        self.assertEqual(status, 200)
        self.assertIs(second["duplicate"], True)
        self.assertEqual(second["result"], first["result"])
        self.assertEqual(second["id"], "op-1")
        self.assertEqual(self.read_journal_bytes(), before_bytes)
        self.assertEqual(len(self.journal_records()), 1)

    def test_keyed_retry_with_different_op_returns_original_result(self):
        _, first = self.op("op-1", "charge:10", key="key-1")
        _, second = self.op("op-2", "refund:99", key="key-1")
        self.assertIs(second["duplicate"], True)
        self.assertEqual(second["result"], first["result"])
        self.assertEqual(len(self.journal_records()), 1)
        self.assertEqual(self.journal_records()[0]["id"], "op-1")

    def test_blind_retry_duplicates(self):
        _, first = self.op("op-1", "charge:10", key="key-1")
        before = self.read_journal_bytes()
        status, second = self.op("op-1", "charge:10", key=None)
        self.assertEqual(status, 200)
        self.assertIs(second["duplicate"], False)
        self.assertEqual(second["result"], first["result"])
        records = self.journal_records()
        self.assertEqual(len(records), 2)
        self.assertEqual([r["seq"] for r in records], [1, 2])
        self.assertEqual([r["id"] for r in records], ["op-1", "op-1"])
        self.assertEqual(records[1]["key"], None)
        after = self.read_journal_bytes()
        self.assertTrue(after.startswith(before))
        self.assertEqual(len(after.splitlines()), 2)

    def test_distinct_keys_execute_and_append(self):
        _, r1 = self.op("op-1", "charge:10", key="k1")
        _, r2 = self.op("op-1", "charge:10", key="k2")
        self.assertIs(r1["duplicate"], False)
        self.assertIs(r2["duplicate"], False)
        self.assertEqual(r1["result"], r2["result"])  # deterministic
        records = self.journal_records()
        self.assertEqual(len(records), 2)
        self.assertEqual([r["key"] for r in records], ["k1", "k2"])

    def test_hold_is_ram_only_until_flush(self):
        _, r = self.op("op-1", "charge:10", key="key-1")
        before_bytes = self.read_journal_bytes()
        status, held = request(self.server.base_url, "POST", "/hold", {"id": "hold-1"})
        self.assertEqual(status, 200)
        self.assertEqual(held["id"], "hold-1")
        self.assertIs(held["queued"], True)
        self.assertEqual(held["result"]["kind"], "hold")
        token = held["result"]["token"]
        self.assertNotIn(token.encode(), self.read_journal_bytes())
        self.assertEqual(self.read_journal_bytes(), before_bytes)
        status, body = request(self.server.base_url, "GET", "/held")
        self.assertEqual(status, 200)
        self.assertEqual(body["held"], ["hold-1"])
        self.assertEqual(len(self.journal_records()), 1)
        self.assertEqual(r["result"]["kind"], "charge")

    def test_flush_writes_held_replies_to_journal(self):
        request(self.server.base_url, "POST", "/hold", {"id": "hold-1"})
        request(self.server.base_url, "POST", "/hold", {"id": "hold-2"})
        _, before_list = request(self.server.base_url, "GET", "/held")
        self.assertEqual(before_list["held"], ["hold-1", "hold-2"])
        status, flushed = request(self.server.base_url, "POST", "/flush", {})
        self.assertEqual(status, 200)
        self.assertEqual(flushed["flushed"], 2)
        self.assertEqual(flushed["ids"], ["hold-1", "hold-2"])
        _, after_list = request(self.server.base_url, "GET", "/held")
        self.assertEqual(after_list["held"], [])
        records = self.journal_records()
        self.assertEqual(len(records), 2)
        self.assertEqual([r["id"] for r in records], ["hold-1", "hold-2"])
        self.assertEqual([r["op"] for r in records], ["hold", "hold"])
        self.assertEqual([r["key"] for r in records], [None, None])
        self.assertEqual([r["status"] for r in records], ["ok", "ok"])
        self.assertEqual(records[0]["result"]["kind"], "hold")
        # flush again is a no-op
        _, again = request(self.server.base_url, "POST", "/flush", {})
        self.assertEqual(again["flushed"], 0)
        self.assertEqual(len(self.journal_records()), 2)

    def test_restart_loses_unflushed_held_replies(self):
        request(self.server.base_url, "POST", "/hold", {"id": "hold-lost"})
        self.server.stop()
        self.server = ServerProc(self.journal)
        _, held = request(self.server.base_url, "GET", "/held")
        self.assertEqual(held["held"], [])
        self.assertEqual(self.journal_records(), [])
        _, flushed = request(self.server.base_url, "POST", "/flush", {})
        self.assertEqual(flushed["flushed"], 0)

    def test_restart_preserves_journal_and_key_idempotency(self):
        _, first = self.op("op-1", "charge:10", key="key-1")
        self.server.stop()
        self.server = ServerProc(self.journal)
        records = self.journal_records()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["seq"], 1)
        before_bytes = self.read_journal_bytes()
        _, second = self.op("op-1", "charge:10", key="key-1")
        self.assertIs(second["duplicate"], True)
        self.assertEqual(second["result"], first["result"])
        self.assertEqual(self.read_journal_bytes(), before_bytes)
        # new op after restart gets the next seq
        _, third = self.op("op-2", "reserve:2", key="key-2")
        self.assertIs(third["duplicate"], False)
        records = self.journal_records()
        self.assertEqual([r["seq"] for r in records], [1, 2])
        self.assertEqual(records[1]["id"], "op-2")

    def test_append_only_prefix_preserved(self):
        snapshots = [self.read_journal_bytes()]
        for i in range(5):
            self.op("op-%d" % i, "charge:%d" % (i + 1), key="key-%d" % i)
            snapshots.append(self.read_journal_bytes())
        for prev, cur in zip(snapshots, snapshots[1:]):
            self.assertTrue(cur.startswith(prev))
            self.assertGreater(len(cur), len(prev))
        records = self.journal_records()
        self.assertEqual([r["seq"] for r in records], [1, 2, 3, 4, 5])

    def test_concurrent_same_key_yields_one_record(self):
        n = 8
        barrier = threading.Barrier(n)
        results: list[tuple[int, dict]] = []
        lock = threading.Lock()

        def worker():
            barrier.wait()
            status, body = self.op("op-race", "charge:7", key="key-race")
            with lock:
                results.append((status, body))

        threads = [threading.Thread(target=worker) for _ in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(results), n)
        self.assertTrue(all(status == 200 for status, _ in results))
        duplicates = [body["duplicate"] for _, body in results]
        self.assertEqual(duplicates.count(False), 1)
        self.assertEqual(duplicates.count(True), n - 1)
        receipts = {json.dumps(body["result"], sort_keys=True) for _, body in results}
        self.assertEqual(len(receipts), 1)
        records = self.journal_records()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["key"], "key-race")

    def test_malformed_requests_rejected_without_journal_write(self):
        status, body = request(self.server.base_url, "POST", "/op", {"id": "x"})
        self.assertEqual(status, 400)
        self.assertIn("error", body)
        status, body = request(self.server.base_url, "POST", "/op", {"op": "charge:1"})
        self.assertEqual(status, 400)
        status, body = request(self.server.base_url, "POST", "/hold", {})
        self.assertEqual(status, 400)
        status, body = request(self.server.base_url, "GET", "/nope")
        self.assertEqual(status, 404)
        status, body = request(self.server.base_url, "PUT", "/op", {})
        self.assertEqual(status, 405)
        self.assertEqual(self.journal_records(), [])
        self.assertEqual(self.read_journal_bytes(), b"")

    def test_deterministic_result_same_inputs(self):
        _, r1 = self.op("op-x", "note:deterministic", key="k-x")
        self.server.stop()
        os.unlink(self.journal)
        self.server = ServerProc(self.journal)
        _, r2 = self.op("op-x", "note:deterministic", key="k-x")
        self.assertEqual(r1["result"], r2["result"])

    def test_client_driver_records_ids_and_responses(self):
        result = client_mod.run(self.server.base_url, seed=5, scenario="full", n_ops=3)
        self.assertEqual(result["schema"], "twin-journal-client-v1")
        self.assertEqual(result["seed"], 5)
        steps = result["steps"]
        self.assertGreater(len(steps), 8)
        self.assertEqual(steps[0]["label"], "health")
        self.assertEqual(steps[0]["response"], {"ok": True})
        dup_steps = [s for s in steps if s["response"].get("duplicate") is True]
        self.assertEqual(len(dup_steps), 1)
        blind_steps = [s for s in steps if s["label"].startswith("blind-retry")]
        self.assertEqual(len(blind_steps), 1)
        self.assertIs(blind_steps[0]["response"]["duplicate"], False)
        self.assertEqual(len(blind_steps[0]["new_record_ids"]), 1)
        self.assertEqual(blind_steps[0]["new_records"][0]["id"], blind_steps[0]["response"]["id"])
        records = self.journal_records()
        self.assertEqual(len(records), 3 + 1 + 2)  # ops + blind retry + 2 flushed holds
        self.assertEqual(
            [{"seq": r["seq"], "id": r["id"], "key": r["key"]} for r in records],
            result["final"]["record_ids"],
        )
        self.assertEqual(result["final"]["held"], [])
        self.assertEqual(result["summary"]["duplicate_responses"][0]["id"], dup_steps[0]["response"]["id"])

    def _fresh_server(self, env_extra=None, extra_args=None):
        tmp = tempfile.TemporaryDirectory(prefix="twin-journal-fresh-")
        journal = os.path.join(tmp.name, "journal.log")
        server = ServerProc(journal, extra_env=env_extra, extra_args=extra_args)
        return tmp, journal, server

    def test_dedupe_by_id_patch_mode(self):
        tmp, journal, server = self._fresh_server(env_extra={"JOURNAL_DEDUPE_BY_ID": "1"})
        try:
            _, first = request(server.base_url, "POST", "/op", {"id": "op-1", "key": "k-1", "op": "charge:10"})
            self.assertIs(first["duplicate"], False)
            with open(journal, "rb") as fh:
                before = fh.read()
            _, blind = request(server.base_url, "POST", "/op", {"id": "op-1", "op": "charge:10"})
            self.assertIs(blind["duplicate"], True)
            self.assertEqual(blind["result"], first["result"])
            with open(journal, "rb") as fh:
                self.assertEqual(fh.read(), before)
            _, new_id = request(server.base_url, "POST", "/op", {"id": "op-2", "op": "charge:5"})
            self.assertIs(new_id["duplicate"], False)
            _, body = request(server.base_url, "GET", "/journal")
            self.assertEqual(len(body["records"]), 2)
            self.assertEqual([r["id"] for r in body["records"]], ["op-1", "op-2"])
        finally:
            server.stop()
            tmp.cleanup()

    def test_uchron_exact_record_id_response_oracle(self):
        orig_run = client_mod.run(self.server.base_url, seed=11, scenario="full", n_ops=3)
        reqs = [
            {"method": s["request"]["method"], "path": s["request"]["path"], "body": s["request"]["body"]}
            for s in orig_run["steps"]
        ]
        labels = [s["label"] for s in orig_run["steps"]]
        benign_reqs = copy.deepcopy(reqs)
        blind_idx = next(i for i, label in enumerate(labels) if label.startswith("blind-retry"))
        blind_id = benign_reqs[blind_idx]["body"]["id"]
        target_key = next(
            r["body"]["key"]
            for r in reqs
            if r["method"] == "POST" and r["path"] == "/op"
            and r["body"].get("id") == blind_id and r["body"].get("key")
        )
        benign_reqs[blind_idx]["body"]["key"] = target_key

        servers = []
        try:
            tmp1, _, never = self._fresh_server()
            servers.append((tmp1, never))
            ref_benign = replay_oracle.replay_steps(never.base_url, benign_reqs, labels)

            tmp2, _, patched = self._fresh_server(env_extra={"JOURNAL_DEDUPE_BY_ID": "1"})
            servers.append((tmp2, patched))
            cand_patched = replay_oracle.replay_steps(patched.base_url, reqs, labels)
            cmp_patch = replay_oracle.compare_runs(ref_benign, cand_patched)
            self.assertEqual(cmp_patch["verdict"], "pass", cmp_patch)
            self.assertTrue(cmp_patch["journal_match"])
            self.assertTrue(cmp_patch["held_match"])

            tmp3, _, unpatched = self._fresh_server()
            servers.append((tmp3, unpatched))
            cand_unpatched = replay_oracle.replay_steps(unpatched.base_url, reqs, labels)
            cmp_unpatched = replay_oracle.compare_runs(ref_benign, cand_unpatched)
            self.assertEqual(cmp_unpatched["verdict"], "fail")
            self.assertIsNotNone(cmp_unpatched["first_divergence"])
            self.assertEqual(cmp_unpatched["first_divergence"]["step_index"], blind_idx)
            self.assertFalse(cmp_unpatched["journal_match"])

            tmp4, _, witness = self._fresh_server()
            servers.append((tmp4, witness))
            cand_witness = replay_oracle.replay_steps(witness.base_url, reqs, labels)
            cmp_witness = replay_oracle.compare_runs(orig_run, cand_witness, check_requests=True)
            self.assertEqual(cmp_witness["verdict"], "pass", cmp_witness)
            self.assertTrue(cmp_witness["journal_match"])
        finally:
            for tmp, server in servers:
                server.stop()
                tmp.cleanup()

    def test_trace_diff_identical_and_first_divergence(self):
        tmp1, _, s1 = self._fresh_server()
        tmp2, _, s2 = self._fresh_server()
        try:
            run1 = client_mod.run(s1.base_url, seed=3, scenario="full", n_ops=3)
            run2 = client_mod.run(s2.base_url, seed=3, scenario="full", n_ops=3)
            same = trace_diff.diff_traces(run1, run2)
            self.assertEqual(same["verdict"], "identical")
            self.assertIsNone(same["first_divergence"])
            self.assertTrue(same["journal_identical"])
            self.assertTrue(same["held_identical"])
        finally:
            s1.stop(); tmp1.cleanup(); s2.stop(); tmp2.cleanup()

        tmp3, journal3, s3 = self._fresh_server()
        tmp4, _, s4 = self._fresh_server()
        try:
            request(s3.base_url, "POST", "/op", {"id": "preseed", "key": "k-pre", "op": "charge:1"})
            run3 = client_mod.run(s3.base_url, seed=3, scenario="full", n_ops=3)
            run4 = client_mod.run(s4.base_url, seed=3, scenario="full", n_ops=3)
            diff = trace_diff.diff_traces(run3, run4)
            self.assertEqual(diff["verdict"], "divergent")
            self.assertIsNotNone(diff["first_divergence"])
            self.assertEqual(diff["first_divergence"]["step_index"], 0)  # health step sees the preseeded journal count
            self.assertIn(
                diff["first_divergence"]["field"],
                ("new_record_ids", "journal_count_before", "journal_count_after"),
            )
            self.assertTrue(journal3.endswith("journal.log"))
        finally:
            s3.stop(); tmp3.cleanup(); s4.stop(); tmp4.cleanup()


if __name__ == "__main__":
    unittest.main(verbosity=2)
