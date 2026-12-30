#!/usr/bin/env python3
"""Tests for sentinels generate/collect/score/findings_from_vol (loopback, local)."""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)
import collect as collect_mod  # noqa: E402
import findings_from_vol as fv  # noqa: E402
import generate as generate_mod  # noqa: E402
import score as score_mod  # noqa: E402

GEN = os.path.join(HERE, "generate.py")
COLLECT = os.path.join(HERE, "collect.py")
SCORE = os.path.join(HERE, "score.py")
CONVERT = os.path.join(HERE, "findings_from_vol.py")
HOLD = os.path.normpath(os.path.join(HERE, "..", "oracle", "hold_socket.py"))
P0_ANALYSIS = os.path.join(REPO_ROOT, "evidence", "p0", "analysis")


def run(cmd: list[str], **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def load_json(path: str):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def passing_findings(truth: dict) -> dict:
    findings = {
        "schema": "twin-analysis-findings-v1",
        "fixture_id": truth["fixture_id"],
        "source": "synthetic-test",
        "channels": {c: "ok" for c in ("pslist", "cmdline", "envars", "sockstat", "malfind", "yara", "bash", "files")},
        "pslist": [],
        "cmdline": [],
        "envars": [],
        "sockstat": [],
        "malfind": [],
        "yara": [],
        "bash": [],
        "files": [],
    }
    seen_pids = set()
    for exp in truth["expectations"]:
        kind = exp["kind"]
        if kind == "process_cmdline":
            if exp["pid"] not in seen_pids:
                findings["pslist"].append({"pid": exp["pid"], "comm": exp["comm"]})
                seen_pids.add(exp["pid"])
            findings["cmdline"].append(
                {"pid": exp["pid"], "comm": exp["comm"],
                 "args": "sh -c 'sleep 3600 & wait' twin-sentinel-cmdline %s" % exp["nonce"]}
            )
        elif kind == "process_env":
            if exp["pid"] not in seen_pids:
                findings["pslist"].append({"pid": exp["pid"], "comm": exp["comm"]})
                seen_pids.add(exp["pid"])
            findings["envars"].append(
                {"pid": exp["pid"], "comm": exp["comm"], "args": "TWIN_SENTINEL_ENV=%s" % exp["nonce"]}
            )
        elif kind == "string_in_memory":
            findings["yara"].append({"rule": "Twin_Sentinel_Nonces", "strings": [exp["nonce"]], "offsets": ["0x1000"]})
        elif kind == "file_hash":
            findings["files"].append({"path": exp["path"], "sha256": exp["sha256"]})
        elif kind == "socket":
            findings["sockstat"].append(
                {"pid": exp["pid"], "comm": exp.get("comm"), "local": exp.get("local"),
                 "remote": exp["remote"], "state": exp["state"]}
            )
        elif kind == "absent":
            pass
        elif kind == "empty":
            findings["malfind"] = []
    return findings


class SentinelFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.mkdtemp(prefix="twin-sentinel-test-")
        cls.manifest = os.path.join(cls.work, "sentinels.json")
        r = run([sys.executable, GEN, "--seed", "42", "--workdir", cls.work, "--out", cls.manifest])
        if r.returncode != 0:
            raise RuntimeError("generate failed: %s %s" % (r.stdout, r.stderr))
        cls.manifest_data = load_json(cls.manifest)
        cls.before = os.path.join(cls.work, "before.json")
        cls.after = os.path.join(cls.work, "after.json")
        for phase, out in (("before", cls.before), ("after", cls.after)):
            r = run([sys.executable, COLLECT, "snapshot", "--manifest", cls.manifest, "--phase", phase, "--out", out])
            if r.returncode != 0:
                raise RuntimeError("snapshot failed: %s %s" % (r.stdout, r.stderr))
        cls.truth_mem = os.path.join(cls.work, "truth-memory.json")
        cls.truth_full = os.path.join(cls.work, "truth-full.json")
        r = run([sys.executable, COLLECT, "compare", "--manifest", cls.manifest, "--before", cls.before,
                 "--after", cls.after, "--out", cls.truth_mem, "--scope", "memory"])
        if r.returncode != 0:
            raise RuntimeError("compare memory failed: %s %s" % (r.stdout, r.stderr))
        r = run([sys.executable, COLLECT, "compare", "--manifest", cls.manifest, "--before", cls.before,
                 "--after", cls.after, "--out", cls.truth_full, "--scope", "full"])
        if r.returncode != 0:
            raise RuntimeError("compare full failed: %s %s" % (r.stdout, r.stderr))
        cls.truth_m = load_json(cls.truth_mem)
        cls.truth_f = load_json(cls.truth_full)

    @classmethod
    def tearDownClass(cls):
        run([sys.executable, GEN, "stop", "--manifest", cls.manifest])
        shutil.rmtree(cls.work, ignore_errors=True)

    def test_manifest_and_yara(self):
        m = self.manifest_data
        self.assertEqual(m["schema"], "twin-sentinels-v1")
        self.assertEqual(m["seed"], 42)
        self.assertEqual(len(m["nonces"]), 5)
        self.assertNotEqual(m["nonces"]["decoy"], m["nonces"]["cmdline"])
        for key in ("cmdline", "env", "tmpfs", "file", "decoy"):
            self.assertTrue(m["nonces"][key].startswith("TWIN_SENTINEL_"))
        self.assertEqual(len(m["processes"]), 2)
        self.assertTrue(all(isinstance(p["pid"], int) and p["pid"] > 0 for p in m["processes"]))
        self.assertEqual(len(m["files"]), 2)
        yara_path = os.path.join(self.work, "sentinels.yar")
        self.assertTrue(os.path.isfile(yara_path))
        with open(yara_path, "r", encoding="utf-8") as fh:
            yara_text = fh.read()
        self.assertIn("rule Twin_Sentinel_Nonces", yara_text)
        self.assertIn("rule Twin_Sentinel_Decoy_Negative_Control", yara_text)
        for key in ("cmdline", "env", "tmpfs", "file", "decoy"):
            self.assertIn(m["nonces"][key], yara_text)
        self.assertEqual(m["yara_rule"]["sha256"], collect_mod.sha256_file(yara_path))

    def test_snapshots_observe_every_sentinel_channel(self):
        after = load_json(self.after)
        m = self.manifest_data
        self.assertEqual(after["schema"], "twin-observer-snapshot-v1")
        self.assertIn("volatility3", after["observer"]["independent_of"])
        self.assertIn("yara", after["observer"]["independent_of"])
        pids = {p["pid"] for p in after["processes"]}
        for proc in m["processes"]:
            self.assertIn(proc["pid"], pids)
        cmd_proc = next(p for p in after["processes"] if p["pid"] == m["processes"][0]["pid"])
        self.assertIn(m["nonces"]["cmdline"], cmd_proc["cmdline"])
        env_hit = next(
            (e for e in after["env"] if e["pid"] == m["processes"][1]["pid"] and e["var"] == "TWIN_SENTINEL_ENV"),
            None,
        )
        self.assertIsNotNone(env_hit)
        self.assertEqual(env_hit["value"], m["nonces"]["env"])
        files = {f["path"]: f for f in after["files"]}
        for entry in m["files"]:
            obs = files[entry["path"]]
            self.assertTrue(obs["exists"])
            self.assertEqual(obs["sha256"], entry["sha256"])
            self.assertTrue(obs["nonce_present"])

    def test_compare_builds_complete_strict_expectations(self):
        t = self.truth_m
        self.assertEqual(t["schema"], "twin-observer-truth-v1")
        self.assertTrue(t["complete"])
        self.assertEqual(t["errors"], [])
        self.assertTrue(t["observer"]["no_volatility"])
        self.assertTrue(t["observer"]["no_yara"])
        self.assertEqual(t["diff"]["nonces_observed_after"],
                         {"cmdline": True, "env": True, "tmpfs": True, "file": True})
        kinds = {e["kind"]: e for e in t["expectations"]}
        self.assertTrue(kinds["process_cmdline"]["required"])
        self.assertTrue(kinds["process_env"]["required"])
        self.assertTrue(kinds["string_in_memory"]["required"])
        self.assertFalse(kinds["file_hash"]["required"])  # memory scope
        self.assertTrue(kinds["absent"]["required"])
        self.assertTrue(kinds["empty"]["required"])
        self.assertEqual(kinds["absent"]["nonce"], self.manifest_data["nonces"]["decoy"])
        # full scope makes the disk file hash a required expectation
        full_kinds = {e["kind"]: e for e in self.truth_f["expectations"]}
        self.assertTrue(full_kinds["file_hash"]["required"])

    def test_score_pass_on_matching_findings(self):
        findings = passing_findings(self.truth_m)
        result = score_mod.score_fixture(self.truth_m, findings)
        self.assertEqual(result["verdict"], "pass", result)
        self.assertEqual(result["counts"]["fail"], 0)
        self.assertEqual(result["counts"]["inconclusive"], 0)
        self.assertGreaterEqual(result["counts"]["pass"], 5)

    def test_score_full_scope_requires_file_channel(self):
        findings = passing_findings(self.truth_f)
        result = score_mod.score_fixture(self.truth_f, findings)
        self.assertEqual(result["verdict"], "pass", result)
        findings2 = copy.deepcopy(findings)
        findings2["channels"]["files"] = "missing"
        findings2["files"] = []
        result2 = score_mod.score_fixture(self.truth_f, findings2)
        self.assertEqual(result2["verdict"], "inconclusive")
        findings3 = copy.deepcopy(findings)
        disk_exp = next(e for e in self.truth_f["expectations"] if e["kind"] == "file_hash")
        findings3["files"] = [{"path": disk_exp["path"], "sha256": "0" * 64}]
        result3 = score_mod.score_fixture(self.truth_f, findings3)
        self.assertEqual(result3["verdict"], "fail")

    def test_score_fails_on_missing_cmdline_nonce(self):
        findings = passing_findings(self.truth_m)
        for row in findings["cmdline"]:
            row["args"] = "sh -c 'sleep 3600 & wait'"
        result = score_mod.score_fixture(self.truth_m, findings)
        self.assertEqual(result["verdict"], "fail")
        item = next(e for e in result["expectations"] if e["kind"] == "process_cmdline")
        self.assertEqual(item["verdict"], "fail")

    def test_score_fails_on_empty_channel_but_inconclusive_on_missing_channel(self):
        findings = passing_findings(self.truth_m)
        findings["cmdline"] = []
        self.assertEqual(score_mod.score_fixture(self.truth_m, findings)["verdict"], "fail")

        findings = passing_findings(self.truth_m)
        findings["channels"]["cmdline"] = "missing"
        findings["cmdline"] = []
        self.assertEqual(score_mod.score_fixture(self.truth_m, findings)["verdict"], "inconclusive")

        findings = passing_findings(self.truth_m)
        findings["channels"]["envars"] = "error"
        self.assertEqual(score_mod.score_fixture(self.truth_m, findings)["verdict"], "inconclusive")

        findings = passing_findings(self.truth_m)
        findings["incomplete_channels"] = ["sockstat", "yara"]
        self.assertEqual(score_mod.score_fixture(self.truth_m, findings)["verdict"], "inconclusive")

    def test_score_yara_missing_vs_empty_vs_decoy(self):
        findings = passing_findings(self.truth_m)
        findings["yara"] = []
        self.assertEqual(score_mod.score_fixture(self.truth_m, findings)["verdict"], "fail")

        findings = passing_findings(self.truth_m)
        findings["channels"]["yara"] = "missing"
        findings["yara"] = []
        self.assertEqual(score_mod.score_fixture(self.truth_m, findings)["verdict"], "inconclusive")

        findings = passing_findings(self.truth_m)
        findings["yara"].append({"rule": "Twin_Sentinel_Decoy_Negative_Control",
                                 "strings": [self.manifest_data["nonces"]["decoy"]]})
        result = score_mod.score_fixture(self.truth_m, findings)
        self.assertEqual(result["verdict"], "fail")
        decoy = next(e for e in result["expectations"] if e["kind"] == "absent")
        self.assertEqual(decoy["verdict"], "fail")

        findings = passing_findings(self.truth_m)
        findings["bash"].append({"pid": 1, "process": "bash", "command": "echo %s" % self.manifest_data["nonces"]["decoy"]})
        self.assertEqual(score_mod.score_fixture(self.truth_m, findings)["verdict"], "fail")

    def test_score_malfind_negative_control(self):
        findings = passing_findings(self.truth_m)
        findings["malfind"] = [{"pid": 999, "process": "x", "protection": "rwxp"}]
        result = score_mod.score_fixture(self.truth_m, findings)
        self.assertEqual(result["verdict"], "fail")
        findings = passing_findings(self.truth_m)
        findings["channels"]["malfind"] = "missing"
        findings["malfind"] = []
        self.assertEqual(score_mod.score_fixture(self.truth_m, findings)["verdict"], "inconclusive")

    def test_score_incomplete_truth_never_passes(self):
        truth = copy.deepcopy(self.truth_m)
        truth["complete"] = False
        truth["errors"] = ["sentinel_env_missing"]
        result = score_mod.score_fixture(truth, passing_findings(self.truth_m))
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertIn("observer_truth_incomplete", result["reasons"])

    def test_score_fixture_mismatch_and_unknown_kind(self):
        findings = passing_findings(self.truth_m)
        findings["fixture_id"] = "other-fixture"
        self.assertEqual(score_mod.score_fixture(self.truth_m, findings)["verdict"], "inconclusive")
        truth = copy.deepcopy(self.truth_m)
        truth["expectations"].append({"id": "mystery", "kind": "no_such_kind", "required": True})
        result = score_mod.score_fixture(truth, passing_findings(self.truth_m))
        self.assertEqual(result["verdict"], "inconclusive")

    def test_cli_score_exit_codes(self):
        good = os.path.join(self.work, "findings-good.json")
        with open(good, "w") as fh:
            json.dump(passing_findings(self.truth_m), fh)
        r = run([sys.executable, SCORE, "--truth", self.truth_mem, "--findings", good])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("VERDICT=PASS", r.stdout)
        bad = os.path.join(self.work, "findings-bad.json")
        findings = passing_findings(self.truth_m)
        findings["yara"] = []
        with open(bad, "w") as fh:
            json.dump(findings, fh)
        r = run([sys.executable, SCORE, "--truth", self.truth_mem, "--findings", bad])
        self.assertEqual(r.returncode, 1)
        self.assertIn("VERDICT=FAIL", r.stdout)
        inc = os.path.join(self.work, "findings-inc.json")
        findings = passing_findings(self.truth_m)
        findings["channels"]["yara"] = "missing"
        findings["yara"] = []
        with open(inc, "w") as fh:
            json.dump(findings, fh)
        r = run([sys.executable, SCORE, "--truth", self.truth_mem, "--findings", inc])
        self.assertEqual(r.returncode, 2)
        self.assertIn("VERDICT=INCONCLUSIVE", r.stdout)

    def test_convert_synthetic_vol_outputs_and_score_pass(self):
        # Build synthetic Vol3/YARA text outputs matching the observer truth and run the converter.
        adir = os.path.join(self.work, "analysis-synth")
        os.makedirs(adir, exist_ok=True)
        t = self.truth_m
        cmd_exp = next(e for e in t["expectations"] if e["kind"] == "process_cmdline")
        env_exp = next(e for e in t["expectations"] if e["kind"] == "process_env")
        yara_exp = next(e for e in t["expectations"] if e["kind"] == "string_in_memory")
        with open(os.path.join(adir, "pslist.txt"), "w") as fh:
            fh.write("Volatility 3 Framework 2.28.2\n\nOFFSET (V)\tPID\tTID\tPPID\tCOMM\tUID\tGID\tEUID\tEGID\tCREATION TIME\tFile output\n\n")
            fh.write("0x1\t%d\t%d\t1\t%s\t0\t0\t0\t0\t-\tDisabled\n" % (cmd_exp["pid"], cmd_exp["pid"], cmd_exp["comm"]))
            fh.write("0x2\t%d\t%d\t1\t%s\t0\t0\t0\t0\t-\tDisabled\n" % (env_exp["pid"], env_exp["pid"], env_exp["comm"]))
        with open(os.path.join(adir, "psaux.txt"), "w") as fh:
            fh.write("Volatility 3 Framework 2.28.2\n\nPID\tPPID\tCOMM\tARGS\n\n")
            fh.write("%d\t1\t%s\t/bin/sh -c sleep 3600 & wait twin-sentinel-cmdline %s\n" % (
                cmd_exp["pid"], cmd_exp["comm"], cmd_exp["nonce"]))
            fh.write("%d\t1\t%s\tpython3 -c sleep\n" % (env_exp["pid"], env_exp["comm"]))
        with open(os.path.join(adir, "envars.txt"), "w") as fh:
            fh.write("Volatility 3 Framework 2.28.2\n\nPID\tProcess\tArgs\n\n")
            fh.write("%d\t%s\tTWIN_SENTINEL_ENV=%s\n" % (env_exp["pid"], env_exp["comm"], env_exp["nonce"]))
        with open(os.path.join(adir, "sockstat.txt"), "w") as fh:
            fh.write("Volatility 3 Framework 2.28.2\n\nNetNS\tProcess Name\tPID\tTID\tFD\tSock Offset\tFamily\tType\tProto\tSource Addr\tSource Port\tDestination Addr\tDestination Port\tState\tFilter\n\n")
        with open(os.path.join(adir, "malfind.txt"), "w") as fh:
            fh.write("Volatility 3 Framework 2.28.2\n\nPID\tProcess\tStart\tEnd\tPath\tProtection\tHexdump\tDisasm\tFile output\n\n")
        with open(os.path.join(adir, "yara.txt"), "w") as fh:
            fh.write("Twin_Sentinel_Nonces /var/tmp/dump.lime\n")
            fh.write("0x1000:$tmpfs: %s\n" % yara_exp["nonce"])
        findings = fv.build_findings(adir, t["fixture_id"], "vol3+yara", None, None)
        self.assertEqual(findings["channels"]["pslist"], "ok")
        self.assertEqual(findings["channels"]["cmdline"], "ok")
        self.assertEqual(findings["channels"]["envars"], "ok")
        self.assertEqual(findings["channels"]["sockstat"], "ok")
        self.assertEqual(findings["channels"]["malfind"], "ok")
        self.assertEqual(findings["channels"]["yara"], "ok")
        self.assertEqual(findings["channels"]["files"], "missing")
        result = score_mod.score_fixture(t, findings)
        self.assertEqual(result["verdict"], "pass", result)

    def test_yara_parser(self):
        text = (
            "Twin_Sentinel_Nonces /var/tmp/dump.lime\n"
            "0x11a0:$cmdline: TWIN_SENTINEL_CMDLINE_abc\n"
            "0x22b0:$tmpfs: TWIN_SENTINEL_TMPFS_def\n"
            "warning: something ignored\n"
        )
        matches = fv.parse_yara(text)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["rule"], "Twin_Sentinel_Nonces")
        self.assertEqual(matches[0]["strings"], ["TWIN_SENTINEL_CMDLINE_abc", "TWIN_SENTINEL_TMPFS_def"])
        self.assertEqual(matches[0]["offsets"], ["0x11a0", "0x22b0"])

    def test_stop_removes_processes_and_files(self):
        work = tempfile.mkdtemp(prefix="twin-sentinel-stop-")
        man = os.path.join(work, "sentinels.json")
        r = run([sys.executable, GEN, "--seed", "9", "--workdir", work, "--out", man])
        self.assertEqual(r.returncode, 0, r.stderr)
        m = load_json(man)
        r = run([sys.executable, GEN, "stop", "--manifest", man])
        self.assertEqual(r.returncode, 0, r.stderr)
        result = json.loads(r.stdout)
        self.assertEqual(len(result["stopped_pids"]), 2)
        self.assertEqual(len(result["removed_files"]), 2)
        for proc in m["processes"]:
            time.sleep(0.05)
            ps = run(["ps", "-p", str(proc["pid"]), "-o", "pid="])
            self.assertEqual(ps.stdout.strip(), "")
        for entry in m["files"]:
            self.assertFalse(os.path.exists(entry["path"]))
        shutil.rmtree(work, ignore_errors=True)


class SocketTruthTests(unittest.TestCase):
    def test_socket_evaluator_compares_normalized_local_port(self):
        truth = {
            "schema": "twin-observer-truth-v1",
            "fixture_id": "socket-local-port",
            "complete": True,
            "expectations": [{
                "id": "socket-4321-0.0.0.0:0-LISTEN",
                "kind": "socket",
                "channel": "sockstat",
                "pid": 4321,
                "local": "0.0.0.0:20022",
                "remote": "0.0.0.0:0",
                "state": "LISTEN",
                "required": True,
            }],
        }
        findings = {
            "schema": "twin-analysis-findings-v1",
            "fixture_id": "socket-local-port",
            "channels": {"sockstat": "ok"},
            "sockstat": [{
                "pid": 4321,
                "comm": "listener",
                "local": "0.0.0.0:20022",
                "remote": "0.0.0.0:0",
                "state": "LISTEN",
            }],
        }
        self.assertEqual(score_mod.score_fixture(truth, findings)["verdict"], "pass")
        findings["sockstat"][0]["local"] = "0.0.0.0:020022"
        self.assertEqual(score_mod.score_fixture(truth, findings)["verdict"], "pass")
        findings["sockstat"][0]["local"] = "0.0.0.0:21047"
        wrong_row = score_mod.score_fixture(truth, findings)
        self.assertEqual(wrong_row["verdict"], "fail")
        self.assertEqual(wrong_row["counts"]["fail"], 1)
        findings["sockstat"][0]["local"] = "0.0.0.0:20022"
        wrong_truth = copy.deepcopy(truth)
        wrong_truth["expectations"][0]["local"] = "0.0.0.0:21047"
        self.assertEqual(score_mod.score_fixture(wrong_truth, findings)["verdict"], "fail")
        findings["sockstat"][0].pop("local")
        self.assertEqual(score_mod.score_fixture(truth, findings)["verdict"], "fail")

    def test_hold_open_socket_expectation(self):
        work = tempfile.mkdtemp(prefix="twin-socket-truth-")
        man = os.path.join(work, "sentinels.json")
        r = run([sys.executable, GEN, "--seed", "5", "--workdir", work, "--out", man])
        self.assertEqual(r.returncode, 0, r.stderr)
        listener = subprocess.Popen(
            [sys.executable, HOLD, "listen", "--host", "127.0.0.1", "--port", "0"],
            stdout=subprocess.PIPE, text=True,
        )
        client = None
        try:
            line = listener.stdout.readline().strip()
            port = int(re.search(r"port=(\d+)", line).group(1))
            client = subprocess.Popen(
                [sys.executable, HOLD, "connect", "--host", "127.0.0.1", "--port", str(port),
                 "--nonce", "TWIN_HOLD_test", "--ttl", "60"],
                stdout=subprocess.PIPE, text=True,
            )
            cline = client.stdout.readline().strip()
            cpid = int(re.search(r"pid=(\d+)", cline).group(1))
            time.sleep(0.15)
            before = os.path.join(work, "before.json")
            after = os.path.join(work, "after.json")
            r = run([sys.executable, COLLECT, "snapshot", "--manifest", man, "--phase", "before", "--out", before])
            self.assertEqual(r.returncode, 0, r.stderr)
            r = run([sys.executable, COLLECT, "snapshot", "--manifest", man, "--phase", "after", "--out", after,
                     "--socket-pid", str(cpid), "--socket-remote", "127.0.0.1:%d" % port])
            self.assertEqual(r.returncode, 0, r.stderr)
            truth_path = os.path.join(work, "truth.json")
            r = run([sys.executable, COLLECT, "compare", "--manifest", man, "--before", before,
                     "--after", after, "--out", truth_path, "--scope", "memory"])
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            truth = load_json(truth_path)
            sock_exp = next(e for e in truth["expectations"] if e["kind"] == "socket")
            self.assertEqual(sock_exp["pid"], cpid)
            self.assertEqual(sock_exp["remote"], "127.0.0.1:%d" % port)
            self.assertEqual(sock_exp["state"], "ESTABLISHED")
            findings = passing_findings(truth)
            self.assertEqual(score_mod.score_fixture(truth, findings)["verdict"], "pass")
            findings["sockstat"] = [dict(findings["sockstat"][0], state="SYN_SENT")]
            self.assertEqual(score_mod.score_fixture(truth, findings)["verdict"], "fail")

            # wrong expected remote -> truth is incomplete (fail-closed)
            truth_bad = os.path.join(work, "truth-bad.json")
            r = run([sys.executable, COLLECT, "compare", "--manifest", man, "--before", before,
                     "--after", after, "--out", truth_bad, "--scope", "memory"])
            self.assertEqual(r.returncode, 0)
            # snapshot with a remote that does not exist -> compare must fail closed
            after_bad = os.path.join(work, "after-bad.json")
            r = run([sys.executable, COLLECT, "snapshot", "--manifest", man, "--phase", "after", "--out", after_bad,
                     "--socket-pid", str(cpid), "--socket-remote", "127.0.0.1:1"])
            self.assertEqual(r.returncode, 0)
            r = run([sys.executable, COLLECT, "compare", "--manifest", man, "--before", before,
                     "--after", after_bad, "--out", truth_bad, "--scope", "memory"])
            self.assertEqual(r.returncode, 2)
            self.assertFalse(load_json(truth_bad)["complete"])
        finally:
            if client is not None:
                client.terminate()
                client.wait(timeout=5)
            listener.terminate()
            listener.wait(timeout=5)
            for proc in (listener, client):
                if proc is not None and proc.stdout is not None:
                    proc.stdout.close()
            run([sys.executable, GEN, "stop", "--manifest", man])
            shutil.rmtree(work, ignore_errors=True)


@unittest.skipUnless(os.path.isdir(P0_ANALYSIS), "evidence/p0/analysis not present")
class RealVolOutputConverterTests(unittest.TestCase):
    def test_convert_real_p0_analysis_outputs(self):
        findings = fv.build_findings(P0_ANALYSIS, "legacy-p0", "vol3+yara", None, None)
        self.assertEqual(len(findings["pslist"]), 79)
        self.assertEqual(len(findings["cmdline"]), 79)
        self.assertEqual(len(findings["bash"]), 7)
        self.assertEqual(len(findings["sockstat"]), 99)
        self.assertEqual(len(findings["malfind"]), 0)
        self.assertEqual(findings["channels"]["pslist"], "ok")
        self.assertEqual(findings["channels"]["malfind"], "ok")
        self.assertEqual(findings["channels"]["yara"], "missing")
        self.assertEqual(findings["channels"]["envars"], "missing")
        c2_rows = [r for r in findings["sockstat"] if r["remote"] == "10.64.0.2:4444"]
        self.assertTrue(c2_rows)
        self.assertTrue(any(r["state"] == "SYN_SENT" and r["comm"] == "beacon" for r in c2_rows))


if __name__ == "__main__":
    unittest.main(verbosity=2)
