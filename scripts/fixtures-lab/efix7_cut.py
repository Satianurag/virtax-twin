#!/usr/bin/env python3
"""E-FIX-7 (Fission/Multiverse-style): consistent-cut 2-VM experiment on the twin-b EFI lab.

Two guest VMs A (`p1-victim`) and B (`efix7-b`, created from the same EFI base
image/disk) exchange sequenced messages through an external witness relay VM
(`efix7-witness`, a third EFI guest on the same network; a host-process witness
was measured unreachable from guests on virtax 0.1.26: gateway 10.64.0.1 and the
host address both time out, matching docs/isolation.md).

Per run:
  - restart the benign stdlib apps on A/B (fresh run id + journal), reset the
    witness log;
  - wait for K round-trips of traffic (200 ms interval);
  - (a) coordinated: app-level pause/drain barrier (A then B, zero in flight,
    witness pending_forward 0) -> optional `vx machine pause` quiesce -> capture
    A point then B point back-to-back -> resume -> stop run;
  - (b) uncoordinated: capture A while traffic flows, wait >= 1.5 s (>= 5
    intervals), capture B without pausing, snapshot witness log -> stop run;
  - fork A's point and B's point on fresh `--egress eth0=none` networks, read
    each app's HTTP status counters + disk journal from the fork (cross-check),
    verify the fork cannot reach the witness and its counters stay frozen;
  - run `cut_check.py check --counters ... --witness ...`; record verdict
    (consistent / inconsistent) and fail-closed result for every run;
  - negative controls: uncoordinated cuts (expected inconsistent) + checker
    fail-closed controls on a real coordinated cut (missing counter, orphan
    receive, witness gap, witness coverage shortfall).

Results under $EFIX7_RESULTS: coordinated/run-NN/, uncoordinated/run-NN/,
controls/*, results.json, summary.csv, summary.md, score_fix_recheck.json,
cleanup.json, run.log.

Idempotent: leftover efix7-* resources are cleaned before/after; completed run
dirs are skipped unless --fresh; only efix7-* resources and our files/dirs on
p1-victim (/opt/efix7, /var/lib/efix7) are touched; p1-victim / p1-c2 / p1-open
/ cold-point / p1-* disks are preserved and twin-b is left running.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import json
import os
import shutil
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from efix_common import (  # noqa: E402
    HOME,
    Lab,
    VX,
    canonical,
    host_ip,
    now_ms,
    run_cmd,
    utc_now,
)

RESULTS = os.environ.get("EFIX7_RESULTS", os.path.join(HOME, "fixtures-lab/results/efix7"))
SCRIPTS_DIR = os.environ.get("EFIX7_SCRIPTS", os.path.join(HOME, "fixtures-lab"))
APP_SRC = os.path.join(SCRIPTS_DIR, "efix7_app.py")
WITNESS_SRC = os.path.join(SCRIPTS_DIR, "efix7_witness.py")
CUT_CHECK = os.environ.get("EFIX7_CUT_CHECK", os.path.join(SCRIPTS_DIR, "cut_check.py"))
SCORE_PY = os.environ.get("EFIX7_SCORE", os.path.join(SCRIPTS_DIR, "fixtures/sentinels/score.py"))
EFIX5_RESULTS = os.environ.get("EFIX7_EFIX5_RESULTS", os.path.join(HOME, "fixtures-lab/results/efix5"))
PREFIX = "efix7"
VICTIM_NAME = "p1-victim"
C2_NAME = "p1-c2"
OPEN_NET_NAME = "p1-open"
BASE_DISK_NAME = "p1-efi-base"
BASE_SEED_NAME = "p1-efi-seed-base"
VM_B_NAME = "efix7-b"
VM_W_NAME = "efix7-witness"
APP_PORT = 8790
WITNESS_PORT = 18800
WITNESS_HTTP_PORT = 18801
HOST_PROBE_PORT = 18999


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def jload(path: str):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def jdump(path: str, obj) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=False)
        fh.write("\n")


def http_request(ip: str, port: int, path: str, method: str = "GET", body: dict | None = None,
                 timeout: float = 6.0):
    url = "http://%s:%d%s" % (ip, port, path)
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, raw
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read()
        finally:
            exc.close()
        return exc.code, raw


def http_json(ip: str, port: int, path: str, method: str = "GET", body: dict | None = None,
              timeout: float = 6.0):
    status, raw = http_request(ip, port, path, method, body, timeout)
    try:
        return status, json.loads(raw.decode("utf-8") or "{}")
    except ValueError:
        return status, {"raw": raw.decode("utf-8", "replace")}


def http_text(ip: str, port: int, path: str, timeout: float = 6.0):
    status, raw = http_request(ip, port, path, "GET", None, timeout)
    return status, raw.decode("utf-8", "replace")


def poll_http_json(ip: str, port: int, path: str, predicate, timeout: float = 15.0, interval: float = 0.1):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            status, body = http_json(ip, port, path, timeout=2.0)
            last = {"status": status, "body": body}
            if status == 200 and predicate(body):
                return body
        except Exception as exc:  # noqa: BLE001
            last = {"error": str(exc)}
        time.sleep(interval)
    raise RuntimeError("poll %s:%d%s timed out (last=%r)" % (ip, port, path, last))


class Efix7:
    def __init__(self, args):
        self.args = args
        self.lab = Lab("efix7", results_dir=RESULTS)
        self.results = RESULTS
        os.makedirs(self.results, exist_ok=True)
        self.created = {"machines": 0, "points": 0, "disks": 0, "networks": 0}
        self.removed = {"machines": 0, "points": 0, "disks": 0, "networks": 0}
        self.victim = None
        self.vm_b = None
        self.vm_w = None
        self.open_net_id = None
        self.removed_errors: list[str] = []

    def log(self, msg: str) -> None:
        self.lab.log(msg)

    # ---- generic resource helpers -------------------------------------
    def cleanup_prefix(self, prefix: str, remove_points: bool = True) -> dict:
        counts = {"machines_removed": 0, "points_removed": 0, "disks_removed": 0, "networks_removed": 0, "errors": []}
        for m in self.lab.list_machines():
            if not (m.get("name") or "").startswith(prefix):
                continue
            try:
                self.lab.vx("machine", "stop", m["id"], retries=1, timeout=90)
            except Exception:
                pass
            try:
                self.lab.vx("machine", "wait", m["id"], "stopped", retries=1, timeout=90)
            except Exception:
                pass
            try:
                self.lab.vx("machine", "remove", m["id"], retries=1, timeout=90)
                counts["machines_removed"] += 1
            except Exception as exc:  # noqa: BLE001
                counts["errors"].append("machine %s (%s): %s" % (m["id"], m.get("name"), exc))
        if remove_points:
            for p in self.lab.list_points():
                if not (p.get("name") or "").startswith(prefix):
                    continue
                try:
                    self.lab.vx("point", "remove", p["id"], retries=1, timeout=90)
                    counts["points_removed"] += 1
                except Exception as exc:  # noqa: BLE001
                    counts["errors"].append("point %s (%s): %s" % (p["id"], p.get("name"), exc))
        for d in self.lab.list_disks():
            if not (d.get("name") or "").startswith(prefix):
                continue
            try:
                self.lab.vx("disk", "remove", d["id"], retries=1, timeout=90)
                counts["disks_removed"] += 1
            except Exception as exc:  # noqa: BLE001
                counts["errors"].append("disk %s (%s): %s" % (d["id"], d.get("name"), exc))
        for n in self.lab.list_networks():
            if not (n.get("name") or "").startswith(prefix):
                continue
            try:
                self.lab.vx("network", "remove", n["id"], retries=1, timeout=90)
                counts["networks_removed"] += 1
            except Exception as exc:  # noqa: BLE001
                counts["errors"].append("network %s (%s): %s" % (n["id"], n.get("name"), exc))
        return counts

    def remaining_prefix(self, prefix: str) -> dict:
        return {
            "machines": [m.get("name") for m in self.lab.list_machines() if (m.get("name") or "").startswith(prefix)],
            "points": [p.get("name") for p in self.lab.list_points() if (p.get("name") or "").startswith(prefix)],
            "disks": [d.get("name") for d in self.lab.list_disks() if (d.get("name") or "").startswith(prefix)],
            "networks": [n.get("name") for n in self.lab.list_networks() if (n.get("name") or "").startswith(prefix)],
        }

    def pool_free(self) -> dict:
        try:
            pool_img = os.environ.get("EFIX7_POOL_IMG", "/var/lib/virtax/pool.img")
            out = subprocess.run(["df", "-B1", pool_img], capture_output=True, text=True, timeout=20).stdout
            lines = out.strip().splitlines()
            if len(lines) >= 2:
                parts = lines[-1].split()
                avail = int(parts[3])
                size = int(parts[1])
                used = int(parts[2])
                return {"size_gib": round(size / (1024 ** 3), 2), "used_gib": round(used / (1024 ** 3), 2),
                        "free_est_gib": round(avail / (1024 ** 3), 2)}
        except Exception:
            pass
        return {}

    def host_df(self) -> dict:
        try:
            out = subprocess.run(["df", "-B1", HOME], capture_output=True, text=True, timeout=20).stdout
            lines = out.strip().splitlines()
            if len(lines) >= 2:
                parts = lines[-1].split()
                return {"free_gib": round(int(parts[3]) / (1024 ** 3), 2), "size_gib": round(int(parts[1]) / (1024 ** 3), 2)}
        except Exception:
            pass
        return {}

    # ---- guest setup ---------------------------------------------------
    def install_guest_files(self, ip: str, files: dict[str, str]) -> None:
        script = "set -euo pipefail\nmkdir -p /opt/efix7 /var/lib/efix7\n"
        for dest, src in files.items():
            with open(src, "rb") as fh:
                b64 = base64.b64encode(fh.read()).decode("ascii")
            script += "base64 -d > %s <<'B64'\n%s\nB64\n" % (dest, b64)
        script += "chmod +x /opt/efix7/*.py\n"
        self.lab.gssh_ok(ip, script, timeout=60)

    def ensure_guest(self, name: str, net_id: str, reuse: bool = True) -> dict:
        if reuse:
            m = self.lab.find_machine(name)
            if m is not None:
                info = self.lab.vx_json("machine", "get", m["id"])
                if info.get("phase") != "running":
                    self.lab.vx("machine", "start", m["id"], "--wait", timeout=120)
                boot = seed = None
                for dev in info.get("shape", {}).get("devices", []):
                    if dev.get("kind") == "block" and dev.get("name") == "boot":
                        boot = dev.get("disk")
                    if dev.get("kind") == "block" and dev.get("name") == "seed":
                        seed = dev.get("disk")
                ip = self.lab.machine_ip(m["id"])
                if not self.lab.wait_ssh(ip, timeout=120):
                    raise RuntimeError("%s SSH not ready" % name)
                return {"machine": m["id"], "name": name, "ip": ip, "boot_disk": boot,
                        "seed_disk": seed, "net": net_id, "reused": True}
        base = self.lab.find_disk(BASE_DISK_NAME)
        base_seed = self.lab.find_disk(BASE_SEED_NAME)
        if base is None or base_seed is None:
            raise RuntimeError("base disks %s / %s not found" % (BASE_DISK_NAME, BASE_SEED_NAME))
        boot = self.lab.copy_disk(base["id"], name + "-boot")
        self.created["disks"] += 1
        seed = self.lab.copy_disk(base_seed["id"], name + "-seed")
        self.created["disks"] += 1
        rec = self.lab.vx_json(
            "machine", "create", boot, "--kind", "efi", "--name", name,
            "--cpus", "2", "--memory", "2G", "--block", "seed=%s" % seed,
            "--net", "eth0=%s" % net_id, "--egress", "eth0=none", "--wait",
            timeout=180,
        )
        mid = rec["id"]
        self.created["machines"] += 1
        ip = self.lab.machine_ip(mid)
        if not self.lab.wait_ssh(ip, timeout=120):
            raise RuntimeError("%s SSH not ready at %s" % (name, ip))
        return {"machine": mid, "name": name, "ip": ip, "boot_disk": boot,
                "seed_disk": seed, "net": net_id, "reused": False}

    # ---- app / witness lifecycle --------------------------------------
    def start_witness(self) -> dict:
        ip = self.vm_w["ip"]
        script = (
            "set -euo pipefail\n"
            "pkill -f '/opt/efix7/efix7_witness.py' 2>/dev/null || true\n"
            "sleep 0.1\n"
            "mkdir -p /var/lib/efix7\n"
            "rm -f /var/lib/efix7/witness.jsonl /var/lib/efix7/witness.log\n"
            "nohup python3 /opt/efix7/efix7_witness.py --bind 0.0.0.0 --port %d --http-port %d "
            "--log /var/lib/efix7/witness.jsonl > /var/lib/efix7/witness.log 2>&1 < /dev/null &\n"
            "echo $! > /var/lib/efix7/witness.pid\n"
            "sleep 0.1\n"
            "cat /var/lib/efix7/witness.pid\n" % (WITNESS_PORT, WITNESS_HTTP_PORT)
        )
        pid = self.lab.gssh_ok(ip, script, timeout=30).strip().splitlines()[-1].strip()
        st = poll_http_json(ip, WITNESS_HTTP_PORT, "/health", lambda b: b.get("ok") is True, timeout=15)
        return {"ip": ip, "pid": pid, "health": st}

    def reset_witness(self, run_id: str) -> dict:
        status, body = http_json(self.vm_w["ip"], WITNESS_HTTP_PORT, "/reset", "POST", {"run_id": run_id}, timeout=10)
        if status != 200 or not body.get("ok"):
            raise RuntimeError("witness reset failed status=%s body=%r" % (status, body))
        return body

    def stop_apps(self) -> None:
        for ip in (self.victim["ip"], self.vm_b["ip"]):
            try:
                self.lab.gssh_ok(
                    ip,
                    "pkill -f '/opt/efix7/efix7_app.py' 2>/dev/null || true\nsleep 0.1\n"
                    "pgrep -af '/opt/efix7/efix7_app.py' || true\n",
                    timeout=20,
                )
            except Exception:
                pass

    def start_app(self, ip: str, role: str, run_id: str, seed: int) -> dict:
        journal = "/var/lib/efix7/journal-%s.jsonl" % role
        log = "/var/lib/efix7/app-%s.log" % role
        pidfile = "/var/lib/efix7/app-%s.pid" % role
        script = (
            "set -euo pipefail\n"
            "pkill -f '/opt/efix7/efix7_app.py' 2>/dev/null || true\n"
            "sleep 0.05\n"
            "mkdir -p /var/lib/efix7\n"
            "rm -f %s %s %s\n"
            "nohup python3 /opt/efix7/efix7_app.py --role %s --run-id %s --seed %s "
            "--witness-host %s --witness-port %d --http-host 0.0.0.0 --http-port %d "
            "--interval-ms %d --quiet-ms %d --ack-timeout-ms %d --journal %s "
            ">%s 2>&1 < /dev/null &\n"
            "echo $! > %s\n"
            "sleep 0.05\n"
            "cat %s\n"
            % (journal, log, pidfile, role, run_id, seed, self.vm_w["ip"], WITNESS_PORT,
               APP_PORT, self.args.interval_ms, self.args.quiet_ms, self.args.ack_timeout_ms,
               journal, log, pidfile, pidfile)
        )
        pid = self.lab.gssh_ok(ip, script, timeout=30).strip().splitlines()[-1].strip()
        st = poll_http_json(
            ip, APP_PORT, "/health",
            lambda b: b.get("ok") is True and b.get("role") == role and b.get("run_id") == run_id,
            timeout=15,
        )
        return {"pid": pid, "health": st}

    def get_status(self, ip: str) -> dict:
        status, body = http_json(ip, APP_PORT, "/status", timeout=5)
        if status != 200 or not body.get("ok"):
            raise RuntimeError("status failed ip=%s status=%s body=%r" % (ip, status, body))
        return body

    def get_journal_http(self, ip: str) -> dict:
        status, body = http_json(ip, APP_PORT, "/journal", timeout=10)
        if status != 200 or not body.get("ok"):
            raise RuntimeError("journal failed ip=%s status=%s" % (ip, status))
        return body

    def pause_app(self, ip: str, timeout_s: float = 10.0) -> tuple[dict, int]:
        t0 = now_ms()
        status, body = http_json(ip, APP_PORT, "/pause", "POST", {"timeout_s": timeout_s}, timeout=timeout_s + 5)
        ms = now_ms() - t0
        if status != 200:
            raise RuntimeError("pause failed ip=%s status=%s body=%r" % (ip, status, body))
        return body, ms

    def resume_app(self, ip: str) -> dict:
        status, body = http_json(ip, APP_PORT, "/resume", "POST", {}, timeout=10)
        if status != 200:
            raise RuntimeError("resume failed ip=%s status=%s body=%r" % (ip, status, body))
        return body

    def shutdown_app(self, ip: str) -> None:
        try:
            http_json(ip, APP_PORT, "/shutdown", "POST", {}, timeout=5)
        except Exception:
            pass

    # ---- vx capture / pause / fork ------------------------------------
    def vm_pause(self, mid: str) -> dict:
        t0 = now_ms()
        try:
            self.lab.vx("machine", "pause", mid, "--wait", timeout=30)
            return {"ok": True, "ms": now_ms() - t0}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "ms": now_ms() - t0, "error": str(exc)[:400]}

    def vm_resume(self, mid: str) -> dict:
        t0 = now_ms()
        try:
            self.lab.vx("machine", "resume", mid, "--wait", timeout=30)
            return {"ok": True, "ms": now_ms() - t0}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "ms": now_ms() - t0, "error": str(exc)[:400]}

    def capture_raw(self, mid: str, name: str) -> dict:
        t0 = now_ms()
        cap = self.lab.vx_json("machine", "capture", mid, "--name", name, timeout=60)
        t1 = now_ms()
        self.created["points"] += 1
        return {"point": cap["id"], "name": name, "t0_ms": t0, "t1_ms": t1, "capture_ms": t1 - t0}

    def finalize_point(self, cap: dict) -> dict:
        point_id = cap["point"]
        t0 = now_ms()
        self.lab.vx("point", "wait", point_id, timeout=120)
        t1 = now_ms()
        try:
            self.lab.vx("point", "pin", point_id, timeout=30)
        except Exception:
            pass
        disks = self.lab.point_disks(point_id)
        out = dict(cap)
        out["ready_ms"] = t1 - t0
        out["disks"] = disks
        return out

    def remove_point(self, point_id: str | None) -> None:
        if not point_id:
            return
        try:
            self.lab.vx("point", "remove", point_id, retries=1, timeout=90)
            self.removed["points"] += 1
        except Exception as exc:  # noqa: BLE001
            self.removed_errors.append("point %s: %s" % (point_id, exc))

    def make_fork(self, point: dict, label: str, side: str) -> dict:
        fork_name = "%s-fork-%s-%s" % (PREFIX, label, side)
        net_name = "%s-net-%s-%s" % (PREFIX, label, side)
        net_id = self.lab.make_net(net_name)
        self.created["networks"] += 1
        fork = self.lab.fork(point["point"], point["disks"], fork_name, net_id, "none")
        self.created["machines"] += 1
        self.created["disks"] += 2
        t0 = now_ms()
        ready = self.lab.wait_ssh(fork["ip"], timeout=60)
        fork["ssh_ready"] = ready
        fork["ssh_ready_ms"] = now_ms() - t0
        fork["net_id"] = net_id
        return fork

    def teardown_fork(self, fork: dict | None) -> dict:
        result = {"errors": []}
        if not fork:
            return result
        mid = fork.get("machine")
        if mid:
            try:
                self.lab.vx("machine", "stop", mid, retries=1, timeout=90)
            except Exception as exc:  # noqa: BLE001
                result["errors"].append("stop: %s" % exc)
            try:
                self.lab.vx("machine", "wait", mid, "stopped", retries=1, timeout=90)
            except Exception as exc:  # noqa: BLE001
                result["errors"].append("wait: %s" % exc)
            try:
                self.lab.vx("machine", "remove", mid, retries=1, timeout=90)
                self.removed["machines"] += 1
            except Exception as exc:  # noqa: BLE001
                result["errors"].append("remove: %s" % exc)
        for key in ("boot_disk", "seed_disk"):
            did = fork.get(key)
            if did:
                try:
                    self.lab.vx("disk", "remove", did, retries=1, timeout=90)
                    self.removed["disks"] += 1
                except Exception as exc:  # noqa: BLE001
                    result["errors"].append("disk %s: %s" % (did, exc))
        net_id = fork.get("net_id")
        if net_id:
            try:
                self.lab.vx("network", "remove", net_id, retries=1, timeout=90)
                self.removed["networks"] += 1
            except Exception as exc:  # noqa: BLE001
                result["errors"].append("network %s: %s" % (net_id, exc))
        if result["errors"]:
            self.removed_errors.extend(result["errors"])
        return result

    # ---- fork observation ---------------------------------------------
    def read_fork(self, fork: dict, role: str) -> dict:
        ip = fork["ip"]
        st = poll_http_json(
            ip, APP_PORT, "/status",
            lambda b: b.get("ok") is True and b.get("role") == role,
            timeout=20,
        )
        time.sleep(0.35)
        st2 = self.get_status(ip)
        jr = self.get_journal_http(ip)
        raw_b64 = self.lab.gssh_ok(
            ip, "base64 -w0 /var/lib/efix7/journal-%s.jsonl 2>/dev/null || true\n" % role, timeout=20
        ).strip()
        disk_bytes = b""
        if raw_b64:
            try:
                disk_bytes = base64.b64decode(raw_b64)
            except Exception:
                disk_bytes = b""
        disk_sha = sha256_bytes(disk_bytes)
        disk_events = []
        for line in disk_bytes.decode("utf-8", "replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                disk_events.append(json.loads(line))
            except Exception:
                disk_events.append({"raw": line})
        disk_sent = sum(1 for e in disk_events if e.get("event") == "send_to_peer")
        disk_recv = sum(1 for e in disk_events if e.get("event") == "recv_from_peer")
        probe = self.lab.gssh_ok(
            ip,
            "timeout 1 bash -c 'echo > /dev/tcp/%s/%d' >/dev/null 2>&1 && echo REACHABLE || echo BLOCKED\n"
            % (self.vm_w["ip"], WITNESS_HTTP_PORT),
            timeout=10,
        ).strip()
        counters_keys = ("sent_to_peer", "recv_from_peer", "last_sent_seq", "last_recv_seq", "paused", "paused_ack")
        stable = all(st.get(k) == st2.get(k) for k in counters_keys)
        return {
            "ip": ip,
            "machine": fork["machine"],
            "status": st,
            "status_after_350ms": {k: st2.get(k) for k in counters_keys},
            "status_stable": stable,
            "journal_http": {
                "raw_sha256": jr.get("raw_sha256"),
                "raw_bytes": jr.get("raw_bytes"),
                "events": len(jr.get("events") or []),
                "derived_sent": sum(1 for e in (jr.get("events") or []) if e.get("event") == "send_to_peer"),
                "derived_recv": sum(1 for e in (jr.get("events") or []) if e.get("event") == "recv_from_peer"),
            },
            "journal_disk": {
                "sha256": disk_sha,
                "bytes": len(disk_bytes),
                "events": len(disk_events),
                "derived_sent": disk_sent,
                "derived_recv": disk_recv,
            },
            "journal_http_matches_disk": disk_sha == jr.get("raw_sha256"),
            "journal_matches_status": disk_sent == st.get("sent_to_peer") and disk_recv == st.get("recv_from_peer"),
            "witness_probe": probe,
            "witness_unreachable": probe == "BLOCKED",
        }

    # ---- one run -------------------------------------------------------
    def run_case(self, mode: str, label: str, seed: int, fresh: bool) -> dict:
        run_dir = os.path.join(self.results, mode, label)
        run_json_path = os.path.join(run_dir, "run.json")
        if not fresh and os.path.isfile(run_json_path):
            try:
                prev = jload(run_json_path)
                if prev.get("status") == "ok":
                    self.log("%s/%s already complete, reusing" % (mode, label))
                    return prev
            except Exception:
                pass
        if os.path.isdir(run_dir):
            shutil.rmtree(run_dir)
        os.makedirs(run_dir, exist_ok=True)
        run_id = "efix7-%s-%s-s%d" % (mode, label, seed)
        row: dict = {
            "schema": "twin-efix7-run-v1",
            "mode": mode,
            "label": label,
            "seed": seed,
            "run_id": run_id,
            "started_utc": utc_now(),
            "status": "running",
            "error": None,
        }
        forks: list[dict] = []
        points: list[dict] = []
        t_start = now_ms()
        timings: dict[str, int] = {}
        try:
            # fresh apps + witness log
            self.stop_apps()
            wst = self.reset_witness(run_id)
            row["witness_reset"] = wst
            t0 = now_ms()
            self.start_app(self.victim["ip"], "A", run_id, seed)
            self.start_app(self.vm_b["ip"], "B", run_id, seed)
            wconn = poll_http_json(
                self.vm_w["ip"], WITNESS_HTTP_PORT, "/health",
                lambda b: (b.get("connections") or {}).get("A") is True and (b.get("connections") or {}).get("B") is True,
                timeout=15,
            )
            timings["apps_start_ms"] = now_ms() - t0
            row["witness_after_connect"] = wconn
            # warmup: K round trips
            K = self.args.rounds_before_cut
            t0 = now_ms()
            last = {}
            deadline = time.time() + self.args.warmup_timeout_s
            while time.time() < deadline:
                sa = self.get_status(self.victim["ip"])
                sb = self.get_status(self.vm_b["ip"])
                last = {"a": {k: sa.get(k) for k in ("sent_to_peer", "recv_from_peer", "last_sent_seq", "last_recv_seq", "in_flight")},
                        "b": {k: sb.get(k) for k in ("sent_to_peer", "recv_from_peer", "last_sent_seq", "last_recv_seq", "in_flight")}}
                if (sa["sent_to_peer"] >= K and sa["recv_from_peer"] >= K
                        and sb["recv_from_peer"] >= K and sb["sent_to_peer"] >= K):
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("warmup timed out waiting for %d round trips (last=%r)" % (K, last))
            timings["warmup_ms"] = now_ms() - t0
            row["warmup"] = {"rounds_target": K, "last": last, "ms": timings["warmup_ms"]}
            if mode == "coordinated":
                row.update(self._coordinated_capture(run_dir, run_id, seed, timings, points))
            else:
                row.update(self._uncoordinated_capture(run_dir, run_id, seed, timings, points))
            # stop the run's live apps and snapshot the full witness log
            self.shutdown_app(self.victim["ip"])
            self.shutdown_app(self.vm_b["ip"])
            time.sleep(0.15)
            self.stop_apps()
            full_status, full_text = http_text(self.vm_w["ip"], WITNESS_HTTP_PORT, "/log", timeout=10)
            if full_status == 200:
                with open(os.path.join(run_dir, "witness_full.jsonl"), "w", encoding="utf-8") as fh:
                    fh.write(full_text)
                row["witness"]["full_lines"] = len([l for l in full_text.splitlines() if l.strip()])
                row["witness"]["full_sha256"] = sha256_text(full_text)
            # reset the witness before forking: any post-cut traffic from the forks would
            # show up as a nonzero step/connection/pending count in after_forks
            row["witness"]["reset_before_forks"] = self.reset_witness(run_id + "-post")
            # fork both points and read counters/journals
            t0 = now_ms()
            pA = row["captures"]["points"]["A"]
            pB = row["captures"]["points"]["B"]
            fork_a = self.make_fork(pA, label, "a")
            fork_b = self.make_fork(pB, label, "b")
            forks = [fork_a, fork_b]
            if not fork_a["ssh_ready"] or not fork_b["ssh_ready"]:
                raise RuntimeError("fork SSH not ready: a=%s b=%s" % (fork_a["ssh_ready"], fork_b["ssh_ready"]))
            timings["forks_ready_ms"] = now_ms() - t0
            obs_a = self.read_fork(fork_a, "A")
            obs_b = self.read_fork(fork_b, "B")
            row["forks"] = {
                "A": {k: fork_a.get(k) for k in ("machine", "name", "ip", "net_id", "egress", "ssh_ready", "ssh_ready_ms", "disk_copy_ms", "create_ms")},
                "B": {k: fork_b.get(k) for k in ("machine", "name", "ip", "net_id", "egress", "ssh_ready", "ssh_ready_ms", "disk_copy_ms", "create_ms")},
                "ready_ms": timings["forks_ready_ms"],
            }
            row["fork_obs"] = {"A": obs_a, "B": obs_b}
            wstat_after = http_json(self.vm_w["ip"], WITNESS_HTTP_PORT, "/status", timeout=5)[1]
            row["witness"]["after_forks"] = {
                "connections": wstat_after.get("connections"),
                "step": wstat_after.get("step"),
                "pending_forward": wstat_after.get("pending_forward"),
            }
            counters = {
                "a_sent_to_b": obs_a["status"]["sent_to_peer"],
                "a_recv_from_b": obs_a["status"]["recv_from_peer"],
                "b_sent_to_a": obs_b["status"]["sent_to_peer"],
                "b_recv_from_a": obs_b["status"]["recv_from_peer"],
            }
            row["counters"] = counters
            row["counters_source"] = "forks of A and B points (HTTP status endpoints)"
            # cross-checks
            live_barrier = (row.get("barrier") or {}).get("counters")
            row["checks"] = {
                "fork_a_counters_match_live_barrier": (None if live_barrier is None else (
                    counters["a_sent_to_b"] == live_barrier.get("a_sent_to_b") and
                    counters["a_recv_from_b"] == live_barrier.get("a_recv_from_b"))),
                "fork_b_counters_match_live_barrier": (None if live_barrier is None else (
                    counters["b_sent_to_a"] == live_barrier.get("b_sent_to_a") and
                    counters["b_recv_from_a"] == live_barrier.get("b_recv_from_a"))),
                "journal_a_matches_status": obs_a["journal_matches_status"],
                "journal_b_matches_status": obs_b["journal_matches_status"],
                "journal_a_http_matches_disk": obs_a["journal_http_matches_disk"],
                "journal_b_http_matches_disk": obs_b["journal_http_matches_disk"],
                "fork_a_witness_unreachable": obs_a["witness_unreachable"],
                "fork_b_witness_unreachable": obs_b["witness_unreachable"],
                "fork_a_status_stable": obs_a["status_stable"],
                "fork_b_status_stable": obs_b["status_stable"],
                "witness_quiet_after_forks": (
                    wstat_after.get("step") == 0
                    and wstat_after.get("pending_forward") == 0
                    and not any((wstat_after.get("connections") or {}).values())
                ),
            }
            # checker
            counters_path = os.path.join(run_dir, "counters.json")
            jdump(counters_path, counters)
            check_path = os.path.join(run_dir, "check.json")
            proc = run_cmd(
                [sys.executable, CUT_CHECK, "check", "--counters", counters_path,
                 "--witness", os.path.join(run_dir, "witness.jsonl"), "--out", check_path],
                timeout=60,
            )
            row["check_exit_code"] = proc.returncode
            row["check_stderr"] = proc.stderr.strip()[-400:]
            check = jload(check_path) if os.path.isfile(check_path) else None
            row["check"] = check
            row["verdict"] = "consistent" if (check or {}).get("consistent") else "inconsistent"
            row["consistent"] = bool((check or {}).get("consistent"))
            row["fail_closed"] = bool((check or {}).get("fail_closed"))
            row["violations"] = (check or {}).get("violations") or []
            row["in_flight"] = (check or {}).get("in_flight")
            row["status"] = "ok"
        except Exception as exc:  # noqa: BLE001
            row["status"] = "failed"
            row["error"] = "%s: %s" % (type(exc).__name__, exc)
            self.log("%s/%s FAILED: %s" % (mode, label, row["error"]))
            self.stop_apps()
        finally:
            # teardown forks, then points
            teardown = []
            for fork in reversed(forks):
                teardown.append(self.teardown_fork(fork))
            for cap in points:
                self.remove_point(cap.get("point"))
            row["teardown"] = {"errors": [e for t in teardown for e in t.get("errors", [])]}
            row["finished_utc"] = utc_now()
            row["timings_ms"] = timings
            row["wall_ms"] = now_ms() - t_start
            jdump(run_json_path, row)
            if row.get("status") == "ok":
                self.log("%s/%s seed=%d verdict=%s consistent=%s violations=%s counters=%s gap_ms=%s" % (
                    mode, label, seed, row.get("verdict"), row.get("consistent"),
                    row.get("violations"), row.get("counters"),
                    (row.get("captures") or {}).get("gap_ms")))
        return row

    def _coordinated_capture(self, run_dir: str, run_id: str, seed: int, timings: dict, points: list) -> dict:
        out: dict = {}
        # 1. app-level barrier: pause A, wait drain ack, then B
        pa, ms_a = self.pause_app(self.victim["ip"], timeout_s=self.args.pause_timeout_s)
        timings["pause_a_ms"] = ms_a
        if not pa.get("pause_ack"):
            raise RuntimeError("app A pause did not ack drain: %r" % {k: pa.get(k) for k in ("in_flight", "pending_send_seq", "sent_to_peer", "recv_from_peer")})
        pb, ms_b = self.pause_app(self.vm_b["ip"], timeout_s=self.args.pause_timeout_s)
        timings["pause_b_ms"] = ms_b
        if not pb.get("pause_ack"):
            raise RuntimeError("app B pause did not ack drain: %r" % {k: pb.get(k) for k in ("in_flight", "pending_send_seq", "sent_to_peer", "recv_from_peer")})
        # 2. strict barrier: witness no pending forward, both apps report in_flight 0, counters balanced
        wst = poll_http_json(
            self.vm_w["ip"], WITNESS_HTTP_PORT, "/status",
            lambda b: b.get("pending_forward") == 0 and (b.get("connections") or {}).get("A") is True and (b.get("connections") or {}).get("B") is True,
            timeout=5,
        )
        sa = self.get_status(self.victim["ip"])
        sb = self.get_status(self.vm_b["ip"])
        barrier_ok = (
            sa["paused"] and sb["paused"] and sa["paused_ack"] and sb["paused_ack"]
            and sa["in_flight"] == 0 and sb["in_flight"] == 0
            and sa["sent_to_peer"] == sb["recv_from_peer"]
            and sb["sent_to_peer"] == sa["recv_from_peer"]
            and wst.get("pending_forward") == 0
        )
        counters_live = {
            "a_sent_to_b": sa["sent_to_peer"],
            "a_recv_from_b": sa["recv_from_peer"],
            "b_sent_to_a": sb["sent_to_peer"],
            "b_recv_from_a": sb["recv_from_peer"],
        }
        out["barrier"] = {
            "method": "app_pause_drain_A_then_B + witness pending_forward==0",
            "pause_a": {k: pa.get(k) for k in ("paused", "paused_ack", "in_flight", "sent_to_peer", "recv_from_peer", "pending_send_seq")},
            "pause_b": {k: pb.get(k) for k in ("paused", "paused_ack", "in_flight", "sent_to_peer", "recv_from_peer", "pending_send_seq")},
            "witness": {k: wst.get(k) for k in ("step", "pending_forward", "connections", "received_from", "forwarded_to", "log_lines", "log_sha256")},
            "live_status_a": {k: sa.get(k) for k in ("paused", "paused_ack", "in_flight", "sent_to_peer", "recv_from_peer", "last_sent_seq", "last_recv_seq", "pid", "boot_id")},
            "live_status_b": {k: sb.get(k) for k in ("paused", "paused_ack", "in_flight", "sent_to_peer", "recv_from_peer", "last_sent_seq", "last_recv_seq", "pid", "boot_id")},
            "barrier_ok": barrier_ok,
            "counters": counters_live,
            "balanced": (sa["sent_to_peer"] == sb["recv_from_peer"] and sb["sent_to_peer"] == sa["recv_from_peer"]),
            "zero_in_flight": (sa["in_flight"] == 0 and sb["in_flight"] == 0),
        }
        if not barrier_ok:
            raise RuntimeError("barrier not balanced/zero-in-flight: %r" % out["barrier"]["counters"])
        # 3. snapshot witness log at the cut (external record)
        wlog_status, wlog_text = http_text(self.vm_w["ip"], WITNESS_HTTP_PORT, "/log", timeout=10)
        if wlog_status != 200:
            raise RuntimeError("witness log fetch failed status=%s" % wlog_status)
        wlog_path = os.path.join(run_dir, "witness.jsonl")
        with open(wlog_path, "w", encoding="utf-8") as fh:
            fh.write(wlog_text)
        wlines = [l for l in wlog_text.splitlines() if l.strip()]
        out["witness"] = {
            "snapshot": "barrier (after both apps paused/drained, before captures)",
            "path": "witness.jsonl",
            "lines": len(wlines),
            "sha256": sha256_text(wlog_text),
            "bytes": len(wlog_text.encode("utf-8")),
            "status_at_cut": {k: wst.get(k) for k in ("step", "pending_forward", "connections")},
        }
        # 4. quiesce VMs (vx machine pause) + back-to-back captures, with app-pause-only fallback
        name_a = "%s-cut-%s-A" % (PREFIX, run_id)
        name_b = "%s-cut-%s-B" % (PREFIX, run_id)
        vm_mode = "app_pause_only"
        vm_ops: dict = {}
        pa_vm = self.vm_pause(self.victim["machine"])
        pb_vm = self.vm_pause(self.vm_b["machine"])
        vm_ops["pause_A"] = pa_vm
        vm_ops["pause_B"] = pb_vm
        cap_a = cap_b = None
        capture_error = None
        if pa_vm["ok"] and pb_vm["ok"]:
            vm_mode = "vx_machine_pause"
            try:
                cap_a = self.capture_raw(self.victim["machine"], name_a)
                cap_b = self.capture_raw(self.vm_b["machine"], name_b)
            except Exception as exc:  # noqa: BLE001
                capture_error = "%s: %s" % (type(exc).__name__, exc)
                if cap_a is not None:
                    points.append(cap_a)
                    cap_a = None
                if cap_b is not None:
                    points.append(cap_b)
                    cap_b = None
            finally:
                vm_ops["resume_A"] = self.vm_resume(self.victim["machine"])
                vm_ops["resume_B"] = self.vm_resume(self.vm_b["machine"])
        else:
            if pa_vm.get("ok"):
                vm_ops["resume_A"] = self.vm_resume(self.victim["machine"])
            if pb_vm.get("ok"):
                vm_ops["resume_B"] = self.vm_resume(self.vm_b["machine"])
        if cap_a is None or cap_b is None:
            if vm_mode == "vx_machine_pause":
                vm_mode = "app_pause_only_fallback"
            # app-pause-only captures (VMs running, apps quiesced: no sends/receives)
            cap_a = self.capture_raw(self.victim["machine"], name_a + "-fb")
            cap_b = self.capture_raw(self.vm_b["machine"], name_b + "-fb")
        points.append(cap_a)
        points.append(cap_b)
        t_fin0 = now_ms()
        point_a = self.finalize_point(cap_a)
        point_b = self.finalize_point(cap_b)
        timings["points_ready_ms"] = now_ms() - t_fin0
        out["captures"] = {
            "A": {k: point_a.get(k) for k in ("point", "name", "capture_ms", "ready_ms", "t0_ms", "t1_ms")},
            "B": {k: point_b.get(k) for k in ("point", "name", "capture_ms", "ready_ms", "t0_ms", "t1_ms")},
            "gap_ms": point_b["t0_ms"] - point_a["t1_ms"],
            "span_ms": point_b["t1_ms"] - point_a["t0_ms"],
            "vm_quiesce_mode": vm_mode,
            "vm_ops": vm_ops,
            "capture_error": capture_error,
            "points": {"A": point_a, "B": point_b},
        }
        timings["capture_a_ms"] = point_a["capture_ms"]
        timings["capture_b_ms"] = point_b["capture_ms"]
        # 5. resume apps (spec step 4), stop the run
        ra = self.resume_app(self.victim["ip"])
        rb = self.resume_app(self.vm_b["ip"])
        out["resume"] = {
            "A": {k: ra.get(k) for k in ("paused", "paused_ack", "sent_to_peer", "recv_from_peer")},
            "B": {k: rb.get(k) for k in ("paused", "paused_ack", "sent_to_peer", "recv_from_peer")},
        }
        time.sleep(0.2)
        sa2 = self.get_status(self.victim["ip"])
        out["resume"]["after_200ms_a_sent"] = sa2.get("sent_to_peer")
        out["resume"]["traffic_resumed"] = sa2.get("sent_to_peer", 0) > sa.get("sent_to_peer", 0)
        return out

    def _uncoordinated_capture(self, run_dir: str, run_id: str, seed: int, timings: dict, points: list) -> dict:
        out: dict = {}
        name_a = "%s-cut-%s-A" % (PREFIX, run_id)
        name_b = "%s-cut-%s-B" % (PREFIX, run_id)
        w_before = http_json(self.vm_w["ip"], WITNESS_HTTP_PORT, "/status", timeout=5)[1]
        cap_a = self.capture_raw(self.victim["machine"], name_a)
        timings["capture_a_ms"] = cap_a["capture_ms"]
        t_wait0 = now_ms()
        time.sleep(self.args.uncoordinated_wait_ms / 1000.0)
        actual_wait = now_ms() - t_wait0
        timings["uncoordinated_wait_ms"] = actual_wait
        cap_b = self.capture_raw(self.vm_b["machine"], name_b)
        timings["capture_b_ms"] = cap_b["capture_ms"]
        w_after = http_json(self.vm_w["ip"], WITNESS_HTTP_PORT, "/status", timeout=5)[1]
        # snapshot the witness log right after B's capture, before stopping traffic
        wlog_status, wlog_text = http_text(self.vm_w["ip"], WITNESS_HTTP_PORT, "/log", timeout=10)
        if wlog_status != 200:
            raise RuntimeError("witness log fetch failed status=%s" % wlog_status)
        with open(os.path.join(run_dir, "witness.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(wlog_text)
        wlines = [l for l in wlog_text.splitlines() if l.strip()]
        out["witness"] = {
            "snapshot": "immediately after B capture (traffic still flowing until apps stopped)",
            "path": "witness.jsonl",
            "lines": len(wlines),
            "sha256": sha256_text(wlog_text),
            "bytes": len(wlog_text.encode("utf-8")),
            "status_before_capture_a": {k: w_before.get(k) for k in ("step", "pending_forward", "connections")},
            "status_after_capture_b": {k: w_after.get(k) for k in ("step", "pending_forward", "connections")},
        }
        points.append(cap_a)
        points.append(cap_b)
        t_fin0 = now_ms()
        point_a = self.finalize_point(cap_a)
        point_b = self.finalize_point(cap_b)
        timings["points_ready_ms"] = now_ms() - t_fin0
        out["captures"] = {
            "A": {k: point_a.get(k) for k in ("point", "name", "capture_ms", "ready_ms", "t0_ms", "t1_ms")},
            "B": {k: point_b.get(k) for k in ("point", "name", "capture_ms", "ready_ms", "t0_ms", "t1_ms")},
            "gap_ms": point_b["t0_ms"] - point_a["t1_ms"],
            "span_ms": point_b["t1_ms"] - point_a["t0_ms"],
            "vm_quiesce_mode": "none (uncoordinated negative control)",
            "points": {"A": point_a, "B": point_b},
        }
        return out

    # ---- controls ------------------------------------------------------
    def run_checker_controls(self, fresh: bool) -> dict:
        src_dir = os.path.join(self.results, "coordinated", "run-01")
        controls_dir = os.path.join(self.results, "controls")
        os.makedirs(controls_dir, exist_ok=True)
        result = {"schema": "twin-efix7-checker-controls-v1", "source": "coordinated/run-01",
                  "controls": [], "caught": 0, "n": 0}
        counters_path = os.path.join(src_dir, "counters.json")
        witness_path = os.path.join(src_dir, "witness.jsonl")
        if not (os.path.isfile(counters_path) and os.path.isfile(witness_path)):
            return result
        counters = jload(counters_path)
        witness = [json.loads(l) for l in open(witness_path, encoding="utf-8") if l.strip()]
        k = min(int(counters.get("a_sent_to_b", 0)), int(counters.get("b_recv_from_a", 0)))
        definitions = []
        c_missing = dict(counters)
        c_missing.pop("b_recv_from_a", None)
        definitions.append(("missing_counter", c_missing, witness, "missing_counter"))
        c_orphan = dict(counters)
        c_orphan["b_recv_from_a"] = int(counters["a_sent_to_b"]) + 1
        definitions.append(("orphan_receive", c_orphan, witness, "orphan_receive_a_to_b"))
        gap_witness = []
        removed = False
        for entry in witness:
            if not removed and entry.get("from") == "A" and entry.get("to") == "B" and int(entry.get("seq", 0)) == 3:
                removed = True
                continue
            gap_witness.append(entry)
        definitions.append(("witness_gap", counters, gap_witness, "witness_gap"))
        truncated = [e for e in witness if int(e.get("seq", 0)) <= 1]
        definitions.append(("witness_coverage_shortfall", counters, truncated, "witness_does_not_cover_receives"))
        definitions.append(("witness_missing_direction", counters, [e for e in witness if e.get("from") == "B"], "witness_missing_direction"))
        for name, ctrl_counters, ctrl_witness, expected_prefix in definitions:
            ctrl_dir = os.path.join(controls_dir, name)
            os.makedirs(ctrl_dir, exist_ok=True)
            jdump(os.path.join(ctrl_dir, "counters.json"), ctrl_counters)
            with open(os.path.join(ctrl_dir, "witness.jsonl"), "w", encoding="utf-8") as fh:
                for entry in ctrl_witness:
                    fh.write(json.dumps(entry, separators=(",", ":")) + "\n")
            out_path = os.path.join(ctrl_dir, "check.json")
            proc = run_cmd(
                [sys.executable, CUT_CHECK, "check", "--counters", os.path.join(ctrl_dir, "counters.json"),
                 "--witness", os.path.join(ctrl_dir, "witness.jsonl"), "--out", out_path],
                timeout=60,
            )
            check = jload(out_path) if os.path.isfile(out_path) else None
            violations = (check or {}).get("violations") or []
            caught = proc.returncode == 1 and (check or {}).get("consistent") is False and (check or {}).get("fail_closed") is True and any(v.startswith(expected_prefix) for v in violations)
            entry = {
                "control": name,
                "expected_violation_prefix": expected_prefix,
                "expected": "inconsistent/fail_closed",
                "exit_code": proc.returncode,
                "consistent": (check or {}).get("consistent"),
                "fail_closed": (check or {}).get("fail_closed"),
                "violations": violations,
                "caught": caught,
            }
            jdump(os.path.join(ctrl_dir, "result.json"), entry)
            result["controls"].append(entry)
            self.log("checker control %s: exit=%s violations=%s caught=%s" % (name, proc.returncode, violations, caught))
        result["n"] = len(result["controls"])
        result["caught"] = sum(1 for c in result["controls"] if c["caught"])
        jdump(os.path.join(controls_dir, "results.json"), result)
        return result

    def score_fix_recheck(self) -> dict:
        out_path = os.path.join(self.results, "score_fix_recheck.json")
        out = {"schema": "twin-efix7-score-fix-recheck-v1", "score_py": SCORE_PY,
               "score_sha256": sha256_file(SCORE_PY) if os.path.isfile(SCORE_PY) else None,
               "source": EFIX5_RESULTS, "main": {"pass": 0, "fail": 0, "inconclusive": 0},
               "runs": [], "wrong_local_port": None}
        if not os.path.isdir(EFIX5_RESULTS) or not os.path.isfile(SCORE_PY):
            out["skipped"] = "efix5 results or score.py not present on host"
            jdump(out_path, out)
            return out
        for name in sorted(os.listdir(EFIX5_RESULTS)):
            if not name.startswith("run-"):
                continue
            tpath = os.path.join(EFIX5_RESULTS, name, "truth.json")
            fpath = os.path.join(EFIX5_RESULTS, name, "findings.json")
            if not (os.path.isfile(tpath) and os.path.isfile(fpath)):
                continue
            truth = jload(tpath)
            findings = jload(fpath)
            proc = run_cmd([sys.executable, SCORE_PY, "--truth", tpath, "--findings", fpath, "--json-out", os.path.join(self.results, "_score_tmp.json")], timeout=60)
            verdict = "error"
            if os.path.isfile(os.path.join(self.results, "_score_tmp.json")):
                batch = jload(os.path.join(self.results, "_score_tmp.json"))
                verdict = (batch.get("results") or [{}])[0].get("verdict", "error")
            out["main"][verdict] = out["main"].get(verdict, 0) + 1
            out["runs"].append({"run": name, "verdict": verdict, "exit_code": proc.returncode})
            if name == "run-01":
                target = next((e for e in truth.get("expectations", []) if e.get("kind") == "socket"), None)
                if target is not None:
                    wrong = json.loads(json.dumps(truth))
                    for e in wrong["expectations"]:
                        if e.get("kind") == "socket":
                            old = e.get("local")
                            try:
                                port = int(str(old).split(":")[-1])
                            except ValueError:
                                port = 20000
                            e["local"] = "0.0.0.0:%d" % ((port + 1) % 65000 + 1024)
                            break
                    wpath = os.path.join(self.results, "_truth_wrong_local.json")
                    jdump(wpath, wrong)
                    wproc = run_cmd([sys.executable, SCORE_PY, "--truth", wpath, "--findings", fpath, "--json-out", os.path.join(self.results, "_score_wrong_tmp.json")], timeout=60)
                    wbatch = jload(os.path.join(self.results, "_score_wrong_tmp.json"))
                    wres = (wbatch.get("results") or [{}])[0]
                    out["wrong_local_port"] = {
                        "run": name,
                        "original_local": old,
                        "wrong_local": e.get("local"),
                        "verdict": wres.get("verdict"),
                        "exit_code": wproc.returncode,
                        "caught": wres.get("verdict") == "fail" and wproc.returncode == 1,
                        "detail": [x.get("detail") for x in wres.get("expectations", []) if x.get("kind") == "socket"],
                    }
                    for p in (wpath, os.path.join(self.results, "_score_wrong_tmp.json")):
                        try:
                            os.remove(p)
                        except OSError:
                            pass
        for p in (os.path.join(self.results, "_score_tmp.json"),):
            try:
                os.remove(p)
            except OSError:
                pass
        out["main_all_pass"] = out["main"].get("pass") == len(out["runs"]) and len(out["runs"]) > 0
        jdump(out_path, out)
        self.log("score fix recheck: main=%s wrong_local_port=%s" % (out["main"], (out["wrong_local_port"] or {}).get("verdict")))
        return out

    # ---- preflight / cleanup / summary ---------------------------------
    def preflight(self) -> dict:
        meta = {"schema": "twin-efix7-preflight-v1", "generated_utc": utc_now()}
        for path, label in ((APP_SRC, "app"), (WITNESS_SRC, "witness"), (CUT_CHECK, "cut_check")):
            if not os.path.isfile(path):
                raise RuntimeError("missing %s at %s" % (label, path))
        machines = {m.get("name"): m for m in self.lab.list_machines()}
        if VICTIM_NAME not in machines or machines[VICTIM_NAME].get("phase") != "running":
            raise RuntimeError("victim %s is not running" % VICTIM_NAME)
        nets = {n.get("name"): n for n in self.lab.list_networks()}
        if OPEN_NET_NAME not in nets:
            raise RuntimeError("network %s not found" % OPEN_NET_NAME)
        self.open_net_id = nets[OPEN_NET_NAME]["id"]
        self.victim = {"machine": machines[VICTIM_NAME]["id"], "name": VICTIM_NAME,
                       "ip": self.lab.machine_ip(machines[VICTIM_NAME]["id"])}
        meta["victim"] = self.victim
        meta["c2_running"] = machines.get(C2_NAME, {}).get("phase") == "running"
        meta["open_network"] = {"name": OPEN_NET_NAME, "id": self.open_net_id}
        if not self.lab.wait_ssh(self.victim["ip"], timeout=30):
            raise RuntimeError("victim SSH not ready at %s" % self.victim["ip"])
        meta["victim_http_before"] = self.lab.guest_curl_code(self.victim["ip"], "http://127.0.0.1:8080/login.php", timeout_s=3)
        meta["beacon_pid_before"] = self.lab.gssh_ok(self.victim["ip"], "pgrep -x beacon | head -1 || true\n", timeout=15).strip()
        meta["victim_python"] = self.lab.gssh_ok(self.victim["ip"], "python3 --version 2>&1 || echo no-python3\n", timeout=15).strip()
        meta["victim_opt_efix7_preexisting"] = self.lab.gssh_ok(
            self.victim["ip"], "test -d /opt/efix7 && echo YES || echo NO\n", timeout=15).strip() == "YES"
        meta["pool_before"] = self.pool_free()
        meta["host_before"] = self.host_df()
        meta["vx_version"] = run_cmd([VX, "version"], timeout=20).stdout.strip()
        # host reachability probe from the guest (why the witness is a third VM)
        probe_result = {"host_gateway": "10.64.0.1", "host_eth0": host_ip(), "port": HOST_PROBE_PORT}
        class _H(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return
            def do_GET(self):
                body = b"host-probe-ok\n"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        srv = ThreadingHTTPServer(("0.0.0.0", HOST_PROBE_PORT), _H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        time.sleep(0.2)
        try:
            for label, ip in (("gateway", "10.64.0.1"), ("host_eth0", host_ip())):
                out = self.lab.gssh_ok(
                    self.victim["ip"],
                    "curl -s -m 2 -o /dev/null -w '%%{http_code}' http://%s:%d/ 2>/dev/null || true\n" % (ip, HOST_PROBE_PORT),
                    timeout=15,
                ).strip().splitlines()[-1].strip()
                probe_result[label + "_http_code"] = out
        finally:
            srv.shutdown()
            srv.server_close()
        probe_result["host_witness_reachable_from_guest"] = any(
            probe_result.get(k) == "200" for k in ("gateway_http_code", "host_eth0_http_code"))
        meta["host_probe"] = probe_result
        jdump(os.path.join(self.results, "preflight.json"), meta)
        return meta

    def setup_vms(self, fresh: bool) -> None:
        self.vm_b = self.ensure_guest(VM_B_NAME, self.open_net_id, reuse=not fresh)
        self.vm_w = self.ensure_guest(VM_W_NAME, self.open_net_id, reuse=not fresh)
        for rec, label in ((self.vm_b, "B"), (self.vm_w, "W")):
            probe = self.lab.gssh_ok(rec["ip"], "python3 --version 2>&1; cat /etc/hostname; ip -4 -o addr show | awk '{print $4}'\n", timeout=20)
            self.log("guest %s %s ip=%s: %s" % (label, rec["name"], rec["ip"], " | ".join(probe.strip().splitlines())))
        self.install_guest_files(self.victim["ip"], {"/opt/efix7/efix7_app.py": APP_SRC})
        self.install_guest_files(self.vm_b["ip"], {"/opt/efix7/efix7_app.py": APP_SRC})
        self.install_guest_files(self.vm_w["ip"], {"/opt/efix7/efix7_witness.py": WITNESS_SRC})
        self.start_witness()
        self.log("witness ready on %s (%s)" % (self.vm_w["ip"], self.vm_w["name"]))
        # verify guest->witness reachability from A and B
        for label, ip in (("A", self.victim["ip"]), ("B", self.vm_b["ip"])):
            out = self.lab.gssh_ok(
                ip,
                "curl -sS -m 3 -o /dev/null -w '%%{http_code}' http://%s:%d/health 2>/dev/null || echo 000\n" % (self.vm_w["ip"], WITNESS_HTTP_PORT),
                timeout=15,
            ).strip().splitlines()[-1].strip()
            self.log("guest %s -> witness HTTP %s" % (label, out))

    def final_cleanup(self, preflight: dict) -> dict:
        # stop apps/witness and remove our guest files/dirs from p1-victim, B, W before removing B/W VMs
        cleanup_errors = []
        try:
            self.lab.gssh_ok(self.victim["ip"],
                             "pkill -f '/opt/efix7/efix7_app.py' 2>/dev/null || true\n"
                             "rm -rf /opt/efix7 /var/lib/efix7\n"
                             "rm -f /run/efix7* 2>/dev/null || true\necho CLEAN_OK\n", timeout=30)
        except Exception as exc:  # noqa: BLE001
            cleanup_errors.append("victim clean: %s" % exc)
        for rec in (self.vm_b, self.vm_w):
            if not rec:
                continue
            try:
                self.lab.gssh_ok(rec["ip"],
                                 "pkill -f '/opt/efix7/efix7_' 2>/dev/null || true\n"
                                 "rm -rf /opt/efix7 /var/lib/efix7\necho CLEAN_OK\n", timeout=30)
            except Exception as exc:  # noqa: BLE001
                cleanup_errors.append("%s clean: %s" % (rec.get("name"), exc))
        leftovers = self.cleanup_prefix(PREFIX, remove_points=True)
        remaining = self.remaining_prefix(PREFIX)
        machines = {m.get("name"): m for m in self.lab.list_machines()}
        nets = {n.get("name"): n for n in self.lab.list_networks()}
        preserved = {
            "p1_victim_running": machines.get(VICTIM_NAME, {}).get("phase") == "running",
            "p1_c2_running": machines.get(C2_NAME, {}).get("phase") == "running",
            "p1_open_exists": OPEN_NET_NAME in nets,
            "victim_http_after": self.lab.guest_curl_code(self.victim["ip"], "http://127.0.0.1:8080/login.php", timeout_s=3) if self.victim else 0,
            "beacon_pid_after": self.lab.gssh_ok(self.victim["ip"], "pgrep -x beacon | head -1 || true\n", timeout=15).strip() if self.victim else "",
            "victim_efix7_dirs_absent": self.lab.gssh_ok(
                self.victim["ip"], "test -d /opt/efix7 -o -d /var/lib/efix7 && echo PRESENT || echo ABSENT\n", timeout=15).strip() == "ABSENT" if self.victim else False,
        }
        cleanup = {
            "schema": "twin-efix7-cleanup-v1",
            "generated_utc": utc_now(),
            "created": dict(self.created),
            "removed": dict(self.removed),
            "final_cleanup": leftovers,
            "remaining_efix7": remaining,
            "cleanup_errors": cleanup_errors + self.removed_errors,
            "preserved": preserved,
            "pool_after": self.pool_free(),
            "host_after": self.host_df(),
        }
        jdump(os.path.join(self.results, "cleanup.json"), cleanup)
        return cleanup

    def summarize(self, preflight: dict, rows: list[dict], controls: dict, checker_controls: dict,
                  score_recheck: dict, cleanup: dict) -> dict:
        co = [r for r in rows if r["mode"] == "coordinated"]
        un = [r for r in rows if r["mode"] == "uncoordinated"]

        def stats(values):
            vals = sorted(float(v) for v in values if v is not None)
            if not vals:
                return None
            return {"min": round(vals[0], 2), "median": round(statistics.median(vals), 2),
                    "max": round(vals[-1], 2), "n": len(vals)}

        def gate(items, pred):
            ok = sum(1 for r in items if pred(r))
            return {"pass": ok, "n": len(items), "fail": len(items) - ok}

        co_ok = [r for r in co if r.get("status") == "ok"]
        un_ok = [r for r in un if r.get("status") == "ok"]
        summary = {
            "schema": "twin-efix7-results-v1",
            "generated_utc": utc_now(),
            "n_coordinated": len(co),
            "n_uncoordinated": len(un),
            "coordinated": {
                "status_ok": len(co_ok),
                "consistent": sum(1 for r in co_ok if r.get("consistent") is True),
                "inconsistent": sum(1 for r in co_ok if r.get("consistent") is False),
                "fail_closed": sum(1 for r in co_ok if r.get("fail_closed") is True),
                "zero_in_flight": sum(1 for r in co_ok if (r.get("in_flight") or {}).get("a_to_b") == 0 and (r.get("in_flight") or {}).get("b_to_a") == 0),
                "barrier_ok": sum(1 for r in co_ok if (r.get("barrier") or {}).get("barrier_ok")),
                "vm_quiesce_modes": sorted({(r.get("captures") or {}).get("vm_quiesce_mode") for r in co_ok}),
                "gates": {
                    "status_ok": gate(co, lambda r: r.get("status") == "ok"),
                    "consistent": gate(co_ok, lambda r: r.get("consistent") is True),
                    "zero_in_flight": gate(co_ok, lambda r: (r.get("in_flight") or {}).get("a_to_b") == 0 and (r.get("in_flight") or {}).get("b_to_a") == 0),
                    "check_exit_0": gate(co_ok, lambda r: r.get("check_exit_code") == 0),
                    "witness_contiguous_covered": gate(co_ok, lambda r: not any(v.startswith(("witness_gap", "witness_does_not_cover", "witness_missing")) for v in (r.get("violations") or []))),
                    "fork_a_matches_barrier": gate(co_ok, lambda r: (r.get("checks") or {}).get("fork_a_counters_match_live_barrier") is True),
                    "fork_b_matches_barrier": gate(co_ok, lambda r: (r.get("checks") or {}).get("fork_b_counters_match_live_barrier") is True),
                    "journal_a_matches_status": gate(co_ok, lambda r: (r.get("checks") or {}).get("journal_a_matches_status") is True),
                    "journal_b_matches_status": gate(co_ok, lambda r: (r.get("checks") or {}).get("journal_b_matches_status") is True),
                    "journal_a_http_matches_disk": gate(co_ok, lambda r: (r.get("checks") or {}).get("journal_a_http_matches_disk") is True),
                    "journal_b_http_matches_disk": gate(co_ok, lambda r: (r.get("checks") or {}).get("journal_b_http_matches_disk") is True),
                    "fork_a_witness_unreachable": gate(co_ok, lambda r: (r.get("checks") or {}).get("fork_a_witness_unreachable") is True),
                    "fork_b_witness_unreachable": gate(co_ok, lambda r: (r.get("checks") or {}).get("fork_b_witness_unreachable") is True),
                    "fork_a_status_stable": gate(co_ok, lambda r: (r.get("checks") or {}).get("fork_a_status_stable") is True),
                    "fork_b_status_stable": gate(co_ok, lambda r: (r.get("checks") or {}).get("fork_b_status_stable") is True),
                    "witness_quiet_after_forks": gate(co_ok, lambda r: (r.get("checks") or {}).get("witness_quiet_after_forks") is True),
                },
            },
            "uncoordinated": {
                "status_ok": len(un_ok),
                "consistent": sum(1 for r in un_ok if r.get("consistent") is True),
                "inconsistent": sum(1 for r in un_ok if r.get("consistent") is False),
                "fail_closed": sum(1 for r in un_ok if r.get("fail_closed") is True),
                "orphan_receive_a_to_b": sum(1 for r in un_ok if any(v.startswith("orphan_receive_a_to_b") for v in (r.get("violations") or []))),
                "orphan_receive_b_to_a": sum(1 for r in un_ok if any(v.startswith("orphan_receive_b_to_a") for v in (r.get("violations") or []))),
                "gates": {
                    "status_ok": gate(un, lambda r: r.get("status") == "ok"),
                    "inconsistent": gate(un_ok, lambda r: r.get("consistent") is False),
                    "fail_closed": gate(un_ok, lambda r: r.get("fail_closed") is True),
                    "check_exit_1": gate(un_ok, lambda r: r.get("check_exit_code") == 1),
                    "orphan_receive_a_to_b": gate(un_ok, lambda r: any(v.startswith("orphan_receive_a_to_b") for v in (r.get("violations") or []))),
                    "journal_a_matches_status": gate(un_ok, lambda r: (r.get("checks") or {}).get("journal_a_matches_status") is True),
                    "journal_b_matches_status": gate(un_ok, lambda r: (r.get("checks") or {}).get("journal_b_matches_status") is True),
                    "fork_a_witness_unreachable": gate(un_ok, lambda r: (r.get("checks") or {}).get("fork_a_witness_unreachable") is True),
                    "fork_b_witness_unreachable": gate(un_ok, lambda r: (r.get("checks") or {}).get("fork_b_witness_unreachable") is True),
                    "fork_a_status_stable": gate(un_ok, lambda r: (r.get("checks") or {}).get("fork_a_status_stable") is True),
                    "fork_b_status_stable": gate(un_ok, lambda r: (r.get("checks") or {}).get("fork_b_status_stable") is True),
                    "witness_quiet_after_forks": gate(un_ok, lambda r: (r.get("checks") or {}).get("witness_quiet_after_forks") is True),
                },
            },
            "checker_controls": checker_controls,
            "score_fix_recheck": score_recheck,
            "timings_ms": {
                "coordinated_capture_a": stats([(r.get("captures") or {}).get("A", {}).get("capture_ms") for r in co_ok]),
                "coordinated_capture_b": stats([(r.get("captures") or {}).get("B", {}).get("capture_ms") for r in co_ok]),
                "coordinated_gap_between_captures": stats([(r.get("captures") or {}).get("gap_ms") for r in co_ok]),
                "coordinated_pause_a": stats([(r.get("timings_ms") or {}).get("pause_a_ms") for r in co_ok]),
                "coordinated_pause_b": stats([(r.get("timings_ms") or {}).get("pause_b_ms") for r in co_ok]),
                "uncoordinated_gap_between_captures": stats([(r.get("captures") or {}).get("gap_ms") for r in un_ok]),
                "uncoordinated_wait": stats([(r.get("timings_ms") or {}).get("uncoordinated_wait_ms") for r in un_ok]),
                "forks_ready": stats([(r.get("timings_ms") or {}).get("forks_ready_ms") for r in rows if r.get("status") == "ok"]),
                "wall_per_run": stats([r.get("wall_ms") for r in rows]),
            },
            "preflight": preflight,
            "cleanup": cleanup,
            "rows": rows,
        }
        jdump(os.path.join(self.results, "results.json"), summary)
        self.write_csv(rows)
        self.write_md(summary)
        return summary

    def write_csv(self, rows: list[dict]) -> None:
        path = os.path.join(self.results, "summary.csv")
        cols = [
            "mode", "label", "seed", "status", "verdict", "consistent", "fail_closed", "violations",
            "a_sent_to_b", "a_recv_from_b", "b_sent_to_a", "b_recv_from_a",
            "in_flight_a_to_b", "in_flight_b_to_a", "witness_lines", "witness_sha256",
            "vm_quiesce_mode", "capture_a_ms", "capture_b_ms", "gap_ms",
            "point_ready_a_ms", "point_ready_b_ms", "forks_ready_ms", "wall_ms",
            "fork_counters_match_live", "journal_a_matches_status", "journal_b_matches_status",
            "fork_a_witness_unreachable", "fork_b_witness_unreachable",
            "fork_a_status_stable", "fork_b_status_stable", "witness_quiet_after_forks", "check_exit_code", "error",
        ]
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for r in rows:
                c = r.get("counters") or {}
                inf = r.get("in_flight") or {}
                cap = r.get("captures") or {}
                tm = r.get("timings_ms") or {}
                ch = r.get("checks") or {}
                wit = r.get("witness") or {}
                w.writerow({
                    "mode": r.get("mode"), "label": r.get("label"), "seed": r.get("seed"),
                    "status": r.get("status"), "verdict": r.get("verdict"),
                    "consistent": r.get("consistent"), "fail_closed": r.get("fail_closed"),
                    "violations": ";".join(r.get("violations") or []),
                    "a_sent_to_b": c.get("a_sent_to_b"), "a_recv_from_b": c.get("a_recv_from_b"),
                    "b_sent_to_a": c.get("b_sent_to_a"), "b_recv_from_a": c.get("b_recv_from_a"),
                    "in_flight_a_to_b": inf.get("a_to_b"), "in_flight_b_to_a": inf.get("b_to_a"),
                    "witness_lines": wit.get("lines"), "witness_sha256": wit.get("sha256"),
                    "vm_quiesce_mode": cap.get("vm_quiesce_mode"),
                    "capture_a_ms": cap.get("A", {}).get("capture_ms"),
                    "capture_b_ms": cap.get("B", {}).get("capture_ms"),
                    "gap_ms": cap.get("gap_ms"),
                    "point_ready_a_ms": cap.get("A", {}).get("ready_ms"),
                    "point_ready_b_ms": cap.get("B", {}).get("ready_ms"),
                    "forks_ready_ms": tm.get("forks_ready_ms"),
                    "wall_ms": r.get("wall_ms"),
                    "fork_counters_match_live": (ch.get("fork_a_counters_match_live_barrier") and ch.get("fork_b_counters_match_live_barrier")),
                    "journal_a_matches_status": ch.get("journal_a_matches_status"),
                    "journal_b_matches_status": ch.get("journal_b_matches_status"),
                    "fork_a_witness_unreachable": ch.get("fork_a_witness_unreachable"),
                    "fork_b_witness_unreachable": ch.get("fork_b_witness_unreachable"),
                    "fork_a_status_stable": ch.get("fork_a_status_stable"),
                    "fork_b_status_stable": ch.get("fork_b_status_stable"),
                    "witness_quiet_after_forks": ch.get("witness_quiet_after_forks"),
                    "check_exit_code": r.get("check_exit_code"), "error": r.get("error"),
                })

    def write_md(self, s: dict) -> None:
        lines = [
            "# E-FIX-7 consistent-cut 2-VM experiment (twin-b EFI)",
            "",
            "_Generated %s_ · A = `p1-victim`, B = `efix7-b` (same EFI base image), witness = `efix7-witness` (third EFI VM on `p1-open`; host-process witness unreachable from guests)." % s["generated_utc"],
            "",
            "## Summary",
            "",
            "| Mode | N | consistent | inconsistent | fail_closed | notes |",
            "|---|---:|---:|---:|---:|---|",
            "| coordinated (barrier) | %d | %d | %d | %d | zero in flight %d/%d; barrier ok %d/%d; vm mode %s |" % (
                s["n_coordinated"], s["coordinated"]["consistent"], s["coordinated"]["inconsistent"],
                s["coordinated"]["fail_closed"], s["coordinated"]["zero_in_flight"], s["n_coordinated"],
                s["coordinated"]["barrier_ok"], s["n_coordinated"],
                ",".join(s["coordinated"]["vm_quiesce_modes"] or ["n/a"])),
            "| uncoordinated (negative control) | %d | %d | %d | %d | orphan_receive_a_to_b %d/%d |" % (
                s["n_uncoordinated"], s["uncoordinated"]["consistent"], s["uncoordinated"]["inconsistent"],
                s["uncoordinated"]["fail_closed"], s["uncoordinated"]["orphan_receive_a_to_b"], s["n_uncoordinated"]),
            "",
            "## Gates (coordinated)",
            "",
        ]
        for name, g in s["coordinated"]["gates"].items():
            lines.append("- `%s`: %d/%d pass" % (name, g["pass"], g["n"]))
        lines += ["", "## Gates (uncoordinated negative control)", ""]
        for name, g in s["uncoordinated"]["gates"].items():
            lines.append("- `%s`: %d/%d pass" % (name, g["pass"], g["n"]))
        lines += ["", "## Checker fail-closed controls", ""]
        for c in (s.get("checker_controls") or {}).get("controls", []):
            lines.append("- `%s`: exit=%s consistent=%s fail_closed=%s violations=%s caught=%s" % (
                c["control"], c["exit_code"], c["consistent"], c["fail_closed"], c["violations"], c["caught"]))
        lines += ["", "## Timings (ms)", ""]
        for k, v in s["timings_ms"].items():
            if v:
                lines.append("- `%s`: min %.1f / median %.1f / max %.1f (n=%d)" % (k, v["min"], v["median"], v["max"], v["n"]))
        if s.get("score_fix_recheck"):
            sc = s["score_fix_recheck"]
            lines += ["", "## score.py local-port fix recheck (E-FIX-5 artifacts)", "",
                      "- main runs: %s" % sc.get("main"),
                      "- wrong-local-port probe: %s" % (sc.get("wrong_local_port") or {})]
        with open(os.path.join(self.results, "summary.md"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")

    # ---- main ----------------------------------------------------------
    def run(self) -> int:
        fresh = self.args.fresh
        self.log("=== E-FIX-7 consistent-cut start (coordinated=%d uncoordinated=%d fresh=%s) ===" % (
            self.args.coordinated, self.args.uncoordinated, fresh))
        if fresh:
            leftovers = self.cleanup_prefix(PREFIX, remove_points=True)
            if any(leftovers.get(k) for k in ("machines_removed", "points_removed", "disks_removed", "networks_removed")):
                self.log("fresh: cleaned leftover efix7 resources: %s" % leftovers)
        preflight = self.preflight()
        self.log("preflight: victim=%s http=%s beacon=%s host_probe=%s pool=%s" % (
            self.victim["ip"], preflight["victim_http_before"], preflight["beacon_pid_before"],
            preflight["host_probe"], preflight["pool_before"]))
        self.setup_vms(fresh)
        rows: list[dict] = []
        for i in range(1, self.args.coordinated + 1):
            rows.append(self.run_case("coordinated", "run-%02d" % i, self.args.seed_start + i, fresh))
        extra_un = 0
        for i in range(1, self.args.uncoordinated + 1):
            rows.append(self.run_case("uncoordinated", "run-%02d" % i, self.args.seed_start + 100 + i, fresh))
        # spec: if an uncoordinated cut happened to be consistent, record it and repeat
        while self.args.uncoordinated > 0:
            un_rows = [r for r in rows if r["mode"] == "uncoordinated" and r.get("status") == "ok"]
            if any(r.get("consistent") is False for r in un_rows):
                break
            if extra_un >= self.args.max_extra_uncoordinated:
                self.log("uncoordinated: no inconsistent cut observed after %d extra attempts; recording honestly" % extra_un)
                break
            extra_un += 1
            label = "run-extra-%02d" % extra_un
            rows.append(self.run_case("uncoordinated", label, self.args.seed_start + 200 + extra_un, fresh))
        checker_controls = self.run_checker_controls(fresh)
        score_recheck = self.score_fix_recheck()
        cleanup = self.final_cleanup(preflight)
        summary = self.summarize(preflight, rows, {}, checker_controls, score_recheck, cleanup)
        self.log("=== E-FIX-7 done: coordinated consistent=%d/%d, uncoordinated inconsistent=%d/%d, checker controls=%d/%d ===" % (
            summary["coordinated"]["consistent"], summary["n_coordinated"],
            summary["uncoordinated"]["inconsistent"], summary["n_uncoordinated"],
            checker_controls.get("caught", 0), checker_controls.get("n", 0)))
        return 0 if (summary["coordinated"]["consistent"] == summary["n_coordinated"]
                     and summary["uncoordinated"]["inconsistent"] >= 1) else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="E-FIX-7 consistent-cut 2-VM experiment on twin-b EFI")
    ap.add_argument("--coordinated", type=int, default=10)
    ap.add_argument("--uncoordinated", type=int, default=10)
    ap.add_argument("--seed-start", type=int, default=7000)
    ap.add_argument("--interval-ms", type=int, default=200)
    ap.add_argument("--quiet-ms", type=int, default=150)
    ap.add_argument("--ack-timeout-ms", type=int, default=2000)
    ap.add_argument("--rounds-before-cut", type=int, default=12)
    ap.add_argument("--warmup-timeout-s", type=float, default=30.0)
    ap.add_argument("--uncoordinated-wait-ms", type=int, default=1500)
    ap.add_argument("--max-extra-uncoordinated", type=int, default=10)
    ap.add_argument("--pause-timeout-s", type=float, default=10.0)
    ap.add_argument("--fresh", action="store_true")
    args = ap.parse_args(argv)
    runner = Efix7(args)
    return runner.run()


if __name__ == "__main__":
    raise SystemExit(main())
