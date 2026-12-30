#!/usr/bin/env python3
"""E-FIX-5 (Plainsight-style): randomized harmless sentinels + external before/after
truth + strict scoring, run against the twin-b EFI lab with the hardened `twin`.

Per main run (N=20, fresh seed):
  1. `twin fork` a disposable acquisition fork from the victim's captured point on a
     fresh network with `--egress eth0=none` (docs/isolation.md);
  2. plant randomized harmless sentinels inside the fork (`sentinels/generate.py
     --seed S --transport ssh`): cmdline + env sleepers, tmpfs + disk nonce files,
     decoy nonce, sentinels.yar; plus a randomized harmless TCP listener
     (`TWINSENT_<6hex>` on a random port 20000-29999) for the LISTEN sockstat gate;
  3. `collect.py snapshot --phase before` (external observer; no Vol3/YARA);
  4. `twin acquire --tool memcap --full-zero` (full-zero twin-memcap default on the
     hardened binary; coverage manifest coverage.json);
  5. `collect.py snapshot --phase after` (after the dump);
  6. `collect.py compare --scope memory` -> truth.json (fail-closed);
  7. `twin analyze` (Vol3 stock EFI path + YARA 4.6.0 + YARA-X 1.25.0, plugins
     banners,linux.pslist,linux.psaux,linux.envars,linux.bash,linux.sockstat,linux.malfind);
  8. `findings_from_vol.py` -> findings.json; `score.py` strict PASS/FAIL/INCONCLUSIVE;
  9. record per-run JSON/CSV row (strict_match requires the sentinel matched in both
     before and after snapshots; between_match requires at least one).

Controls:
  - 5 wrong-answer controls: wrong sentinel pid/name/nonce or wrong port fed to the
    scorer -> must score FAIL (miss) 5/5;
  - 3 killed-sentinel controls: sentinel processes killed after the before snapshot
    and before the dump -> truth incomplete (absent in after), Vol3 must not show
    them, standard score INCONCLUSIVE (never pass) and an expected-present truth
    (from the before snapshot) scores FAIL;
  - 1 no-sentinel control: no sentinel planted, sentinel_process=null, excluded from
    the sentinel gate and reported separately.

Idempotent: leftover efix5-* resources are removed before/after each run; completed
run dirs are skipped unless --fresh; only efix5-* resources and the provenance marker
planted by `twin capture` are ever touched (p1-victim, p1-c2, p1-open, ~/p1, ~/bin,
~/cases, ~/hard are preserved; twin-b is left running).
"""

from __future__ import annotations

import argparse
import base64
import csv
import datetime
import hashlib
import json
import os
import random
import shutil
import statistics
import subprocess
import sys
import time

HOME = os.path.expanduser("~")
VX = os.environ.get("EFIX5_VX", os.path.join(HOME, ".local/bin/vx"))
TWIN = os.environ.get("EFIX5_TWIN", os.path.join(HOME, "virtax-twin-labt1/target/release/twin"))
FIXTURES = os.environ.get("EFIX5_FIXTURES", os.path.join(HOME, "fixtures-lab/fixtures/sentinels"))
RESULTS = os.environ.get("EFIX5_RESULTS", os.path.join(HOME, "fixtures-lab/results/efix5"))
WORK = os.path.join(RESULTS, "_work")
SSH_KEY = os.environ.get("EFIX5_SSH_KEY", os.path.join(HOME, ".ssh/twin_efi"))
ISF_DIR = os.environ.get("EFIX5_ISF", os.path.join(HOME, "tf5/isf"))
VOL_BIN = os.environ.get("EFIX5_VOL", os.path.join(HOME, "tf5/venv/bin/vol"))
YARA_BIN = os.environ.get("EFIX5_YARA", os.path.join(HOME, "bin/yara"))
YARA_X_BIN = os.environ.get("EFIX5_YARAX", os.path.join(HOME, "bin/yr"))
MEMCAP_BIN = os.environ.get("EFIX5_MEMCAP", os.path.join(HOME, "bin/twin-memcap"))
AVML_BIN = os.environ.get("EFIX5_AVML", os.path.join(HOME, "bin/avml"))
BEACON_RULES = os.environ.get("EFIX5_BEACON_RULES", os.path.join(HOME, "p1/rules/twin_beacon.yar"))
VICTIM_NAME = "p1-victim"
C2_NAME = "p1-c2"
OPEN_NET_NAME = "p1-open"
PREFIX = "efix5"
TTL = 1800
EXPECT_BANNER = "Linux version 6.12.122"
EXPECT_BASH = "wget -qO /tmp/beacon"
BEACON_YARA_RULE = "Twin_Benign_Beacon_Strings"
BEACON_YARA_STRING = "TWIN_BENIGN_BEACON_MARKER_7f3a9c"
PLUGINS = "banners,linux.pslist,linux.psaux,linux.envars,linux.bash,linux.sockstat,linux.malfind"
LISTENER_PY = r'''
import ctypes, os, socket, sys, time
name = sys.argv[1]
port = int(sys.argv[2])
ttl = int(sys.argv[3])
try:
    libc = ctypes.CDLL(None)
    libc.prctl(15, ctypes.c_char_p(name.encode("ascii")), 0, 0, 0)
except Exception:
    pass
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", port))
s.listen(8)
print("LISTEN_READY name=%s port=%d pid=%d" % (name, port, os.getpid()), flush=True)
time.sleep(ttl)
'''


def now_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_ms() -> int:
    return int(time.time() * 1000)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def jload(path: str):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def jdump(path: str, obj) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=False)
        fh.write("\n")


def host_ip() -> str:
    if os.environ.get("VIRTAX_API"):
        return os.environ["VIRTAX_API"]
    out = subprocess.run(["hostname", "-I"], capture_output=True, text=True, check=True).stdout.split()
    return out[0]


def make_env() -> dict:
    env = os.environ.copy()
    env["PATH"] = os.path.join(HOME, ".local/bin") + os.pathsep + os.path.join(HOME, "bin") + os.pathsep + env.get("PATH", "")
    env.setdefault("VIRTAX_API", host_ip())
    key_path = os.path.join(HOME, ".virtax-api-key")
    if "VIRTAX_API_KEY" not in env and os.path.exists(key_path):
        with open(key_path, "r", encoding="utf-8") as fh:
            env["VIRTAX_API_KEY"] = fh.read().strip()
    return env


ENV = make_env()


def run_cmd(cmd: list[str], timeout: int = 180, input_text: str | None = None, env: dict | None = None):
    return subprocess.run(cmd, input=input_text, capture_output=True, text=True, timeout=timeout, env=env or ENV)


class Efix5:
    def __init__(self, args):
        self.args = args
        os.makedirs(RESULTS, exist_ok=True)
        os.makedirs(WORK, exist_ok=True)
        self.log_path = os.path.join(RESULTS, "run.log")
        self.state_path = os.path.join(WORK, "state.json")
        self.capture_path = os.path.join(WORK, "capture.json")
        self.marker_path = os.path.join(WORK, "marker.json")
        self.victim_id = None
        self.victim_ip = None
        self.c2_id = None
        self.open_net_id = None
        self.point_id = None
        self.created = {"machines": 0, "disks": 0, "networks": 0, "points": 0}
        self.removed = {"machines": 0, "disks": 0, "networks": 0, "points": 0}
        self.ssh_base = [
            "ssh", "-i", SSH_KEY,
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=8",
            "-o", "LogLevel=ERROR",
        ]

    # ---- logging -------------------------------------------------------
    def log(self, msg: str) -> None:
        line = "[%s] %s" % (now_utc(), msg)
        print(line, flush=True)
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    # ---- vx ------------------------------------------------------------
    def vx_run(self, *args: str, timeout: int = 120, retries: int = 1):
        last = None
        for attempt in range(retries + 1):
            try:
                proc = run_cmd([VX, *args], timeout=timeout, env=ENV)
            except subprocess.TimeoutExpired as exc:
                last = exc
                if attempt < retries:
                    time.sleep(1.0)
                continue
            if proc.returncode == 0:
                return proc
            last = proc
            if attempt < retries:
                time.sleep(1.0)
        if isinstance(last, subprocess.TimeoutExpired):
            raise RuntimeError("vx %s timed out" % " ".join(args))
        raise RuntimeError("vx %s rc=%s stderr=%s" % (" ".join(args), last.returncode, last.stderr.strip()[-400:]))

    def vx_json(self, *args: str, timeout: int = 120, retries: int = 1):
        proc = self.vx_run(*args, "--json", timeout=timeout, retries=retries)
        return json.loads(proc.stdout)

    def list_machines(self):
        return self.vx_json("machine", "list").get("machines", [])

    def list_points(self):
        return self.vx_json("point", "list").get("points", [])

    def list_disks(self):
        return self.vx_json("disk", "list").get("disks", [])

    def list_networks(self):
        return self.vx_json("network", "list").get("networks", [])

    def machine_ip(self, machine_id: str) -> str:
        info = self.vx_json("machine", "get", machine_id)
        for dev in info.get("shape", {}).get("devices", []):
            if dev.get("kind") == "net":
                return dev.get("address")
        raise RuntimeError("machine %s has no net address" % machine_id)

    # ---- guest ssh -----------------------------------------------------
    def guest_sh(self, ip: str, script: str, timeout: int = 60):
        return run_cmd([*self.ssh_base, "twin@%s" % ip, "sudo", "sh", "-s"], input_text=script, timeout=timeout)

    def guest_ok(self, ip: str, script: str, timeout: int = 60) -> str:
        proc = self.guest_sh(ip, script, timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError("guest %s script rc=%s out=%r err=%r" % (ip, proc.returncode, proc.stdout[-300:], proc.stderr[-300:]))
        return proc.stdout

    def wait_ssh(self, ip: str, timeout: int = 60) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                proc = self.guest_sh(ip, "echo SSH_OK\n", timeout=8)
                if proc.returncode == 0 and "SSH_OK" in proc.stdout:
                    return True
            except subprocess.TimeoutExpired:
                pass
            time.sleep(0.5)
        return False

    def http_code(self, url: str, timeout: int = 6) -> str:
        proc = run_cmd(["curl", "-s", "-m", str(timeout), "-o", "/dev/null", "-w", "%{http_code}", url], timeout=timeout + 4)
        return proc.stdout.strip() or "000"

    # ---- pool / disk ---------------------------------------------------
    def pool_free(self) -> dict:
        path = "/var/lib/virtax/pool.img"
        try:
            st = os.stat(path)
            alloc = st.st_blocks * 512
            return {
                "path": path,
                "logical_bytes": st.st_size,
                "allocated_bytes": alloc,
                "free_est_gib": round((st.st_size - alloc) / (1024 ** 3), 2),
            }
        except OSError as exc:
            return {"path": path, "error": str(exc)}

    def host_df(self) -> dict:
        st = os.statvfs("/")
        return {"free_gib": round(st.f_bavail * st.f_frsize / (1024 ** 3), 2)}

    def check_capacity(self, context: str) -> dict:
        pool = self.pool_free()
        df = self.host_df()
        rec = {"context": context, "pool": pool, "host": df}
        free = pool.get("free_est_gib")
        if free is None or free < self.args.min_pool_gib:
            raise RuntimeError("pool free %.2f GiB < required %.2f GiB (%s)" % (free or -1, self.args.min_pool_gib, context))
        if df["free_gib"] < self.args.min_disk_gib:
            raise RuntimeError("host disk free %.2f GiB < required %.2f GiB (%s)" % (df["free_gib"], self.args.min_disk_gib, context))
        return rec

    # ---- resource cleanup ---------------------------------------------
    def cleanup_prefix(self, prefix: str, remove_points: bool = True) -> dict:
        counts = {"machines_removed": 0, "points_removed": 0, "disks_removed": 0, "networks_removed": 0, "errors": []}
        try:
            machines = [m for m in self.list_machines() if (m.get("name") or "").startswith(prefix)]
        except Exception as exc:  # noqa: BLE001
            counts["errors"].append("list machines: %s" % exc)
            machines = []
        for m in machines:
            mid = m["id"]
            try:
                self.vx_run("machine", "stop", mid, "--force", timeout=90)
            except Exception:
                pass
            try:
                self.vx_run("machine", "wait", mid, "stopped", timeout=90)
            except Exception:
                pass
            try:
                self.vx_run("machine", "remove", mid, timeout=90)
                counts["machines_removed"] += 1
                self.removed["machines"] += 1
            except Exception as exc:  # noqa: BLE001
                counts["errors"].append("machine %s: %s" % (mid, exc))
        if remove_points:
            try:
                points = [p for p in self.list_points() if (p.get("name") or "").startswith(prefix)]
            except Exception as exc:  # noqa: BLE001
                counts["errors"].append("list points: %s" % exc)
                points = []
            for p in points:
                try:
                    self.vx_run("point", "remove", p["id"], timeout=90)
                    counts["points_removed"] += 1
                    self.removed["points"] += 1
                except Exception as exc:  # noqa: BLE001
                    counts["errors"].append("point %s: %s" % (p["id"], exc))
        try:
            disks = [d for d in self.list_disks() if (d.get("name") or "").startswith(prefix)]
        except Exception as exc:  # noqa: BLE001
            counts["errors"].append("list disks: %s" % exc)
            disks = []
        for d in disks:
            try:
                self.vx_run("disk", "remove", d["id"], timeout=90)
                counts["disks_removed"] += 1
                self.removed["disks"] += 1
            except Exception as exc:  # noqa: BLE001
                counts["errors"].append("disk %s: %s" % (d["id"], exc))
        try:
            nets = [n for n in self.list_networks() if (n.get("name") or "").startswith(prefix)]
        except Exception as exc:  # noqa: BLE001
            counts["errors"].append("list networks: %s" % exc)
            nets = []
        for n in nets:
            try:
                self.vx_run("network", "remove", n["id"], timeout=90)
                counts["networks_removed"] += 1
                self.removed["networks"] += 1
            except Exception as exc:  # noqa: BLE001
                counts["errors"].append("network %s: %s" % (n["id"], exc))
        return counts

    def remaining_prefix(self, prefix: str) -> dict:
        return {
            "machines": [m.get("name") for m in self.list_machines() if (m.get("name") or "").startswith(prefix)],
            "points": [p.get("name") for p in self.list_points() if (p.get("name") or "").startswith(prefix)],
            "disks": [d.get("name") for d in self.list_disks() if (d.get("name") or "").startswith(prefix)],
            "networks": [n.get("name") for n in self.list_networks() if (n.get("name") or "").startswith(prefix)],
        }

    def kill_marker(self) -> dict:
        if not os.path.exists(self.marker_path):
            return {"removed": False}
        try:
            marker = jload(self.marker_path)
        except Exception:  # noqa: BLE001
            return {"removed": False, "error": "marker file unreadable"}
        ip = marker.get("victim_ip") or self.victim_ip
        pid = marker.get("pid")
        path = marker.get("file")
        out = {"removed": False, "pid": pid, "file": path}
        if ip and pid:
            script = (
                "if [ -r /proc/%s/cmdline ] && tr '\\0' ' ' < /proc/%s/cmdline | grep -q 'TWINPROV'; then "
                "kill -9 %s 2>/dev/null || true; fi\n"
                "if [ -n %s ]; then rm -f %s 2>/dev/null || true; fi\n"
                "echo MARKER_CLEANED\n" % (int(pid), int(pid), int(pid), json.dumps(path or ""), json.dumps(path or ""))
            )
            try:
                proc = self.guest_sh(ip, script, timeout=20)
                out["removed"] = proc.returncode == 0 and "MARKER_CLEANED" in proc.stdout
            except Exception as exc:  # noqa: BLE001
                out["error"] = str(exc)
        try:
            os.remove(self.marker_path)
        except OSError:
            pass
        return out

    # ---- preflight -----------------------------------------------------
    def preflight(self) -> dict:
        meta: dict = {"schema": "twin-efix5-preflight-v1", "started_utc": now_utc()}
        if not os.path.isfile(TWIN):
            raise RuntimeError("twin binary not found at %s" % TWIN)
        meta["twin"] = {"path": TWIN, "sha256": sha256_file(TWIN)}
        ver = run_cmd([TWIN, "--version"], timeout=20)
        meta["twin"]["version"] = ver.stdout.strip()
        help_acq = run_cmd([TWIN, "acquire", "--help"], timeout=20).stdout
        help_ana = run_cmd([TWIN, "analyze", "--help"], timeout=20).stdout
        meta["twin"]["has_full_zero"] = "--full-zero" in help_acq
        meta["twin"]["has_yara_x"] = "--yara-x" in help_ana
        if not (meta["twin"]["has_full_zero"] and meta["twin"]["has_yara_x"]):
            raise RuntimeError("twin binary lacks --full-zero/--yara-x hardening flags")

        tools = {}
        for name, path, flag in (
            ("twin-memcap", MEMCAP_BIN, "--version"),
            ("avml", AVML_BIN, "--version"),
            ("yara", YARA_BIN, "--version"),
            ("yara-x", YARA_X_BIN, "--version"),
        ):
            rec = {"path": path}
            if os.path.isfile(path):
                rec["sha256"] = sha256_file(path)
                try:
                    p = run_cmd([path, flag], timeout=20)
                    rec["version"] = (p.stdout or p.stderr).strip().splitlines()[-1] if (p.stdout or p.stderr).strip() else ""
                except Exception as exc:  # noqa: BLE001
                    rec["version_error"] = str(exc)
            else:
                rec["missing"] = True
            tools[name] = rec
        for name, path in (("vol", VOL_BIN), ("isf_dir", ISF_DIR), ("fixtures", FIXTURES)):
            tools[name] = {"path": path, "exists": os.path.exists(path)}
        isf_files = sorted(f for f in os.listdir(ISF_DIR) if f.endswith(".json")) if os.path.isdir(ISF_DIR) else []
        tools["isf_dir"]["files"] = isf_files
        if len(isf_files) == 1:
            tools["isf_dir"]["json_sha256"] = sha256_file(os.path.join(ISF_DIR, isf_files[0]))
        meta["tools"] = tools
        for name in ("twin-memcap", "yara", "yara-x"):
            if tools[name].get("missing"):
                raise RuntimeError("required tool missing: %s (%s)" % (name, tools[name]["path"]))
        if not tools["vol"]["exists"] or not tools["isf_dir"]["exists"] or not tools["fixtures"]["exists"]:
            raise RuntimeError("missing vol/isf/fixtures path")

        machines = self.list_machines()
        by_name = {m.get("name"): m for m in machines}
        if VICTIM_NAME not in by_name or by_name[VICTIM_NAME].get("phase") != "running":
            raise RuntimeError("victim %s is not running" % VICTIM_NAME)
        if C2_NAME not in by_name or by_name[C2_NAME].get("phase") != "running":
            raise RuntimeError("mock C2 %s is not running" % C2_NAME)
        self.victim_id = by_name[VICTIM_NAME]["id"]
        self.c2_id = by_name[C2_NAME]["id"]
        self.victim_ip = self.machine_ip(self.victim_id)
        nets = {n.get("name"): n for n in self.list_networks()}
        if OPEN_NET_NAME not in nets:
            raise RuntimeError("network %s not found" % OPEN_NET_NAME)
        self.open_net_id = nets[OPEN_NET_NAME]["id"]
        meta["lab"] = {
            "victim": {"name": VICTIM_NAME, "id": self.victim_id, "ip": self.victim_ip},
            "c2": {"name": C2_NAME, "id": self.c2_id},
            "open_network": {"name": OPEN_NET_NAME, "id": self.open_net_id},
        }
        if not self.wait_ssh(self.victim_ip, timeout=30):
            raise RuntimeError("victim SSH not ready at %s" % self.victim_ip)
        meta["victim_http_before"] = self.http_code("http://%s:8080/login.php" % self.victim_ip)
        if meta["victim_http_before"] != "200":
            raise RuntimeError("victim HTTP not 200: %s" % meta["victim_http_before"])
        guest_probe = self.guest_ok(
            self.victim_ip,
            "echo GUEST_OK; uname -r; cat /etc/hostname; cat /etc/machine-id; "
            "command -v ss || echo no-ss; command -v python3 || echo no-python3; "
            "pgrep -x beacon | head -1 || echo no-beacon\n",
            timeout=20,
        )
        meta["victim_guest"] = guest_probe.strip().splitlines()
        meta["beacon_pid"] = self.guest_ok(self.victim_ip, "pgrep -x beacon | head -1 || true\n", timeout=15).strip()
        meta["pool_before"] = self.pool_free()
        meta["host_before"] = self.host_df()
        meta["capacity_check_before"] = self.check_capacity("preflight")
        if meta["pool_before"].get("free_est_gib", 0) < self.args.min_pool_gib:
            raise RuntimeError("pool free too low: %s" % meta["pool_before"])
        jdump(os.path.join(RESULTS, "preflight.json"), meta)
        return meta

    # ---- victim point --------------------------------------------------
    def ensure_point(self, fresh: bool) -> dict:
        if not fresh and os.path.exists(self.capture_path):
            try:
                cap = jload(self.capture_path)
                point_id = cap.get("point_id")
                if point_id:
                    proc = run_cmd([VX, "point", "get", point_id, "--json"], timeout=30, env=ENV)
                    if proc.returncode == 0:
                        self.point_id = point_id
                        self.log("reusing point %s" % point_id)
                        return cap
            except Exception as exc:  # noqa: BLE001
                self.log("existing capture unusable: %s" % exc)
        if fresh:
            self.kill_marker()
            for p in (self.state_path, self.capture_path, self.marker_path):
                try:
                    os.remove(p)
                except OSError:
                    pass
        elif os.path.exists(self.marker_path):
            self.kill_marker()
            for p in (self.state_path, self.capture_path):
                try:
                    os.remove(p)
                except OSError:
                    pass
        t0 = now_ms()
        proc = run_cmd(
            [TWIN, "capture", "--machine", self.victim_id, "--name", "efix5-victim",
             "--state", self.state_path, "--vx", VX, "--json"],
            timeout=120,
        )
        if proc.returncode != 0:
            raise RuntimeError("twin capture failed rc=%s stderr=%s" % (proc.returncode, proc.stderr.strip()[-400:]))
        cap = json.loads(proc.stdout)
        cap["capture_wall_ms"] = now_ms() - t0
        cap["victim_ip"] = self.victim_ip
        jdump(self.capture_path, cap)
        self.point_id = cap["point_id"]
        jdump(self.marker_path, {
            "victim_ip": self.victim_ip,
            "pid": cap.get("marker_pid"),
            "file": cap.get("marker_file"),
            "token": cap.get("marker_token"),
            "point_id": cap.get("point_id"),
        })
        self.created["points"] += 1
        http_after = self.http_code("http://%s:8080/login.php" % self.victim_ip)
        cap["victim_http_after_capture"] = http_after
        jdump(self.capture_path, cap)
        self.log("captured point %s (marker pid %s, capture_pause_ms=%s, ready_ms=%s, http=%s)" % (
            cap["point_id"], cap.get("marker_pid"), cap.get("capture_pause_ms"), cap.get("point_ready_ms"), http_after))
        return cap

    # ---- fork / teardown ----------------------------------------------
    def fork(self, label: str) -> dict:
        fork_name = "%s-acq-%s" % (PREFIX, label)
        net_name = "%s-net-%s" % (PREFIX, label)
        self.cleanup_prefix(fork_name)
        self.cleanup_prefix(net_name, remove_points=False)
        t0 = now_ms()
        proc = run_cmd(
            [TWIN, "fork", "--point", self.point_id, "--name", fork_name,
             "--network", net_name, "--egress", "eth0=none",
             "--state", self.state_path, "--vx", VX, "--json"],
            timeout=180,
        )
        if proc.returncode != 0:
            raise RuntimeError("twin fork failed rc=%s stderr=%s" % (proc.returncode, proc.stderr.strip()[-500:]))
        fork = json.loads(proc.stdout)
        fork["wall_ms"] = now_ms() - t0
        self.created["machines"] += 1
        self.created["disks"] += len(fork.get("disk_copy_ids") or {})
        if fork.get("network_created"):
            self.created["networks"] += 1
        checks = fork.get("isolation_checks") or {}
        fork["isolation_ok"] = (
            fork.get("network_fresh") is True
            and fork.get("network_members") == 1
            and fork.get("public_port_count") == 0
            and fork.get("egress") == "eth0=none"
            and fork.get("control_plane_eth0_egress") is False
        )
        return fork

    def teardown_fork(self, fork: dict | None, label: str) -> dict:
        result = {"errors": []}
        if fork and fork.get("twin_id"):
            mid = fork["twin_id"]
            try:
                self.vx_run("machine", "stop", mid, "--force", timeout=90)
            except Exception as exc:  # noqa: BLE001
                result["errors"].append("stop: %s" % exc)
            try:
                self.vx_run("machine", "wait", mid, "stopped", timeout=90)
            except Exception as exc:  # noqa: BLE001
                result["errors"].append("wait: %s" % exc)
            try:
                self.vx_run("machine", "remove", mid, timeout=90)
                self.removed["machines"] += 1
            except Exception as exc:  # noqa: BLE001
                result["errors"].append("remove: %s" % exc)
            for did in (fork.get("disk_copy_ids") or {}).values():
                try:
                    self.vx_run("disk", "remove", did, timeout=90)
                    self.removed["disks"] += 1
                except Exception as exc:  # noqa: BLE001
                    result["errors"].append("disk %s: %s" % (did, exc))
            if fork.get("network_created") and fork.get("network_id"):
                try:
                    self.vx_run("network", "remove", fork["network_id"], timeout=90)
                    self.removed["networks"] += 1
                except Exception as exc:  # noqa: BLE001
                    result["errors"].append("network: %s" % exc)
        # fallback cleanup by exact prefix (covers partial fork failures)
        for prefix, pts in (
            ("%s-acq-%s" % (PREFIX, label), False),
            ("%s-net-%s" % (PREFIX, label), False),
        ):
            extra = self.cleanup_prefix(prefix, remove_points=pts)
            if extra.get("machines_removed") or extra.get("disks_removed") or extra.get("networks_removed"):
                result.setdefault("fallback", []).append(extra)
        return result

    # ---- sentinels -----------------------------------------------------
    def plant_sentinels(self, run_dir: str, seed: int, ip: str) -> dict:
        manifest_path = os.path.join(run_dir, "sentinels.json")
        yara_path = os.path.join(run_dir, "sentinels.yar")
        for p in (manifest_path, yara_path):
            try:
                os.remove(p)
            except OSError:
                pass
        cmd = [
            sys.executable, os.path.join(FIXTURES, "generate.py"),
            "--seed", str(seed), "--ttl", str(TTL),
            "--transport", "ssh", "--ssh-target", "twin@%s" % ip,
            "--ssh-key", SSH_KEY,
            "--workdir", "/var/tmp/twin-sentinels-%d" % seed,
            "--out", manifest_path,
        ]
        proc = run_cmd(cmd, timeout=90)
        if proc.returncode != 0 or "SENTINELS_CREATED" not in proc.stdout:
            raise RuntimeError("generate.py failed rc=%s out=%r err=%r" % (proc.returncode, proc.stdout[-300:], proc.stderr[-300:]))
        manifest = jload(manifest_path)
        if not os.path.isfile(yara_path):
            raise RuntimeError("sentinels.yar missing")
        manifest_sha = sha256_file(manifest_path)
        yara_sha = sha256_file(yara_path)
        if manifest.get("yara_rule", {}).get("sha256") != yara_sha:
            raise RuntimeError("sentinels.yar hash mismatch with manifest")
        pids = {p["channel"]: p["pid"] for p in manifest.get("processes", [])}
        if not pids.get("cmdline") or not pids.get("env"):
            raise RuntimeError("manifest sentinel pids missing")
        return {
            "manifest": manifest,
            "manifest_path": manifest_path,
            "yara_path": yara_path,
            "manifest_sha256": manifest_sha,
            "yara_sha256": yara_sha,
            "fixture_id": manifest["fixture_id"],
            "seed": seed,
            "cmdline_pid": pids["cmdline"],
            "env_pid": pids["env"],
            "nonces": manifest["nonces"],
            "files": manifest["files"],
        }

    def pick_listener(self, seed: int) -> tuple[str, int]:
        rng = random.Random(seed * 1000003 + 17)
        name = "TWINSENT_%06x" % rng.getrandbits(24)
        port = rng.randrange(20000, 30000)
        return name, port

    def start_listener(self, ip: str, seed: int, attempts: int = 5) -> dict:
        rng = random.Random(seed * 1000003 + 17)
        last_err = None
        for _ in range(attempts):
            name = "TWINSENT_%06x" % rng.getrandbits(24)
            port = rng.randrange(20000, 30000)
            b64 = base64.b64encode(LISTENER_PY.encode("utf-8")).decode("ascii")
            script = (
                "set -u\n"
                "base64 -d > /tmp/twinsent_listen.py <<'B64'\n%s\nB64\n"
                "nohup python3 /tmp/twinsent_listen.py %s %d %d >/tmp/twinsent-%s.log 2>&1 &\n"
                "PID=$!\n"
                "echo PID=$PID\n"
                "i=0\n"
                "while [ $i -lt 50 ]; do\n"
                "  grep -q LISTEN_READY /tmp/twinsent-%s.log 2>/dev/null && break\n"
                "  sleep 0.1; i=$((i+1))\n"
                "done\n"
                "cat /tmp/twinsent-%s.log 2>/dev/null\n"
                "ss -Hltnp 2>/dev/null | grep ':%d ' | head -2\n"
                "ps -o pid=,comm=,args= -p $PID 2>/dev/null\n"
            ) % (b64, name, port, TTL, name, name, name, port)
            proc = self.guest_sh(ip, script, timeout=30)
            out = proc.stdout
            pid = None
            ready = None
            for line in out.splitlines():
                if line.startswith("PID="):
                    try:
                        pid = int(line.split("=", 1)[1])
                    except ValueError:
                        pass
                if line.startswith("LISTEN_READY"):
                    ready = line
            if pid and ready and ("pid=%d" % pid) in ready and ("name=%s" % name) in ready and ("port=%d" % port) in ready:
                # verify comm and listener in ss
                comm = self.guest_ok(ip, "cat /proc/%d/comm 2>/dev/null || true\n" % pid, timeout=15).strip()
                return {
                    "name": name,
                    "port": port,
                    "pid": pid,
                    "comm_guest": comm,
                    "ready_line": ready,
                    "ss_line": next((l for l in out.splitlines() if (":%d " % port) in l), ""),
                    "ps_line": next((l for l in out.splitlines() if l.strip().startswith(str(pid))), ""),
                }
            last_err = {"stdout": out[-400:], "stderr": proc.stderr[-300:], "name": name, "port": port}
            # kill failed attempt pid if any
            if pid:
                self.guest_sh(ip, "kill -9 %d 2>/dev/null || true\n" % pid, timeout=10)
        raise RuntimeError("sentinel listener failed to start: %r" % last_err)

    def kill_sentinels(self, ip: str, manifest: dict, listener: dict) -> dict:
        pids = [p["pid"] for p in manifest.get("processes", []) if p.get("pid")]
        pids.append(listener["pid"])
        lines = ["set -u"]
        for pid in pids:
            lines.append(
                "if [ -r /proc/%d/cmdline ] && tr '\\0' ' ' < /proc/%d/cmdline | grep -qE 'twin-sentinel|twinsent_listen'; then "
                "for c in /proc/[0-9]*; do cp=${c#/proc/}; ppid=$(awk '{print $4}' $c/stat 2>/dev/null); "
                "[ \"$ppid\" = \"%d\" ] && kill -9 $cp 2>/dev/null || true; done; "
                "kill -9 %d 2>/dev/null || true; fi" % (pid, pid, pid, pid)
            )
        lines.append("sleep 0.3")
        lines.append("for pid in %s; do if [ -r /proc/$pid/cmdline ] && tr '\\0' ' ' < /proc/$pid/cmdline | grep -qE 'twin-sentinel|twinsent_listen'; then echo ALIVE=$pid; else echo DEAD=$pid; fi; done" % " ".join(str(p) for p in pids))
        proc = self.guest_sh(ip, "\n".join(lines) + "\n", timeout=30)
        dead = []
        alive = []
        for line in proc.stdout.splitlines():
            if line.startswith("DEAD="):
                dead.append(int(line.split("=", 1)[1]))
            elif line.startswith("ALIVE="):
                alive.append(int(line.split("=", 1)[1]))
        ss = self.guest_ok(ip, "ss -Hltnp 2>/dev/null | grep ':%d ' || true\n" % listener["port"], timeout=15).strip()
        return {"killed_pids": pids, "dead": dead, "alive": alive, "listener_ss_after": ss, "ok": len(alive) == 0 and not ss}

    # ---- observer ------------------------------------------------------
    def snapshot(self, manifest_path: str, phase: str, out_path: str, ip: str, listener_pid: int) -> dict:
        cmd = [
            sys.executable, os.path.join(FIXTURES, "collect.py"), "snapshot",
            "--manifest", manifest_path, "--phase", phase, "--out", out_path,
            "--transport", "ssh", "--ssh-target", "twin@%s" % ip, "--ssh-key", SSH_KEY,
            "--socket-pid", str(listener_pid), "--socket-remote", "0.0.0.0:0",
        ]
        proc = run_cmd(cmd, timeout=90)
        if proc.returncode != 0:
            raise RuntimeError("collect.py snapshot %s failed rc=%s out=%r err=%r" % (phase, proc.returncode, proc.stdout[-300:], proc.stderr[-300:]))
        return jload(out_path)

    def compare(self, manifest_path: str, before_path: str, after_path: str, truth_path: str) -> tuple[int, dict | None, str]:
        cmd = [
            sys.executable, os.path.join(FIXTURES, "collect.py"), "compare",
            "--manifest", manifest_path, "--before", before_path, "--after", after_path,
            "--out", truth_path, "--scope", "memory",
        ]
        proc = run_cmd(cmd, timeout=60)
        truth = jload(truth_path) if os.path.isfile(truth_path) else None
        return proc.returncode, truth, (proc.stdout + proc.stderr).strip()

    def observe(self, snap: dict, manifest: dict, listener: dict) -> dict:
        cmdline_pid = next(p["pid"] for p in manifest["processes"] if p["channel"] == "cmdline")
        cmdline_nonce = manifest["nonces"]["cmdline"]
        env_pid = next(p["pid"] for p in manifest["processes"] if p["channel"] == "env")
        env_nonce = manifest["nonces"]["env"]
        tmpfs = next(f for f in manifest["files"] if f["channel"] == "tmpfs")
        procs = {p["pid"]: p for p in snap.get("processes", [])}
        cmdline_ok = cmdline_pid in procs and cmdline_nonce in (procs[cmdline_pid].get("cmdline") or "")
        env_ok = any(e.get("pid") == env_pid and e.get("var") == "TWIN_SENTINEL_ENV" and e.get("value") == env_nonce for e in snap.get("env", []))
        files = {f["path"]: f for f in snap.get("files", [])}
        f = files.get(tmpfs["path"])
        tmpfs_ok = bool(f and f.get("exists") and f.get("sha256") == tmpfs["sha256"] and f.get("nonce_present"))
        sock_ok = any(
            s.get("pid") == listener["pid"] and s.get("state") == "LISTEN" and s.get("local") == "0.0.0.0:%d" % listener["port"]
            for s in snap.get("sockets", [])
        )
        return {
            "cmdline": cmdline_ok,
            "env": env_ok,
            "tmpfs": tmpfs_ok,
            "socket_listen": sock_ok,
            "all": bool(cmdline_ok and env_ok and tmpfs_ok and sock_ok),
            "processes": len(snap.get("processes", [])),
            "env_rows": len(snap.get("env", [])),
            "sockets": len(snap.get("sockets", [])),
            "collected_utc": snap.get("collected_utc"),
            "probe_sha256": (snap.get("observer") or {}).get("probe_sha256"),
        }

    # ---- acquire / analyze / score ------------------------------------
    def acquire(self, fork: dict, out_dir: str) -> dict:
        os.makedirs(out_dir, exist_ok=True)
        proc = run_cmd(
            [TWIN, "acquire", "--fork", fork["twin_id"], "--tool", "memcap", "--full-zero",
             "--memcap", MEMCAP_BIN, "--out", out_dir,
             "--state", self.state_path, "--vx", VX, "--json"],
            timeout=600,
        )
        if proc.returncode != 0:
            raise RuntimeError("twin acquire failed rc=%s stderr=%s" % (proc.returncode, proc.stderr.strip()[-500:]))
        acq = json.loads(proc.stdout)
        return acq

    def analyze(self, dump_path: str, rules_path: str, out_dir: str, expectations: dict) -> tuple[int, dict | None, str]:
        cmd = [
            TWIN, "analyze", "--dump", dump_path, "--isf", ISF_DIR, "--rules", rules_path,
            "--out", out_dir, "--path", "efi",
            "--vol-bin", VOL_BIN, "--yara-bin", YARA_BIN, "--yara-x", YARA_X_BIN,
            "--plugins", PLUGINS,
            "--expect-banner", expectations.get("banner", EXPECT_BANNER),
            "--malfind-expected", "empty",
            "--json",
        ]
        if expectations.get("pslist"):
            for s in expectations["pslist"]:
                cmd += ["--expect-pslist", s]
        if expectations.get("bash"):
            cmd += ["--expect-bash", expectations["bash"]]
        if expectations.get("sockstat"):
            cmd += ["--expect-sockstat", expectations["sockstat"]]
        if expectations.get("yara_rule"):
            cmd += ["--expect-yara-rule", expectations["yara_rule"]]
        if expectations.get("yara_string"):
            cmd += ["--expect-yara-string", expectations["yara_string"]]
        proc = run_cmd(cmd, timeout=600)
        summary = None
        try:
            summary = json.loads(proc.stdout)
        except Exception:  # noqa: BLE001
            summary = None
        return proc.returncode, summary, proc.stderr.strip()

    def convert_findings(self, analysis_dir: str, fixture_id: str, out_path: str) -> dict:
        cmd = [
            sys.executable, os.path.join(FIXTURES, "findings_from_vol.py"),
            "--dir", analysis_dir, "--fixture-id", fixture_id, "--out", out_path,
        ]
        proc = run_cmd(cmd, timeout=120)
        if proc.returncode != 0:
            raise RuntimeError("findings_from_vol failed rc=%s err=%s" % (proc.returncode, proc.stderr.strip()[-300:]))
        return jload(out_path)

    def score(self, truth_path: str, findings_path: str, json_out: str) -> tuple[int, dict | None, str]:
        cmd = [
            sys.executable, os.path.join(FIXTURES, "score.py"),
            "--truth", truth_path, "--findings", findings_path, "--json-out", json_out,
        ]
        proc = run_cmd(cmd, timeout=60)
        batch = jload(json_out) if os.path.isfile(json_out) else None
        result = batch["results"][0] if batch and batch.get("results") else None
        return proc.returncode, result, (proc.stdout + proc.stderr).strip()

    def findings_checks(self, findings: dict, manifest: dict, listener: dict) -> dict:
        cmdline_pid = next(p["pid"] for p in manifest["processes"] if p["channel"] == "cmdline")
        cmdline_nonce = manifest["nonces"]["cmdline"]
        env_pid = next(p["pid"] for p in manifest["processes"] if p["channel"] == "env")
        env_nonce = manifest["nonces"]["env"]
        tmpfs_nonce = manifest["nonces"]["tmpfs"]
        nonces = manifest["nonces"]
        pslist_pid = any(int(r.get("pid", -1)) == cmdline_pid for r in findings.get("pslist", []))
        psaux_nonce = any(int(r.get("pid", -1)) == cmdline_pid and cmdline_nonce in str(r.get("args", "")) for r in findings.get("cmdline", []))
        envars_nonce = any(int(r.get("pid", -1)) == env_pid and env_nonce in str(r.get("args", "")) for r in findings.get("envars", []))
        yara_strings = []
        for m in findings.get("yara", []):
            for s in m.get("strings", []):
                yara_strings.append(str(s))
        yara_tmpfs = any(tmpfs_nonce in s for s in yara_strings)
        yara_any_sentinel = {k: any(v in s for s in yara_strings) for k, v in nonces.items() if k != "decoy"}
        sockstat_rows = findings.get("sockstat", [])
        sockstat_pid_listen = any(int(r.get("pid", -1)) == listener["pid"] and str(r.get("state", "")).upper() == "LISTEN" for r in sockstat_rows)
        sockstat_listen = any(
            int(r.get("pid", -1)) == listener["pid"]
            and str(r.get("state", "")).upper() == "LISTEN"
            and str(r.get("local", "")).endswith(":%d" % listener["port"])
            for r in sockstat_rows
        )
        sockstat_row = next(
            (r for r in sockstat_rows if int(r.get("pid", -1)) == listener["pid"] and str(r.get("state", "")).upper() == "LISTEN"),
            None,
        )
        return {
            "pslist_pid": pslist_pid,
            "psaux_nonce": psaux_nonce,
            "envars_nonce": envars_nonce,
            "yara_tmpfs": yara_tmpfs,
            "yara_any_sentinel": yara_any_sentinel,
            "sockstat_listen_pid": sockstat_pid_listen,
            "sockstat_listen_port": sockstat_listen,
            "sockstat_listen_row": sockstat_row,
            "sentinel_all": bool(pslist_pid and psaux_nonce and envars_nonce and yara_tmpfs and sockstat_listen),
        }

    # ---- one run -------------------------------------------------------
    def run_case(self, label: str, kind: str, seed: int, fresh: bool) -> dict:
        run_dir = os.path.join(RESULTS, label)
        run_json = os.path.join(run_dir, "run.json")
        if not fresh and os.path.isfile(run_json):
            try:
                prev = jload(run_json)
                if prev.get("status") in ("ok", "control_ok"):
                    self.log("%s already complete; skipping" % label)
                    return prev
            except Exception:  # noqa: BLE001
                pass
        if os.path.isdir(run_dir):
            shutil.rmtree(run_dir)
        os.makedirs(run_dir, exist_ok=True)
        row: dict = {
            "schema": "twin-efix5-run-v1",
            "label": label,
            "kind": kind,
            "seed": seed,
            "started_utc": now_utc(),
            "status": "failed",
            "error": None,
            "timings_ms": {},
        }
        t_start = now_ms()
        fork = None
        try:
            cap = self.check_capacity("before %s" % label)
            row["capacity_before"] = cap
            t0 = now_ms()
            fork = self.fork(label)
            row["fork"] = fork
            row["timings_ms"]["fork"] = now_ms() - t0
            ip = fork["address"]
            if not self.wait_ssh(ip, timeout=60):
                raise RuntimeError("fork %s SSH not ready" % ip)
            row["timings_ms"]["ssh_ready"] = now_ms() - t0

            manifest_info = None
            listener = None
            before = None
            if kind != "no-sentinel":
                t0 = now_ms()
                manifest_info = self.plant_sentinels(run_dir, seed, ip)
                row["timings_ms"]["plant"] = now_ms() - t0
                row["sentinels"] = {
                    "fixture_id": manifest_info["fixture_id"],
                    "seed": seed,
                    "manifest_sha256": manifest_info["manifest_sha256"],
                    "yara_sha256": manifest_info["yara_sha256"],
                    "cmdline_pid": manifest_info["cmdline_pid"],
                    "env_pid": manifest_info["env_pid"],
                    "tmpfs_path": manifest_info["files"][0]["path"],
                    "file_path": manifest_info["files"][1]["path"],
                    "nonces": manifest_info["nonces"],
                }
                t0 = now_ms()
                listener = self.start_listener(ip, seed)
                row["timings_ms"]["listener"] = now_ms() - t0
                row["listener"] = listener
                t0 = now_ms()
                before = self.snapshot(manifest_info["manifest_path"], "before", os.path.join(run_dir, "before.json"), ip, listener["pid"])
                row["timings_ms"]["snapshot_before"] = now_ms() - t0
                row["before_observed"] = self.observe(before, manifest_info["manifest"], listener)
                if kind == "killed":
                    row["kill"] = self.kill_sentinels(ip, manifest_info["manifest"], listener)

            t0 = now_ms()
            acq = self.acquire(fork, os.path.join(run_dir, "acq"))
            row["timings_ms"]["acquire"] = now_ms() - t0
            row["acquire"] = {
                "tool": acq.get("tool"),
                "tool_version": acq.get("tool_version"),
                "tool_sha256": acq.get("tool_sha256"),
                "full_zero": acq.get("full_zero"),
                "hash_match": acq.get("hash_match"),
                "sha256_in_fork": acq.get("sha256_in_fork"),
                "sha256_out_of_fork": acq.get("sha256_out_of_fork"),
                "size_bytes": acq.get("size_bytes"),
                "provenance_marker_ok": acq.get("provenance_marker_ok"),
                "marker_token": acq.get("marker_token"),
                "marker_occurrences": acq.get("marker_occurrences"),
                "other_markers_checked": acq.get("other_markers_checked"),
                "other_marker_occurrences": acq.get("other_marker_occurrences"),
                "refused": acq.get("refused"),
                "coverage_ok": acq.get("coverage_ok"),
                "coverage_sha256": acq.get("coverage_sha256"),
                "coverage": acq.get("coverage"),
                "wall_ms": acq.get("wall_ms"),
                "copyout_ms": acq.get("copyout_ms"),
                "upload_ms": acq.get("upload_ms"),
                "guest_ready_ms": acq.get("guest_ready_ms"),
                "guest_transport": acq.get("guest_transport"),
                "proc_version": acq.get("proc_version"),
                "la57_lines": acq.get("la57_lines"),
            }
            # keep coverage.json + inspect.json with the run evidence
            for name in ("coverage.json", "inspect.json"):
                src = os.path.join(run_dir, "acq", name)
                if os.path.isfile(src):
                    shutil.copyfile(src, os.path.join(run_dir, name))
            dump_path = os.path.join(run_dir, "acq", "mem.lime")
            acq_ok = bool(
                acq.get("hash_match") is True
                and acq.get("provenance_marker_ok") is True
                and not acq.get("refused")
                and acq.get("coverage_ok") is True
                and acq.get("full_zero") is True
                and acq.get("tool") == "twin-memcap"
            )
            row["acquire_ok"] = acq_ok

            if kind == "no-sentinel":
                rules_path = BEACON_RULES
                if not os.path.isfile(rules_path):
                    alt = os.path.join(HOME, "twin/scenario/rules/twin_beacon.yar")
                    if os.path.isfile(alt):
                        rules_path = alt
                row["rules"] = {"path": rules_path, "sha256": sha256_file(rules_path), "kind": "scenario_beacon"}
                t0 = now_ms()
                ana_rc, ana, ana_err = self.analyze(
                    dump_path, rules_path, os.path.join(run_dir, "analysis"),
                    {"banner": EXPECT_BANNER, "pslist": ["/opt/beacon/beacon"], "bash": EXPECT_BASH,
                     "yara_rule": BEACON_YARA_RULE, "yara_string": BEACON_YARA_STRING},
                )
                row["timings_ms"]["analyze"] = now_ms() - t0
                row["analyze_rc"] = ana_rc
                row["analyze_error"] = ana_err or None
                row["analyze"] = self.summarize_analyze(ana)
                findings = self.convert_findings(os.path.join(run_dir, "analysis"), "nosentinel-%d" % seed, os.path.join(run_dir, "findings.json"))
                row["findings_summary"] = {
                    "pslist": len(findings.get("pslist", [])),
                    "cmdline": len(findings.get("cmdline", [])),
                    "envars": len(findings.get("envars", [])),
                    "sockstat": len(findings.get("sockstat", [])),
                    "bash": len(findings.get("bash", [])),
                    "malfind": len(findings.get("malfind", [])),
                    "yara": len(findings.get("yara", [])),
                }
                row["sentinel_process"] = None
                row["sentinel_port"] = None
                row["excluded_from_sentinel_gate"] = True
                row["status"] = "control_ok" if (acq_ok and ana_rc == 0 and ana and (ana.get("findings") or {}).get("ground_truth_match")) else "failed"
                if not row["status"] == "control_ok" and not row["error"]:
                    row["error"] = "no-sentinel control gates failed (acq_ok=%s ana_rc=%s)" % (acq_ok, ana_rc)
                return self.finish_run(row, run_dir, t_start, fork, label)
            # sentinel runs (main or killed)
            t0 = now_ms()
            after = self.snapshot(manifest_info["manifest_path"], "after", os.path.join(run_dir, "after.json"), ip, listener["pid"])
            row["timings_ms"]["snapshot_after"] = now_ms() - t0
            row["after_observed"] = self.observe(after, manifest_info["manifest"], listener)
            t0 = now_ms()
            cmp_rc, truth, cmp_out = self.compare(
                manifest_info["manifest_path"],
                os.path.join(run_dir, "before.json"),
                os.path.join(run_dir, "after.json"),
                os.path.join(run_dir, "truth.json"),
            )
            row["timings_ms"]["compare"] = now_ms() - t0
            row["truth"] = {
                "complete": bool(truth.get("complete")) if truth else False,
                "errors": (truth or {}).get("errors", []),
                "expectations": len((truth or {}).get("expectations", [])),
                "compare_rc": cmp_rc,
                "compare_out": cmp_out[-300:],
                "sha256": sha256_file(os.path.join(run_dir, "truth.json")) if truth else None,
                "manifest_sha256": (truth or {}).get("manifest", {}).get("sha256"),
                "observer": (truth or {}).get("observer"),
            }
            expectations = {
                "banner": EXPECT_BANNER,
                "pslist": [manifest_info["nonces"]["cmdline"]],
                "bash": EXPECT_BASH,
                "sockstat": listener["name"],
                "yara_rule": "Twin_Sentinel_Nonces",
                "yara_string": manifest_info["nonces"]["tmpfs"],
            }
            row["rules"] = {"path": manifest_info["yara_path"], "sha256": manifest_info["yara_sha256"], "kind": "sentinel"}
            t0 = now_ms()
            ana_rc, ana, ana_err = self.analyze(dump_path, manifest_info["yara_path"], os.path.join(run_dir, "analysis"), expectations)
            row["timings_ms"]["analyze"] = now_ms() - t0
            row["analyze_rc"] = ana_rc
            row["analyze_error"] = ana_err or None
            row["analyze"] = self.summarize_analyze(ana)
            t0 = now_ms()
            findings = self.convert_findings(os.path.join(run_dir, "analysis"), manifest_info["fixture_id"], os.path.join(run_dir, "findings.json"))
            row["timings_ms"]["convert"] = now_ms() - t0
            fchecks = self.findings_checks(findings, manifest_info["manifest"], listener)
            row["findings_checks"] = fchecks
            row["sentinel_process"] = {
                "cmdline_pid": manifest_info["cmdline_pid"],
                "env_pid": manifest_info["env_pid"],
                "pslist_pid": fchecks["pslist_pid"],
                "psaux_nonce": fchecks["psaux_nonce"],
                "envars_nonce": fchecks["envars_nonce"],
            }
            row["sentinel_port"] = {
                "pid": listener["pid"],
                "port": listener["port"],
                "name": listener["name"],
                "sockstat_listen_pid": fchecks["sockstat_listen_pid"],
                "sockstat_listen_port": fchecks["sockstat_listen_port"],
                "sockstat_row": fchecks["sockstat_listen_row"],
            }
            t0 = now_ms()
            sc_rc, sc, sc_out = self.score(
                os.path.join(run_dir, "truth.json"),
                os.path.join(run_dir, "findings.json"),
                os.path.join(run_dir, "score.json"),
            )
            row["timings_ms"]["score"] = now_ms() - t0
            with open(os.path.join(run_dir, "score.txt"), "w", encoding="utf-8") as fh:
                fh.write(sc_out + "\n")
            row["score"] = self.summarize_score(sc_rc, sc, sc_out)
            if kind == "killed":
                # expected-present truth: the pre-kill snapshot as both sides (all
                # sentinels were present when the dump should have captured them)
                exp_truth_path = os.path.join(run_dir, "truth_expected_present.json")
                exp_rc, exp_truth, _ = self.compare(
                    manifest_info["manifest_path"],
                    os.path.join(run_dir, "before.json"),
                    os.path.join(run_dir, "before.json"),
                    exp_truth_path,
                )
                exp_sc_rc, exp_sc, exp_out = self.score(
                    exp_truth_path,
                    os.path.join(run_dir, "findings.json"),
                    os.path.join(run_dir, "score_expected_present.json"),
                )
                with open(os.path.join(run_dir, "score_expected_present.txt"), "w", encoding="utf-8") as fh:
                    fh.write(exp_out + "\n")
                row["score_expected_present"] = self.summarize_score(exp_sc_rc, exp_sc, exp_out)
                row["truth_expected_present"] = {
                    "complete": bool(exp_truth.get("complete")) if exp_truth else False,
                    "compare_rc": exp_rc,
                    "sha256": sha256_file(exp_truth_path) if exp_truth else None,
                }
                vol3_absent = not (fchecks["pslist_pid"] or fchecks["psaux_nonce"] or fchecks["envars_nonce"] or fchecks["sockstat_listen_pid"])
                row["vol3_sentinel_absent"] = vol3_absent
                row["kill_ok"] = bool(row.get("kill", {}).get("ok"))
                row["before_observed_all"] = bool(row["before_observed"]["all"])
                row["after_observed_all"] = bool(row["after_observed"]["all"])
                row["strict_match"] = False
                row["between_match"] = False
                control_ok = (
                    acq_ok
                    and row["kill_ok"]
                    and row["before_observed_all"]
                    and not row["after_observed_all"]
                    and row["truth"]["complete"] is False
                    and vol3_absent
                    and row["score"]["verdict"] != "pass"
                    and row["score_expected_present"]["verdict"] == "fail"
                )
                row["status"] = "control_ok" if control_ok else "failed"
                if not control_ok and not row["error"]:
                    row["error"] = "killed-sentinel control gates failed"
                return self.finish_run(row, run_dir, t_start, fork, label)

            # main run strict/between
            before_all = bool(row["before_observed"]["all"])
            after_all = bool(row["after_observed"]["all"])
            findings_all = bool(fchecks["sentinel_all"])
            verdict = row["score"]["verdict"]
            row["strict_match"] = bool(verdict == "pass" and before_all and after_all and findings_all)
            row["between_match"] = bool(verdict == "pass" and (before_all or after_all) and findings_all)
            row["status"] = "ok" if (
                acq_ok
                and row["truth"]["complete"] is True
                and verdict == "pass"
                and ana_rc == 0
                and row["strict_match"]
            ) else "failed"
            if row["status"] != "ok" and not row["error"]:
                reasons = []
                if not acq_ok:
                    reasons.append("acquire")
                if row["truth"]["complete"] is not True:
                    reasons.append("truth_incomplete")
                if verdict != "pass":
                    reasons.append("score=%s" % verdict)
                if ana_rc != 0:
                    reasons.append("analyze_rc=%s" % ana_rc)
                if not row["strict_match"]:
                    reasons.append("strict_match_false")
                row["error"] = ",".join(reasons)
            return self.finish_run(row, run_dir, t_start, fork, label)
        except Exception as exc:  # noqa: BLE001
            row["status"] = "failed"
            row["error"] = str(exc)
            self.log("%s FAILED: %s" % (label, exc))
            return self.finish_run(row, run_dir, t_start, fork, label)

    def finish_run(self, row: dict, run_dir: str, t_start: int, fork: dict | None, label: str) -> dict:
        row["ended_utc"] = now_utc()
        row["timings_ms"]["total"] = now_ms() - t_start
        # drop the dump after hashing/analysis; keep coverage/inspect/analysis evidence
        acq_dir = os.path.join(run_dir, "acq")
        dump_path = os.path.join(acq_dir, "mem.lime")
        if os.path.isfile(dump_path):
            try:
                row["dump_deleted_bytes"] = os.path.getsize(dump_path)
                os.remove(dump_path)
            except OSError as exc:
                row["dump_delete_error"] = str(exc)
        if os.path.isdir(acq_dir):
            shutil.rmtree(acq_dir, ignore_errors=True)
        # trim vol3 stderr/time noise if empty or huge? keep everything small; drop empty err files
        analysis_dir = os.path.join(run_dir, "analysis")
        if os.path.isdir(analysis_dir):
            for name in os.listdir(analysis_dir):
                p = os.path.join(analysis_dir, name)
                if name.endswith(".err") and os.path.isfile(p) and os.path.getsize(p) == 0:
                    os.remove(p)
        row["teardown"] = self.teardown_fork(fork, label)
        try:
            row["capacity_after"] = {"pool": self.pool_free(), "host": self.host_df()}
        except Exception:  # noqa: BLE001
            pass
        jdump(os.path.join(run_dir, "run.json"), row)
        self.log("%s %s status=%s verdict=%s strict=%s between=%s" % (
            row["kind"], label, row["status"],
            (row.get("score") or {}).get("verdict"),
            row.get("strict_match"), row.get("between_match")))
        return row

    def summarize_analyze(self, ana: dict | None) -> dict | None:
        if not ana:
            return None
        findings = ana.get("findings") or {}
        keys = [
            "banner_match", "banner", "pslist_match", "pslist_rows", "bash_match", "bash_rows",
            "sockstat_match", "sockstat_rows", "malfind_expected", "malfind_match", "malfind_rows",
            "yara_rule_expect", "yara_rules_matched", "yara_rule_hits", "yara_string_hits", "yara_match",
            "yara_x_rules_matched", "yara_x_rule_hits", "yara_x_string_hits", "yara_x_match",
            "yara_agreement", "header_only_guard", "ground_truth_evaluated", "ground_truth_match",
        ]
        out = {k: findings.get(k) for k in keys if k in findings}
        for k in ("volatility_version", "isf_file", "isf_sha256", "rules_file", "rules_sha256",
                  "dump_sha256", "dump_size_bytes", "path", "plugins", "wall_ms", "peak_rss_kb",
                  "plugin_results", "yara", "yara_x"):
            if k in ana:
                out[k] = ana.get(k)
        return out

    def summarize_score(self, rc: int, sc: dict | None, text: str) -> dict:
        out = {"exit_code": rc, "verdict": (sc or {}).get("verdict"), "counts": (sc or {}).get("counts"),
               "reasons": (sc or {}).get("reasons"), "expectations": []}
        for e in (sc or {}).get("expectations", []):
            out["expectations"].append({
                "id": e.get("id"), "kind": e.get("kind"), "channel": e.get("channel"),
                "required": e.get("required"), "verdict": e.get("verdict"), "detail": e.get("detail"),
            })
        return out

    # ---- wrong-answer controls ----------------------------------------
    def run_wrong_controls(self, main_rows: list[dict], fresh: bool) -> dict:
        ok_rows = [r for r in main_rows if r.get("status") == "ok"]
        if len(ok_rows) < 5:
            self.log("wrong-answer controls: fewer than 5 ok main rows (%d)" % len(ok_rows))
        controls = []
        mutations = [
            ("wrong_cmdline_pid", "process_cmdline", "pid", lambda exp: exp.get("pid", 0) + 1, "wrong sentinel process (pid) in expected truth"),
            ("wrong_cmdline_nonce", "process_cmdline", "nonce", lambda exp: "TWIN_SENTINEL_CMDLINE_" + "0" * 32, "wrong sentinel cmdline name/nonce in expected truth"),
            ("wrong_env_nonce", "process_env", "nonce", lambda exp: "TWIN_SENTINEL_ENV_" + "0" * 32, "wrong sentinel env name/nonce in expected truth"),
            ("wrong_socket_port", "socket", "remote", lambda exp: "0.0.0.0:%d" % (int(str(exp.get("remote", "0.0.0.0:0")).split(":")[-1]) + 12345), "wrong sentinel port (remote) in expected truth"),
            ("wrong_socket_pid", "socket", "pid", lambda exp: exp.get("pid", 0) + 1, "wrong sentinel process (pid) on the LISTEN socket in expected truth"),
        ]
        for i, (name, kind, field, mutator, desc) in enumerate(mutations, 1):
            ctrl_dir = os.path.join(RESULTS, "control-wrong-%02d" % i)
            if not fresh and os.path.isfile(os.path.join(ctrl_dir, "result.json")):
                try:
                    prev = jload(os.path.join(ctrl_dir, "result.json"))
                    if prev.get("caught"):
                        controls.append(prev)
                        continue
                except Exception:  # noqa: BLE001
                    pass
            if os.path.isdir(ctrl_dir):
                shutil.rmtree(ctrl_dir)
            os.makedirs(ctrl_dir, exist_ok=True)
            src = ok_rows[(i - 1) % len(ok_rows)] if ok_rows else None
            if src is None:
                result = {"control": name, "expected": "fail", "caught": False, "error": "no ok main row available"}
                jdump(os.path.join(ctrl_dir, "result.json"), result)
                controls.append(result)
                continue
            src_label = src["label"]
            truth = jload(os.path.join(RESULTS, src_label, "truth.json"))
            target = next((e for e in truth.get("expectations", []) if e.get("kind") == kind and e.get("required")), None)
            if target is None:
                result = {"control": name, "source_run": src_label, "expected": "fail", "caught": False, "error": "no %s expectation" % kind}
                jdump(os.path.join(ctrl_dir, "result.json"), result)
                controls.append(result)
                continue
            old = target.get(field)
            target[field] = mutator(target)
            truth_path = os.path.join(ctrl_dir, "truth_wrong.json")
            jdump(truth_path, truth)
            sc_rc, sc, sc_out = self.score(truth_path, os.path.join(RESULTS, src_label, "findings.json"), os.path.join(ctrl_dir, "score.json"))
            with open(os.path.join(ctrl_dir, "score.txt"), "w", encoding="utf-8") as fh:
                fh.write(sc_out + "\n")
            verdict = (sc or {}).get("verdict")
            result = {
                "control": name,
                "description": desc,
                "source_run": src_label,
                "expectation_kind": kind,
                "field": field,
                "original_value": old,
                "wrong_value": target[field],
                "expected": "fail",
                "verdict": verdict,
                "score_exit_code": sc_rc,
                "caught": verdict == "fail",
                "reasons": (sc or {}).get("reasons"),
                "expectations": [
                    {"id": e.get("id"), "kind": e.get("kind"), "verdict": e.get("verdict"), "detail": e.get("detail")}
                    for e in (sc or {}).get("expectations", [])
                ],
            }
            jdump(os.path.join(ctrl_dir, "result.json"), result)
            controls.append(result)
            self.log("wrong control %s: verdict=%s caught=%s" % (name, verdict, result["caught"]))
        # extra probe (not one of the five): wrong local port in the expectation's
        # `local` field. score.py now compares the normalized local port when the
        # expectation carries one, so this negative control must FAIL.
        probe_dir = os.path.join(RESULTS, "control-wrong-extra-local-port")
        os.makedirs(probe_dir, exist_ok=True)
        probe = {"probe": "wrong_local_port_expectation", "expected": "fail"}
        if ok_rows:
            src = ok_rows[0]
            src_label = src["label"]
            truth = jload(os.path.join(RESULTS, src_label, "truth.json"))
            target = next((e for e in truth.get("expectations", []) if e.get("kind") == "socket"), None)
            if target is not None:
                old = target.get("local")
                port = int(str(old).split(":")[-1])
                target["local"] = "0.0.0.0:%d" % ((port + 1) % 65000 + 1024)
                truth_path = os.path.join(probe_dir, "truth_wrong_local.json")
                jdump(truth_path, truth)
                sc_rc, sc, sc_out = self.score(truth_path, os.path.join(RESULTS, src_label, "findings.json"), os.path.join(probe_dir, "score.json"))
                with open(os.path.join(probe_dir, "score.txt"), "w", encoding="utf-8") as fh:
                    fh.write(sc_out + "\n")
                probe.update({
                    "source_run": src_label,
                    "original_local": old,
                    "wrong_local": target["local"],
                    "score_py_verdict": (sc or {}).get("verdict"),
                    "score_py_exit_code": sc_rc,
                    "score_py_catches_local_port": (sc or {}).get("verdict") == "fail",
                    "caught": (sc or {}).get("verdict") == "fail",
                })
        jdump(os.path.join(probe_dir, "result.json"), probe)
        return {"controls": controls, "caught": sum(1 for c in controls if c.get("caught")), "n": len(controls), "extra_local_port_probe": probe}

    # ---- final cleanup / summary --------------------------------------
    def final_cleanup(self, preflight: dict) -> dict:
        marker = self.kill_marker()
        leftovers = self.cleanup_prefix(PREFIX)
        remaining = self.remaining_prefix(PREFIX)
        # verify preserved resources
        machines = {m.get("name"): m for m in self.list_machines()}
        nets = {n.get("name"): n for n in self.list_networks()}
        preserved = {
            "p1_victim_running": machines.get(VICTIM_NAME, {}).get("phase") == "running",
            "p1_c2_running": machines.get(C2_NAME, {}).get("phase") == "running",
            "p1_open_exists": OPEN_NET_NAME in nets,
            "victim_http": self.http_code("http://%s:8080/login.php" % self.victim_ip) if self.victim_ip else "000",
            "beacon_pid": self.guest_ok(self.victim_ip, "pgrep -x beacon | head -1 || true\n", timeout=15).strip() if self.victim_ip else "",
            "victim_marker_cleaned": marker,
        }
        cleanup = {
            "schema": "twin-efix5-cleanup-v1",
            "generated_utc": now_utc(),
            "per_run_created": self.created,
            "per_run_removed": self.removed,
            "final_cleanup": leftovers,
            "remaining_efix5": remaining,
            "preserved": preserved,
            "pool_after": self.pool_free(),
            "host_after": self.host_df(),
        }
        jdump(os.path.join(RESULTS, "cleanup.json"), cleanup)
        return cleanup

    def summarize(self, preflight: dict, rows: list[dict], controls: dict, cleanup: dict, extra: dict) -> dict:
        main = [r for r in rows if r["kind"] == "main"]
        killed = [r for r in rows if r["kind"] == "killed"]
        nosent = [r for r in rows if r["kind"] == "no-sentinel"]

        def count(pred, items):
            return sum(1 for r in items if pred(r))

        def gate(name, pred, items=None):
            items = items if items is not None else main
            return {"name": name, "pass": count(pred, items), "n": len(items), "fail": len(items) - count(pred, items)}

        gates = [
            gate("acquire_hash_match", lambda r: bool((r.get("acquire") or {}).get("hash_match"))),
            gate("acquire_marker_ok", lambda r: bool((r.get("acquire") or {}).get("provenance_marker_ok"))),
            gate("coverage_ok_full_zero", lambda r: bool((r.get("acquire") or {}).get("coverage_ok")) and (r.get("acquire") or {}).get("full_zero") is True),
            gate("truth_complete", lambda r: bool((r.get("truth") or {}).get("complete"))),
            gate("sentinel_pslist_pid", lambda r: bool((r.get("findings_checks") or {}).get("pslist_pid"))),
            gate("sentinel_psaux_nonce", lambda r: bool((r.get("findings_checks") or {}).get("psaux_nonce"))),
            gate("sentinel_envars_nonce", lambda r: bool((r.get("findings_checks") or {}).get("envars_nonce"))),
            gate("sentinel_yara_tmpfs", lambda r: bool((r.get("findings_checks") or {}).get("yara_tmpfs"))),
            gate("sentinel_sockstat_listen_port", lambda r: bool((r.get("findings_checks") or {}).get("sockstat_listen_port"))),
            gate("score_pass", lambda r: (r.get("score") or {}).get("verdict") == "pass"),
            gate("strict_match", lambda r: bool(r.get("strict_match"))),
            gate("between_match", lambda r: bool(r.get("between_match"))),
            gate("banner_match", lambda r: bool((r.get("analyze") or {}).get("banner_match"))),
            gate("bash_match", lambda r: bool((r.get("analyze") or {}).get("bash_match"))),
            gate("malfind_match_empty", lambda r: bool((r.get("analyze") or {}).get("malfind_match"))),
            gate("yara_match", lambda r: bool((r.get("analyze") or {}).get("yara_match"))),
            gate("yara_x_match", lambda r: bool((r.get("analyze") or {}).get("yara_x_match"))),
            gate("yara_agreement", lambda r: bool((r.get("analyze") or {}).get("yara_agreement"))),
            gate("ground_truth_match", lambda r: bool((r.get("analyze") or {}).get("ground_truth_match"))),
            gate("isolation_fresh_net_egress_none", lambda r: bool((r.get("fork") or {}).get("isolation_ok"))),
        ]

        def stats(values):
            vals = sorted(v for v in values if isinstance(v, (int, float)))
            if not vals:
                return None
            return {"n": len(vals), "min": vals[0], "median": statistics.median(vals), "max": vals[-1]}

        timings = {
            "fork_ms": stats([(r.get("timings_ms") or {}).get("fork") for r in main]),
            "acquire_ms": stats([(r.get("acquire") or {}).get("wall_ms") for r in main]),
            "copyout_ms": stats([(r.get("acquire") or {}).get("copyout_ms") for r in main]),
            "analyze_ms": stats([(r.get("timings_ms") or {}).get("analyze") for r in main]),
            "total_ms": stats([(r.get("timings_ms") or {}).get("total") for r in main]),
        }
        summary = {
            "schema": "twin-efix5-summary-v1",
            "generated_utc": now_utc(),
            "experiment": "E-FIX-5",
            "commit": extra.get("commit"),
            "twin": preflight.get("twin"),
            "tools": preflight.get("tools"),
            "lab": preflight.get("lab"),
            "point": (extra.get("main_point_ids") or [None])[0] if len(extra.get("main_point_ids") or []) == 1 else extra.get("point"),
            "main_point_ids": extra.get("main_point_ids"),
            "last_capture": extra.get("point"),
            "last_capture_meta": extra.get("capture"),
            "n_main": len(main),
            "main_status": {
                "ok": count(lambda r: r.get("status") == "ok", main),
                "failed": count(lambda r: r.get("status") != "ok", main),
            },
            "gates": gates,
            "timings_ms": timings,
            "controls": {
                "wrong_answers": {
                    "n": controls.get("n", 0),
                    "caught": controls.get("caught", 0),
                    "controls": controls.get("controls", []),
                    "extra_local_port_probe": controls.get("extra_local_port_probe"),
                },
                "killed_sentinels": {
                    "n": len(killed),
                    "pass": count(lambda r: r.get("status") == "control_ok", killed),
                    "rows": [
                        {
                            "label": r["label"],
                            "status": r.get("status"),
                            "seed": r.get("seed"),
                            "before_observed_all": r.get("before_observed_all"),
                            "after_observed_all": r.get("after_observed_all"),
                            "truth_complete": (r.get("truth") or {}).get("complete"),
                            "truth_errors": (r.get("truth") or {}).get("errors"),
                            "vol3_sentinel_absent": r.get("vol3_sentinel_absent"),
                            "standard_score_verdict": (r.get("score") or {}).get("verdict"),
                            "expected_present_verdict": (r.get("score_expected_present") or {}).get("verdict"),
                            "findings_checks": r.get("findings_checks"),
                        }
                        for r in killed
                    ],
                },
                "no_sentinel": {
                    "n": len(nosent),
                    "sentinel_process": None,
                    "excluded_from_sentinel_gate": True,
                    "rows": [
                        {
                            "label": r["label"],
                            "status": r.get("status"),
                            "seed": r.get("seed"),
                            "sentinel_process": r.get("sentinel_process"),
                            "sentinel_port": r.get("sentinel_port"),
                            "acquire_ok": r.get("acquire_ok"),
                            "analyze_rc": r.get("analyze_rc"),
                            "analyze": {
                                k: (r.get("analyze") or {}).get(k)
                                for k in ("banner_match", "pslist_match", "bash_match", "malfind_match",
                                          "yara_match", "yara_x_match", "yara_agreement", "ground_truth_match")
                            },
                        }
                        for r in nosent
                    ],
                },
            },
            "rows": rows,
            "cleanup": cleanup,
            "legacy_oracle_v1": {
                "note": "existing results/boxd/analysis.csv ep-aa-001..020 scored by scenario/fixtures/oracle/score_legacy_analysis.py; kept separate, never merged with E-FIX-5",
                "rows": 20,
                "full_match": 15,
                "sockstat": 15,
                "failed_rows": ["ep-aa-004", "ep-aa-005", "ep-aa-016", "ep-aa-017", "ep-aa-019"],
            },
        }
        jdump(os.path.join(RESULTS, "results.json"), summary)
        self.write_csv(rows)
        self.write_md(summary)
        return summary

    def write_csv(self, rows: list[dict]) -> None:
        cols = [
            "label", "kind", "seed", "status", "fixture_id", "manifest_sha256", "yara_sha256",
            "cmdline_pid", "env_pid", "listener_name", "listener_port", "listener_pid",
            "fork_isolation_ok", "acq_tool", "acq_full_zero", "acq_hash_match", "acq_marker_ok",
            "acq_coverage_ok", "acq_coverage", "acq_size_bytes", "acq_sha256", "truth_complete",
            "pslist_pid", "psaux_nonce", "envars_nonce", "yara_tmpfs", "sockstat_listen_pid",
            "sockstat_listen_port", "score_verdict", "strict_match", "between_match",
            "banner_match", "pslist_match", "bash_match", "sockstat_match", "malfind_match",
            "yara_match", "yara_x_match", "yara_agreement", "ground_truth_match",
            "vol3_sentinel_absent", "standard_verdict_killed", "expected_present_verdict_killed",
            "analyze_rc", "acquire_ms", "copyout_ms", "analyze_ms", "total_ms", "error",
        ]
        path = os.path.join(RESULTS, "summary.csv")
        with open(path, "w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for r in rows:
                acq = r.get("acquire") or {}
                fc = r.get("findings_checks") or {}
                ana = r.get("analyze") or {}
                sen = r.get("sentinels") or {}
                lis = r.get("listener") or {}
                tim = r.get("timings_ms") or {}
                w.writerow({
                    "label": r.get("label"),
                    "kind": r.get("kind"),
                    "seed": r.get("seed"),
                    "status": r.get("status"),
                    "fixture_id": sen.get("fixture_id"),
                    "manifest_sha256": sen.get("manifest_sha256"),
                    "yara_sha256": sen.get("yara_sha256"),
                    "cmdline_pid": sen.get("cmdline_pid"),
                    "env_pid": sen.get("env_pid"),
                    "listener_name": lis.get("name"),
                    "listener_port": lis.get("port"),
                    "listener_pid": lis.get("pid"),
                    "fork_isolation_ok": (r.get("fork") or {}).get("isolation_ok"),
                    "acq_tool": acq.get("tool"),
                    "acq_full_zero": acq.get("full_zero"),
                    "acq_hash_match": acq.get("hash_match"),
                    "acq_marker_ok": acq.get("provenance_marker_ok"),
                    "acq_coverage_ok": acq.get("coverage_ok"),
                    "acq_coverage": (acq.get("coverage") or {}).get("coverage"),
                    "acq_size_bytes": acq.get("size_bytes"),
                    "acq_sha256": acq.get("sha256_out_of_fork"),
                    "truth_complete": (r.get("truth") or {}).get("complete"),
                    "pslist_pid": fc.get("pslist_pid"),
                    "psaux_nonce": fc.get("psaux_nonce"),
                    "envars_nonce": fc.get("envars_nonce"),
                    "yara_tmpfs": fc.get("yara_tmpfs"),
                    "sockstat_listen_pid": fc.get("sockstat_listen_pid"),
                    "sockstat_listen_port": fc.get("sockstat_listen_port"),
                    "score_verdict": (r.get("score") or {}).get("verdict"),
                    "strict_match": r.get("strict_match"),
                    "between_match": r.get("between_match"),
                    "banner_match": ana.get("banner_match"),
                    "pslist_match": ana.get("pslist_match"),
                    "bash_match": ana.get("bash_match"),
                    "sockstat_match": ana.get("sockstat_match"),
                    "malfind_match": ana.get("malfind_match"),
                    "yara_match": ana.get("yara_match"),
                    "yara_x_match": ana.get("yara_x_match"),
                    "yara_agreement": ana.get("yara_agreement"),
                    "ground_truth_match": ana.get("ground_truth_match"),
                    "vol3_sentinel_absent": r.get("vol3_sentinel_absent"),
                    "standard_verdict_killed": (r.get("score") or {}).get("verdict") if r.get("kind") == "killed" else "",
                    "expected_present_verdict_killed": (r.get("score_expected_present") or {}).get("verdict") if r.get("kind") == "killed" else "",
                    "analyze_rc": r.get("analyze_rc"),
                    "acquire_ms": acq.get("wall_ms"),
                    "copyout_ms": acq.get("copyout_ms"),
                    "analyze_ms": tim.get("analyze"),
                    "total_ms": tim.get("total"),
                    "error": r.get("error"),
                })

    def write_md(self, summary: dict) -> None:
        main = [r for r in summary["rows"] if r["kind"] == "main"]
        lines = []
        lines.append("# E-FIX-5 — sentinels + external before/after truth on twin-b EFI\n")
        lines.append("- Generated: %s UTC" % summary["generated_utc"])
        lines.append("- Commit: `%s`; twin binary sha256 `%s`" % (summary.get("commit"), (summary.get("twin") or {}).get("sha256")))
        point_txt = summary.get("point") if isinstance(summary.get("point"), str) else (summary.get("point") or {}).get("point_id")
        lines.append("- Victim: %s (%s); main point `%s` (main_point_ids=%s); acquisition tool: twin-memcap %s (full-zero)" % (
            (summary.get("lab") or {}).get("victim", {}).get("name"),
            (summary.get("lab") or {}).get("victim", {}).get("ip"),
            point_txt, summary.get("main_point_ids"),
            (summary.get("tools") or {}).get("twin-memcap", {}).get("version")))
        lines.append("- N main runs: %d (ok %d, failed %d)" % (
            summary["n_main"], summary["main_status"]["ok"], summary["main_status"]["failed"]))
        lines.append("")
        lines.append("## Gates (main runs)\n")
        lines.append("| Gate | Pass | N | Fail |")
        lines.append("|---|---:|---:|---:|")
        for g in summary["gates"]:
            lines.append("| %s | %d | %d | %d |" % (g["name"], g["pass"], g["n"], g["fail"]))
        lines.append("")
        lines.append("## Controls\n")
        wa = summary["controls"]["wrong_answers"]
        lines.append("- Wrong-answer controls: **%d/%d caught (FAIL)**" % (wa["caught"], wa["n"]))
        for c in wa["controls"]:
            lines.append("  - `%s` (%s): expected=%s verdict=%s caught=%s" % (
                c.get("control"), c.get("description"), c.get("expected"), c.get("verdict"), c.get("caught")))
        probe = wa.get("extra_local_port_probe") or {}
        if probe:
            lines.append("  - extra probe (not one of the five): wrong local port in expectation -> score.py verdict `%s` (catches=%s; expected FAIL, score.py compares the normalized local port)." % (
                probe.get("score_py_verdict"), probe.get("score_py_catches_local_port")))
        ks = summary["controls"]["killed_sentinels"]
        lines.append("- Killed-sentinel controls: **%d/%d pass** (truth incomplete/absent, Vol3 absent, standard score != pass, expected-present score FAIL)" % (ks["pass"], ks["n"]))
        for r in ks["rows"]:
            lines.append("  - `%s`: status=%s truth_complete=%s errors=%s vol3_absent=%s standard=%s expected_present=%s" % (
                r.get("label"), r.get("status"), r.get("truth_complete"), r.get("truth_errors"),
                r.get("vol3_sentinel_absent"), r.get("standard_score_verdict"), r.get("expected_present_verdict")))
        ns = summary["controls"]["no_sentinel"]
        lines.append("- No-sentinel control: **%d/%d**, sentinel_process=null, excluded from sentinel gate" % (
            sum(1 for r in ns["rows"] if r.get("status") == "control_ok"), ns["n"]))
        lines.append("")
        lines.append("## Per-run rows (main)\n")
        lines.append("| Run | Seed | Fixture | Acq | Truth | pslist | psaux | env | YARA tmpfs | LISTEN | Score | strict | between | banner/bash/malfind/YARA/YARA-X/agreement |")
        lines.append("|---|---:|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for r in main:
            fc = r.get("findings_checks") or {}
            ana = r.get("analyze") or {}
            sen = r.get("sentinels") or {}
            lines.append("| %s | %s | %s | %s/%s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s/%s/%s/%s/%s/%s |" % (
                r.get("label"), r.get("seed"), sen.get("fixture_id"),
                (r.get("acquire") or {}).get("hash_match"), (r.get("acquire") or {}).get("provenance_marker_ok"),
                (r.get("truth") or {}).get("complete"),
                fc.get("pslist_pid"), fc.get("psaux_nonce"), fc.get("envars_nonce"),
                fc.get("yara_tmpfs"), fc.get("sockstat_listen_port"),
                (r.get("score") or {}).get("verdict"), r.get("strict_match"), r.get("between_match"),
                ana.get("banner_match"), ana.get("bash_match"), ana.get("malfind_match"),
                ana.get("yara_match"), ana.get("yara_x_match"), ana.get("yara_agreement")))
        lines.append("")
        lines.append("## Cleanup\n")
        lines.append("```json")
        lines.append(json.dumps(summary["cleanup"], indent=2))
        lines.append("```")
        lines.append("")
        lines.append("Legacy oracle v1 (kept separate, never merged): 15/20 full match; sockstat 15/20; failed rows ep-aa-004, ep-aa-005, ep-aa-016, ep-aa-017, ep-aa-019.")
        lines.append("")
        with open(os.path.join(RESULTS, "summary.md"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")

    # ---- main ----------------------------------------------------------
    def run(self) -> int:
        fresh = self.args.fresh
        self.log("=== E-FIX-5 start (runs=%d, fresh=%s) ===" % (self.args.runs, fresh))
        if fresh:
            self.kill_marker()
            leftovers = self.cleanup_prefix(PREFIX, remove_points=True)
            if any(leftovers.get(k) for k in ("machines_removed", "points_removed", "disks_removed", "networks_removed")):
                self.log("fresh: cleaned leftover efix5 resources: %s" % leftovers)
        else:
            reuse = False
            if os.path.isfile(self.capture_path):
                try:
                    point_id = jload(self.capture_path).get("point_id")
                    reuse = bool(point_id) and run_cmd([VX, "point", "get", point_id, "--json"], timeout=30, env=ENV).returncode == 0
                except Exception:  # noqa: BLE001
                    reuse = False
            if not reuse:
                self.kill_marker()
                leftovers = self.cleanup_prefix(PREFIX, remove_points=True)
                if any(leftovers.get(k) for k in ("machines_removed", "points_removed", "disks_removed", "networks_removed")):
                    self.log("cleaned leftover efix5 resources: %s" % leftovers)
        preflight = self.preflight()
        self.log("preflight ok: twin sha=%s pool_free=%s GiB host_free=%s GiB" % (
            preflight["twin"]["sha256"][:16], preflight["pool_before"].get("free_est_gib"), preflight["host_before"].get("free_gib")))
        cap = self.ensure_point(fresh)
        point = {"point_id": self.point_id, "of_machine": self.victim_id, "marker_token": cap.get("marker_token"),
                 "marker_pid": cap.get("marker_pid"), "marker_file": cap.get("marker_file"),
                 "capture_pause_ms": cap.get("capture_pause_ms"), "point_ready_ms": cap.get("point_ready_ms")}
        rows: list[dict] = []
        for i in range(1, self.args.runs + 1):
            label = "run-%02d" % i
            seed = self.args.seed_start + i
            rows.append(self.run_case(label, "main", seed, fresh))
        for i in range(1, self.args.killed_controls + 1):
            label = "control-killed-%02d" % i
            seed = self.args.killed_seed_start + i
            rows.append(self.run_case(label, "killed", seed, fresh))
        for i in range(1, self.args.no_sentinel_controls + 1):
            label = "control-nosentinel" if i == 1 else "control-nosentinel-%02d" % i
            seed = self.args.nosentinel_seed_start + i
            rows.append(self.run_case(label, "no-sentinel", seed, fresh))
        main_rows = [r for r in rows if r["kind"] == "main"]
        controls = self.run_wrong_controls(main_rows, fresh) if self.args.wrong_controls else {"controls": [], "caught": 0, "n": 0}
        cleanup = self.final_cleanup(preflight)
        main_point_ids = sorted({r["fork"]["point_id"] for r in rows if r["kind"] == "main" and (r.get("fork") or {}).get("point_id")})
        extra = {
            "commit": self.args.commit or "",
            "point": point,
            "main_point_ids": main_point_ids,
            "capture": {k: cap.get(k) for k in ("point_id", "marker_pid", "marker_file", "marker_token",
                                                 "capture_pause_ms", "point_ready_ms", "victim_http_after_capture")},
        }
        summary = self.summarize(preflight, rows, controls, cleanup, extra)
        self.log("=== E-FIX-5 done: main ok=%d/%d, wrong=%d/%d, killed=%d/%d ===" % (
            summary["main_status"]["ok"], summary["n_main"],
            controls.get("caught", 0), controls.get("n", 0),
            summary["controls"]["killed_sentinels"]["pass"], summary["controls"]["killed_sentinels"]["n"]))
        return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="E-FIX-5 sentinels + external truth + strict scoring on twin-b EFI")
    ap.add_argument("--runs", type=int, default=20)
    ap.add_argument("--seed-start", type=int, default=1000)
    ap.add_argument("--killed-controls", type=int, default=3)
    ap.add_argument("--killed-seed-start", type=int, default=3000)
    ap.add_argument("--no-sentinel-controls", type=int, default=1)
    ap.add_argument("--nosentinel-seed-start", type=int, default=4000)
    ap.add_argument("--wrong-controls", type=int, default=1)
    ap.add_argument("--fresh", action="store_true", help="ignore existing results/point, clean everything efix5 and start over")
    ap.add_argument("--commit", default=os.environ.get("EFIX5_COMMIT", ""))
    ap.add_argument("--min-pool-gib", type=float, default=8.0)
    ap.add_argument("--min-disk-gib", type=float, default=8.0)
    ap.add_argument("--prefix", default=PREFIX)
    args = ap.parse_args(argv)
    lab = Efix5(args)
    return lab.run()


if __name__ == "__main__":
    raise SystemExit(main())
