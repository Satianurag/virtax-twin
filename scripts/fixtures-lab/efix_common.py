#!/usr/bin/env python3
"""Common helpers for the fixtures lab experiments (E-FIX-1..4, 6) on a boxd virtax host.

Runs on the boxd host (twin-b). Uses the `vx` CLI, host->guest SSH with the
EFI seed key (~/.ssh/twin_efi) and python3 stdlib only. All resources created
by the lab are named with an `efix` prefix so cleanup only ever touches our
own machines, disks, points and networks.

Environment overrides:
  EFIX_FIXTURES   fixture dir on the host (default ~/fixtures-lab/fixtures)
  EFIX_RESULTS    results dir on the host (default ~/fixtures-lab/results)
  EFIX_BASE_DISK  base EFI boot disk name (default p1-efi-base)
  EFIX_BASE_SEED  base EFI seed disk name (default p1-efi-seed-base)
  EFIX_VICTIM     victim machine name (default efix-victim)
  EFIX_NET        victim network name (default efix-net)
  EFIX_VX         vx binary (default ~/.local/bin/vx)
  EFIX_SSH_KEY    guest SSH key (default ~/.ssh/twin_efi)
  VIRTAX_API / VIRTAX_API_KEY  default to host primary IP / ~/.virtax-api-key
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import io
import json
import os
import socket
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request

HOME = os.path.expanduser("~")
VX = os.environ.get("EFIX_VX", os.path.join(HOME, ".local/bin/vx"))
SSH_KEY = os.environ.get("EFIX_SSH_KEY", os.path.join(HOME, ".ssh/twin_efi"))
FIXTURES_DIR = os.environ.get("EFIX_FIXTURES", os.path.join(HOME, "fixtures-lab/fixtures"))
RESULTS_DIR = os.environ.get("EFIX_RESULTS", os.path.join(HOME, "fixtures-lab/results"))
BASE_DISK_NAME = os.environ.get("EFIX_BASE_DISK", "p1-efi-base")
BASE_SEED_NAME = os.environ.get("EFIX_BASE_SEED", "p1-efi-seed-base")
VICTIM_NAME = os.environ.get("EFIX_VICTIM", "efix-victim")
VICTIM_NET_NAME = os.environ.get("EFIX_NET", "efix-net")
JOURNAL_PORT = int(os.environ.get("EFIX_JOURNAL_PORT", "8787"))
PREFIX = "efix"


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_ms() -> int:
    return int(time.time() * 1000)


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def host_ip() -> str:
    if os.environ.get("VIRTAX_API"):
        return os.environ["VIRTAX_API"]
    out = subprocess.run(["hostname", "-I"], capture_output=True, text=True, check=True).stdout.split()
    return out[0]


def vx_env() -> dict:
    env = os.environ.copy()
    env["PATH"] = os.path.join(HOME, ".local/bin") + os.pathsep + os.path.join(HOME, "bin") + os.pathsep + env.get("PATH", "")
    env.setdefault("VIRTAX_API", host_ip())
    key_path = os.path.join(HOME, ".virtax-api-key")
    if "VIRTAX_API_KEY" not in env and os.path.exists(key_path):
        env["VIRTAX_API_KEY"] = open(key_path, encoding="utf-8").read().strip()
    return env


def run_cmd(cmd: list[str], input_text: str | None = None, timeout: int = 180, env: dict | None = None):
    return subprocess.run(
        cmd,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env if env is not None else vx_env(),
    )


def http_json(ip: str, method: str, path: str, body: dict | None = None, timeout: float = 10.0, port: int = JOURNAL_PORT):
    url = "http://%s:%d%s" % (ip, port, path)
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


class Lab:
    def __init__(self, experiment: str, results_dir: str | None = None, log_file: str | None = None):
        self.experiment = experiment
        self.results_dir = results_dir or os.path.join(RESULTS_DIR, experiment)
        os.makedirs(self.results_dir, exist_ok=True)
        self.log_path = log_file or os.path.join(self.results_dir, "run.log")
        self.env = vx_env()
        self.ssh_base = [
            "ssh",
            "-i",
            SSH_KEY,
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "BatchMode=yes",
        ]
        self.resources: dict[str, list[str]] = {"machines": [], "disks": [], "points": [], "networks": []}

    # ---- logging -------------------------------------------------------
    def log(self, msg: str) -> None:
        line = "[%s] %s" % (utc_now(), msg)
        print(line, flush=True)
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    def write_json(self, name: str, obj) -> str:
        path = os.path.join(self.results_dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=2, sort_keys=False)
            fh.write("\n")
        return path

    def write_text(self, name: str, text: str) -> str:
        path = os.path.join(self.results_dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    # ---- vx ------------------------------------------------------------
    def vx(self, *args: str, timeout: int = 180, retries: int = 2) -> str:
        last = None
        for attempt in range(retries + 1):
            proc = run_cmd([VX, *args], timeout=timeout, env=self.env)
            if proc.returncode == 0:
                return proc.stdout
            last = proc
            if attempt < retries:
                time.sleep(0.5)
        raise RuntimeError("vx %s failed rc=%s stderr=%s" % (" ".join(args), last.returncode, last.stderr.strip()))

    def vx_json(self, *args: str, timeout: int = 180, retries: int = 2):
        out = self.vx(*args, "--json", timeout=timeout, retries=retries)
        return json.loads(out)

    def list_machines(self):
        return self.vx_json("machine", "list").get("machines", [])

    def list_points(self):
        return self.vx_json("point", "list").get("points", [])

    def list_disks(self):
        return self.vx_json("disk", "list").get("disks", [])

    def list_networks(self):
        return self.vx_json("network", "list").get("networks", [])

    def find_disk(self, name: str):
        for d in self.list_disks():
            if d.get("name") == name:
                return d
        return None

    def find_machine(self, name: str):
        for m in self.list_machines():
            if m.get("name") == name:
                return m
        return None

    def find_network(self, name: str):
        for n in self.list_networks():
            if n.get("name") == name:
                return n
        return None

    # ---- guest ssh -----------------------------------------------------
    def gssh_raw(self, ip: str, remote_cmd: str, input_text: str | None = None, timeout: int = 90):
        cmd = [*self.ssh_base, "twin@%s" % ip, remote_cmd]
        return run_cmd(cmd, input_text=input_text, timeout=timeout, env=self.env)

    def gssh(self, ip: str, script: str, timeout: int = 90):
        """Run a bash script as root in the guest (stdin to sudo bash -s)."""
        return self.gssh_raw(ip, "sudo bash -s", input_text=script, timeout=timeout)

    def gssh_ok(self, ip: str, script: str, timeout: int = 90) -> str:
        proc = self.gssh(ip, script, timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError("guest %s script failed rc=%s stdout=%r stderr=%r" % (ip, proc.returncode, proc.stdout[-400:], proc.stderr[-400:]))
        return proc.stdout

    def wait_ssh(self, ip: str, timeout: int = 90) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                proc = self.gssh(ip, "true", timeout=10)
                if proc.returncode == 0:
                    return True
            except subprocess.TimeoutExpired:
                pass
            time.sleep(0.5)
        return False

    def wait_http(self, ip: str, timeout: int = 45) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                status, body = http_json(ip, "GET", "/health", timeout=2.0)
                if status == 200 and body.get("ok") is True:
                    return True
            except Exception:
                pass
            time.sleep(0.3)
        return False

    # ---- fixtures install on victim -----------------------------------
    def _fixtures_tarball(self) -> bytes:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for root, _dirs, files in os.walk(FIXTURES_DIR):
                for name in sorted(files):
                    if name.endswith(".pyc") or "__pycache__" in root:
                        continue
                    full = os.path.join(root, name)
                    rel = os.path.relpath(full, FIXTURES_DIR)
                    tar.add(full, arcname=rel)
        return buf.getvalue()

    def install_fixtures(self, ip: str) -> None:
        data = self._fixtures_tarball()
        b64 = base64.b64encode(data).decode("ascii")
        script = (
            "set -euo pipefail\n"
            "rm -rf /opt/fixtures\n"
            "mkdir -p /opt/fixtures\n"
            "base64 -d > /tmp/fixtures.tgz <<'B64'\n" + b64 + "\nB64\n"
            "tar xzf /tmp/fixtures.tgz -C /opt/fixtures\n"
            "rm -f /tmp/fixtures.tgz\n"
            "chmod +x /opt/fixtures/journal_app/*.py /opt/fixtures/causal/*.py 2>/dev/null || true\n"
            "mkdir -p /var/lib/journal && chmod 700 /var/lib/journal\n"
            "cat > /etc/systemd/system/journal-fixture.service <<'EOF'\n"
            "[Unit]\n"
            "Description=Virtax Twin journal fixture (unpatched)\n"
            "After=network-online.target\n"
            "Wants=network-online.target\n"
            "[Service]\n"
            "Type=simple\n"
            "ExecStart=/usr/bin/python3 /opt/fixtures/journal_app/journal_app.py --host 0.0.0.0 --port %d --journal /var/lib/journal/journal.log\n"
            "Restart=no\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
            "EOF\n"
            "cat > /etc/systemd/system/journal-fixture-patched.service <<'EOF'\n"
            "[Unit]\n"
            "Description=Virtax Twin journal fixture (patched dedupe-by-id)\n"
            "After=network-online.target\n"
            "Wants=network-online.target\n"
            "[Service]\n"
            "Type=simple\n"
            "ExecStart=/usr/bin/python3 /opt/fixtures/journal_app/journal_app.py --host 0.0.0.0 --port %d --journal /var/lib/journal/journal.log --dedupe-by-id\n"
            "Restart=no\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
            "EOF\n"
            "systemctl daemon-reload\n"
            "systemctl enable journal-fixture.service >/dev/null 2>&1 || true\n"
            "echo FIXTURES_INSTALLED\n" % (JOURNAL_PORT, JOURNAL_PORT)
        )
        out = self.gssh_ok(ip, script, timeout=90)
        if "FIXTURES_INSTALLED" not in out:
            raise RuntimeError("fixtures install failed: %r" % out)

    def reset_victim_journal(self, ip: str) -> None:
        script = (
            "set -euo pipefail\n"
            "systemctl stop journal-fixture-patched.service 2>/dev/null || true\n"
            "systemctl stop journal-fixture.service 2>/dev/null || true\n"
            "rm -f /var/lib/journal/journal.log\n"
            "mkdir -p /var/lib/journal && chmod 700 /var/lib/journal\n"
            "systemctl start journal-fixture.service\n"
            "echo RESET_OK\n"
        )
        out = self.gssh_ok(ip, script, timeout=60)
        if "RESET_OK" not in out:
            raise RuntimeError("reset journal failed: %r" % out)
        if not self.wait_http(ip, timeout=30):
            raise RuntimeError("journal_app not healthy after reset on %s" % ip)

    def switch_to_patched(self, ip: str) -> None:
        script = (
            "set -euo pipefail\n"
            "systemctl stop journal-fixture.service 2>/dev/null || true\n"
            "systemctl start journal-fixture-patched.service\n"
            "sleep 0.2\n"
            "ps -eo args | grep '[j]ournal_app.py' || true\n"
            "echo PATCHED_OK\n"
        )
        out = self.gssh_ok(ip, script, timeout=60)
        if "PATCHED_OK" not in out or "--dedupe-by-id" not in out:
            raise RuntimeError("patched switch failed: %r" % out)
        if not self.wait_http(ip, timeout=30):
            raise RuntimeError("patched journal_app not healthy on %s" % ip)

    def restart_journal(self, ip: str) -> None:
        out = self.gssh_ok(ip, "systemctl restart journal-fixture.service && echo RESTART_OK\n", timeout=60)
        if "RESTART_OK" not in out:
            raise RuntimeError("restart journal failed: %r" % out)
        if not self.wait_http(ip, timeout=30):
            raise RuntimeError("journal_app not healthy after restart on %s" % ip)

    def journal_sha(self, ip: str) -> dict:
        script = (
            "if [ -f /var/lib/journal/journal.log ]; then\n"
            "  echo \"SHA=$(sha256sum /var/lib/journal/journal.log | awk '{print $1}')\"\n"
            "  echo \"BYTES=$(stat -c %s /var/lib/journal/journal.log)\"\n"
            "else\n"
            "  echo SHA=absent\n  echo BYTES=0\n"
            "fi\n"
        )
        out = self.gssh_ok(ip, script, timeout=30)
        res = {}
        for line in out.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                res[k.strip()] = v.strip()
        return {"sha256": res.get("SHA"), "bytes": int(res.get("BYTES", "0"))}

    def journal_contains(self, ip: str, needle: str) -> bool:
        script = "grep -q -- %s /var/lib/journal/journal.log && echo FOUND || echo ABSENT\n" % json.dumps(needle)
        out = self.gssh_ok(ip, script, timeout=30)
        return "FOUND" in out

    def guest_identity(self, ip: str) -> dict:
        script = (
            "IFACE=$(ip -o link show 2>/dev/null | awk -F': ' '$2!=\"lo\"{print $2; exit}')\n"
            "echo HOSTNAME=$(hostname)\n"
            "echo MACHINE_ID=$(cat /etc/machine-id 2>/dev/null || echo none)\n"
            "echo IFACE=${IFACE:-none}\n"
            "echo MAC=$(cat /sys/class/net/${IFACE:-lo}/address 2>/dev/null || echo none)\n"
            "echo ADDR=$(ip -4 -o addr show ${IFACE:-lo} 2>/dev/null | awk '{print $4}' | head -1)\n"
            "echo PID=$(systemctl show -p MainPID --value journal-fixture.service 2>/dev/null || echo 0)\n"
            "echo BOOT_ID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo none)\n"
        )
        out = self.gssh_ok(ip, script, timeout=30)
        res = {}
        for line in out.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                res[k.strip().lower()] = v.strip()
        return res

    def machine_disks(self, machine_id: str) -> dict:
        info = self.vx_json("machine", "get", machine_id)
        out = {}
        for dev in info.get("shape", {}).get("devices", []):
            if dev.get("kind") == "block":
                out[dev["name"]] = dev["disk"]
        return out

    def guest_file_exists(self, ip: str, path: str) -> bool:
        out = self.gssh_ok(ip, "test -f %s && echo YES || echo NO\n" % json.dumps(path), timeout=20)
        return "YES" in out

    def guest_curl_code(self, ip: str, url: str, timeout_s: int = 3) -> int:
        script = "curl -s -m %d -o /dev/null -w '%%{http_code}' %s 2>/dev/null || true; echo\n" % (timeout_s, json.dumps(url))
        out = self.gssh_ok(ip, script, timeout=timeout_s + 15)
        txt = out.strip().splitlines()[-1].strip() if out.strip() else "000"
        try:
            return int(txt)
        except ValueError:
            return 0

    # ---- machines / points / disks / nets -----------------------------
    def make_net(self, name: str) -> str:
        net = self.vx_json("network", "create", "--name", name)
        nid = net["id"]
        self.resources["networks"].append(nid)
        return nid

    def point_disks(self, point_id: str) -> dict:
        info = self.vx_json("point", "get", point_id)
        return {d["name"]: d["disk"] for d in info.get("disks", [])}

    def capture(self, machine_id: str, name: str) -> dict:
        t0 = now_ms()
        cap = self.vx_json("machine", "capture", machine_id, "--name", name)
        point_id = cap["id"]
        t1 = now_ms()
        self.vx("point", "wait", point_id)
        t2 = now_ms()
        try:
            self.vx("point", "pin", point_id)
        except Exception:
            pass
        self.resources["points"].append(point_id)
        disks = self.point_disks(point_id)
        return {"point": point_id, "capture_ms": t1 - t0, "ready_ms": t2 - t1, "disks": disks}

    def copy_disk(self, disk_id: str, name: str) -> str:
        rec = self.vx_json("disk", "copy", disk_id, "--name", name)
        did = rec["id"]
        self.vx("disk", "wait", did)
        self.resources["disks"].append(did)
        return did

    def machine_ip(self, machine_id: str) -> str:
        info = self.vx_json("machine", "get", machine_id)
        for dev in info.get("shape", {}).get("devices", []):
            if dev.get("kind") == "net":
                return dev["address"]
        raise RuntimeError("machine %s has no net address" % machine_id)

    def machine_phase(self, machine_id: str) -> str:
        info = self.vx_json("machine", "get", machine_id)
        return info.get("phase")

    def fork(self, point_id: str, point_disks: dict, name: str, net_id: str, egress: str = "none") -> dict:
        t0 = now_ms()
        boot = self.copy_disk(point_disks["boot"], name + "-boot")
        seed = self.copy_disk(point_disks["seed"], name + "-seed")
        t1 = now_ms()
        rec = self.vx_json(
            "machine", "create", boot, "--point", point_id, "--name", name,
            "--block", "seed=%s" % seed, "--net", "eth0=%s" % net_id,
            "--egress", "eth0=%s" % egress, "--wait",
        )
        mid = rec["id"]
        self.resources["machines"].append(mid)
        t2 = now_ms()
        ip = self.machine_ip(mid)
        return {
            "machine": mid,
            "name": name,
            "ip": ip,
            "net": net_id,
            "egress": egress,
            "boot_disk": boot,
            "seed_disk": seed,
            "disk_copy_ms": t1 - t0,
            "create_ms": t2 - t1,
        }

    def create_cold(self, boot_src: str, seed_src: str, name: str, net_id: str, egress: str = "none") -> dict:
        t0 = now_ms()
        boot = self.copy_disk(boot_src, name + "-boot")
        seed = self.copy_disk(seed_src, name + "-seed")
        t1 = now_ms()
        rec = self.vx_json(
            "machine", "create", boot, "--kind", "efi", "--name", name,
            "--cpus", "2", "--memory", "2G", "--block", "seed=%s" % seed,
            "--net", "eth0=%s" % net_id, "--egress", "eth0=%s" % egress, "--wait",
        )
        mid = rec["id"]
        self.resources["machines"].append(mid)
        t2 = now_ms()
        ip = self.machine_ip(mid)
        return {
            "machine": mid,
            "name": name,
            "ip": ip,
            "net": net_id,
            "egress": egress,
            "boot_disk": boot,
            "seed_disk": seed,
            "disk_copy_ms": t1 - t0,
            "create_ms": t2 - t1,
        }

    def teardown_machine(self, rec: dict) -> dict:
        errors = []
        mid = rec.get("machine")
        if mid:
            try:
                self.vx("machine", "stop", mid, retries=1, timeout=90)
            except Exception as exc:
                errors.append("stop: %s" % exc)
            try:
                self.vx("machine", "wait", mid, "stopped", retries=1, timeout=90)
            except Exception as exc:
                errors.append("wait: %s" % exc)
            try:
                self.vx("machine", "remove", mid, retries=1, timeout=90)
            except Exception as exc:
                errors.append("remove: %s" % exc)
        for key in ("boot_disk", "seed_disk"):
            did = rec.get(key)
            if did:
                try:
                    self.vx("disk", "remove", did, retries=1, timeout=90)
                except Exception as exc:
                    errors.append("%s: %s" % (key, exc))
        return {"machine": mid, "errors": errors}

    def teardown_point(self, point_id: str | None) -> None:
        if not point_id:
            return
        try:
            self.vx("point", "remove", point_id, retries=1, timeout=90)
        except Exception as exc:
            self.log("point remove %s failed: %s" % (point_id, exc))

    def teardown_net(self, net_id: str | None) -> None:
        if not net_id:
            return
        try:
            self.vx("network", "remove", net_id, retries=1, timeout=90)
        except Exception as exc:
            self.log("network remove %s failed: %s" % (net_id, exc))

    # ---- victim --------------------------------------------------------
    def ensure_victim(self, reset: bool = True) -> dict:
        """Ensure the lab victim (efix-victim) exists on efix-net with fixtures installed."""
        net = self.find_network(VICTIM_NET_NAME)
        if net is None:
            net_id = self.make_net(VICTIM_NET_NAME)
            net_created = True
        else:
            net_id = net["id"]
            net_created = False
        m = self.find_machine(VICTIM_NAME)
        if m is not None:
            info = self.vx_json("machine", "get", m["id"])
            phase = info.get("phase")
            if phase not in ("running",):
                self.vx("machine", "start", m["id"], "--wait", timeout=120)
            ip = self.machine_ip(m["id"])
            created = False
            boot_disk = seed_disk = None
            for dev in info.get("shape", {}).get("devices", []):
                if dev.get("kind") == "block" and dev.get("name") == "boot":
                    boot_disk = dev.get("disk")
                if dev.get("kind") == "block" and dev.get("name") == "seed":
                    seed_disk = dev.get("disk")
            rec = {"machine": m["id"], "name": VICTIM_NAME, "ip": ip, "net": net_id, "boot_disk": boot_disk, "seed_disk": seed_disk, "reused": True}
        else:
            base = self.find_disk(BASE_DISK_NAME)
            base_seed = self.find_disk(BASE_SEED_NAME)
            if base is None or base_seed is None:
                raise RuntimeError("base disks %s / %s not found" % (BASE_DISK_NAME, BASE_SEED_NAME))
            boot = self.copy_disk(base["id"], VICTIM_NAME + "-boot")
            seed = self.copy_disk(base_seed["id"], VICTIM_NAME + "-seed")
            rec = self.vx_json(
                "machine", "create", boot, "--kind", "efi", "--name", VICTIM_NAME,
                "--cpus", "2", "--memory", "2G", "--block", "seed=%s" % seed,
                "--net", "eth0=%s" % net_id, "--egress", "eth0=none", "--wait",
            )
            mid = rec["id"]
            self.resources["machines"].append(mid)
            ip = self.machine_ip(mid)
            rec = {"machine": mid, "name": VICTIM_NAME, "ip": ip, "net": net_id, "boot_disk": boot, "seed_disk": seed, "reused": False}
            created = True
        if not self.wait_ssh(rec["ip"], timeout=120):
            raise RuntimeError("victim %s SSH not ready" % rec["ip"])
        if created or not self.find_installed(rec["ip"]):
            self.install_fixtures(rec["ip"])
            self.log("installed fixtures on victim %s" % rec["ip"])
        if reset:
            self.reset_victim_journal(rec["ip"])
        rec["net_created"] = net_created
        return rec

    def find_installed(self, ip: str) -> bool:
        proc = self.gssh(ip, "test -f /etc/systemd/system/journal-fixture.service && test -f /opt/fixtures/journal_app/journal_app.py && echo YES || echo NO\n", timeout=20)
        return "YES" in proc.stdout

    # ---- cleanup -------------------------------------------------------
    def cleanup_created(self) -> dict:
        """Best-effort cleanup of everything this Lab created (reverse order)."""
        counts = {"machines_removed": 0, "disks_removed": 0, "points_removed": 0, "networks_removed": 0, "errors": []}
        for mid in reversed(self.resources["machines"]):
            try:
                self.vx("machine", "stop", mid, retries=1, timeout=90)
                self.vx("machine", "wait", mid, "stopped", retries=1, timeout=90)
                self.vx("machine", "remove", mid, retries=1, timeout=90)
                counts["machines_removed"] += 1
            except Exception as exc:
                counts["errors"].append("machine %s: %s" % (mid, exc))
        for did in reversed(self.resources["disks"]):
            try:
                self.vx("disk", "remove", did, retries=1, timeout=90)
                counts["disks_removed"] += 1
            except Exception as exc:
                counts["errors"].append("disk %s: %s" % (did, exc))
        for pid in reversed(self.resources["points"]):
            try:
                self.vx("point", "remove", pid, retries=1, timeout=90)
                counts["points_removed"] += 1
            except Exception as exc:
                counts["errors"].append("point %s: %s" % (pid, exc))
        for nid in reversed(self.resources["networks"]):
            try:
                self.vx("network", "remove", nid, retries=1, timeout=90)
                counts["networks_removed"] += 1
            except Exception as exc:
                counts["errors"].append("network %s: %s" % (nid, exc))
        return counts

    def guest_ready(self, ip: str) -> bool:
        """Wait for SSH and the journal fixture HTTP endpoint."""
        return self.wait_ssh(ip, timeout=90) and self.wait_http(ip, timeout=45)
