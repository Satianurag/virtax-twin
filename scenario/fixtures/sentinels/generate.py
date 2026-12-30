#!/usr/bin/env python3
"""Randomized harmless sentinel generator for the Virtax Twin held-out oracle fixture.

Writes seeded, benign nonces into four channels on a target (local, `vx machine
exec` for OCI guests, or host->guest SSH for EFI guests):

  cmdline : a harmless `sh -c 'sleep TTL & wait' twin-sentinel-cmdline <nonce>`
  env     : a harmless `sh -c 'sleep TTL & wait' twin-sentinel-env` with
            TWIN_SENTINEL_ENV=<nonce>
  tmpfs   : a file under /dev/shm (or --tmpfs-dir) containing the nonce
  file    : a file under --file-dir containing the nonce

It also emits a decoy nonce that is NEVER written to the target (negative
control for false positives) and a YARA rule file matching the four sentinel
nonces plus a separate decoy rule.

Everything is synthetic and harmless: two sleeping `sh` processes and two text
files; no network, no secrets. `stop` kills only processes whose cmdline
contains `twin-sentinel` and removes only the files recorded in the manifest.

Usage:
  python3 generate.py --seed 42 --out sentinels.json [--workdir DIR]
  python3 generate.py --seed 42 --transport vx --machine mch_... --out sentinels.json
  python3 generate.py --seed 42 --transport ssh --ssh-target twin@10.64.0.3 --out sentinels.json
  python3 generate.py stop --manifest sentinels.json [--transport ...]
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import random
import shlex
import signal
import subprocess
import sys
import tempfile
import time

SCHEMA = "twin-sentinels-v1"
ENV_VAR = "TWIN_SENTINEL_ENV"


def now_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Transport:
    name = "local"

    def run(self, script: str, timeout: float = 30.0) -> subprocess.CompletedProcess:
        return subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=timeout)

    def run_argv(self, argv: list[str], env: dict | None = None, timeout: float = 30.0):
        return subprocess.run(argv, capture_output=True, text=True, env=env, timeout=timeout)


class VxTransport(Transport):
    name = "vx"

    def __init__(self, machine: str):
        self.machine = machine

    def run(self, script: str, timeout: float = 30.0):
        return subprocess.run(
            ["vx", "machine", "exec", self.machine, "--", "sh", "-c", script],
            capture_output=True,
            text=True,
            timeout=timeout,
        )


class SshTransport(Transport):
    name = "ssh"

    def __init__(self, target: str, key: str | None = None):
        self.target = target
        self.key = key or os.path.expanduser("~/.ssh/twin_efi")

    def run(self, script: str, timeout: float = 30.0):
        return subprocess.run(
            [
                "ssh",
                "-i",
                self.key,
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "ConnectTimeout=8",
                self.target,
                "sudo",
                "sh",
                "-s",
            ],
            input=script,
            capture_output=True,
            text=True,
            timeout=timeout,
        )


def make_transport(args) -> Transport:
    transport = getattr(args, "transport", "local") or "local"
    if transport == "local":
        return Transport()
    if transport == "vx":
        if not getattr(args, "machine", None):
            raise ValueError("--machine is required for --transport vx")
        return VxTransport(args.machine)
    if transport == "ssh":
        if not getattr(args, "ssh_target", None):
            raise ValueError("--ssh-target is required for --transport ssh")
        return SshTransport(args.ssh_target, getattr(args, "ssh_key", None))
    raise ValueError("unknown transport %r" % transport)


def make_manifest(seed: int, ttl: int, transport: Transport, workdir: str, tmpfs_dir_arg: str | None,
                  file_dir_arg: str | None) -> tuple[dict, str]:
    rng = random.Random(seed)

    def nonce(kind: str) -> str:
        return "TWIN_SENTINEL_%s_%032x" % (kind, rng.getrandbits(128))

    fixture_id = "sentinel-%d-%08x" % (seed, rng.getrandbits(32))
    nonces = {
        "cmdline": nonce("CMDLINE"),
        "env": nonce("ENV"),
        "tmpfs": nonce("TMPFS"),
        "file": nonce("FILE"),
        "decoy": nonce("DECOY"),
    }
    # Decide tmpfs storage on the target.
    if tmpfs_dir_arg:
        tmpfs_dir = tmpfs_dir_arg
        storage = "tmpfs" if tmpfs_dir == "/dev/shm" else "dir"
    else:
        probe = transport.run("[ -d /dev/shm ] && echo yes || echo no")
        if probe.returncode == 0 and probe.stdout.strip() == "yes":
            tmpfs_dir = "/dev/shm"
            storage = "tmpfs"
        else:
            tmpfs_dir = os.path.join(workdir, "tmpfs-fallback")
            storage = "dir-fallback"
    file_dir = file_dir_arg or os.path.join(workdir, "files")
    tmpfs_path = os.path.join(tmpfs_dir, "twin-sentinel-%s-tmpfs.txt" % fixture_id)
    file_path = os.path.join(file_dir, "twin-sentinel-%s-file.txt" % fixture_id)
    tmpfs_content = ("TWIN_SENTINEL_FILE %s\n" % nonces["tmpfs"]).encode("utf-8")
    file_content = ("TWIN_SENTINEL_FILE %s\n" % nonces["file"]).encode("utf-8")

    files = [
        {
            "path": tmpfs_path,
            "channel": "tmpfs",
            "storage": storage,
            "nonce": nonces["tmpfs"],
            "sha256": sha256_bytes(tmpfs_content),
            "size": len(tmpfs_content),
            "content": tmpfs_content.decode("utf-8"),
        },
        {
            "path": file_path,
            "channel": "file",
            "storage": "disk",
            "nonce": nonces["file"],
            "sha256": sha256_bytes(file_content),
            "size": len(file_content),
            "content": file_content.decode("utf-8"),
        },
    ]
    manifest = {
        "schema": SCHEMA,
        "fixture_id": fixture_id,
        "seed": seed,
        "created_utc": now_utc(),
        "transport": transport.name,
        "ttl_seconds": ttl,
        "workdir": workdir,
        "env_var": ENV_VAR,
        "nonces": nonces,
        "processes": [
            {
                "pid": None,
                "channel": "cmdline",
                "nonce": nonces["cmdline"],
                "name_arg": "twin-sentinel-cmdline",
                "cmdline": None,
            },
            {
                "pid": None,
                "channel": "env",
                "nonce": nonces["env"],
                "env_var": ENV_VAR,
                "name_arg": "twin-sentinel-env",
                "cmdline": None,
            },
        ],
        "files": files,
    }
    return manifest, fixture_id


def create_artifacts(manifest: dict, transport: Transport) -> dict:
    workdir = manifest["workdir"]
    ttl = int(manifest["ttl_seconds"])
    nonces = manifest["nonces"]
    proc_cmd = manifest["processes"][0]
    proc_env = manifest["processes"][1]
    file_entries = manifest["files"]

    if transport.name == "local":
        os.makedirs(workdir, exist_ok=True)
        for entry in file_entries:
            parent = os.path.dirname(entry["path"])
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(entry["path"], "w", encoding="utf-8") as fh:
                fh.write(entry["content"])
            os.chmod(entry["path"], 0o600)
        argv_cmd = ["/bin/sh", "-c", "sleep %d & wait" % ttl, proc_cmd["name_arg"], nonces["cmdline"]]
        p1 = subprocess.Popen(
            argv_cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        env = os.environ.copy()
        env[ENV_VAR] = nonces["env"]
        env["TWIN_SENTINEL_FIXTURE"] = manifest["fixture_id"]
        # Local mode (host tests, incl. macOS where ps does not expose /bin/sh env):
        # use the host Python as the harmless sleeper so the env channel is observable.
        argv_env = [sys.executable, "-c", "import time; time.sleep(%d)" % ttl]
        p2 = subprocess.Popen(
            argv_env,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        proc_cmd["pid"] = p1.pid
        proc_env["pid"] = p2.pid
        proc_cmd["cmdline"] = " ".join(argv_cmd)
        proc_env["cmdline"] = " ".join(argv_env)
        # Verify the channels are actually visible before returning.
        time.sleep(0.15)
        return manifest

    # Remote (vx exec or ssh): POSIX sh only; guest python3 is not required.
    cmds = ["set -u", "umask 077", "mkdir -p %s" % shlex.quote(workdir)]
    for entry in file_entries:
        parent = os.path.dirname(entry["path"])
        if parent:
            cmds.append("mkdir -p %s" % shlex.quote(parent))
        cmds.append("printf '%%s' %s > %s" % (shlex.quote(entry["content"]), shlex.quote(entry["path"])))
        cmds.append("chmod 600 %s" % shlex.quote(entry["path"]))
    cmds.append(
        "nohup sh -c %s %s %s >/dev/null 2>&1 & echo PID_CMDLINE=$!"
        % (
            shlex.quote("sleep %d & wait" % ttl),
            shlex.quote(proc_cmd["name_arg"]),
            shlex.quote(nonces["cmdline"]),
        )
    )
    cmds.append(
        "%s=%s TWIN_SENTINEL_FIXTURE=%s nohup sh -c %s %s >/dev/null 2>&1 & echo PID_ENV=$!"
        % (
            ENV_VAR,
            shlex.quote(nonces["env"]),
            shlex.quote(manifest["fixture_id"]),
            shlex.quote("sleep %d & wait" % ttl),
            shlex.quote(proc_env["name_arg"]),
        )
    )
    result = transport.run("\n".join(cmds), timeout=30.0)
    if result.returncode != 0:
        raise RuntimeError(
            "remote sentinel create failed rc=%s stdout=%r stderr=%r"
            % (result.returncode, result.stdout[-400:], result.stderr[-400:])
        )
    pids = {}
    for line in result.stdout.splitlines():
        if line.startswith("PID_CMDLINE="):
            pids["cmdline"] = int(line.split("=", 1)[1])
        elif line.startswith("PID_ENV="):
            pids["env"] = int(line.split("=", 1)[1])
    if "cmdline" not in pids or "env" not in pids:
        raise RuntimeError("remote sentinel pids missing from output: %r" % result.stdout)
    proc_cmd["pid"] = pids["cmdline"]
    proc_env["pid"] = pids["env"]
    proc_cmd["cmdline"] = "sh -c 'sleep %d & wait' %s %s" % (ttl, proc_cmd["name_arg"], nonces["cmdline"])
    proc_env["cmdline"] = "sh -c 'sleep %d & wait' %s" % (ttl, proc_env["name_arg"])
    return manifest


def write_yara(manifest: dict, path: str) -> dict:
    n = manifest["nonces"]
    content = (
        "rule Twin_Sentinel_Nonces\n"
        "{\n"
        "    meta:\n"
        '        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"\n'
        '        fixture_id = "%s"\n'
        '        seed = "%s"\n'
        "    strings:\n"
        '        $cmdline = "%s" ascii\n'
        '        $env = "%s" ascii\n'
        '        $tmpfs = "%s" ascii\n'
        '        $file = "%s" ascii\n'
        "    condition:\n"
        "        any of them\n"
        "}\n\n"
        "rule Twin_Sentinel_Decoy_Negative_Control\n"
        "{\n"
        "    meta:\n"
        '        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"\n'
        '        fixture_id = "%s"\n'
        "    strings:\n"
        '        $decoy = "%s" ascii\n'
        "    condition:\n"
        "        any of them\n"
        "}\n"
    ) % (
        manifest["fixture_id"],
        manifest["seed"],
        n["cmdline"],
        n["env"],
        n["tmpfs"],
        n["file"],
        manifest["fixture_id"],
        n["decoy"],
    )
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return {"path": os.path.basename(path), "sha256": sha256_bytes(content.encode("utf-8"))}


def verify_local(manifest: dict) -> None:
    """Fail closed if the local sentinel channels are not visible right after creation."""
    for proc in manifest["processes"]:
        pid = proc["pid"]
        try:
            os.kill(pid, 0)
        except OSError as exc:
            raise RuntimeError("sentinel process pid=%s not alive: %s" % (pid, exc))
    for entry in manifest["files"]:
        with open(entry["path"], "rb") as fh:
            data = fh.read()
        if sha256_bytes(data) != entry["sha256"]:
            raise RuntimeError("sentinel file hash mismatch: %s" % entry["path"])


def stop_artifacts(manifest: dict, transport: Transport) -> dict:
    pids = [p["pid"] for p in manifest.get("processes", []) if p.get("pid")]
    files = [f["path"] for f in manifest.get("files", [])]
    stopped: list[int] = []
    removed: list[str] = []
    if transport.name == "local":
        nonces = list((manifest.get("nonces") or {}).values())
        for pid in pids:
            try:
                cmd = subprocess.run(
                    ["ps", "-p", str(pid), "-o", "args="], capture_output=True, text=True, timeout=5
                ).stdout
                if "twin-sentinel" not in cmd and not any(n in cmd for n in nonces):
                    # env sentinel: nonce lives in the environment (macOS ps eww exposes it for python)
                    cmd = subprocess.run(
                        ["ps", "eww", "-p", str(pid), "-o", "args="], capture_output=True, text=True, timeout=5
                    ).stdout
            except Exception:  # noqa: BLE001
                cmd = ""
            if "twin-sentinel" in cmd or any(n in cmd for n in nonces):
                try:
                    os.kill(pid, signal.SIGTERM)
                    stopped.append(pid)
                except OSError:
                    pass
        for path in files:
            try:
                if os.path.exists(path):
                    os.unlink(path)
                    removed.append(path)
            except OSError:
                pass
        return {"stopped_pids": stopped, "removed_files": removed}

    lines = ["set -u"]
    for pid in pids:
        lines.append(
            "if tr '\\0' ' ' < /proc/%d/cmdline 2>/dev/null | grep -q 'twin-sentinel'; then kill -TERM %d 2>/dev/null && echo STOPPED=%d; fi"
            % (pid, pid, pid)
        )
    for path in files:
        lines.append("if rm -f %s 2>/dev/null; then echo REMOVED=%s; fi" % (shlex.quote(path), path))
    result = transport.run("\n".join(lines), timeout=20.0)
    for line in result.stdout.splitlines():
        if line.startswith("STOPPED="):
            try:
                stopped.append(int(line.split("=", 1)[1]))
            except ValueError:
                pass
        elif line.startswith("REMOVED="):
            removed.append(line.split("=", 1)[1])
    return {"stopped_pids": stopped, "removed_files": removed}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benign randomized sentinel generator (Virtax Twin fixture)")
    parser.add_argument("mode", nargs="?", default="create", choices=["create", "stop"])
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--ttl", type=int, default=3600, help="sentinel sleeper lifetime seconds (default 3600)")
    parser.add_argument("--transport", choices=["local", "vx", "ssh"], default="local")
    parser.add_argument("--machine", default=None, help="vx machine id for --transport vx")
    parser.add_argument("--ssh-target", default=None, help="user@ip for --transport ssh (EFI)")
    parser.add_argument("--ssh-key", default=None, help="ssh key path (default ~/.ssh/twin_efi)")
    parser.add_argument("--workdir", default=None)
    parser.add_argument("--tmpfs-dir", default=None)
    parser.add_argument("--file-dir", default=None)
    parser.add_argument("--out", default="sentinels.json", help="manifest path on the host")
    parser.add_argument("--manifest", default=None, help="manifest path for `stop`")
    args = parser.parse_args(argv)

    try:
        transport = make_transport(args)
        if args.mode == "stop":
            if not args.manifest:
                raise ValueError("--manifest is required for stop")
            with open(args.manifest, "r", encoding="utf-8") as fh:
                manifest = json.load(fh)
            result = stop_artifacts(manifest, transport)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0

        seed = args.seed
        # fixture_id is derived inside make_manifest; compute workdir first when not given.
        if args.workdir:
            workdir = args.workdir
        elif transport.name == "local":
            workdir = tempfile.mkdtemp(prefix="twin-sentinels-")
        else:
            workdir = "/var/tmp/twin-sentinels-%d" % seed
        manifest, _fixture_id = make_manifest(
            seed, args.ttl, transport, workdir, args.tmpfs_dir, args.file_dir
        )
        manifest = create_artifacts(manifest, transport)
        if transport.name == "local":
            verify_local(manifest)
        out_path = os.path.abspath(args.out)
        os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
        yara_path = os.path.splitext(out_path)[0] + ".yar"
        manifest["yara_rule"] = write_yara(manifest, yara_path)
        manifest["cleanup"] = {
            "stop_command": "python3 generate.py stop --manifest %s --transport %s"
            % (os.path.basename(out_path), transport.name),
            "pids": [p["pid"] for p in manifest["processes"]],
            "files": [f["path"] for f in manifest["files"]],
        }
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2, sort_keys=False)
            fh.write("\n")
        print(
            "SENTINELS_CREATED fixture_id=%s seed=%d transport=%s manifest=%s yara=%s"
            % (manifest["fixture_id"], seed, transport.name, out_path, yara_path)
        )
        return 0
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write("generate: %s\n" % exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
