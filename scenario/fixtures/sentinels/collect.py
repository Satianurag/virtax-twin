#!/usr/bin/env python3
"""External-observer truth collector for the Virtax Twin held-out oracle fixture.

Runs on the host and collects before/after ground truth from the target's kernel
and filesystem view (processes + cmdlines, TWIN_SENTINEL_* env vars, file hashes,
TCP socket states, sentinel nonces). It NEVER calls Volatility or YARA and never
reads analysis output: truth is derived only from the live target via a POSIX sh
probe (/proc on Linux; ps/lsof fallback on macOS for local tests).

Transports:
  local : run the probe on this machine (loopback tests)
  vx    : `vx machine exec <machine> -- sh -c <probe>` (OCI guest)
  ssh   : `ssh -i <key> <user@ip> sudo sh -s` with the probe on stdin (EFI guest)

Commands:
  collect.py snapshot --manifest sentinels.json --phase before --out before.json
  collect.py snapshot --manifest sentinels.json --phase after  --out after.json \
      [--socket-pid 13859 --socket-remote 10.64.0.2:4444]
  collect.py compare  --manifest sentinels.json --before before.json --after after.json \
      --out truth.json [--scope memory|full]

Exit codes: snapshot 0 ok / 1 error; compare 0 complete truth / 2 truth incomplete (fail-closed).
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import os
import shlex
import subprocess
import sys

SCHEMA_SNAPSHOT = "twin-observer-snapshot-v1"
SCHEMA_TRUTH = "twin-observer-truth-v1"


def now_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class TransportError(RuntimeError):
    pass


def run_probe(transport: str, script: str, machine: str | None, ssh_target: str | None,
              ssh_key: str | None) -> tuple[int, str, str]:
    if transport == "local":
        proc = subprocess.run(
            ["/bin/sh", "-s"], input=script, capture_output=True, text=True, timeout=60
        )
        return proc.returncode, proc.stdout, proc.stderr
    if transport == "vx":
        if not machine:
            raise TransportError("--machine is required for --transport vx")
        # Pass the probe base64-encoded so sentinel nonces never appear in a process cmdline.
        encoded = base64.b64encode(script.encode("utf-8")).decode("ascii")
        remote_cmd = "echo %s | base64 -d | sh" % shlex.quote(encoded)
        proc = subprocess.run(
            ["vx", "machine", "exec", machine, "--", "sh", "-c", remote_cmd],
            capture_output=True,
            text=True,
            timeout=60,
        )
        return proc.returncode, proc.stdout, proc.stderr
    if transport == "ssh":
        if not ssh_target:
            raise TransportError("--ssh-target is required for --transport ssh")
        key = os.path.expanduser(ssh_key or "~/.ssh/twin_efi")
        proc = subprocess.run(
            [
                "ssh",
                "-i",
                key,
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "ConnectTimeout=8",
                ssh_target,
                "sudo",
                "sh",
                "-s",
            ],
            input=script,
            capture_output=True,
            text=True,
            timeout=60,
        )
        return proc.returncode, proc.stdout, proc.stderr
    raise TransportError("unknown transport %r" % transport)


PROBE_TEMPLATE = r"""set -u
echo "OBSERVER_PROBE_V1"
echo "HOSTNAME|$(hostname 2>/dev/null || uname -n 2>/dev/null || echo unknown)"
echo "UNAME|$(uname -a 2>/dev/null | tr '|' ' ')"
if [ -d /proc/1 ]; then
  for p in /proc/[0-9]*; do
    [ -d "$p" ] || continue
    pid=${p#/proc/}
    comm=$(cat "$p/comm" 2>/dev/null | tr '\n|' '  ')
    cmd=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null | tr '\n|' '  ')
    printf 'PROC|%s|%s|%s\n' "$pid" "$comm" "$cmd"
  done
  for p in /proc/[0-9]*; do
    [ -r "$p/environ" ] || continue
    pid=${p#/proc/}
    tr '\0' '\n' < "$p/environ" 2>/dev/null | grep '^TWIN_SENTINEL_' | while IFS= read -r kv; do
      printf 'ENV|%s|%s\n' "$pid" "$kv"
    done
  done
  inode_map=$(mktemp 2>/dev/null || echo "/tmp/.twin_obs_$$")
  : > "$inode_map"
  for p in /proc/[0-9]*; do
    pid=${p#/proc/}
    for fd in "$p"/fd/*; do
      [ -L "$fd" ] || continue
      tgt=$(readlink "$fd" 2>/dev/null) || continue
      case "$tgt" in
        socket:\[*\])
          ino=${tgt#socket:[}; ino=${ino%]}
          printf '%s %s\n' "$ino" "$pid" >> "$inode_map"
          ;;
      esac
    done
  done
  for f in /proc/net/tcp /proc/net/tcp6; do
    [ -r "$f" ] || continue
    awk -v mapfile="$inode_map" '
      function hv(c){ return index("0123456789ABCDEF", toupper(c)) - 1 }
      function h2d(s,   i,v){ v=0; for(i=1;i<=length(s);i++) v = v*16 + hv(substr(s,i,1)); return v }
      function state(s){ if(s=="01")return "ESTABLISHED"; if(s=="02")return "SYN_SENT"; if(s=="03")return "SYN_RECV"; if(s=="04")return "FIN_WAIT1"; if(s=="05")return "FIN_WAIT2"; if(s=="06")return "TIME_WAIT"; if(s=="07")return "CLOSE"; if(s=="08")return "CLOSE_WAIT"; if(s=="09")return "LAST_ACK"; if(s=="0A")return "LISTEN"; if(s=="0B")return "CLOSING"; return "UNKNOWN_" s }
      function addr(hex,   a, ip, port){ split(hex, a, ":"); port=h2d(a[2]); ip=a[1];
        if(length(ip)==8){ return sprintf("%d.%d.%d.%d:%d", h2d(substr(ip,7,2)), h2d(substr(ip,5,2)), h2d(substr(ip,3,2)), h2d(substr(ip,1,2)), port) }
        return ip ":" port }
      BEGIN { while ((getline line < mapfile) > 0) { split(line, m, " "); pids[m[1]] = pids[m[1]] " " m[2] } }
      FNR==1 { next }
      {
        ino=$10; if (!(ino in pids)) next
        st=state($4); loc=addr($2); rem=addr($3)
        n=split(pids[ino], pa, " ")
        for (i=1;i<=n;i++) if (pa[i] != "") printf "SOCK|%s|%s|%s|%s|%s\n", pa[i], loc, rem, st, ino
      }' "$f"
  done
  rm -f "$inode_map"
else
  ps -axo pid=,comm=,args= 2>/dev/null | awk '{
    pid=$1; comm=$2; args=$0;
    sub(/^[ \t]*[0-9]+[ \t]+[^ \t]+[ \t]*/, "", args);
    gsub(/\|/, " ", comm); gsub(/\|/, " ", args);
    printf "PROC|%s|%s|%s\n", pid, comm, args;
  }'
  for pid in $FOCUS_PIDS; do
    [ -n "$pid" ] || continue
    ps eww -p "$pid" -o args= 2>/dev/null | tr ' ' '\n' | grep '^TWIN_SENTINEL_[A-Za-z0-9_]*=' | while IFS= read -r kv; do
      printf 'ENV|%s|%s\n' "$pid" "$kv"
    done
    lsof -nP -a -p "$pid" -iTCP -F pcnT 2>/dev/null | awk -v pid="$pid" '
      /^n/ { name=substr($0,2) }
      /^TST=/ { state=substr($0,5); if (name ~ /->/) { split(name, parts, "->"); printf "SOCK|%s|%s|%s|%s|lsof\n", pid, parts[1], parts[2], state } }
    '
  done
fi
check_file() {
  path=$1; nonce=$2
  if [ -f "$path" ]; then
    size=$(wc -c < "$path" 2>/dev/null | tr -d ' ')
    if command -v sha256sum >/dev/null 2>&1; then
      sha=$(sha256sum "$path" 2>/dev/null | awk '{print $1}')
    else
      sha=$(shasum -a 256 "$path" 2>/dev/null | awk '{print $1}')
    fi
    if grep -F -q "$nonce" "$path" 2>/dev/null; then present=1; else present=0; fi
    printf 'FILE|%s|1|%s|%s|%s\n' "$path" "$size" "$sha" "$present"
  else
    printf 'FILE|%s|0|0||0\n' "$path"
  fi
}
__CHECK_FILES__
echo "OBSERVER_PROBE_END"
"""


def build_probe(manifest: dict, socket_pids: list[int], extra_files: list[str]) -> str:
    focus = [p["pid"] for p in manifest.get("processes", []) if p.get("pid")] + list(socket_pids)
    checks = []
    for entry in manifest.get("files", []):
        checks.append("check_file %s %s" % (shlex.quote(entry["path"]), shlex.quote(entry["nonce"])))
    for path in extra_files:
        checks.append("check_file %s %s" % (shlex.quote(path), shlex.quote("TWIN_SENTINEL_NONE")))
    script = PROBE_TEMPLATE.replace("__CHECK_FILES__", "\n".join(checks))
    script = "FOCUS_PIDS=%s\n" % shlex.quote(" ".join(str(p) for p in focus)) + script
    return script


def parse_probe(stdout: str) -> dict:
    lines = stdout.splitlines()
    if "OBSERVER_PROBE_V1" not in lines or "OBSERVER_PROBE_END" not in lines:
        raise TransportError("probe output markers missing (rc/output invalid)")
    start = lines.index("OBSERVER_PROBE_V1")
    end = lines.index("OBSERVER_PROBE_END")
    hostname = ""
    uname = ""
    processes = []
    env = []
    files = []
    sockets = []
    for line in lines[start + 1 : end]:
        if line.startswith("HOSTNAME|"):
            hostname = line.split("|", 1)[1]
        elif line.startswith("UNAME|"):
            uname = line.split("|", 1)[1]
        elif line.startswith("PROC|"):
            parts = line.split("|", 3)
            if len(parts) < 4:
                continue
            try:
                pid = int(parts[1])
            except ValueError:
                continue
            processes.append({"pid": pid, "comm": parts[2].strip(), "cmdline": parts[3].strip()})
        elif line.startswith("ENV|"):
            parts = line.split("|", 2)
            if len(parts) < 3:
                continue
            try:
                pid = int(parts[1])
            except ValueError:
                continue
            kv = parts[2]
            var, _, value = kv.partition("=")
            env.append({"pid": pid, "var": var, "value": value, "kv": kv})
        elif line.startswith("FILE|"):
            parts = line.split("|", 5)
            if len(parts) < 6:
                continue
            try:
                size = int(parts[3])
            except ValueError:
                size = 0
            files.append(
                {
                    "path": parts[1],
                    "exists": parts[2] == "1",
                    "size": size,
                    "sha256": parts[4],
                    "nonce_present": parts[5] == "1",
                }
            )
        elif line.startswith("SOCK|"):
            parts = line.split("|", 5)
            if len(parts) < 6:
                continue
            try:
                pid = int(parts[1])
            except ValueError:
                continue
            sockets.append(
                {
                    "pid": pid,
                    "local": parts[2],
                    "remote": parts[3],
                    "state": parts[4],
                    "inode": parts[5],
                }
            )
    comm_by_pid = {p["pid"]: p["comm"] for p in processes}
    for sock in sockets:
        sock["comm"] = comm_by_pid.get(sock["pid"], "")
    return {
        "hostname": hostname,
        "uname": uname,
        "processes": processes,
        "env": env,
        "files": files,
        "sockets": sockets,
    }


def cmd_snapshot(args) -> int:
    with open(args.manifest, "r", encoding="utf-8") as fh:
        manifest = json.load(fh)
    transport = args.transport or manifest.get("transport", "local")
    socket_pids = [int(x) for x in (args.socket_pid or [])]
    extra_files = list(args.extra_file or [])
    probe = build_probe(manifest, socket_pids, extra_files)
    rc, stdout, stderr = run_probe(transport, probe, args.machine, args.ssh_target, args.ssh_key)
    if rc != 0:
        raise TransportError("probe rc=%s stderr=%r" % (rc, stderr[-400:]))
    parsed = parse_probe(stdout)
    snapshot = {
        "schema": SCHEMA_SNAPSHOT,
        "fixture_id": manifest["fixture_id"],
        "phase": args.phase,
        "collected_utc": now_utc(),
        "transport": transport,
        "target": {
            "machine": args.machine,
            "ssh_target": args.ssh_target,
            "hostname": parsed["hostname"],
            "uname": parsed["uname"],
        },
        "observer": {
            "tool": "scenario/fixtures/sentinels/collect.py",
            "independent_of": ["volatility3", "yara"],
            "forbidden_tools_called": [],
            "method": "POSIX sh probe of guest kernel/process/filesystem state; host parses; no Volatility/YARA",
            "probe_sha256": sha256_text(probe),
        },
        "manifest_sha256": sha256_file(args.manifest),
        "focus": {
            "manifest_pids": [p["pid"] for p in manifest.get("processes", []) if p.get("pid")],
            "socket_pids": socket_pids,
            "socket_remote": args.socket_remote,
            "env_prefix": "TWIN_SENTINEL_",
            "extra_files": extra_files,
        },
        "processes": parsed["processes"],
        "env": parsed["env"],
        "files": parsed["files"],
        "sockets": parsed["sockets"],
    }
    out_path = args.out
    if out_path == "-":
        print(json.dumps(snapshot, indent=2, sort_keys=False))
    else:
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(snapshot, fh, indent=2, sort_keys=False)
            fh.write("\n")
        print(
            "SNAPSHOT phase=%s fixture=%s processes=%d env=%d files=%d sockets=%d out=%s"
            % (
                args.phase,
                manifest["fixture_id"],
                len(snapshot["processes"]),
                len(snapshot["env"]),
                len(snapshot["files"]),
                len(snapshot["sockets"]),
                out_path,
            )
        )
    return 0


def _file_map(snapshot: dict) -> dict[str, dict]:
    return {f["path"]: f for f in snapshot.get("files", [])}


def _socket_tuple(sock: dict) -> tuple:
    return (sock.get("pid"), sock.get("local"), sock.get("remote"), sock.get("state"))


def cmd_compare(args) -> int:
    with open(args.manifest, "r", encoding="utf-8") as fh:
        manifest = json.load(fh)
    with open(args.before, "r", encoding="utf-8") as fh:
        before = json.load(fh)
    with open(args.after, "r", encoding="utf-8") as fh:
        after = json.load(fh)
    errors: list[str] = []
    if before.get("fixture_id") != manifest["fixture_id"] or after.get("fixture_id") != manifest["fixture_id"]:
        errors.append("fixture_id_mismatch_between_manifest_and_snapshots")
    manifest_sha = sha256_file(args.manifest)
    if before.get("manifest_sha256") != manifest_sha or after.get("manifest_sha256") != manifest_sha:
        errors.append("manifest_sha256_mismatch_between_manifest_and_snapshots")
    if before.get("schema") != SCHEMA_SNAPSHOT or after.get("schema") != SCHEMA_SNAPSHOT:
        errors.append("snapshot_schema_mismatch")

    scope = args.scope
    proc_by_pid = {p["pid"]: p for p in after.get("processes", [])}
    env_entries = after.get("env", [])
    file_entries = _file_map(after)
    expectations: list[dict] = []
    observed = {"cmdline": None, "env": None, "tmpfs": None, "file": None}

    for proc in manifest.get("processes", []):
        if proc.get("channel") != "cmdline":
            continue
        pid = proc.get("pid")
        nonce = proc.get("nonce")
        actual = proc_by_pid.get(pid)
        if actual is None or nonce not in (actual.get("cmdline") or ""):
            errors.append("sentinel_cmdline_missing pid=%s nonce=%s" % (pid, nonce))
            continue
        observed["cmdline"] = {"pid": pid, "comm": actual.get("comm"), "cmdline": actual.get("cmdline")}
        expectations.append(
            {
                "id": "cmdline-%s" % pid,
                "kind": "process_cmdline",
                "channel": "cmdline",
                "pid": pid,
                "comm": actual.get("comm"),
                "nonce": nonce,
                "required": True,
                "source": "sentinel",
            }
        )

    env_proc = next((p for p in manifest.get("processes", []) if p.get("channel") == "env"), None)
    if env_proc is not None:
        pid = env_proc.get("pid")
        nonce = env_proc.get("nonce")
        var = env_proc.get("env_var", "TWIN_SENTINEL_ENV")
        match = next(
            (e for e in env_entries if e.get("pid") == pid and e.get("var") == var and e.get("value") == nonce),
            None,
        )
        if match is None:
            errors.append("sentinel_env_missing pid=%s var=%s nonce=%s" % (pid, var, nonce))
        else:
            observed["env"] = {"pid": pid, "var": var, "value": nonce}
            comm = proc_by_pid.get(pid, {}).get("comm", "")
            expectations.append(
                {
                    "id": "env-%s" % pid,
                    "kind": "process_env",
                    "channel": "envars",
                    "pid": pid,
                    "comm": comm,
                    "var": var,
                    "nonce": nonce,
                    "required": True,
                    "source": "sentinel",
                }
            )

    for entry in manifest.get("files", []):
        path = entry["path"]
        nonce = entry["nonce"]
        observed_file = file_entries.get(path)
        if (
            observed_file is None
            or not observed_file.get("exists")
            or observed_file.get("sha256") != entry["sha256"]
            or not observed_file.get("nonce_present")
        ):
            errors.append("sentinel_file_missing_or_mismatch path=%s" % path)
            continue
        channel = entry.get("channel", "file")
        observed[channel] = {
            "path": path,
            "sha256": entry["sha256"],
            "storage": entry.get("storage"),
            "nonce": nonce,
        }
        if channel == "tmpfs":
            expectations.append(
                {
                    "id": "file-tmpfs",
                    "kind": "string_in_memory",
                    "channel": "yara",
                    "path": path,
                    "nonce": nonce,
                    "sha256": entry["sha256"],
                    "required": True,
                    "source": "sentinel",
                }
            )
        else:
            expectations.append(
                {
                    "id": "file-disk",
                    "kind": "file_hash",
                    "channel": "files",
                    "path": path,
                    "nonce": nonce,
                    "sha256": entry["sha256"],
                    "required": scope == "full",
                    "reason": None if scope == "full" else "disk file content is not guaranteed in a memory-only analysis",
                    "source": "sentinel",
                }
            )

    socket_pids = list(after.get("focus", {}).get("socket_pids") or [])
    socket_remote = after.get("focus", {}).get("socket_remote")
    seen_sockets: set[tuple] = set()
    for spid in socket_pids:
        candidates = [
            s
            for s in after.get("sockets", [])
            if s.get("pid") == spid and (not socket_remote or s.get("remote") == socket_remote)
        ]
        if not candidates:
            errors.append("expected_socket_missing pid=%s remote=%s" % (spid, socket_remote))
            continue
        for sock in candidates:
            key = (sock.get("pid"), sock.get("remote"), sock.get("state"))
            if key in seen_sockets:
                continue
            seen_sockets.add(key)
            expectations.append(
                {
                    "id": "socket-%s-%s-%s" % (sock.get("pid"), sock.get("remote"), sock.get("state")),
                    "kind": "socket",
                    "channel": "sockstat",
                    "pid": sock.get("pid"),
                    "comm": sock.get("comm"),
                    "local": sock.get("local"),
                    "remote": sock.get("remote"),
                    "state": sock.get("state"),
                    "required": True,
                    "source": "observer_socket",
                }
            )

    expectations.append(
        {
            "id": "decoy-absent",
            "kind": "absent",
            "channel": "yara",
            "nonce": manifest.get("nonces", {}).get("decoy"),
            "required": True,
            "source": "negative_control",
        }
    )
    expectations.append(
        {
            "id": "malfind-empty",
            "kind": "empty",
            "channel": "malfind",
            "required": True,
            "source": "negative_control",
        }
    )

    before_procs = {(p["pid"], p.get("cmdline", "")) for p in before.get("processes", [])}
    after_procs = {(p["pid"], p.get("cmdline", "")) for p in after.get("processes", [])}
    before_files = _file_map(before)
    after_files = file_entries
    before_socks = {_socket_tuple(s) for s in before.get("sockets", [])}
    after_socks = {_socket_tuple(s) for s in after.get("sockets", [])}
    state_changes = []
    for s in after.get("sockets", []):
        for b in before.get("sockets", []):
            if b.get("pid") == s.get("pid") and b.get("local") == s.get("local") and b.get("remote") == s.get("remote") and b.get("state") != s.get("state"):
                state_changes.append(
                    {
                        "pid": s.get("pid"),
                        "local": s.get("local"),
                        "remote": s.get("remote"),
                        "before": b.get("state"),
                        "after": s.get("state"),
                    }
                )
    diff = {
        "processes_added": sorted(after_procs - before_procs),
        "processes_removed": sorted(before_procs - after_procs),
        "files_added": sorted(p for p in after_files if p not in before_files or not before_files[p].get("exists")),
        "files_changed": sorted(
            p
            for p in after_files
            if p in before_files
            and before_files[p].get("exists")
            and before_files[p].get("sha256") != after_files[p].get("sha256")
        ),
        "files_removed": sorted(
            p for p in before_files if before_files[p].get("exists") and not after_files.get(p, {}).get("exists")
        ),
        "sockets_added": sorted(after_socks - before_socks),
        "sockets_removed": sorted(before_socks - after_socks),
        "socket_state_changes": state_changes,
        "nonces_observed_after": {k: bool(v) for k, v in observed.items()},
    }

    complete = len(errors) == 0
    truth = {
        "schema": SCHEMA_TRUTH,
        "fixture_id": manifest["fixture_id"],
        "created_utc": now_utc(),
        "scope": scope,
        "complete": complete,
        "errors": errors,
        "observer": {
            "tool": "scenario/fixtures/sentinels/collect.py",
            "transport": after.get("transport"),
            "independent_of": ["volatility3", "yara"],
            "no_volatility": True,
            "no_yara": True,
            "forbidden_tools_called": [],
        },
        "manifest": {
            "sha256": manifest_sha,
            "seed": manifest.get("seed"),
            "nonces": manifest.get("nonces"),
            "yara_rule": manifest.get("yara_rule"),
        },
        "before": before,
        "after": after,
        "diff": diff,
        "expectations": expectations,
        "verdict_rule": "fail if any required check fails; else inconclusive if any required check is inconclusive or truth is incomplete; else pass",
    }
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(truth, fh, indent=2, sort_keys=False)
        fh.write("\n")
    print(
        "TRUTH fixture=%s complete=%s scope=%s expectations=%d errors=%d out=%s"
        % (manifest["fixture_id"], complete, scope, len(expectations), len(errors), args.out)
    )
    if not complete:
        for err in errors:
            sys.stderr.write("truth-incomplete: %s\n" % err)
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="External-observer truth collector (no Volatility/YARA)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_snap = sub.add_parser("snapshot", help="collect one before/after snapshot from the target")
    p_snap.add_argument("--manifest", required=True)
    p_snap.add_argument("--phase", choices=["before", "after"], required=True)
    p_snap.add_argument("--out", default="-")
    p_snap.add_argument("--transport", choices=["local", "vx", "ssh"], default=None)
    p_snap.add_argument("--machine", default=None)
    p_snap.add_argument("--ssh-target", default=None)
    p_snap.add_argument("--ssh-key", default=None)
    p_snap.add_argument("--socket-pid", action="append", default=[])
    p_snap.add_argument("--socket-remote", default=None)
    p_snap.add_argument("--extra-file", action="append", default=[])

    p_cmp = sub.add_parser("compare", help="compare before/after snapshots into observer truth JSON")
    p_cmp.add_argument("--manifest", required=True)
    p_cmp.add_argument("--before", required=True)
    p_cmp.add_argument("--after", required=True)
    p_cmp.add_argument("--out", required=True)
    p_cmp.add_argument("--scope", choices=["memory", "full"], default="full")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "snapshot":
            return cmd_snapshot(args)
        return cmd_compare(args)
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write("collect: %s\n" % exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
