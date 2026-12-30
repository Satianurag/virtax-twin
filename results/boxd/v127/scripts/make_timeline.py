#!/usr/bin/env python3
"""Build lab-preflight/timeline.md from the provisioning logs (attempts 1-6)."""
import glob
import os
import re
import sys

ROOT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
LOGS = os.path.join(ROOT, "logs")
OUT = os.path.join(ROOT, "lab-preflight", "timeline.md")

PHASE_RE = re.compile(r"^=== (.*?) \[(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\] ===$")
PREV_RE = re.compile(r"^# previous phase took (\d+)s$")
TOTAL_RE = re.compile(r"^total time: (\d+)s$")
FAIL_RE = re.compile(r"(failed|FAILED|error:|exit [1-9])")


def parse(path):
    phases = []
    total = None
    cur = None
    lines = open(path, errors="replace").read().splitlines()
    for i, line in enumerate(lines):
        m = PHASE_RE.match(line.strip())
        if m:
            cur = {"title": m.group(1), "started": m.group(2), "duration_s": None, "notes": []}
            phases.append(cur)
            continue
        m = PREV_RE.match(line.strip())
        if m and cur is not None:
            cur["duration_s"] = int(m.group(1))
            continue
        m = TOTAL_RE.match(line.strip())
        if m:
            total = int(m.group(1))
            continue
        if cur is not None and line.strip():
            s = line.strip()
            if len(cur["notes"]) < 4 and not s.startswith("$ ") and not s.startswith("---") and len(s) < 160:
                cur["notes"].append(s)
    return phases, total


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    out = ["# Provisioning timeline — fresh virtax v0.1.27 lab on twin-a", ""]
    out.append("Generated from `results/boxd/v127/logs/v127-lab*.log` (UTC timestamps).")
    out.append("Command (attempt 6, successful): `./scripts/v127-lab.sh --machine twin-a.boxd --host-ip 10.45.223.14 --outside eth0 --wipe --apply --vol5 <vol5.py> --run-incident`.")
    out.append("")
    logs = sorted(glob.glob(os.path.join(LOGS, "v127-lab*.log")))
    order = [p for p in logs if "attempt1" in p] + [p for p in logs if "attempt2" in p] + [p for p in logs if "attempt3" in p] + \
            [p for p in logs if "attempt4" in p] + [p for p in logs if "attempt5" in p] + [p for p in logs if p.endswith("/v127-lab.log")] + \
            [p for p in logs if "dryrun" in p]
    seen = set()
    for path in order:
        if path in seen:
            continue
        seen.add(path)
        name = os.path.basename(path)
        if "dryrun" in name:
            continue
        phases, total = parse(path)
        if not phases:
            continue
        out.append(f"## {name}")
        out.append("")
        out.append("| # | Phase | Started (UTC) | Duration | Notes |")
        out.append("|---:|---|---|---:|---|")
        for i, p in enumerate(phases, 1):
            notes = "; ".join(p["notes"][:2]).replace("|", "/")
            dur = f"{p['duration_s']}s" if p["duration_s"] is not None else "-"
            out.append(f"| {i} | {p['title'].replace('|', '/')} | {p['started']} | {dur} | {notes} |")
        if total is not None:
            out.append("")
            out.append(f"Total wall time reported by script: **{total}s**")
        out.append("")
    out.append("## Host deviations during provisioning (recorded in `environment.txt`)")
    out.append("")
    out.append("- boxd VM kernel is `6.18.0-boxd7` (a boxd reboot upgraded it from boxd6). boxd6 had `# CONFIG_NF_CT_NETLINK is not set` and blocked the v0.1.27 install; boxd7 has `CONFIG_NF_CT_NETLINK=y` builtin (preflight accepts builtin or module).")
    out.append("- After the boxd reboot, `ssh.socket` was unmasked/enabled (`ssh.service` requires it) and `systemd-networkd` was enabled with static `/etc/systemd/network/10-eth0.network` (10.45.223.14/16, gw 10.45.0.1) to restore host reachability.")
    out.append("- `kvm_amd` was added to `/etc/modules-load.d/kvm.conf`.")
    out.append("- Attempt 1 failed because an orphan `virtax-vmm` held the old `virtax_host` module (fixed in scripts/v127-lab.sh: wipe kills orphan vmm and removes `/run/virtax` + `~/virtax-twin-src`).")
    out.append("- Attempt 2 failed because boxd6 lacked `nf_conntrack_netlink` (fixed by boxd7; script now accepts builtin or module).")
    out.append("- Attempt 3 failed parsing the 0.1.27 node version files (multiline `0.1.27` + sha256 manifest; fixed to compare line 1).")
    out.append("- Attempt 4 failed because the local `~/virtax-one-v127/.virtax-state` held the old cluster operator key (fixed: `--wipe` removes local `.virtax-state` so `up` mints a fresh key).")
    out.append("- Attempt 5 failed at phase 9 because `efi-scenario-up.sh`'s inner `ssh` calls consumed the rest of the `bash -s` script from stdin, so `p1-setup-scenario.sh` never ran (fixed: redirect stdin of both helpers to `/dev/null` in scripts/v127-lab.sh). Attempt 5 log kept.")
    out.append("")
    open(OUT, "w").write("\n".join(out) + "\n")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
