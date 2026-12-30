#!/usr/bin/env python3
"""Remove only the resources this lab created (names starting with `efix`).

Safe by construction: it never touches p1-* resources, existing cases, or unnamed
disks/points that belong to other threads. Idempotent: running twice removes
nothing the second time. Prints and writes a cleanup summary with counts.

Usage: python3 cleanup.py [--prefix efix] [--results-dir DIR] [--dry-run]
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from efix_common import Lab, utc_now  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Clean up efix-* lab resources on the boxd host")
    ap.add_argument("--prefix", default="efix")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)
    lab = Lab("cleanup")
    prefix = args.prefix
    report = {"prefix": prefix, "dry_run": args.dry_run, "generated_utc": utc_now(),
              "machines": [], "points": [], "disks": [], "networks": [], "errors": []}
    machines = [m for m in lab.list_machines() if (m.get("name") or "").startswith(prefix)]
    points = [p for p in lab.list_points() if (p.get("name") or "").startswith(prefix)]
    networks = [n for n in lab.list_networks() if (n.get("name") or "").startswith(prefix)]
    disks = [d for d in lab.list_disks() if (d.get("name") or "").startswith(prefix)]
    report["machines"] = [{"id": m["id"], "name": m.get("name")} for m in machines]
    report["points"] = [{"id": p["id"], "name": p.get("name")} for p in points]
    report["networks"] = [{"id": n["id"], "name": n.get("name")} for n in networks]
    report["disks"] = [{"id": d["id"], "name": d.get("name")} for d in disks]
    if args.dry_run:
        print(json.dumps(report, indent=2))
        return 0
    counts = {"machines_removed": 0, "points_removed": 0, "disks_removed": 0, "networks_removed": 0}
    for m in machines:
        try:
            lab.vx("machine", "stop", m["id"], retries=1, timeout=90)
        except Exception:
            pass
        try:
            lab.vx("machine", "wait", m["id"], "stopped", retries=1, timeout=90)
        except Exception:
            pass
        try:
            lab.vx("machine", "remove", m["id"], retries=1, timeout=90)
            counts["machines_removed"] += 1
        except Exception as exc:
            report["errors"].append("machine %s (%s): %s" % (m["id"], m.get("name"), exc))
    for p in points:
        try:
            lab.vx("point", "remove", p["id"], retries=1, timeout=90)
            counts["points_removed"] += 1
        except Exception as exc:
            report["errors"].append("point %s (%s): %s" % (p["id"], p.get("name"), exc))
    # re-list disks after points/machines are gone (point frozen disks disappear with the point)
    disks = [d for d in lab.list_disks() if (d.get("name") or "").startswith(prefix)]
    for d in disks:
        try:
            lab.vx("disk", "remove", d["id"], retries=1, timeout=90)
            counts["disks_removed"] += 1
        except Exception as exc:
            report["errors"].append("disk %s (%s): %s" % (d["id"], d.get("name"), exc))
    for n in networks:
        try:
            lab.vx("network", "remove", n["id"], retries=1, timeout=90)
            counts["networks_removed"] += 1
        except Exception as exc:
            report["errors"].append("network %s (%s): %s" % (n["id"], n.get("name"), exc))
    report["counts"] = counts
    report["remaining_efix"] = {
        "machines": [m.get("name") for m in lab.list_machines() if (m.get("name") or "").startswith(prefix)],
        "points": [p.get("name") for p in lab.list_points() if (p.get("name") or "").startswith(prefix)],
        "disks": [d.get("name") for d in lab.list_disks() if (d.get("name") or "").startswith(prefix)],
        "networks": [n.get("name") for n in lab.list_networks() if (n.get("name") or "").startswith(prefix)],
    }
    report["finished_utc"] = utc_now()
    out = args.out or os.path.join(lab.results_dir, "cleanup.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")
    print(json.dumps(report, indent=2))
    return 0 if not report["errors"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
