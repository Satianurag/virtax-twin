#!/usr/bin/env python3
"""Emit and summarize the evidence-program rows for Virtax Twin.

Subcommands:
  append --jsonl <rows.jsonl> --target results/boxd/<name>.csv --schema <capture_fork|acquisition|analysis>
      Append rows (JSON objects keyed by CSV column names) whose trial_id is not
      already in the target CSV. Adds the `trial_id` column to legacy CSVs on
      first use (legacy rows are labelled p0-home324 / tf5-twinb). For
      acquisition/analysis the `run` column is assigned sequentially from the
      existing maximum so run numbers stay unique across appended batches.
  summary [--out results/boxd/summary.md]
      Compute N / median / p95 (nearest-rank) / worst / success rate from the
      committed CSVs for the evidence-program rows (trial_id prefix `ep-`) and
      write the summary table.

Only measured values from the CSV rows are written; nothing is estimated.
"""

from __future__ import annotations

import argparse
import csv
import datetime
import json
import math
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SCHEMAS = {
    "capture_fork": [
        "trial_id",
        "trial",
        "run_kind",
        "machine",
        "point_id",
        "fork_id",
        "capture_pause_ms",
        "point_ready_ms",
        "fork_start_ms",
        "host",
        "cpu_steal_pct",
        "notes",
    ],
    "acquisition": [
        "trial_id",
        "run",
        "trial_at",
        "fork_id",
        "tool",
        "tool_version",
        "tool_sha256",
        "dump_size_bytes",
        "sha256_in_fork",
        "sha256_out_of_fork",
        "hash_match",
        "proc_version",
        "la57_flag",
        "provenance_marker_ok",
        "started_at",
        "ended_at",
        "wall_ms",
        "notes",
    ],
    "analysis": [
        "trial_id",
        "run",
        "analyst_machine_id",
        "volatility_version",
        "isf_sha256",
        "rules_sha256",
        "banner_match",
        "plugins_run",
        "pslist_match",
        "bash_match",
        "sockstat_match",
        "malfind_expected",
        "yara_hits",
        "yara_rule",
        "ground_truth_match",
        "wall_ms",
        "peak_rss_kb",
        "notes",
    ],
}

LEGACY_TRIAL_ID = {
    "capture_fork": lambda row: "p0-home324",
    "acquisition": lambda row: "tf5-twinb" if str(row.get("run", "")).strip() in {"1", "2", "3"} else "p0-home324",
    "analysis": lambda row: "p0-home324",
}


def read_csv(path: Path) -> tuple[list[str], list[dict]]:
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        rows = [dict(r) for r in reader]
        fields = list(reader.fieldnames or [])
    return fields, rows


def write_csv(path: Path, fields: list[str], rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in fields})


def migrate_legacy(schema: str, fields: list[str], rows: list[dict]) -> tuple[list[str], list[dict]]:
    if "trial_id" in fields:
        return fields, rows
    new_fields = [f for f in SCHEMAS[schema] if f in fields or f == "trial_id"]
    out = []
    for r in rows:
        r = dict(r)
        r["trial_id"] = LEGACY_TRIAL_ID[schema](r)
        out.append(r)
    return new_fields, out


def cmd_append(args: argparse.Namespace) -> int:
    schema = args.schema
    fields = SCHEMAS[schema]
    target = Path(args.target)
    if not target.is_absolute():
        target = ROOT / target
    jsonl = Path(args.jsonl)
    if not jsonl.exists():
        print(f"no rows file: {jsonl}")
        return 0
    new_rows = []
    for line in jsonl.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            new_rows.append(json.loads(line))
    if not new_rows:
        print(f"no rows in {jsonl}")
        return 0

    if target.exists():
        old_fields, old_rows = read_csv(target)
        old_fields, old_rows = migrate_legacy(schema, old_fields, old_rows)
        # Re-write if migration added the column so the header matches the schema.
        if old_fields != fields:
            old_rows = [{k: r.get(k, "") for k in fields} for r in old_rows]
            old_fields = fields
    else:
        old_fields, old_rows = fields, []

    if schema == "capture_fork":
        seen = {(r.get("trial_id", ""), r.get("run_kind", "")) for r in old_rows}
    else:
        seen = {r.get("trial_id", "") for r in old_rows}

    next_run = 1
    if schema in {"acquisition", "analysis"}:
        runs = [int(r["run"]) for r in old_rows if str(r.get("run", "")).strip().isdigit()]
        next_run = (max(runs) + 1) if runs else 1

    added = 0
    skipped = 0
    for r in new_rows:
        row = {k: ("" if r.get(k) is None else r.get(k)) for k in fields}
        if schema == "capture_fork":
            key = (str(row.get("trial_id", "")), str(row.get("run_kind", "")))
        else:
            key = str(row.get("trial_id", ""))
        if key in seen:
            skipped += 1
            continue
        seen.add(key)
        if schema in {"acquisition", "analysis"}:
            row["run"] = next_run
            next_run += 1
        old_rows.append(row)
        added += 1

    write_csv(target, fields, old_rows)
    print(f"append {schema}: added={added} skipped={skipped} total={len(old_rows)} -> {target}")
    return 0


def fnum(v):
    if v is None:
        return None
    s = str(v).strip()
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        return None


def stats(values: list[float]) -> dict:
    vals = sorted(v for v in values if v is not None)
    n = len(vals)
    if n == 0:
        return {"n": 0}
    def pct(p: float) -> float:
        idx = max(0, min(n - 1, math.ceil(p * n) - 1))
        return vals[idx]
    return {
        "n": n,
        "min": vals[0],
        "median": (vals[(n - 1) // 2] + vals[n // 2]) / 2.0 if n % 2 == 0 else vals[n // 2],
        "p95": pct(0.95),
        "worst": vals[-1],
    }


def fmt(v, digits: int = 1) -> str:
    if v is None:
        return "—"
    if isinstance(v, int):
        return f"{v}"
    if float(v).is_integer():
        return f"{int(v)}"
    return f"{v:.{digits}f}"


def note_val(notes: str, key: str):
    m = re.search(rf"(?:^|;\s*){re.escape(key)}=([^;]*)", notes or "")
    return m.group(1).strip() if m else None


def cmd_summary(args: argparse.Namespace) -> int:
    res = ROOT / "results" / "boxd"
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines: list[str] = []
    lines.append("# Evidence program summary (generated from `results/boxd/*.csv`)")
    lines.append("")
    lines.append(f"Generated {now} by `python3 scripts/bench_emit.py summary` (called by `scripts/bench-evidence.sh`).")
    lines.append("")
    lines.append(
        "Stats are computed over the evidence-program rows (`trial_id` prefix `ep-`); legacy P0/EFI rows "
        "already in the CSVs are kept and counted separately. p95 is nearest-rank (`sorted[ceil(0.95*N)-1]`), "
        "median is the standard middle value, worst is the maximum observed. Success = notes contain `status=ok`."
    )
    lines.append("")

    # ---------------- capture / fork ----------------
    cf_path = res / "capture_fork.csv"
    cf_fields, cf_rows = read_csv(cf_path)
    cf_fields, cf_rows = migrate_legacy("capture_fork", cf_fields, cf_rows)
    ep_cf = [r for r in cf_rows if str(r.get("trial_id", "")).startswith("ep-")]
    legacy_cf = [r for r in cf_rows if not str(r.get("trial_id", "")).startswith("ep-")]
    cap_rows = [r for r in ep_cf if r.get("run_kind") == "capture"]
    fork_rows = [r for r in ep_cf if r.get("run_kind") == "fork"]
    hosts = sorted({r.get("host", "") for r in ep_cf if r.get("host")})
    steals = sorted({str(r.get("cpu_steal_pct", "")) for r in ep_cf if str(r.get("cpu_steal_pct", "")).strip()})

    lines.append("## 1. Capture / fork trials (E1)")
    lines.append("")
    lines.append(
        f"Rows: **{len(ep_cf)}** evidence-program rows = {len(cap_rows)} captures + {len(fork_rows)} forks "
        f"({len(legacy_cf)} legacy P0 row(s) preserved in `results/boxd/capture_fork.csv`). "
        f"Host: {', '.join(hosts) or '—'}; CPU steal probe: {', '.join(steals) or '—'}%."
    )
    lines.append("")
    lines.append("| Metric | Rows | Median | p95 | Worst | Min |")
    lines.append("|---|---:|---:|---:|---:|---:|")
    cap_ok = sum(1 for r in cap_rows if "status=ok" in (r.get("notes") or ""))
    fork_ok = sum(1 for r in fork_rows if "status=ok" in (r.get("notes") or ""))
    s_pause = stats([fnum(r.get("capture_pause_ms")) for r in cap_rows])
    s_ready = stats([fnum(r.get("point_ready_ms")) for r in cap_rows])
    s_pin = stats([fnum(note_val(r.get("notes", ""), "pinned_wait_ms")) for r in cap_rows])
    s_fork = stats([fnum(r.get("fork_start_ms")) for r in fork_rows])
    s_copy = stats([fnum(note_val(r.get("notes", ""), "disk_copy_ms")) for r in fork_rows])
    for label, st in [
        ("Capture pause (ms)", s_pause),
        ("Point ready (ms)", s_ready),
        ("Point pin wait after ready (ms)", s_pin),
        ("Fork → running on fresh network, egress none (ms)", s_fork),
        ("Fork boot-disk copy (ms)", s_copy),
    ]:
        lines.append(
            f"| {label} | {st.get('n', 0)} | {fmt(st.get('median'))} | {fmt(st.get('p95'))} | {fmt(st.get('worst'))} | {fmt(st.get('min'))} |"
        )
    lines.append("")
    lines.append(
        f"- Capture success: **{cap_ok}/{len(cap_rows)}**; fork success (started + local HTTP 200 probe): **{fork_ok}/{len(fork_rows)}**."
    )
    iso_fail = sum(
        1 for r in fork_rows
        if "local_service=OK" in (r.get("notes") or "")
        and "dns=FAIL" in (r.get("notes") or "")
        and "tcp_1.1.1.1:80=FAIL" in (r.get("notes") or "")
    )
    la57_fork = sum(1 for r in fork_rows if "guest_la57=true" in (r.get("notes") or ""))
    lines.append(
        f"- Fork isolation checks recorded OK on {iso_fail}/{len(fork_rows)} fork rows (dns=FAIL, tcp_1.1.1.1:80=FAIL, local_service=OK); "
        f"guest la57 seen in {la57_fork}/{len(fork_rows)} forks."
    )
    lines.append("")

    # ---------------- acquisition ----------------
    acq_path = res / "acquisition.csv"
    acq_fields, acq_rows = read_csv(acq_path)
    acq_fields, acq_rows = migrate_legacy("acquisition", acq_fields, acq_rows)
    ep_acq = [r for r in acq_rows if str(r.get("trial_id", "")).startswith("ep-")]
    legacy_acq = [r for r in acq_rows if not str(r.get("trial_id", "")).startswith("ep-")]
    lines.append("## 2. Acquisition runs (E2)")
    lines.append("")
    lines.append(
        f"Rows: **{len(ep_acq)}** evidence-program runs ({len(legacy_acq)} legacy twin-b EFI / P0 rows preserved)."
    )
    lines.append("")
    lines.append("| Metric | Rows | Median | p95 | Worst | Min |")
    lines.append("|---|---:|---:|---:|---:|---:|")
    acq_ok = sum(
        1 for r in ep_acq
        if "status=ok" in (r.get("notes") or "")
        and str(r.get("hash_match", "")).lower() == "true"
        and str(r.get("provenance_marker_ok", "")).lower() == "true"
    )
    hash_match = sum(1 for r in ep_acq if str(r.get("hash_match", "")).lower() == "true")
    marker_ok = sum(1 for r in ep_acq if str(r.get("provenance_marker_ok", "")).lower() == "true")
    la57_true = sum(1 for r in ep_acq if str(r.get("la57_flag", "")).lower() == "true")
    s_awall = stats([fnum(r.get("wall_ms")) for r in ep_acq])
    s_copyout = stats([fnum(note_val(r.get("notes", ""), "copyout_ms")) for r in ep_acq])
    sizes_mib = [fnum(r.get("dump_size_bytes")) / (1024 * 1024) if fnum(r.get("dump_size_bytes")) else None for r in ep_acq]
    s_size = stats(sizes_mib)
    throughput = []
    for r in ep_acq:
        w = fnum(r.get("wall_ms"))
        b = fnum(r.get("dump_size_bytes"))
        if w and b:
            throughput.append(b / (1024 * 1024) / (w / 1000.0))
    s_thr = stats(throughput)
    for label, st in [
        ("In-fork AVML wall (ms)", s_awall),
        ("Copy-out to host (ms)", s_copyout),
        ("Dump size (MiB, LiME non-zero ranges)", s_size),
        ("AVML throughput (MiB/s)", s_thr),
    ]:
        lines.append(
            f"| {label} | {st.get('n', 0)} | {fmt(st.get('median'))} | {fmt(st.get('p95'))} | {fmt(st.get('worst'))} | {fmt(st.get('min'))} |"
        )
    lines.append("")
    lines.append(
        f"- Acquisition success (hash in==out + marker ok): **{acq_ok}/{len(ep_acq)}**; hash_match **{hash_match}/{len(ep_acq)}**; "
        f"provenance_marker_ok **{marker_ok}/{len(ep_acq)}**; guest la57 **{la57_true}/{len(ep_acq)}**."
    )
    lines.append("")

    # ---------------- analysis ----------------
    ana_path = res / "analysis.csv"
    ana_fields, ana_rows = read_csv(ana_path)
    ana_fields, ana_rows = migrate_legacy("analysis", ana_fields, ana_rows)
    ep_ana = [r for r in ana_rows if str(r.get("trial_id", "")).startswith("ep-")]
    legacy_ana = [r for r in ana_rows if not str(r.get("trial_id", "")).startswith("ep-")]
    lines.append("## 3. Analysis runs (E3)")
    lines.append("")
    lines.append(
        f"Rows: **{len(ep_ana)}** evidence-program runs ({len(legacy_ana)} legacy P0 row preserved)."
    )
    lines.append("")
    lines.append("| Metric | Rows | Median | p95 | Worst | Min |")
    lines.append("|---|---:|---:|---:|---:|---:|")
    gt = sum(1 for r in ep_ana if str(r.get("ground_truth_match", "")).lower() == "true")
    banner = sum(1 for r in ep_ana if str(r.get("banner_match", "")).lower() == "true")
    pslist = sum(1 for r in ep_ana if str(r.get("pslist_match", "")).lower() == "true")
    bashm = sum(1 for r in ep_ana if str(r.get("bash_match", "")).lower() == "true")
    sockm = sum(1 for r in ep_ana if str(r.get("sockstat_match", "")).lower() == "true")
    s_wall = stats([fnum(r.get("wall_ms")) for r in ep_ana])
    rss_mib = [fnum(r.get("peak_rss_kb")) / 1024 if fnum(r.get("peak_rss_kb")) else None for r in ep_ana]
    s_rss = stats(rss_mib)
    s_yara = stats([fnum(r.get("yara_hits")) for r in ep_ana])
    for label, st in [
        ("Volatility 3 + YARA wall (ms)", s_wall),
        ("Peak RSS (MiB)", s_rss),
        ("YARA string hits", s_yara),
    ]:
        lines.append(
            f"| {label} | {st.get('n', 0)} | {fmt(st.get('median'))} | {fmt(st.get('p95'))} | {fmt(st.get('worst'))} | {fmt(st.get('min'))} |"
        )
    lines.append("")
    lines.append(
        f"- Ground-truth match: **{gt}/{len(ep_ana)}**; banner {banner}/{len(ep_ana)}; pslist {pslist}/{len(ep_ana)}; "
        f"bash {bashm}/{len(ep_ana)}; sockstat {sockm}/{len(ep_ana)}."
    )
    for key, label in [("pslist_rows", "pslist rows"), ("bash_rows", "bash rows"), ("sockstat_rows", "sockstat rows"), ("malfind_rows", "malfind rows")]:
        st = stats([fnum(note_val(r.get("notes", ""), key)) for r in ep_ana])
        if st.get("n"):
            lines.append(f"- {label}: median {fmt(st['median'])} (min {fmt(st['min'])}, max {fmt(st['worst'])}).")
    lines.append("")

    # ---------------- failure injection ----------------
    fi_path = res / "failure_injection.log"
    lines.append("## 4. Failure injection (E10)")
    lines.append("")
    if fi_path.exists():
        result_lines = [l for l in fi_path.read_text(encoding="utf-8").splitlines() if l.startswith("RESULT ")]
        if result_lines:
            for l in result_lines:
                lines.append(f"- `{l}`")
        else:
            lines.append("- See `results/boxd/failure_injection.log` (no RESULT lines found).")
    else:
        lines.append("- `TODO(evidence)` — not run yet (`results/boxd/failure_injection.log` absent).")
    lines.append("")

    out = Path(args.out)
    if not out.is_absolute():
        out = ROOT / out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"summary -> {out}")
    print("\n".join(lines))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("append")
    a.add_argument("--jsonl", required=True)
    a.add_argument("--target", required=True)
    a.add_argument("--schema", required=True, choices=sorted(SCHEMAS))
    a.set_defaults(func=cmd_append)
    s = sub.add_parser("summary")
    s.add_argument("--out", default="results/boxd/summary.md")
    s.set_defaults(func=cmd_summary)
    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
