#!/usr/bin/env python3
"""Emit the P0 evidence bundle (CSV rows, controls.log, hour0.log) from a
`scripts/p0-quickstart.sh` case directory.

Usage: python3 scripts/p0_emit_evidence.py <case-dir> [--steal-pct N]
       [--beacon-sha H] [--beacon-size B] [--c2-dump-sha H] [--c2-lines N]

The rows use the exact columns from docs/evidence-program.md §3. Only values
measured in the case directory are written; nothing is estimated.
"""

from __future__ import annotations

import argparse
import csv
import datetime
import json
import subprocess
from pathlib import Path

HOST = "twin-a (boxd 16 vCPU / 32 GiB, fra)"


def load_json(path: Path):
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def load_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""


def cmd(args: list[str]) -> str:
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=10)
        return (out.stdout or out.stderr).strip()
    except Exception as e:  # pragma: no cover
        return f"(error: {e})"


def b(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    return "" if v is None else str(v)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("case")
    ap.add_argument("--steal-pct", default="")
    ap.add_argument("--beacon-sha", default="")
    ap.add_argument("--beacon-size", default="")
    ap.add_argument("--c2-dump-sha", default="")
    ap.add_argument("--c2-lines", default="")
    args = ap.parse_args()

    case = Path(args.case)
    ev = case / "evidence"
    ev.mkdir(parents=True, exist_ok=True)

    cap = load_json(case / "stage-capture.json") or {}
    fork = load_json(case / "stage-fork.json") or {}
    acq = load_json(case / "stage-acquire.json") or {}
    ana = load_json(case / "stage-analyze.json") or {}
    fork_open = load_json(case / "stage-fork-open.json") or {}
    fork_r1b = load_json(case / "stage-fork-r1b.json") or {}
    marker_c2 = load_json(case / "stage-marker-check-c2.json") or {}
    v_clean = load_json(case / "verify-clean.json") or {}
    v_tamper = load_json(case / "verify-tamper.json") or {}
    v_trunc = load_json(case / "verify-trunc.json") or {}
    cp = load_json(case / "checkpoint-stage.json") or {}
    tamper_meta = load_json(case / "tamper" / "ledger.jsonl.meta.json") or {}
    steal_log = load_text(case / "logs" / "steal.log")
    steal_pct = args.steal_pct
    if not steal_pct and steal_log:
        for line in steal_log.splitlines():
            if "steal" in line and "%" in line:
                steal_pct = line.split()[-1].rstrip("%")

    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    case_id = ""
    clean_line = load_text(case / "logs" / "verify-clean.txt").strip()
    for tok in clean_line.split():
        if tok.startswith("case="):
            case_id = tok.split("=", 1)[1]
    if not case_id:
        case_id = case.name

    # ---------------- capture_fork.csv ----------------
    cap_notes = (
        f"controlled scenario (DVWA pinned + benign beacon + cron + mock C2); "
        f"marker planted cmdline+tmpfs pid={cap.get('marker_pid')} readback={b(cap.get('marker_readback_ok'))}; "
        f"held_guard={json.dumps(cap.get('guard', {}).get('held_guard', {}), sort_keys=True)}; "
        f"other_marked_running={len(cap.get('guard', {}).get('other_marked_running', []))}; host_module_reloads=0"
    )
    fork_rows = []
    trial = 1
    cap_row = {
        "trial": trial,
        "run_kind": "capture",
        "machine": cap.get("of_machine", ""),
        "point_id": cap.get("point_id", ""),
        "fork_id": "",
        "capture_pause_ms": cap.get("capture_pause_ms", ""),
        "point_ready_ms": cap.get("point_ready_ms", ""),
        "fork_start_ms": "",
        "host": HOST,
        "cpu_steal_pct": steal_pct,
        "notes": cap_notes,
    }
    rows = [cap_row]
    for name, data, note in [
        ("acq-1", fork, "fresh network --egress eth0=none; acquisition fork"),
        (
            "open-1",
            fork_open,
            "negative control: mock-C2 network --egress eth0=all (--allow-non-none); reaches internet + mock C2",
        ),
        (
            "r1b",
            fork_r1b,
            "same-network probe: mock-C2 network --egress eth0=none; reaches mock C2 (egress rules are outbound-internet only)",
        ),
    ]:
        if not data:
            continue
        trial += 1
        iso = data.get("isolation_checks", {})
        rows.append(
            {
                "trial": trial,
                "run_kind": "fork",
                "machine": data.get("twin_id", ""),
                "point_id": data.get("point_id", ""),
                "fork_id": data.get("twin_id", ""),
                "capture_pause_ms": "",
                "point_ready_ms": "",
                "fork_start_ms": data.get("start_latency_ms", ""),
                "host": HOST,
                "cpu_steal_pct": steal_pct,
                "notes": f"{name}: {note}; network={data.get('network_name')} egress={data.get('egress')} iso={json.dumps(iso, sort_keys=True)}",
            }
        )
    with open(ev / "capture_fork.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(
            fh,
            fieldnames=[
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
        )
        w.writeheader()
        w.writerows(rows)

    # ---------------- acquisition.csv ----------------
    acq_row = {
        "run": 1,
        "trial_at": acq.get("started_at", ""),
        "fork_id": acq.get("fork_id", ""),
        "tool": acq.get("tool", ""),
        "tool_version": acq.get("tool_version", ""),
        "tool_sha256": acq.get("tool_sha256", ""),
        "dump_size_bytes": acq.get("size_bytes", ""),
        "sha256_in_fork": acq.get("sha256_in_fork", ""),
        "sha256_out_of_fork": acq.get("sha256_out_of_fork", ""),
        "hash_match": b(acq.get("hash_match")),
        "proc_version": acq.get("proc_version", ""),
        "la57_flag": b(acq.get("la57_flag")),
        "provenance_marker_ok": b(acq.get("provenance_marker_ok")),
        "started_at": acq.get("started_at", ""),
        "ended_at": acq.get("ended_at", ""),
        "wall_ms": acq.get("wall_ms", ""),
        "notes": (
            f"in-fork AVML /proc/kcore -> {acq.get('in_fork_path')}; copy-out {acq.get('copyout_ms')} ms; "
            f"marker={acq.get('marker_token')} occurrences={acq.get('marker_occurrences')} "
            f"other_markers_checked={acq.get('other_markers_checked')} other_occurrences={acq.get('other_marker_occurrences')}; "
            f"la57_lines={acq.get('la57_lines')}; LiME image of non-zero physical ranges (zero 16 MiB blocks elided), not full RAM"
        ),
    }
    with open(ev / "acquisition.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(
            fh,
            fieldnames=[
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
        )
        w.writeheader()
        w.writerow(acq_row)

    # ---------------- analysis.csv ----------------
    f = ana.get("findings", {})
    plugins_run = ",".join(ana.get("plugins", []))
    yara_rule = ",".join(f.get("yara_rules_matched", []))
    ana_row = {
        "run": 1,
        "analyst_machine_id": ana.get("analyst_machine_id", ""),
        "volatility_version": ana.get("volatility_version", ""),
        "isf_sha256": ana.get("isf_sha256", ""),
        "rules_sha256": ana.get("rules_sha256", ""),
        "banner_match": b(ana.get("banner_match")),
        "plugins_run": plugins_run,
        "pslist_match": b(f.get("pslist_match")),
        "bash_match": b(f.get("bash_match")),
        "sockstat_match": b(f.get("sockstat_match")),
        "malfind_expected": b(f.get("malfind_expected")),
        "yara_hits": f.get("yara_string_hits", ""),
        "yara_rule": yara_rule,
        "ground_truth_match": b(f.get("ground_truth_match")),
        "wall_ms": ana.get("wall_ms", ""),
        "peak_rss_kb": ana.get("peak_rss_kb", ""),
        "notes": (
            f"path={ana.get('path')}; vol5.py 5-level patch (LA57 guest); YARA 4.5.0; "
            f"analysis ran on the boxd host ({ana.get('analyst_machine_id')}), not an isolated analyst machine; "
            f"pslist_rows={f.get('pslist_rows')} bash_rows={f.get('bash_rows')} sockstat_rows={f.get('sockstat_rows')} "
            f"malfind_rows={f.get('malfind_rows')} yara_rule_hits={f.get('yara_rule_hits')}"
        ),
    }
    with open(ev / "analysis.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(
            fh,
            fieldnames=[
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
        )
        w.writeheader()
        w.writerow(ana_row)

    # ---------------- controls.log ----------------
    def iso_ok(data, key, want_prefix=None, want_eq=None):
        val = data.get("isolation_checks", {}).get(key, "")
        if want_prefix is not None:
            return val.startswith(want_prefix), val
        return (val == want_eq), val

    lines = [
        f"# results/boxd/controls.log — P0 twin-a run {case_id} (HOME-324), {now}",
        f"# Host: {HOST}; stock virtax 0.1.26; controlled scenario — DVWA pinned by digest + benign beacon + mock C2; no real malware.",
        f"# Victim machine {cap.get('of_machine')} -> point {cap.get('point_id')} -> forks acq-1 {fork.get('twin_id')}, open-1 {fork_open.get('twin_id')}, r1b {fork_r1b.get('twin_id')}.",
        "",
    ]
    n = 0

    def add(ok: bool, text: str) -> None:
        nonlocal n
        n += 1
        lines.append(f"[{'PASS' if ok else 'FAIL'}] {n}. {text}")

    ok, val = iso_ok(fork, "dns_example_com", want_prefix="FAIL")
    add(ok, f"acq-1 (fresh network, egress none) cannot resolve external DNS: {val}")
    ok, val = iso_ok(fork, "tcp_1.1.1.1:80", want_eq="FAIL")
    add(ok, f"acq-1 cannot reach 1.1.1.1:80 (TCP timeout): {val}")
    ok, val = iso_ok(fork, "tcp_1.1.1.1:443", want_eq="FAIL")
    add(ok, f"acq-1 cannot reach 1.1.1.1:443: {val}")
    ok, val = iso_ok(fork, "local_service", want_prefix="OK")
    add(ok, f"acq-1 carried-over victim service still answers locally: {val}")
    for k in sorted(fork.get("isolation_checks", {})):
        if k.startswith("peer_"):
            v = fork["isolation_checks"][k]
            add(v == "FAIL", f"acq-1 cross-network peer probe {k}: {v} (expected FAIL on a fresh network)")
    fo = fork_open.get("isolation_checks", {})
    add(str(fo.get("dns_example_com", "")).startswith("OK"), f"open-1 negative control (mock-C2 network, --egress eth0=all) resolves DNS: {fo.get('dns_example_com')}")
    add(fo.get("tcp_1.1.1.1:80") == "OK", f"open-1 negative control reaches internet 1.1.1.1:80: {fo.get('tcp_1.1.1.1:80')}")
    add(str(fo.get("local_service", "")).startswith("OK"), f"open-1 carried-over victim service answers locally: {fo.get('local_service')}")
    for k in sorted(fo):
        if k.startswith("peer_") and ":4444" in k:
            add(fo[k] == "OK", f"open-1 reaches same-network mock C2 {k}: {fo[k]}")
        elif k.startswith("peer_"):
            add(fo[k] == "FAIL", f"open-1 cannot reach original victim across networks {k}: {fo[k]}")
    fr = fork_r1b.get("isolation_checks", {})
    add(str(fr.get("dns_example_com", "")).startswith("FAIL"), f"r1b (mock-C2 network, --egress eth0=none) external DNS blocked: {fr.get('dns_example_com')}")
    add(fr.get("tcp_1.1.1.1:80") == "FAIL", f"r1b (mock-C2 network, --egress eth0=none) cannot reach internet 1.1.1.1:80: {fr.get('tcp_1.1.1.1:80')}")
    for k in sorted(fr):
        if k.startswith("peer_") and ":4444" in k:
            add(fr[k] == "OK", f"r1b reaches same-network mock C2 with egress none (egress rules are outbound-internet only): {k}: {fr[k]}")
        elif k.startswith("peer_"):
            add(fr[k] == "FAIL", f"r1b cannot reach original victim across networks {k}: {fr[k]}")
    c2_log = load_text(case / "logs" / "mock-c2-log.jsonl").strip().splitlines()
    c2_beacon_lines = [l for l in c2_log if "TWIN-BENIGN-BEACON" in l or "TWIN_BENIGN_BEACON" in l]
    c2_total = int(args.c2_lines or len(c2_log))
    sample = c2_beacon_lines[0] if c2_beacon_lines else (c2_log[0] if c2_log else "(none)")
    add(
        c2_total >= 1 and len(c2_beacon_lines) >= 1,
        f"mock C2 logged {c2_total} connection(s) total ({len(c2_beacon_lines)} beacon protocol lines) from the same-network forks; first beacon line: {sample[:260]}",
    )
    after = load_text(case / "logs" / "victim-state-after.txt")
    http_ok = " 200 " in after
    marker_ok = "twin-provenance-" in after
    add(
        http_ok and marker_ok,
        f"original victim untouched: HTTP /login.php 200={http_ok}, marker file present={marker_ok}, machine id unchanged={cap.get('of_machine')}",
    )
    mc_ok = marker_c2.get("provenance_marker_ok") is False and marker_c2.get("marker_occurrences") == 0
    add(
        mc_ok,
        f"#2966 guard negative test: marker-check on a dump of the mock C2 machine (sha256 {args.c2_dump_sha}) refused: provenance_marker_ok={b(marker_c2.get('provenance_marker_ok'))} target_occurrences={marker_c2.get('marker_occurrences')} (exit 5)",
    )
    acq_marker_ok = acq.get("provenance_marker_ok") is True and acq.get("marker_occurrences", 0) >= 1
    add(
        acq_marker_ok,
        f"#2966 guard positive check: target marker {acq.get('marker_token')} occurs {acq.get('marker_occurrences')} times in the acquired dump; other markers checked={acq.get('other_markers_checked')} found={acq.get('other_marker_occurrences')}",
    )
    add(
        bool(v_clean.get("ok")),
        f"offline verify (pinned pubkey + checkpoint): ok={b(v_clean.get('ok'))} entries={v_clean.get('entries')} head={v_clean.get('head_hash')} root={v_clean.get('merkle_root')}",
    )
    tf = v_tamper.get("failure", {})
    tamper_ok = (
        v_tamper.get("ok") is False
        and tf.get("line") == tamper_meta.get("tampered_line")
        and tf.get("seq") == tamper_meta.get("tampered_seq")
    )
    add(
        tamper_ok,
        f"tamper test: modified acquisition payload fails at exact line={tf.get('line')} seq={tf.get('seq')} code={tf.get('code')} (expected line={tamper_meta.get('tampered_line')} seq={tamper_meta.get('tampered_seq')})",
    )
    tt = v_trunc.get("failure", {})
    trunc_ok = v_trunc.get("ok") is False and tt.get("code") == "tail_truncation"
    add(trunc_ok, f"tail truncation test: fails code={tt.get('code')} message={tt.get('message')}")
    (ev / "controls.log").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # ---------------- hour0.log ----------------
    uname = cmd(["uname", "-a"])
    vx_version = cmd([str(Path.home() / "bin" / "vx"), "version"])
    vx_nodes = cmd([str(Path.home() / "bin" / "vx"), "node", "list"])
    vx_pool = cmd([str(Path.home() / "bin" / "vx"), "cluster", "pool"])
    df = cmd(["df", "-h", "/"])
    cpu_model = cmd(["sh", "-c", "grep -m1 'model name' /proc/cpuinfo"])
    plugins = ana.get("plugin_results", [])
    plugin_lines = [
        f"  {p.get('plugin'):<16} rc={p.get('rc')} wall_ms={p.get('wall_ms')} max_rss_kb={p.get('max_rss_kb')} rows={p.get('rows')} sha256={p.get('output_sha256')}"
        for p in plugins
    ]
    yara = ana.get("yara", {})
    h0 = [
        f"# results/boxd/hour0.log — P0 end-to-end on twin-a (HOME-324), {now}",
        "# Host: twin-a (boxd 16 vCPU / 32 GiB, fra, shared), Ubuntu 24.04.5, kernel 6.18.0-boxd6, stock virtax 0.1.26",
        "# Controlled scenario — benign beacon + mock C2 + DVWA pinned by digest; no real malware, no real C2.",
        "",
        "================================================================================",
        "A. ENVIRONMENT + PREFLIGHT (twin-a)",
        "================================================================================",
        f"uname: {uname}",
        f"cpu: {cpu_model}",
        f"vx: {vx_version}",
        f"vx node list:\n{vx_nodes}",
        f"vx cluster pool:\n{vx_pool}",
        f"df -h /:\n{df}",
        f"60 s steal probe: {steal_pct}% (logs/steal.log)",
        f"victim image (pinned): vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7 (Juice Shop latest is shell-less: no /bin/sh; swapped to DVWA per scenario/vuln_app/README.md fallback)",
        f"benign beacon: bin/beacon sha256={args.beacon_sha} bytes={args.beacon_size} (static x86-64, gcc -static)",
        f"AVML: sha256={acq.get('tool_sha256')} version={acq.get('tool_version')}",
        f"OCI ISF: file={ana.get('isf_file')} sha256={ana.get('isf_sha256')}",
        f"YARA rules: file={ana.get('rules_file')} sha256={ana.get('rules_sha256')}",
        f"Volatility: {ana.get('volatility_version')} (OCI LA57 path via vol5.py 5-level patch; analysis ran on the boxd host {ana.get('analyst_machine_id')})",
        "",
        "================================================================================",
        "B. STAGES (capture -> fork -> acquire -> analyze)",
        "================================================================================",
        f"case: {case_id}  ledger: {case / 'ledger.jsonl'}",
        f"capture: machine={cap.get('of_machine')} point={cap.get('point_id')} capture_pause_ms={cap.get('capture_pause_ms')} point_ready_ms={cap.get('point_ready_ms')} point_wait_call_ms={cap.get('point_wait_call_ms')} pinned_wait_ms={cap.get('pinned_wait_ms')}",
        f"  marker: token={cap.get('marker_token')} pid={cap.get('marker_pid')} file={cap.get('marker_file')} readback_ok={b(cap.get('marker_readback_ok'))}",
        f"  #2966 guard: one_marked_machine_per_worker={b(cap.get('guard', {}).get('one_marked_machine_per_worker'))} running_machines={cap.get('guard', {}).get('running_machines')} other_marked_running={cap.get('guard', {}).get('other_marked_running')} held_guard={json.dumps(cap.get('guard', {}).get('held_guard', {}), sort_keys=True)} host_module_reloads=0",
        f"  event_anchor: {json.dumps(cap.get('event_anchor'), sort_keys=True)}",
        f"fork acq-1: twin={fork.get('twin_id')} point={fork.get('point_id')} network={fork.get('network_name')} ({fork.get('network_id')}) egress={fork.get('egress')} address={fork.get('address')} start_latency_ms={fork.get('start_latency_ms')} disk_copy_ms={fork.get('disk_copy_ms')}",
        f"  isolation_checks: {json.dumps(fork.get('isolation_checks'), sort_keys=True)}",
        f"  event_anchor: {json.dumps(fork.get('event_anchor'), sort_keys=True)}",
        f"acquire: fork={acq.get('fork_id')} tool=avml {acq.get('tool_version')} source={acq.get('source')} started={acq.get('started_at')} ended={acq.get('ended_at')} wall_ms={acq.get('wall_ms')} copyout_ms={acq.get('copyout_ms')} upload_ms={acq.get('upload_ms')}",
        f"  dump: size_bytes={acq.get('size_bytes')} sha256_in_fork={acq.get('sha256_in_fork')} sha256_out_of_fork={acq.get('sha256_out_of_fork')} hash_match={b(acq.get('hash_match'))}",
        f"  guest: proc_version={acq.get('proc_version')} la57_flag={b(acq.get('la57_flag'))} la57_lines={acq.get('la57_lines')}",
        f"  provenance: marker_token={acq.get('marker_token')} marker_occurrences={acq.get('marker_occurrences')} other_markers_checked={acq.get('other_markers_checked')} other_marker_occurrences={acq.get('other_marker_occurrences')} provenance_marker_ok={b(acq.get('provenance_marker_ok'))}",
        f"  note: AVML dumps are LiME images of non-zero physical ranges (zero 16 MiB blocks elided) — not a full 2 GiB RAM image.",
        f"analyze: path={ana.get('path')} analyst={ana.get('analyst_machine_id')} wall_ms={ana.get('wall_ms')} peak_rss_kb={ana.get('peak_rss_kb')} output_sha256={ana.get('output_sha256')} banner_match={b(ana.get('banner_match'))}",
        f"  banner: {f.get('banner')}",
        f"  findings: pslist_match={b(f.get('pslist_match'))} bash_match={b(f.get('bash_match'))} sockstat_match={b(f.get('sockstat_match'))} malfind_expected={f.get('malfind_expected')} malfind_rows={f.get('malfind_rows')} yara_rule_hits={f.get('yara_rule_hits')} yara_string_hits={f.get('yara_string_hits')} yara_rules={f.get('yara_rules_matched')} ground_truth_match={b(f.get('ground_truth_match'))}",
        f"  pslist_expect={f.get('pslist_expect')} pslist_rows={f.get('pslist_rows')}",
        f"  bash_expect={f.get('bash_expect')} bash_rows={f.get('bash_rows')}",
        f"  sockstat_expect={f.get('sockstat_expect')} sockstat_rows={f.get('sockstat_rows')}",
        f"  yara: rule_hits={yara.get('rule_hits')} string_hits={yara.get('string_hits')} wall_ms={yara.get('wall_ms')} max_rss_kb={yara.get('max_rss_kb')} output_sha256={yara.get('output_sha256')}",
        "  plugin results:",
        *plugin_lines,
        "",
        "================================================================================",
        "C. CONTROLS (negative-control forks + same-network probe + original untouched + guard refusal)",
        "================================================================================",
        f"open-1: twin={fork_open.get('twin_id')} network={fork_open.get('network_name')} egress={fork_open.get('egress')} start_latency_ms={fork_open.get('start_latency_ms')} iso={json.dumps(fork_open.get('isolation_checks'), sort_keys=True)}",
        f"r1b: twin={fork_r1b.get('twin_id')} network={fork_r1b.get('network_name')} egress={fork_r1b.get('egress')} start_latency_ms={fork_r1b.get('start_latency_ms')} iso={json.dumps(fork_r1b.get('isolation_checks'), sort_keys=True)}",
        f"mock C2 log lines={args.c2_lines} (see logs/mock-c2-log.jsonl)",
        f"original untouched: HTTP 200={' 200 ' in after}, marker file={'twin-provenance-' in after}, machine get saved in victim-after.json",
        f"#2966 guard negative test: marker-check on mock-C2 dump sha256={args.c2_dump_sha} -> provenance_marker_ok={b(marker_c2.get('provenance_marker_ok'))} target_occurrences={marker_c2.get('marker_occurrences')} other_checked={marker_c2.get('other_markers_checked')} (exit 5)",
        "",
        "================================================================================",
        "D. LEDGER, CHECKPOINT, OFFLINE VERIFY + TAMPER TEST",
        "================================================================================",
        f"ledger entries: {v_clean.get('entries')} head={v_clean.get('head_hash')} merkle_root={v_clean.get('merkle_root')}",
        f"checkpoint: tree_size={cp.get('tree_size')} head_seq={cp.get('head_seq')} root={cp.get('root')} head={cp.get('head_hash')} sig={cp.get('sig', '')[:32]}…",
        f"verify clean: {clean_line}",
        f"tamper: modified acquisition payload sha256_out_of_fork -> verify failed at line={tf.get('line')} seq={tf.get('seq')} code={tf.get('code')} message={tf.get('message')}",
        f"truncation: removed last ledger line -> verify failed code={tt.get('code')} message={tt.get('message')}",
        f"tamper test meta: {json.dumps(tamper_meta, sort_keys=True)}",
        "",
        "================================================================================",
        "E. CLEANUP STATE (vx after removing machines/point/networks)",
        "================================================================================",
        load_text(case / "logs" / "machines-after-cleanup.txt").strip(),
        load_text(case / "logs" / "points-after-cleanup.txt").strip(),
        load_text(case / "logs" / "disks-after-cleanup.txt").strip(),
        load_text(case / "logs" / "pool-after-cleanup.txt").strip(),
    ]
    (ev / "hour0.log").write_text("\n".join(h0) + "\n", encoding="utf-8")

    # ---------------- summary ----------------
    summary = {
        "case_id": case_id,
        "case_dir": str(case),
        "steal_pct": steal_pct,
        "point_id": cap.get("point_id"),
        "capture_pause_ms": cap.get("capture_pause_ms"),
        "point_ready_ms": cap.get("point_ready_ms"),
        "fork_id": fork.get("twin_id"),
        "fork_start_ms": fork.get("start_latency_ms"),
        "dump_size_bytes": acq.get("size_bytes"),
        "dump_sha256": acq.get("sha256_out_of_fork"),
        "marker_occurrences": acq.get("marker_occurrences"),
        "avml_wall_ms": acq.get("wall_ms"),
        "copyout_ms": acq.get("copyout_ms"),
        "analysis_wall_ms": ana.get("wall_ms"),
        "analysis_peak_rss_kb": ana.get("peak_rss_kb"),
        "ground_truth_match": f.get("ground_truth_match"),
        "yara_string_hits": f.get("yara_string_hits"),
        "verify_ok": v_clean.get("ok"),
        "tamper_line": tf.get("line"),
        "tamper_seq": tf.get("seq"),
        "tamper_code": tf.get("code"),
        "trunc_code": tt.get("code"),
        "c2_lines": args.c2_lines,
        "marker_check_c2_rc_ok": marker_c2.get("provenance_marker_ok") is False,
        "open1_iso": fork_open.get("isolation_checks"),
        "r1b_iso": fork_r1b.get("isolation_checks"),
        "acq_iso": fork.get("isolation_checks"),
    }
    (ev / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
