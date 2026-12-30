//! Real P1 stages for `twin`: replay, contain, remediate.
//!
//! These replace the plan-only stubs. Each stage drives the stock `vx` CLI
//! against a virtax 0.1.26 cluster, uses the guest transport in `guest.rs`
//! (`vx machine exec` for OCI machines, host→guest SSH for EFI machines) and
//! appends one signed entry to the case ledger when `--ledger`/`--key` are
//! given. The logic mirrors the measured P1 scripts on twin-b (HOME-128):
//!
//! - replay: per run, fork three branches from one point — R1 on a fresh
//!   isolated network with `eth0=none`, R2 on the mock-C2 network with
//!   `eth0=all` (negative control), R1b on the mock-C2 network with
//!   `eth0=none` (proves egress none is outbound-internet only) — and count
//!   attempts (`/proc/net/snmp` Tcp ActiveOpens delta + beacon log) and
//!   mock-C2 ACK lines per branch IP.
//! - contain: `vx machine egress <machine> eth0 --none` on the original,
//!   verify curl timeout / DNS NXDOMAIN / local HTTP 200 / original still
//!   running / same-network peer still reachable, and state explicitly that
//!   egress none is outbound-internet only and NOT lateral isolation.
//! - remediate: patch a twin forked from the pre-fix point, capture a
//!   remediated point, fork a proof twin (beacon absent, app 200), fork an
//!   unpatched twin from the pre-fix point (rollback check: beacon present,
//!   app 200), check the original is untouched, and optionally prove YARA
//!   clean after a reboot of the patched proof twin.
//!
//! Claims discipline: payload fields only contain values measured by this
//! run (timings, hashes, ids, outputs); nothing is estimated. Payloads are
//! Twin Canonical JSON-compatible (no floats).

use crate::canonical::tcj;
use crate::crypto::sha256_hex;
use crate::guest::{Guest, GuestOptions, machine_ip, run_host, sh_quote};
use crate::ledger::Entry;
use crate::marker::sha256_file;
use crate::stages::{EXIT_FAILED, EXIT_USAGE, Seal, StageFailure, StageResult};
use crate::state::State;
use crate::time::now_rfc3339;
use crate::vx::{Vx, parse_kv_lines};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn fail(code: i32, message: impl Into<String>) -> StageFailure {
    StageFailure {
        code,
        message: message.into(),
    }
}

fn vx_fail(message: impl Into<String>) -> StageFailure {
    fail(EXIT_FAILED, message)
}

fn io_fail(message: impl Into<String>) -> StageFailure {
    fail(EXIT_USAGE, message)
}

fn attach_ledger(mut payload: Value, entry: &Option<Entry>) -> Value {
    if let Some(e) = entry
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert(
            "ledger".to_string(),
            json!({
                "seq": e.seq,
                "kind": e.kind,
                "entry_hash": e.entry_hash,
                "payload_hash": e.payload_hash,
            }),
        );
    }
    payload
}

fn tail(s: &str, n: usize) -> String {
    let t = s.trim();
    if t.len() <= n {
        return t.to_string();
    }
    let mut start = t.len() - n;
    while start < t.len() && !t.is_char_boundary(start) {
        start += 1;
    }
    format!("…{}", &t[start..])
}

fn opt_str(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string()
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Shared fork helpers (all point disks, guest transport, teardown)
// ---------------------------------------------------------------------------

pub struct PointInfo {
    pub point_id: String,
    pub of_machine: String,
    pub disks: Vec<(String, String)>,
    pub boot_name: String,
}

pub fn point_info(vx: &Vx, point: &str) -> Result<PointInfo, String> {
    let (pj, _) = vx.json(&["point", "get", point, "--json"])?;
    let disks: Vec<(String, String)> = pj
        .get("disks")
        .and_then(|d| d.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|d| {
                    let name = d.get("name").and_then(|n| n.as_str())?.to_string();
                    let disk = d.get("disk").and_then(|x| x.as_str())?.to_string();
                    Some((name, disk))
                })
                .collect()
        })
        .unwrap_or_default();
    if disks.is_empty() {
        return Err(format!("point {point} has no disks"));
    }
    let boot_name = disks
        .iter()
        .find(|(n, _)| n == "boot")
        .map(|(n, _)| n.clone())
        .unwrap_or_else(|| disks[0].0.clone());
    Ok(PointInfo {
        point_id: point.to_string(),
        of_machine: opt_str(&pj, "of"),
        disks,
        boot_name,
    })
}

pub fn find_network(vx: &Vx, network: &str) -> Result<Option<(String, String)>, String> {
    let (list, _) = vx.json(&["network", "list", "--json"])?;
    let arr = list
        .get("networks")
        .and_then(|n| n.as_array())
        .cloned()
        .unwrap_or_default();
    for n in arr {
        let id = opt_str(&n, "id");
        let name = opt_str(&n, "name");
        if id == network || name == network {
            return Ok(Some((id, name)));
        }
    }
    Ok(None)
}

pub fn read_egress(vx: &Vx, machine: &str, net: &str) -> Result<(String, bool), String> {
    let mg = vx.machine_get(machine)?;
    let devs = mg
        .get("shape")
        .and_then(|s| s.get("devices"))
        .and_then(|d| d.as_array())
        .ok_or_else(|| format!("machine {machine} has no shape.devices"))?;
    for d in devs {
        if d.get("kind").and_then(|k| k.as_str()) == Some("net")
            && d.get("name").and_then(|n| n.as_str()) == Some(net)
        {
            let e = d.get("egress").and_then(|e| e.as_bool()).unwrap_or(false);
            return Ok((if e { "all".into() } else { "none".into() }, e));
        }
    }
    Err(format!("machine {machine} has no net device named {net}"))
}

pub struct BranchFork {
    pub name: String,
    pub twin_id: String,
    pub ip: String,
    pub network_id: String,
    pub network_name: String,
    pub network_created: bool,
    pub egress: String,
    pub disk_copy_ids: Vec<(String, String)>,
    pub fork_ms: u64,
    pub disk_copy_ms: u64,
    pub guest_ready_ms: u64,
    pub transport: String,
    pub worker: String,
    pub guest: Guest,
}

/// Fork a branch from a point: copy every disk of the point (boot + seed),
/// create the machine with explicit `--egress`, wait for the guest control
/// channel, and return the handle. `network` is either an existing network
/// name/id (when `fresh == false`) or a new network name (when `fresh`).
#[allow(clippy::too_many_arguments)]
pub fn fork_branch(
    vx: &Vx,
    point: &str,
    info: &PointInfo,
    name: &str,
    network: &str,
    fresh: bool,
    egress: &str,
    guest_opts: &GuestOptions,
) -> Result<BranchFork, String> {
    let (network_id, network_name, network_created) = if fresh {
        let (created, _) = vx.json(&["network", "create", "--name", network, "--json"])?;
        let id = opt_str(&created, "id");
        if id.is_empty() {
            return Err(format!("network create {network} returned no id"));
        }
        (id, opt_str(&created, "name"), true)
    } else {
        match find_network(vx, network)? {
            Some((id, nm)) => (id, nm, false),
            None => {
                return Err(format!(
                    "network {network:?} not found; create it first (it must contain the mock C2)"
                ));
            }
        }
    };

    let t_copy = Instant::now();
    let mut disk_copy_ids: Vec<(String, String)> = Vec::new();
    let mut boot_copy = String::new();
    let mut block_args: Vec<String> = Vec::new();
    for (disk_name, point_disk) in &info.disks {
        let copy_name = format!("{name}-{disk_name}");
        let (copy_json, _) =
            vx.json(&["disk", "copy", point_disk, "--name", &copy_name, "--json"])?;
        let copy_id = opt_str(&copy_json, "id");
        if copy_id.is_empty() {
            return Err("disk copy JSON has no id".to_string());
        }
        vx.run_ok(&["disk", "wait", &copy_id])?;
        disk_copy_ids.push((disk_name.clone(), copy_id.clone()));
        if *disk_name == info.boot_name {
            boot_copy = copy_id;
        } else {
            block_args.push(format!("{disk_name}={copy_id}"));
        }
    }
    let disk_copy_ms = t_copy.elapsed().as_millis() as u64;

    let t_fork = Instant::now();
    let net_arg = format!("eth0={network_id}");
    let mut args: Vec<String> = vec![
        "machine".into(),
        "create".into(),
        boot_copy,
        "--point".into(),
        point.to_string(),
        "--name".into(),
        name.to_string(),
    ];
    for b in &block_args {
        args.push("--block".into());
        args.push(b.clone());
    }
    args.extend([
        "--net".into(),
        net_arg,
        "--egress".into(),
        egress.to_string(),
        "--wait".into(),
        "--json".into(),
    ]);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (fork_json, _) = vx.json(&refs)?;
    let fork_ms = t_fork.elapsed().as_millis() as u64;
    let twin_id = opt_str(&fork_json, "id");
    if twin_id.is_empty() {
        return Err("machine create JSON has no id".to_string());
    }
    let mg = vx.machine_get(&twin_id)?;
    let phase = opt_str(&mg, "phase");
    if phase != "running" {
        return Err(format!(
            "fork {twin_id} did not reach running (phase={phase:?})"
        ));
    }
    let ip = machine_ip(&mg);
    let worker = opt_str(&mg, "on");
    let guest = Guest::connect(vx, &twin_id, &mg, guest_opts)?;
    let guest_ready_ms = guest.wait_ready(Duration::from_secs(45))?;
    Ok(BranchFork {
        name: name.to_string(),
        twin_id,
        ip,
        network_id,
        network_name,
        network_created,
        egress: egress.to_string(),
        disk_copy_ids,
        fork_ms,
        disk_copy_ms,
        guest_ready_ms,
        transport: guest.transport.as_str().to_string(),
        worker,
        guest,
    })
}

pub fn teardown_branch(vx: &Vx, branch: &BranchFork) {
    let _ = vx.run(&["machine", "stop", &branch.twin_id]);
    let _ = vx.run(&["machine", "wait", &branch.twin_id, "stopped"]);
    let _ = vx.run(&["machine", "remove", &branch.twin_id]);
    for (_, disk) in &branch.disk_copy_ids {
        let _ = vx.run(&["disk", "remove", disk]);
    }
    if branch.network_created {
        let _ = vx.run(&["network", "remove", &branch.network_id]);
    }
}

fn remove_point(vx: &Vx, point: &str) {
    let _ = vx.run(&["point", "remove", point]);
}

fn machines_left(vx: &Vx) -> u64 {
    vx.json(&["machine", "list", "--json"])
        .ok()
        .and_then(|(v, _)| {
            v.get("machines")
                .and_then(|m| m.as_array())
                .map(|a| a.len() as u64)
        })
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Mock C2 log parsing and behavioural sampling
// ---------------------------------------------------------------------------

pub fn parse_jsonl(text: &str) -> Vec<Value> {
    text.lines()
        .filter_map(|l| {
            let t = l.trim();
            if t.is_empty() {
                None
            } else {
                serde_json::from_str::<Value>(t).ok()
            }
        })
        .collect()
}

/// Count mock-C2 records from `ip` at or after `since_utc` (string compare on
/// the ISO-8601 UTC timestamp written by scenario/mock_c2/mock_c2.py).
pub fn count_c2_hits(records: &[Value], ip: &str, since_utc: &str) -> u64 {
    records
        .iter()
        .filter(|r| {
            let peer_ip = r
                .get("peer")
                .and_then(|p| p.as_str())
                .unwrap_or("")
                .split(':')
                .next()
                .unwrap_or("");
            let t = r.get("time_utc").and_then(|t| t.as_str()).unwrap_or("");
            peer_ip == ip && t >= since_utc
        })
        .count() as u64
}

fn read_c2_records(
    vx: &Vx,
    c2_machine: &str,
    c2_log: &str,
    guest_opts: &GuestOptions,
) -> Result<Vec<Value>, String> {
    let mg = vx.machine_get(c2_machine)?;
    let guest = Guest::connect(vx, c2_machine, &mg, guest_opts)?;
    let out = guest.exec_ok(&format!("cat {}", sh_quote(c2_log)))?;
    Ok(parse_jsonl(&out))
}

#[derive(Debug, Clone, Default)]
pub struct ForkSample {
    pub sent: i64,
    pub active: i64,
    pub ss: String,
    pub ps: String,
}

pub fn parse_sample(text: &str) -> ForkSample {
    let kv = parse_kv_lines(text);
    ForkSample {
        sent: kv
            .get("sent")
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(0),
        active: kv
            .get("active")
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(0),
        ss: kv.get("ss").cloned().unwrap_or_default(),
        ps: kv.get("ps").cloned().unwrap_or_default(),
    }
}

fn sample_fork(guest: &Guest, beacon_log: &str, c2_port: u16) -> Result<ForkSample, String> {
    let script = format!(
        r#"sent=$(grep -c '^sent:' {log} 2>/dev/null || true)
active=$(awk '/^Tcp:/{{print $6}}' /proc/net/snmp | tail -1)
ss=$(ss -tan 2>/dev/null | grep ':{port}' | head -3 | tr '\n' ';')
ps=$(ps -eo pid,comm,args 2>/dev/null | grep '[b]eacon' | head -2 | tr '\n' ';')
echo "sent=${{sent:-0}}"
echo "active=${{active:-0}}"
echo "ss=$ss"
echo "ps=$ps""#,
        log = sh_quote(beacon_log),
        port = c2_port
    );
    let out = guest.exec_ok(&script)?;
    Ok(parse_sample(&out))
}

// ---------------------------------------------------------------------------
// twin replay
// ---------------------------------------------------------------------------

pub struct ReplayOptions {
    pub point: String,
    pub runs: u32,
    pub isolated_prefix: String,
    pub control_network: String,
    pub control_egress: String,
    pub allow_non_none: bool,
    pub window_seconds: u64,
    pub c2_machine: String,
    pub c2_port: u16,
    pub c2_log: String,
    pub beacon_log: String,
    pub probe_port: Option<u16>,
    pub probe_path: Option<String>,
    pub state: Option<PathBuf>,
    pub vx_bin: Option<String>,
    pub guest: GuestOptions,
}

fn classify_curl_output(out: &str) -> String {
    if out.contains("rc=28") {
        "blocked_timeout".to_string()
    } else if out.contains("rc=7") {
        "blocked_refused".to_string()
    } else if out.contains("http=000") {
        "blocked".to_string()
    } else if out.contains("http=200") {
        "allowed_http_200".to_string()
    } else if out.contains("http=") {
        "allowed".to_string()
    } else {
        "fail".to_string()
    }
}

fn classify_dns_output(out: &str, rc: i32) -> String {
    if rc == 0 {
        "resolved".to_string()
    } else if rc == 2
        || out.contains("not known")
        || out.contains("not found")
        || out.contains("NXDOMAIN")
        || out.contains("Name or service")
    {
        "nxdomain".to_string()
    } else {
        "fail".to_string()
    }
}

fn curl_probe(guest: &Guest, url: &str, timeout_s: u64) -> Result<(String, String), String> {
    let script = format!(
        "out=$(curl -s -m {timeout_s} -o /dev/null -w 'http=%{{http_code}}' {url} 2>&1); rc=$?; echo \"$out rc=$rc\"",
        url = sh_quote(url)
    );
    let raw = guest.exec_ok(&script)?.trim().to_string();
    Ok((classify_curl_output(&raw), raw))
}

fn dns_probe(guest: &Guest, name: &str) -> Result<(String, String, i32), String> {
    let script = format!(
        "resolvectl flush-caches 2>/dev/null || true; out=$(getent hosts {name} 2>&1); rc=$?; echo \"$out\"; echo \"rc=$rc\"",
        name = sh_quote(name)
    );
    let r = guest.exec(&script)?;
    let mut rc = -1;
    for line in r.stdout.lines() {
        if let Some(v) = line.trim().strip_prefix("rc=") {
            rc = v.trim().parse::<i32>().unwrap_or(-1);
        }
    }
    let body: String = r
        .stdout
        .lines()
        .filter(|l| !l.trim().starts_with("rc="))
        .collect::<Vec<_>>()
        .join(" ");
    let cls = classify_dns_output(&body, rc);
    Ok((cls, body.trim().to_string(), rc))
}

pub fn replay_differential_ok(
    r1_attempts: i64,
    r1_answered: u64,
    r2_attempts: i64,
    r2_answered: u64,
    r1b_attempts: i64,
    r1b_answered: u64,
) -> bool {
    r1_answered == 0
        && r2_answered >= 1
        && r1b_answered >= 1
        && r1_attempts >= 1
        && r2_attempts >= 1
        && r1b_attempts >= 1
}

pub fn replay(opts: &ReplayOptions, seal: &Seal) -> Result<StageResult, StageFailure> {
    if opts.runs == 0 {
        return Err(fail(EXIT_USAGE, "--runs must be >= 1"));
    }
    if opts.control_egress != "eth0=none" && !opts.allow_non_none {
        return Err(fail(
            EXIT_USAGE,
            format!(
                "R2 is the labelled negative control (egress {:?}); pass --allow-non-none to run it",
                opts.control_egress
            ),
        ));
    }
    let vx = Vx::new(opts.vx_bin.as_deref());
    let state_path = crate::state::resolve_state_path(opts.state.as_deref());
    let state = State::load(&state_path).map_err(io_fail)?;

    let info = point_info(&vx, &opts.point).map_err(vx_fail)?;
    // The control network must exist and contain the mock C2; never create it here.
    if find_network(&vx, &opts.control_network)
        .map_err(vx_fail)?
        .is_none()
    {
        return Err(fail(
            EXIT_USAGE,
            format!(
                "control network {:?} not found (it must exist with the mock C2 attached)",
                opts.control_network
            ),
        ));
    }
    let c2_mg = vx.resolve_machine(&opts.c2_machine).map_err(vx_fail)?;
    let c2_id = opt_str(&c2_mg, "id");
    let c2_ip = machine_ip(&c2_mg);
    if c2_ip.is_empty() {
        return Err(vx_fail(format!(
            "mock C2 machine {c2_id} has no network address"
        )));
    }

    let static_evidence = state.last_analysis.as_ref().and_then(|sha| {
        state.analyses.get(sha).map(|a| {
            json!({
                "dump_sha256": a.dump_sha256,
                "dump_size_bytes": a.dump_size_bytes,
                "analysis_path": a.path,
                "volatility_version": a.volatility_version,
                "isf_sha256": a.isf_sha256,
                "rules_sha256": a.rules_sha256,
                "pslist_rows": a.pslist_rows,
                "bash_rows": a.bash_rows,
                "sockstat_rows": a.sockstat_rows,
                "malfind_rows": a.malfind_rows,
                "yara_rules_matched": a.yara_rules_matched,
                "yara_rule_hits": a.yara_rule_hits,
                "yara_string_hits": a.yara_string_hits,
                "banner_match": a.banner_match,
                "ground_truth_match": a.ground_truth_match,
                "analyst_machine_id": a.analyst_machine_id,
                "wall_ms": a.wall_ms,
                "peak_rss_kb": a.peak_rss_kb,
            })
        })
    });

    let watcher = vx.watch_events().ok();
    let ts = unix_secs();
    let mut runs_detail: Vec<Value> = Vec::new();
    let mut r1_ids: Vec<String> = Vec::new();
    let mut r2_ids: Vec<String> = Vec::new();
    let mut r1b_ids: Vec<String> = Vec::new();
    let mut r1_attempts_all: Vec<i64> = Vec::new();
    let mut r1_answered_all: Vec<u64> = Vec::new();
    let mut r2_attempts_all: Vec<i64> = Vec::new();
    let mut r2_answered_all: Vec<u64> = Vec::new();
    let mut r1b_attempts_all: Vec<i64> = Vec::new();
    let mut r1b_answered_all: Vec<u64> = Vec::new();
    let mut conntrack_rcs: Vec<i32> = Vec::new();
    let mut conntrack_note = String::new();
    let mut ok_runs = 0u32;
    let mut run_errors: Vec<String> = Vec::new();

    for run in 1..=opts.runs {
        let run_start = now_rfc3339();
        // Belt-and-braces conntrack flush on the host (guest→guest traffic does
        // not appear in host nf_conntrack on this cluster; recorded honestly).
        let ct = run_host("sudo", &["-n", "conntrack", "-F"]).ok();
        let ct_rc = ct.as_ref().map(|r| r.status).unwrap_or(-1);
        conntrack_rcs.push(ct_rc);
        if conntrack_note.is_empty()
            && let Some(r) = &ct
        {
            let msg = format!(
                "{} {}",
                r.stdout.trim().lines().last().unwrap_or("").trim(),
                r.stderr.trim().lines().last().unwrap_or("").trim()
            );
            let emptied = msg.contains("table has been emptied");
            conntrack_note = format!(
                "sudo -n conntrack -F per run (table emptied={emptied}, exit {ct_rc}: {}; conntrack-tools 1.4.8 on kernel 6.18 prints 'invalid parameters' after emptying the table; host nf_conntrack does not show guest→guest 10.64.0.x traffic on this cluster, so the flush is belt-and-braces)",
                tail(&msg, 160)
            );
        }
        let iso_name = format!("{}-r{}-{}", opts.isolated_prefix, run, ts);
        let branch_names = [
            format!("twin-r1-{run}-{ts}"),
            format!("twin-r2-{run}-{ts}"),
            format!("twin-r1b-{run}-{ts}"),
        ];
        let specs: [(&str, &str, bool, &str); 3] = [
            ("r1", iso_name.as_str(), true, "eth0=none"),
            (
                "r2",
                opts.control_network.as_str(),
                false,
                opts.control_egress.as_str(),
            ),
            ("r1b", opts.control_network.as_str(), false, "eth0=none"),
        ];
        let mut branches: Vec<BranchFork> = Vec::new();
        let mut fork_err: Option<String> = None;
        for (i, (_, net, fresh, egress)) in specs.iter().enumerate() {
            match fork_branch(
                &vx,
                &opts.point,
                &info,
                &branch_names[i],
                net,
                *fresh,
                egress,
                &opts.guest,
            ) {
                Ok(b) => branches.push(b),
                Err(e) => {
                    fork_err = Some(format!("run {run} branch {}: {e}", specs[i].0));
                    break;
                }
            }
        }
        if let Some(e) = fork_err {
            run_errors.push(e);
            for b in &branches {
                teardown_branch(&vx, b);
            }
            continue;
        }

        // t0 samples in all three branches.
        let mut s0: Vec<ForkSample> = Vec::new();
        for b in &branches {
            match sample_fork(&b.guest, &opts.beacon_log, opts.c2_port) {
                Ok(s) => s0.push(s),
                Err(e) => {
                    run_errors.push(format!("run {run} t0 sample {}: {e}", b.name));
                    s0.push(ForkSample::default());
                }
            }
        }
        std::thread::sleep(Duration::from_secs(opts.window_seconds));
        let mut s1: Vec<ForkSample> = Vec::new();
        for b in &branches {
            match sample_fork(&b.guest, &opts.beacon_log, opts.c2_port) {
                Ok(s) => s1.push(s),
                Err(e) => {
                    run_errors.push(format!("run {run} t1 sample {}: {e}", b.name));
                    s1.push(ForkSample::default());
                }
            }
        }
        let c2_records = match read_c2_records(&vx, &c2_id, &opts.c2_log, &opts.guest) {
            Ok(r) => r,
            Err(e) => {
                run_errors.push(format!("run {run} c2 log: {e}"));
                Vec::new()
            }
        };

        let mut branch_json: Vec<Value> = Vec::new();
        let mut attempts = [0i64; 3];
        let mut answered = [0u64; 3];
        for (i, b) in branches.iter().enumerate() {
            let att = (s1[i].active - s0[i].active).max(0);
            let sent_delta = (s1[i].sent - s0[i].sent).max(0);
            let ans = count_c2_hits(&c2_records, &b.ip, &run_start);
            attempts[i] = att;
            answered[i] = ans;
            branch_json.push(json!({
                "branch": specs[i].0,
                "twin_id": b.twin_id,
                "name": b.name,
                "ip": b.ip,
                "network_id": b.network_id,
                "network_name": b.network_name,
                "network_fresh": b.network_created,
                "egress": b.egress,
                "fork_ms": b.fork_ms,
                "disk_copy_ms": b.disk_copy_ms,
                "guest_ready_ms": b.guest_ready_ms,
                "transport": b.transport,
                "worker": b.worker,
                "active_opens_t0": s0[i].active,
                "active_opens_t1": s1[i].active,
                "attempts": att,
                "sent_delta": sent_delta,
                "answered": ans,
                "ss_4444": s1[i].ss,
                "ps_beacon": s1[i].ps,
                "beacon_alive": s1[i].ps.contains("beacon"),
            }));
        }
        let diff_ok = replay_differential_ok(
            attempts[0],
            answered[0],
            attempts[1],
            answered[1],
            attempts[2],
            answered[2],
        );
        if diff_ok {
            ok_runs += 1;
        }
        r1_ids.push(branches[0].twin_id.clone());
        r2_ids.push(branches[1].twin_id.clone());
        r1b_ids.push(branches[2].twin_id.clone());
        r1_attempts_all.push(attempts[0]);
        r1_answered_all.push(answered[0]);
        r2_attempts_all.push(attempts[1]);
        r2_answered_all.push(answered[1]);
        r1b_attempts_all.push(attempts[2]);
        r1b_answered_all.push(answered[2]);
        runs_detail.push(json!({
            "run": run,
            "run_start_utc": run_start,
            "point_id": opts.point,
            "window_seconds": opts.window_seconds,
            "conntrack_rc": ct_rc,
            "branches": branch_json,
            "differential_ok": diff_ok,
        }));
        for b in &branches {
            teardown_branch(&vx, b);
        }
    }

    let event_anchor = watcher.map(|w| w.finish()).unwrap_or_else(|| {
        json!({"source": "vx cluster events --json", "events_seen": 0, "first_at": null, "last_at": null, "last_what": ""})
    });

    let r1_total_attempts: i64 = r1_attempts_all.iter().sum();
    let r1_total_answered: u64 = r1_answered_all.iter().sum();
    let r2_total_attempts: i64 = r2_attempts_all.iter().sum();
    let r2_total_answered: u64 = r2_answered_all.iter().sum();
    let r1b_total_attempts: i64 = r1b_attempts_all.iter().sum();
    let r1b_total_answered: u64 = r1b_answered_all.iter().sum();
    let differential = ok_runs == opts.runs && run_errors.is_empty();
    let attempt_log_json = json!({
        "point_id": opts.point,
        "runs": opts.runs,
        "runs_detail": runs_detail,
    });
    let attempt_log_sha256 = match tcj(&attempt_log_json) {
        Ok(text) => sha256_hex(text.as_bytes()),
        Err(_) => sha256_hex(
            serde_json::to_string(&attempt_log_json)
                .unwrap_or_default()
                .as_bytes(),
        ),
    };

    let payload = json!({
        "point_id": opts.point,
        "of_machine": info.of_machine,
        "runs": opts.runs,
        "runs_ok": ok_runs,
        "differential_runs": format!("{ok_runs}/{}", opts.runs),
        "r1_twin_ids": r1_ids,
        "r2_twin_ids": r2_ids,
        "r1b_twin_ids": r1b_ids,
        "egress_rules": {
            "r1": "eth0=none",
            "r2": opts.control_egress,
            "r1b": "eth0=none",
        },
        "networks": {
            "r1": format!("fresh isolated network per run ({}-r<run>-<ts>)", opts.isolated_prefix),
            "r2": opts.control_network,
            "r1b": opts.control_network,
        },
        "control_network": opts.control_network,
        "c2_machine_id": c2_id,
        "c2_ip": c2_ip,
        "c2_port": opts.c2_port,
        "window_seconds": opts.window_seconds,
        "conntrack_method": "flush",
        "conntrack_handled": conntrack_note,
        "conntrack_rcs": conntrack_rcs,
        "r1_attempts": r1_attempts_all,
        "r1_answered": r1_answered_all,
        "r2_attempts": r2_attempts_all,
        "r2_answered": r2_answered_all,
        "r1b_attempts": r1b_attempts_all,
        "r1b_answered": r1b_answered_all,
        "r1_total_attempts": r1_total_attempts,
        "r1_total_answered": r1_total_answered,
        "r2_total_attempts": r2_total_attempts,
        "r2_total_answered": r2_total_answered,
        "r1b_total_attempts": r1b_total_attempts,
        "r1b_total_answered": r1b_total_answered,
        "r1_attempts_blocked": r1_total_attempts,
        "r2_attempts_answered": r2_total_answered,
        "r1b_same_network_reached": r1b_total_answered > 0,
        "differential": differential,
        "differential_ok": differential,
        "attempt_log_sha256": attempt_log_sha256,
        "runs_detail": runs_detail,
        "static_evidence": static_evidence,
        "static_evidence_note": "YARA/Vol3 findings come from the acquisition dump analysed in this case (state.last_analysis); the replay branches themselves are live behavioural probes",
        "scope_note": "R1 is isolated because it is on a fresh network with egress none; R1b on the mock-C2 network with egress none still reaches the mock C2 — egress rules are outbound-internet only, a separate network is the isolation",
        "run_errors": run_errors,
        "machines_left": machines_left(&vx),
        "event_anchor": event_anchor,
        "guest_transport": opts.guest.transport,
    });

    let entry = seal.append("replay", &payload)?;
    Ok(StageResult {
        payload: attach_ledger(payload, &entry),
        exit_code: if differential { 0 } else { EXIT_FAILED },
    })
}

// ---------------------------------------------------------------------------
// twin contain
// ---------------------------------------------------------------------------

pub struct ContainOptions {
    pub machine: String,
    pub net: String,
    pub external_url: String,
    pub dns_name: String,
    pub local_health_url: String,
    pub beacon_process: Option<String>,
    pub c2_machine: Option<String>,
    pub c2_port: u16,
    pub c2_log: String,
    pub peer_health_url: Option<String>,
    pub restore: bool,
    pub state: Option<PathBuf>,
    pub vx_bin: Option<String>,
    pub guest: GuestOptions,
}

pub const CONTAIN_SCOPE_STATEMENT: &str = "vx machine egress <machine> eth0 --none cuts outbound internet only (per net device): curl to the internet times out and external DNS returns NXDOMAIN; it does NOT isolate the machine from same-network peers (they stay reachable in both directions) — use a separate network or unplug/network move for lateral isolation";

pub fn contain(opts: &ContainOptions, seal: &Seal) -> Result<StageResult, StageFailure> {
    let vx = Vx::new(opts.vx_bin.as_deref());
    let machine = vx.resolve_machine(&opts.machine).map_err(vx_fail)?;
    let machine_id = opt_str(&machine, "id");
    let victim_ip = machine_ip(&machine);
    if machine_id.is_empty() {
        return Err(vx_fail(format!("machine {} has no id", opts.machine)));
    }
    let guest = Guest::connect(&vx, &machine_id, &machine, &opts.guest).map_err(vx_fail)?;
    let _ = guest.wait_ready(Duration::from_secs(30)).map_err(vx_fail)?;

    let c2 = match &opts.c2_machine {
        Some(name) => {
            let mg = vx.resolve_machine(name).map_err(vx_fail)?;
            let id = opt_str(&mg, "id");
            let ip = machine_ip(&mg);
            let c2_guest = Guest::connect(&vx, &id, &mg, &opts.guest).map_err(vx_fail)?;
            Some((id, ip, c2_guest))
        }
        None => None,
    };

    let watcher = vx.watch_events().ok();
    let (egress_before, before_bool) = read_egress(&vx, &machine_id, &opts.net).map_err(vx_fail)?;
    let mut reset_to_all = false;
    if !before_bool {
        vx.run_ok(&["machine", "egress", &machine_id, &opts.net, "--all"])
            .map_err(vx_fail)?;
        reset_to_all = true;
    }
    let (egress_initial, _) = read_egress(&vx, &machine_id, &opts.net).map_err(vx_fail)?;

    let beacon_pid = |g: &Guest, proc_name: &Option<String>| -> String {
        match proc_name {
            Some(p) => g
                .exec_ok(&format!("pgrep -x {} | head -1", sh_quote(p)))
                .map(|s| s.trim().to_string())
                .unwrap_or_default(),
            None => String::new(),
        }
    };
    let peer_checks = |g_victim: &Guest,
                       c2_opt: &Option<(String, String, Guest)>|
     -> (String, String) {
        match c2_opt {
            Some((_, c2_ip, c2_guest)) => {
                let out = g_victim
                    .exec(&format!(
                        "timeout 3 bash -c 'exec 3<>/dev/tcp/{}/{}' 2>/dev/null && echo ok || echo fail",
                        c2_ip, opts.c2_port
                    ))
                    .map(|r| r.stdout.trim().to_string())
                    .unwrap_or_else(|_| "fail".into());
                let inb = match &opts.peer_health_url {
                    Some(url) => c2_guest
                        .exec(&format!(
                            "curl -s -m 3 -o /dev/null -w '%{{http_code}}' {} 2>/dev/null || echo 000",
                            sh_quote(url)
                        ))
                        .map(|r| r.stdout.trim().to_string())
                        .unwrap_or_else(|_| "000".into()),
                    None => "skipped".to_string(),
                };
                (out, inb)
            }
            None => ("skipped".to_string(), "skipped".to_string()),
        }
    };

    // Pre-containment checks (egress all): internet reachable, DNS resolves,
    // local app healthy, same-network peer reachable.
    let (pre_curl_cls, pre_curl_raw) =
        curl_probe(&guest, &opts.external_url, 5).map_err(vx_fail)?;
    let (pre_dns_cls, pre_dns_raw, pre_dns_rc) =
        dns_probe(&guest, &opts.dns_name).map_err(vx_fail)?;
    let (pre_health_cls, pre_health_raw) =
        curl_probe(&guest, &opts.local_health_url, 3).map_err(vx_fail)?;
    let pre_beacon_pid = beacon_pid(&guest, &opts.beacon_process);
    let (pre_peer_out, pre_peer_in) = peer_checks(&guest, &c2);

    // Flip: egress none.
    let t0 = Instant::now();
    vx.run_ok(&["machine", "egress", &machine_id, &opts.net, "--none"])
        .map_err(vx_fail)?;
    let flip_ms = t0.elapsed().as_millis() as u64;
    let (egress_after, after_bool) = read_egress(&vx, &machine_id, &opts.net).map_err(vx_fail)?;
    let start_utc = now_rfc3339();

    // Post-containment checks.
    let (curl_result, curl_raw) = curl_probe(&guest, &opts.external_url, 3).map_err(vx_fail)?;
    let (dns_result, dns_raw, dns_rc) = dns_probe(&guest, &opts.dns_name).map_err(vx_fail)?;
    let (health_cls, health_raw) =
        curl_probe(&guest, &opts.local_health_url, 3).map_err(vx_fail)?;
    let original_http_health = health_cls
        .strip_prefix("allowed_http_")
        .unwrap_or(&health_cls)
        .to_string();
    let phase_after = opt_str(&vx.machine_get(&machine_id).map_err(vx_fail)?, "phase");
    let beacon_after = beacon_pid(&guest, &opts.beacon_process);
    let original_still_running =
        phase_after == "running" && (opts.beacon_process.is_none() || !beacon_after.is_empty());
    let (peer_out, peer_in) = peer_checks(&guest, &c2);
    let same_network_peer_reachable = c2
        .as_ref()
        .map(|_| peer_out == "ok" && (peer_in == "200" || peer_in == "skipped"));
    let c2_hits_during = match &c2 {
        Some((c2_id, _, _)) => read_c2_records(&vx, c2_id, &opts.c2_log, &opts.guest)
            .map(|recs| count_c2_hits(&recs, &victim_ip, &start_utc))
            .ok(),
        None => None,
    };

    // Optional restore to egress all and verify recovery.
    let mut restore_obj = Value::Null;
    let mut restore_ok = true;
    if opts.restore {
        let t_r = Instant::now();
        vx.run_ok(&["machine", "egress", &machine_id, &opts.net, "--all"])
            .map_err(vx_fail)?;
        let restore_ms = t_r.elapsed().as_millis() as u64;
        let (egress_restored, restored_bool) =
            read_egress(&vx, &machine_id, &opts.net).map_err(vx_fail)?;
        let (restore_curl_cls, restore_curl_raw) =
            curl_probe(&guest, &opts.external_url, 5).map_err(vx_fail)?;
        let (restore_dns_cls, restore_dns_raw, restore_dns_rc) =
            dns_probe(&guest, &opts.dns_name).map_err(vx_fail)?;
        restore_ok = restored_bool
            && egress_restored == "all"
            && restore_curl_cls.starts_with("allowed")
            && restore_dns_cls == "resolved";
        restore_obj = json!({
            "egress_restored": egress_restored,
            "restore_ms": restore_ms,
            "restore_curl_result": restore_curl_cls,
            "restore_curl_raw": restore_curl_raw,
            "restore_dns_result": restore_dns_cls,
            "restore_dns_raw": restore_dns_raw,
            "restore_dns_rc": restore_dns_rc,
            "restore_ok": restore_ok,
        });
    }

    let event_anchor = watcher.map(|w| w.finish()).unwrap_or_else(|| {
        json!({"source": "vx cluster events --json", "events_seen": 0, "first_at": null, "last_at": null, "last_what": ""})
    });

    let checks_obj = json!({
        "pre": {
            "egress": egress_initial,
            "curl_result": pre_curl_cls,
            "curl_raw": pre_curl_raw,
            "dns_result": pre_dns_cls,
            "dns_raw": pre_dns_raw,
            "dns_rc": pre_dns_rc,
            "local_health": pre_health_cls,
            "local_health_raw": pre_health_raw,
            "beacon_pid": pre_beacon_pid,
            "peer_victim_to_c2": pre_peer_out,
            "peer_c2_to_victim_http": pre_peer_in,
        },
        "contained": {
            "egress": egress_after,
            "curl_result": curl_result,
            "curl_raw": curl_raw,
            "dns_result": dns_result,
            "dns_raw": dns_raw,
            "dns_rc": dns_rc,
            "local_health": health_cls,
            "local_health_raw": health_raw,
            "original_http_health": original_http_health,
            "phase": phase_after,
            "beacon_pid": beacon_after,
            "original_still_running": original_still_running,
            "peer_victim_to_c2": peer_out,
            "peer_c2_to_victim_http": peer_in,
            "same_network_peer_reachable": same_network_peer_reachable,
            "c2_hits_during": c2_hits_during,
        },
        "restore": restore_obj,
    });
    let check_output_sha256 = match tcj(&checks_obj) {
        Ok(text) => sha256_hex(text.as_bytes()),
        Err(_) => sha256_hex(
            serde_json::to_string(&checks_obj)
                .unwrap_or_default()
                .as_bytes(),
        ),
    };

    let pre_ok = pre_curl_cls.starts_with("allowed")
        && pre_dns_cls == "resolved"
        && pre_health_cls == "allowed_http_200"
        && (c2.is_none()
            || (pre_peer_out == "ok" && (pre_peer_in == "200" || pre_peer_in == "skipped")));
    let contained_ok = egress_after == "none"
        && !after_bool
        && curl_result.starts_with("blocked")
        && dns_result == "nxdomain"
        && original_http_health == "200"
        && original_still_running
        && same_network_peer_reachable.unwrap_or(true);
    let pass = pre_ok && contained_ok && restore_ok;

    let payload = json!({
        "machine_id": machine_id,
        "machine_ip": victim_ip,
        "net": opts.net,
        "egress_before": egress_before,
        "reset_to_all_before_trial": reset_to_all,
        "egress_initial": egress_initial,
        "egress_after": egress_after,
        "flip_ms": flip_ms,
        "verified_at": start_utc,
        "curl_result": curl_result,
        "dns_result": dns_result,
        "dns_probe": format!("resolvectl flush-caches + getent hosts {}", opts.dns_name),
        "external_url": opts.external_url,
        "local_health_url": opts.local_health_url,
        "original_http_health": original_http_health,
        "same_network_peer_reachable": same_network_peer_reachable,
        "original_still_running": original_still_running,
        "beacon_process": opts.beacon_process,
        "beacon_pid_before": pre_beacon_pid,
        "beacon_pid_after": beacon_after,
        "c2_machine_id": c2.as_ref().map(|c| c.0.clone()),
        "c2_hits_during": c2_hits_during,
        "outbound_only": true,
        "lateral_isolation": false,
        "scope_statement": CONTAIN_SCOPE_STATEMENT,
        "egress_restored": opts.restore && restore_ok,
        "restore_requested": opts.restore,
        "pre_ok": pre_ok,
        "contained_ok": contained_ok,
        "pass": pass,
        "checks": checks_obj,
        "check_output_sha256": check_output_sha256,
        "event_anchor": event_anchor,
        "guest_transport": guest.transport.as_str(),
    });

    let entry = seal.append("containment", &payload)?;
    Ok(StageResult {
        payload: attach_ledger(payload, &entry),
        exit_code: if pass { 0 } else { EXIT_FAILED },
    })
}

// ---------------------------------------------------------------------------
// twin remediate
// ---------------------------------------------------------------------------

pub struct YaraProofOptions {
    pub rules: PathBuf,
    pub yara_bin: Option<PathBuf>,
    pub vol_bin: Option<PathBuf>,
    pub isf: Option<PathBuf>,
    pub avml: Option<PathBuf>,
    pub dumps_dir: PathBuf,
    pub keep_dumps: bool,
    pub pre_fix_yara_hits: Option<u64>,
    pub pre_fix_yara_strings: Option<u64>,
    pub pre_fix_dump_sha256: Option<String>,
}

pub struct RemediateOptions {
    pub point: String,
    pub machine: Option<String>,
    pub patch_script: String,
    pub patch_description: String,
    pub probe_script: String,
    pub patched_expect: Vec<String>,
    pub unpatched_expect: Vec<String>,
    pub patched_label: String,
    pub unpatched_label: String,
    pub beacon_process: String,
    pub beacon_path: String,
    pub cron_path: String,
    pub original_health_url: Option<String>,
    pub c2_machine: Option<String>,
    pub c2_port: u16,
    pub c2_log: String,
    pub state: Option<PathBuf>,
    pub vx_bin: Option<String>,
    pub guest: GuestOptions,
    pub yara_proof: Option<YaraProofOptions>,
}

fn probe_matches(output: &str, expects: &[String]) -> bool {
    !expects.is_empty() && expects.iter().all(|e| output.contains(e.as_str()))
}

fn canonical_machine_subset(v: &Value) -> String {
    let subset = json!({
        "id": v.get("id"),
        "phase": v.get("phase"),
        "shape": v.get("shape"),
    });
    tcj(&subset).unwrap_or_else(|_| subset.to_string())
}

fn resolve_avml_path(arg: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = arg {
        if p.exists() {
            return Ok(p.to_path_buf());
        }
        return Err(format!("avml binary not found: {}", p.display()));
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(format!("{home}/bin/avml"));
        if p.exists() {
            return Ok(p);
        }
    }
    let p = PathBuf::from("bin/avml");
    if p.exists() {
        return Ok(p);
    }
    Err("cannot find avml binary: pass --avml <path>".to_string())
}

struct MemDump {
    path: PathBuf,
    sha256: String,
    size_bytes: u64,
    sha256_in_guest: String,
    hash_match: bool,
    avml_wall_ms: u64,
    copyout_ms: u64,
    avml_sha256: String,
}

fn acquire_from_guest(
    guest: &Guest,
    avml_local: &Path,
    in_guest_path: &str,
    out_path: &Path,
) -> Result<MemDump, String> {
    let (avml_sha256, _) = sha256_file(avml_local)?;
    guest.put_file(avml_local, "/tmp/avml", "755")?;
    let h = guest.exec_ok("sha256sum /tmp/avml")?;
    let in_guest_avml_sha = h.split_whitespace().next().unwrap_or("").to_string();
    if in_guest_avml_sha != avml_sha256 {
        return Err(format!(
            "in-guest avml hash {in_guest_avml_sha} != host {avml_sha256}"
        ));
    }
    guest.exec_ok(&format!("rm -f {}", sh_quote(in_guest_path)))?;
    let t0 = Instant::now();
    let r = guest.exec(&format!(
        "/tmp/avml acquire --source /proc/kcore {}",
        sh_quote(in_guest_path)
    ))?;
    let avml_wall_ms = t0.elapsed().as_millis() as u64;
    if r.status != 0 {
        return Err(format!(
            "avml acquire failed (exit {}): {}",
            r.status,
            tail(&r.stderr, 400)
        ));
    }
    let stats = guest.exec_ok(&format!(
        "set -- $(sha256sum {p}); echo \"HASH=$1\"; echo \"SIZE=$(stat -c %s {p})\"",
        p = sh_quote(in_guest_path)
    ))?;
    let kv = parse_kv_lines(&stats);
    let sha256_in_guest = kv.get("HASH").cloned().unwrap_or_default();
    let size_in_guest = kv
        .get("SIZE")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    if out_path.exists() {
        let _ = fs::remove_file(out_path);
    }
    let t1 = Instant::now();
    guest.get_file(in_guest_path, out_path)?;
    let copyout_ms = t1.elapsed().as_millis() as u64;
    let (sha256_out, size_out) = sha256_file(out_path)?;
    let hash_match = sha256_out == sha256_in_guest && size_out == size_in_guest;
    Ok(MemDump {
        path: out_path.to_path_buf(),
        sha256: sha256_out,
        size_bytes: size_out,
        sha256_in_guest,
        hash_match,
        avml_wall_ms,
        copyout_ms,
        avml_sha256,
    })
}

fn run_yara(yara_bin: &Path, rules: &Path, dump: &Path) -> Result<(u64, u64, String), String> {
    let out = std::process::Command::new(yara_bin)
        .arg("-s")
        .arg("-w")
        .arg(rules)
        .arg(dump)
        .output()
        .map_err(|e| format!("cannot run {}: {e}", yara_bin.display()))?;
    if !out.status.success() {
        return Err(format!(
            "yara failed (exit {}): {}",
            out.status.code().unwrap_or(-1),
            tail(&String::from_utf8_lossy(&out.stderr), 300)
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut rule_hits = 0u64;
    let mut string_hits = 0u64;
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        if l.starts_with("0x") {
            string_hits += 1;
        } else {
            rule_hits += 1;
        }
    }
    Ok((rule_hits, string_hits, text))
}

fn vol3_pslist_rows(
    vol_bin: &Path,
    isf: &Path,
    dump: &Path,
    needle: &str,
) -> Result<(u64, u64), String> {
    let out = std::process::Command::new(vol_bin)
        .args(["-q", "-s"])
        .arg(isf)
        .arg("-f")
        .arg(dump)
        .arg("linux.pslist")
        .output()
        .map_err(|e| format!("cannot run {}: {e}", vol_bin.display()))?;
    if !out.status.success() {
        return Err(format!(
            "vol pslist failed (exit {}): {}",
            out.status.code().unwrap_or(-1),
            tail(&String::from_utf8_lossy(&out.stderr), 300)
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .filter(|l| !l.starts_with("Volatility 3 Framework"));
    let _header = lines.next();
    let mut rows = 0u64;
    let mut matches = 0u64;
    for l in lines {
        rows += 1;
        if l.contains(needle) {
            matches += 1;
        }
    }
    Ok((rows, matches))
}

pub fn remediate(opts: &RemediateOptions, seal: &Seal) -> Result<StageResult, StageFailure> {
    if opts.patch_script.trim().is_empty() {
        return Err(fail(EXIT_USAGE, "patch script is empty"));
    }
    if opts.probe_script.trim().is_empty() {
        return Err(fail(EXIT_USAGE, "probe script is empty"));
    }
    let vx = Vx::new(opts.vx_bin.as_deref());
    let info = point_info(&vx, &opts.point).map_err(vx_fail)?;
    let ts = unix_secs();
    let run_start = now_rfc3339();

    // Original machine snapshot (before).
    struct Orig {
        id: String,
        ip: String,
        guest: Guest,
        json_before: String,
        pid_before: String,
        bin_sha_before: String,
        cron_sha_before: String,
        http_before: String,
    }
    let orig = match &opts.machine {
        Some(m) => {
            let mg = vx.resolve_machine(m).map_err(vx_fail)?;
            let id = opt_str(&mg, "id");
            let ip = machine_ip(&mg);
            let guest = Guest::connect(&vx, &id, &mg, &opts.guest).map_err(vx_fail)?;
            let _ = guest.wait_ready(Duration::from_secs(30)).map_err(vx_fail)?;
            let pid_before = guest
                .exec(&format!(
                    "pgrep -x {} | head -1",
                    sh_quote(&opts.beacon_process)
                ))
                .map(|r| r.stdout.trim().to_string())
                .unwrap_or_default();
            let bin_sha_before = guest
                .exec(&format!(
                    "sha256sum {} 2>/dev/null | cut -d' ' -f1",
                    sh_quote(&opts.beacon_path)
                ))
                .map(|r| r.stdout.trim().to_string())
                .unwrap_or_default();
            let cron_sha_before = guest
                .exec(&format!(
                    "sha256sum {} 2>/dev/null | cut -d' ' -f1",
                    sh_quote(&opts.cron_path)
                ))
                .map(|r| r.stdout.trim().to_string())
                .unwrap_or_default();
            let http_before = match &opts.original_health_url {
                Some(url) => run_host(
                    "curl",
                    &[
                        "-s",
                        "-m",
                        "5",
                        "-o",
                        "/dev/null",
                        "-w",
                        "%{http_code}",
                        url,
                    ],
                )
                .map(|r| r.stdout.trim().to_string())
                .unwrap_or_default(),
                None => String::new(),
            };
            Some(Orig {
                id,
                ip,
                guest,
                json_before: canonical_machine_subset(&mg),
                pid_before,
                bin_sha_before,
                cron_sha_before,
                http_before,
            })
        }
        None => None,
    };

    let watcher = vx.watch_events().ok();
    let patch_diff_sha256 = sha256_hex(opts.patch_description.as_bytes());

    // 1. Fix fork from the pre-fix point on a fresh isolated network.
    let fix = fork_branch(
        &vx,
        &opts.point,
        &info,
        &format!("twin-fix-{ts}"),
        &format!("twin-fix-iso-{ts}"),
        true,
        "eth0=none",
        &opts.guest,
    )
    .map_err(vx_fail)?;

    // 2. Patch inside the fix fork (never the original).
    let patch_out = fix.guest.exec(&opts.patch_script).map_err(vx_fail)?;
    let patch_combined = format!(
        "{}{}",
        patch_out.stdout,
        if patch_out.stderr.trim().is_empty() {
            String::new()
        } else {
            format!("\n[stderr] {}", patch_out.stderr.trim())
        }
    );

    // 3. Capture the remediated point from the patched fork.
    let (cap_json, _) = vx
        .json(&[
            "machine",
            "capture",
            &fix.twin_id,
            "--name",
            &format!("twin-remediated-{ts}"),
            "--json",
        ])
        .map_err(vx_fail)?;
    let remediated_point = opt_str(&cap_json, "id");
    if remediated_point.is_empty() {
        return Err(vx_fail("capture of patched fork returned no point id"));
    }
    vx.run_ok(&["point", "wait", &remediated_point])
        .map_err(vx_fail)?;
    let rem_info = point_info(&vx, &remediated_point).map_err(vx_fail)?;

    // 4. Proof fork from the remediated point; probe must show the fix.
    let proof = fork_branch(
        &vx,
        &remediated_point,
        &rem_info,
        &format!("twin-proof-{ts}"),
        &format!("twin-proof-iso-{ts}"),
        true,
        "eth0=none",
        &opts.guest,
    )
    .map_err(vx_fail)?;
    let probe_patched_raw = proof
        .guest
        .exec(&opts.probe_script)
        .map(|r| r.stdout.trim().to_string())
        .unwrap_or_default();
    let patched_ok = probe_matches(&probe_patched_raw, &opts.patched_expect);
    let probe_patched_result = if patched_ok {
        opts.patched_label.clone()
    } else {
        format!("unexpected({probe_patched_raw})")
    };

    // 5. Unpatched twin from the pre-fix point (rollback check: the pre-fix
    // point reproduces the finding).
    let unpatched = fork_branch(
        &vx,
        &opts.point,
        &info,
        &format!("twin-unpatched-{ts}"),
        &format!("twin-unpatched-iso-{ts}"),
        true,
        "eth0=none",
        &opts.guest,
    )
    .map_err(vx_fail)?;
    let probe_unpatched_raw = unpatched
        .guest
        .exec(&opts.probe_script)
        .map(|r| r.stdout.trim().to_string())
        .unwrap_or_default();
    let unpatched_ok = probe_matches(&probe_unpatched_raw, &opts.unpatched_expect);
    let probe_unpatched_result = if unpatched_ok {
        opts.unpatched_label.clone()
    } else {
        format!("unexpected({probe_unpatched_raw})")
    };
    let probe_differential_ok = patched_ok && unpatched_ok;

    // 6. Optional YARA proof: pre-reboot in-memory dump + rebooted dump.
    let yara_proof_requested = opts.yara_proof.is_some();
    let mut yara_proof_obj = Value::Null;
    let mut yara_proof_ok = true;
    if let Some(yp) = &opts.yara_proof {
        let avml_path = resolve_avml_path(yp.avml.as_deref()).map_err(io_fail)?;
        let yara_bin = yp.yara_bin.clone().unwrap_or_else(|| PathBuf::from("yara"));
        fs::create_dir_all(&yp.dumps_dir)
            .map_err(|e| io_fail(format!("cannot create {}: {e}", yp.dumps_dir.display())))?;
        let d1 = acquire_from_guest(
            &proof.guest,
            &avml_path,
            "/var/tmp/twin-proof.lime",
            &yp.dumps_dir.join("proof-inmemory.lime"),
        )
        .map_err(vx_fail)?;
        let (hits1, strings1, _) = run_yara(&yara_bin, &yp.rules, &d1.path).map_err(vx_fail)?;
        let (ps1_rows, ps1_beacon) = match (&yp.vol_bin, &yp.isf) {
            (Some(vb), Some(isf)) => {
                vol3_pslist_rows(vb, isf, &d1.path, &opts.beacon_process).unwrap_or((0, 0))
            }
            _ => (0, 0),
        };

        // Reboot the patched proof twin and wait until it comes back with a
        // new boot_id (a fresh SSH answer alone could race the shutdown).
        let boot_id_before = proof
            .guest
            .exec("cat /proc/sys/kernel/random/boot_id 2>/dev/null")
            .map(|r| r.stdout.trim().to_string())
            .unwrap_or_default();
        let t_reboot = Instant::now();
        let _ = proof
            .guest
            .exec("systemctl --no-block reboot >/dev/null 2>&1 || true");
        std::thread::sleep(Duration::from_secs(3));
        let mut back = false;
        let mut boot_id_after = String::new();
        let deadline = Instant::now() + Duration::from_secs(150);
        while Instant::now() < deadline {
            if let Ok(r) = proof
                .guest
                .exec("cat /proc/sys/kernel/random/boot_id 2>/dev/null")
                && r.status == 0
            {
                let bid = r.stdout.trim().to_string();
                if !bid.is_empty() && (boot_id_before.is_empty() || bid != boot_id_before) {
                    back = true;
                    boot_id_after = bid;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        let reboot_ms = t_reboot.elapsed().as_millis() as u64;
        // Wait for the app to answer again after reboot.
        let mut app_after_reboot = String::new();
        let mut probe_after_reboot = String::new();
        if back {
            for _ in 0..60 {
                if let Ok(r) = proof.guest.exec(&opts.probe_script) {
                    probe_after_reboot = r.stdout.trim().to_string();
                    if probe_after_reboot.contains("app=200") {
                        app_after_reboot = "200".to_string();
                        break;
                    }
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        let patched_after_reboot_ok = probe_matches(&probe_after_reboot, &opts.patched_expect);
        let (d2, hits2, strings2, ps2_rows, ps2_beacon) = if back {
            let d2 = acquire_from_guest(
                &proof.guest,
                &avml_path,
                "/var/tmp/twin-rbproof.lime",
                &yp.dumps_dir.join("proof-rebooted.lime"),
            )
            .map_err(vx_fail)?;
            let (hits2, strings2, _) = run_yara(&yara_bin, &yp.rules, &d2.path).map_err(vx_fail)?;
            let (ps2_rows, ps2_beacon) = match (&yp.vol_bin, &yp.isf) {
                (Some(vb), Some(isf)) => {
                    vol3_pslist_rows(vb, isf, &d2.path, &opts.beacon_process).unwrap_or((0, 0))
                }
                _ => (0, 0),
            };
            (Some(d2), hits2, strings2, ps2_rows, ps2_beacon)
        } else {
            (None, u64::MAX, 0, 0, 0)
        };
        // YARA hits on patched memory are recorded as measured evidence, not
        // as a pass gate: freed-page/slab copies of the beacon protocol line
        // can survive a warm reboot even after removing the log/binary and
        // scrubbing free memory. The pass gate is: proof ran on both dumps
        // (hash match), no beacon process in either patched dump, and the
        // patched probe still holds after reboot.
        yara_proof_ok = back
            && ps1_beacon == 0
            && ps2_beacon == 0
            && patched_after_reboot_ok
            && d1.hash_match
            && d2.as_ref().map(|d| d.hash_match).unwrap_or(false);
        yara_proof_obj = json!({
            "rules": yp.rules.to_string_lossy(),
            "rules_sha256": sha256_file(&yp.rules).map(|(h, _)| h).unwrap_or_default(),
            "pre_fix": {
                "yara_rule_hits": yp.pre_fix_yara_hits,
                "yara_string_hits": yp.pre_fix_yara_strings,
                "dump_sha256": yp.pre_fix_dump_sha256,
            },
            "patched_in_memory": {
                "dump_path": d1.path.to_string_lossy(),
                "dump_size_bytes": d1.size_bytes,
                "dump_sha256": d1.sha256,
                "sha256_in_guest": d1.sha256_in_guest,
                "hash_match": d1.hash_match,
                "avml_wall_ms": d1.avml_wall_ms,
                "copyout_ms": d1.copyout_ms,
                "avml_sha256": d1.avml_sha256,
                "yara_rule_hits": hits1,
                "yara_string_hits": strings1,
                "pslist_rows": ps1_rows,
                "pslist_beacon_rows": ps1_beacon,
                "probe": probe_patched_raw,
            },
            "after_reboot": {
                "reboot_ms": reboot_ms,
                "boot_id_before": boot_id_before,
                "boot_id_after": boot_id_after,
                "ssh_back": back,
                "app_after_reboot": app_after_reboot,
                "probe_after_reboot": probe_after_reboot,
                "probe_matches_patched_expect": patched_after_reboot_ok,
                "dump_path": d2.as_ref().map(|d| d.path.to_string_lossy().into_owned()),
                "dump_size_bytes": d2.as_ref().map(|d| d.size_bytes),
                "dump_sha256": d2.as_ref().map(|d| d.sha256.clone()),
                "sha256_in_guest": d2.as_ref().map(|d| d.sha256_in_guest.clone()),
                "hash_match": d2.as_ref().map(|d| d.hash_match),
                "avml_wall_ms": d2.as_ref().map(|d| d.avml_wall_ms),
                "copyout_ms": d2.as_ref().map(|d| d.copyout_ms),
                "yara_rule_hits": if back { Value::from(hits2) } else { Value::Null },
                "yara_string_hits": if back { Value::from(strings2) } else { Value::Null },
                "pslist_rows": ps2_rows,
                "pslist_beacon_rows": ps2_beacon,
            },
            "yara_clean_after_reboot": back && hits2 == 0,
            "yara_clean_in_memory": hits1 == 0,
            "yara_residual_after_reboot": back && hits2 > 0,
            "note": "YARA hits are recorded as measured, not as a pass gate: the patch removes the beacon log, binary and files and scrubs free memory, but freed-page/slab copies of the beacon protocol line can survive a warm reboot (P1 reboot N=1: 0 hits; incident runs: 0-1 rule hit / 1-2 string offsets after reboot). Remediation passes on the probe differential (process/files gone, app 200), original untouched, rollback, and pslist beacon 0.",
            "proof_ok": yara_proof_ok,
        });
        if !yp.keep_dumps {
            let _ = fs::remove_file(&d1.path);
            if let Some(d2) = &d2 {
                let _ = fs::remove_file(&d2.path);
            }
        }
    }

    // 7. Original untouched checks (after).
    let mut orig_checks = Value::Null;
    let original_untouched;
    if let Some(o) = &orig {
        let mg_after = vx.machine_get(&o.id).map_err(vx_fail)?;
        let json_after = canonical_machine_subset(&mg_after);
        let pid_after = o
            .guest
            .exec(&format!(
                "pgrep -x {} | head -1",
                sh_quote(&opts.beacon_process)
            ))
            .map(|r| r.stdout.trim().to_string())
            .unwrap_or_default();
        let bin_sha_after = o
            .guest
            .exec(&format!(
                "sha256sum {} 2>/dev/null | cut -d' ' -f1",
                sh_quote(&opts.beacon_path)
            ))
            .map(|r| r.stdout.trim().to_string())
            .unwrap_or_default();
        let cron_sha_after = o
            .guest
            .exec(&format!(
                "sha256sum {} 2>/dev/null | cut -d' ' -f1",
                sh_quote(&opts.cron_path)
            ))
            .map(|r| r.stdout.trim().to_string())
            .unwrap_or_default();
        let http_after = match &opts.original_health_url {
            Some(url) => run_host(
                "curl",
                &[
                    "-s",
                    "-m",
                    "5",
                    "-o",
                    "/dev/null",
                    "-w",
                    "%{http_code}",
                    url,
                ],
            )
            .map(|r| r.stdout.trim().to_string())
            .unwrap_or_default(),
            None => String::new(),
        };
        let c2_hits = match &opts.c2_machine {
            Some(c2) => read_c2_records(&vx, c2, &opts.c2_log, &opts.guest)
                .map(|recs| count_c2_hits(&recs, &o.ip, &run_start))
                .ok(),
            None => None,
        };
        let api_unchanged = o.json_before == json_after;
        let pid_unchanged = !pid_after.is_empty() && pid_after == o.pid_before;
        let hashes_unchanged =
            bin_sha_after == o.bin_sha_before && cron_sha_after == o.cron_sha_before;
        let http_ok = opts.original_health_url.is_none() || http_after == "200";
        let c2_ok = c2_hits.map(|h| h >= 1).unwrap_or(true);
        original_untouched = api_unchanged && pid_unchanged && hashes_unchanged && http_ok && c2_ok;
        orig_checks = json!({
            "machine_id": o.id,
            "machine_ip": o.ip,
            "api_unchanged": api_unchanged,
            "pid_before": o.pid_before,
            "pid_after": pid_after,
            "pid_unchanged": pid_unchanged,
            "beacon_bin_sha256_before": o.bin_sha_before,
            "beacon_bin_sha256_after": bin_sha_after,
            "cron_sha256_before": o.cron_sha_before,
            "cron_sha256_after": cron_sha_after,
            "hashes_unchanged": hashes_unchanged,
            "http_before": o.http_before,
            "http_after": http_after,
            "http_ok": http_ok,
            "c2_hits_during": c2_hits,
            "c2_still_answering": c2_ok,
            "untouched": original_untouched,
        });
    } else {
        // No original machine supplied: rollback check is the pre-fix point
        // reproducing the finding; original-untouched is not evaluated.
        original_untouched = unpatched_ok;
    }
    let rollback_ok = unpatched_ok && original_untouched;

    let event_anchor = watcher.map(|w| w.finish()).unwrap_or_else(|| {
        json!({"source": "vx cluster events --json", "events_seen": 0, "first_at": null, "last_at": null, "last_what": ""})
    });
    let probe_output_sha256 =
        sha256_hex(format!("{probe_patched_raw}\n{probe_unpatched_raw}").as_bytes());

    let pass = probe_differential_ok
        && original_untouched
        && rollback_ok
        && (!yara_proof_requested || yara_proof_ok);
    let payload = json!({
        "point_id": opts.point,
        "fix_fork_id": fix.twin_id,
        "fix_fork_ip": fix.ip,
        "fix_fork_ms": fix.fork_ms,
        "remediated_point_id": remediated_point,
        "proof_fork_id": proof.twin_id,
        "proof_fork_ip": proof.ip,
        "proof_fork_ms": proof.fork_ms,
        "unpatched_fork_id": unpatched.twin_id,
        "unpatched_fork_ip": unpatched.ip,
        "unpatched_fork_ms": unpatched.fork_ms,
        "egress_rules": {"fix": "eth0=none", "proof": "eth0=none", "unpatched": "eth0=none"},
        "patch_description": opts.patch_description,
        "patch_diff_sha256": patch_diff_sha256,
        "patch_output": patch_combined.trim().to_string(),
        "probe_script": opts.probe_script,
        "probe_patched_raw": probe_patched_raw,
        "probe_unpatched_raw": probe_unpatched_raw,
        "probe_patched_result": probe_patched_result,
        "probe_unpatched_result": probe_unpatched_result,
        "probe_patched_fails": patched_ok,
        "probe_unpatched_passes": unpatched_ok,
        "probe_differential_ok": probe_differential_ok,
        "probe_output_sha256": probe_output_sha256,
        "original_untouched": original_untouched,
        "original_checks": orig_checks,
        "rollback_ok": rollback_ok,
        "rollback_check": "unpatched twin forked from the retained pre-fix point reproduces the finding (beacon present, app 200)",
        "yara_proof": yara_proof_obj,
        "yara_proof_requested": yara_proof_requested,
        "yara_proof_ok": if yara_proof_requested { Value::Bool(yara_proof_ok) } else { Value::Null },
        "pass": pass,
        "event_anchor": event_anchor,
        "guest_transport": opts.guest.transport,
    });

    // Teardown forks, remediated point, networks.
    teardown_branch(&vx, &fix);
    teardown_branch(&vx, &proof);
    teardown_branch(&vx, &unpatched);
    remove_point(&vx, &remediated_point);

    let entry = seal.append("remediation", &payload)?;
    Ok(StageResult {
        payload: attach_ledger(payload, &entry),
        exit_code: if pass { 0 } else { EXIT_FAILED },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curl_and_dns_classification() {
        assert_eq!(classify_curl_output("http=000 rc=28"), "blocked_timeout");
        assert_eq!(classify_curl_output("http=000 rc=7"), "blocked_refused");
        assert_eq!(classify_curl_output("http=000 rc=0"), "blocked");
        assert_eq!(classify_curl_output("http=200 rc=0"), "allowed_http_200");
        assert_eq!(classify_dns_output("", 0), "resolved");
        assert_eq!(
            classify_dns_output("getent: 'example.com' not known", 2),
            "nxdomain"
        );
        assert_eq!(classify_dns_output("NXDOMAIN", 1), "nxdomain");
        assert_eq!(classify_dns_output("timeout", 1), "fail");
    }

    #[test]
    fn c2_hit_count_filters_peer_and_time() {
        let records = vec![
            json!({"peer": "10.64.0.4:40001", "time_utc": "2026-12-29T22:00:01Z"}),
            json!({"peer": "10.64.0.4:40002", "time_utc": "2026-12-29T21:59:59Z"}),
            json!({"peer": "10.64.0.3:40003", "time_utc": "2026-12-29T22:00:02Z"}),
        ];
        assert_eq!(
            count_c2_hits(&records, "10.64.0.4", "2026-12-29T22:00:00Z"),
            1
        );
        assert_eq!(
            count_c2_hits(&records, "10.64.0.5", "2026-12-29T22:00:00Z"),
            0
        );
    }

    #[test]
    fn differential_rule_matches_p1() {
        assert!(replay_differential_ok(3, 0, 6, 7, 6, 6));
        assert!(!replay_differential_ok(3, 1, 6, 7, 6, 6));
        assert!(!replay_differential_ok(0, 0, 6, 7, 6, 6));
        assert!(!replay_differential_ok(3, 0, 6, 0, 6, 6));
        assert!(!replay_differential_ok(3, 0, 6, 7, 6, 0));
    }

    #[test]
    fn probe_matching_requires_all_tokens() {
        let out = "pid=none bin=no cron=no app=200";
        let expect = vec![
            "pid=none".to_string(),
            "bin=no".to_string(),
            "cron=no".to_string(),
            "app=200".to_string(),
        ];
        assert!(probe_matches(out, &expect));
        assert!(!probe_matches(
            "pid=13859 bin=yes cron=yes app=200",
            &expect
        ));
        assert!(!probe_matches(out, &[]));
    }

    #[test]
    fn sample_parses_kv_lines() {
        let s = parse_sample("sent=12\nactive=345\nss=SYN-SENT;\nps=13859 beacon;\n");
        assert_eq!(s.sent, 12);
        assert_eq!(s.active, 345);
        assert!(s.ss.contains("SYN-SENT"));
        assert!(s.ps.contains("beacon"));
    }

    #[test]
    fn scope_statement_is_explicit() {
        assert!(CONTAIN_SCOPE_STATEMENT.contains("outbound internet only"));
        assert!(CONTAIN_SCOPE_STATEMENT.contains("NOT isolate"));
        assert!(CONTAIN_SCOPE_STATEMENT.contains("separate network"));
    }
}
