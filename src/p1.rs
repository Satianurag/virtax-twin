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
use crate::guest::{Guest, GuestOptions, Transport, machine_ip, run_host, sh_quote};
use crate::ledger::Entry;
use crate::marker::sha256_file;
use crate::stages::{EXIT_FAILED, EXIT_USAGE, Seal, StageFailure, StageResult};
use crate::state::State;
use crate::time::now_rfc3339;
use crate::vx::{Vx, parse_kv_lines};
use crate::yara_x;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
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
    pub kind: String,
    pub cpus: u64,
    pub memory: u64,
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
    let shape = pj.get("shape").cloned().unwrap_or(Value::Null);
    let kind = shape
        .get("kind")
        .and_then(|k| k.as_str())
        .unwrap_or("oci")
        .to_string();
    let cpus = shape.get("cpus").and_then(|c| c.as_u64()).unwrap_or(1);
    let memory = shape
        .get("memory")
        .and_then(|m| m.as_u64())
        .unwrap_or(1024 * 1024 * 1024);
    Ok(PointInfo {
        point_id: point.to_string(),
        of_machine: opt_str(&pj, "of"),
        disks,
        boot_name,
        kind,
        cpus,
        memory,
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
    pub network_members: u64,
    pub public_ports: u64,
    pub egress: String,
    pub disk_copy_ids: Vec<(String, String)>,
    pub fork_ms: u64,
    pub disk_copy_ms: u64,
    pub guest_ready_ms: u64,
    pub transport: String,
    pub worker: String,
    pub guest: Guest,
    pub create_request: Vec<String>,
}

fn create_arg_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CreateProvenance {
    created_with_point: bool,
    point_id: Option<String>,
    boot_kind: &'static str,
    memory_backing: &'static str,
}

fn create_provenance(create_request: &[String]) -> CreateProvenance {
    let point_id = create_arg_value(create_request, "--point");
    let created_with_point = point_id.is_some();
    CreateProvenance {
        created_with_point,
        point_id,
        boot_kind: if created_with_point {
            "point_restore"
        } else {
            "cold"
        },
        memory_backing: if created_with_point {
            "point"
        } else {
            "fresh_anonymous"
        },
    }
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
    // Isolation assertions: a fresh fork network must contain only this fork,
    // and no public port may route to any fork.
    let member_ids = vx.network_members(&network_id)?;
    if fresh && (member_ids.len() != 1 || member_ids[0] != twin_id) {
        return Err(format!(
            "preflight failed closed: fresh network {network_id} members are {member_ids:?}, expected only fork {twin_id}"
        ));
    }
    let ports = vx.machine_public_ports(&twin_id)?;
    if !ports.is_empty() {
        return Err(format!(
            "preflight failed closed: fork {twin_id} has {} public port(s) routed to it",
            ports.len()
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
        network_members: member_ids.len() as u64,
        public_ports: ports.len() as u64,
        egress: egress.to_string(),
        disk_copy_ids,
        fork_ms,
        disk_copy_ms,
        guest_ready_ms,
        transport: guest.transport.as_str().to_string(),
        worker,
        guest,
        create_request: args.clone(),
    })
}

/// Cold-boot a proof machine from copied patched disks with NO `--point`:
/// virtax allocates fresh anonymous zero-filled guest RAM (memfd) for a
/// machine created without point memory fitting.
#[allow(clippy::too_many_arguments)]
pub fn cold_boot_branch(
    vx: &Vx,
    info: &PointInfo,
    source_disks: &[(String, String)],
    name: &str,
    network: &str,
    guest_opts: &GuestOptions,
) -> Result<BranchFork, String> {
    let (created, _) = vx.json(&["network", "create", "--name", network, "--json"])?;
    let network_id = opt_str(&created, "id");
    if network_id.is_empty() {
        return Err(format!("network create {network} returned no id"));
    }
    let network_name = opt_str(&created, "name");

    let t_copy = Instant::now();
    let mut disk_copy_ids: Vec<(String, String)> = Vec::new();
    let mut boot_copy = String::new();
    let mut block_args: Vec<String> = Vec::new();
    for (disk_name, source_id) in source_disks {
        let copy_name = format!("{name}-{disk_name}");
        let (copy_json, _) =
            vx.json(&["disk", "copy", source_id, "--name", &copy_name, "--json"])?;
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
    if boot_copy.is_empty() {
        return Err(format!(
            "no boot disk named {} in source disks",
            info.boot_name
        ));
    }
    let disk_copy_ms = t_copy.elapsed().as_millis() as u64;

    let t_fork = Instant::now();
    let mem_mb = (info.memory / (1024 * 1024)).max(1);
    let mut args: Vec<String> = vec![
        "machine".into(),
        "create".into(),
        boot_copy,
        "--name".into(),
        name.to_string(),
    ];
    if info.kind == "efi" {
        args.push("--kind".into());
        args.push("efi".into());
    }
    args.push("--cpus".into());
    args.push(info.cpus.to_string());
    args.push("--memory".into());
    args.push(format!("{mem_mb}M"));
    for b in &block_args {
        args.push("--block".into());
        args.push(b.clone());
    }
    args.extend([
        "--net".into(),
        format!("eth0={network_id}"),
        "--egress".into(),
        "eth0=none".into(),
        "--wait".into(),
        "--json".into(),
    ]);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (cold_json, _) = vx.json(&refs)?;
    let fork_ms = t_fork.elapsed().as_millis() as u64;
    let twin_id = opt_str(&cold_json, "id");
    if twin_id.is_empty() {
        return Err("cold boot machine create JSON has no id".to_string());
    }
    let mg = vx.machine_get(&twin_id)?;
    let phase = opt_str(&mg, "phase");
    if phase != "running" {
        return Err(format!(
            "cold boot machine {twin_id} did not reach running (phase={phase:?})"
        ));
    }
    let member_ids = vx.network_members(&network_id)?;
    if member_ids.len() != 1 || member_ids[0] != twin_id {
        return Err(format!(
            "preflight failed closed: fresh cold-boot network {network_id} members are {member_ids:?}, expected only {twin_id}"
        ));
    }
    let ports = vx.machine_public_ports(&twin_id)?;
    if !ports.is_empty() {
        return Err(format!(
            "preflight failed closed: cold-boot machine {twin_id} has {} public port(s) routed to it",
            ports.len()
        ));
    }
    let ip = machine_ip(&mg);
    let worker = opt_str(&mg, "on");
    let guest = Guest::connect(vx, &twin_id, &mg, guest_opts)?;
    let guest_ready_ms = guest.wait_ready(Duration::from_secs(120))?;
    Ok(BranchFork {
        name: name.to_string(),
        twin_id,
        ip,
        network_id,
        network_name,
        network_created: true,
        network_members: member_ids.len() as u64,
        public_ports: ports.len() as u64,
        egress: create_arg_value(&args, "--egress").unwrap_or_default(),
        disk_copy_ids,
        fork_ms,
        disk_copy_ms,
        guest_ready_ms,
        transport: guest.transport.as_str().to_string(),
        worker,
        guest,
        create_request: args.clone(),
    })
}

fn random_marker_token() -> Result<String, String> {
    use std::io::Read;
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| format!("cannot read /dev/urandom for marker token: {e}"))?;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!("TWIN_COLD_MARKER_{hex}"))
}

fn plant_memory_marker(guest: &Guest, token: &str) -> Result<Value, String> {
    let q = sh_quote(token);
    let script = format!(
        r#"set -e
printf '%s' {q} > /dev/shm/twin-cold-marker.txt
chmod 600 /dev/shm/twin-cold-marker.txt
env TWIN_COLD_MARKER={q} nohup sleep 600 >/dev/null 2>&1 &
pid=$!
sleep 0.3
file_val=$(cat /dev/shm/twin-cold-marker.txt 2>/dev/null || true)
env_count=$(tr '\0' '\n' < /proc/$pid/environ 2>/dev/null | grep -c '^TWIN_COLD_MARKER=' || true)
shm_type=$(stat -f -c %T /dev/shm 2>/dev/null || echo unknown)
if [ "$file_val" = {q} ]; then file_ok=true; else file_ok=false; fi
echo "file_ok=$file_ok"
echo "env_count=${{env_count:-0}}"
echo "shm_type=$shm_type"
echo "pid=$pid"
"#
    );
    let out = guest.exec_ok(&script)?;
    let kv = parse_kv_lines(&out);
    let file_ok = kv
        .get("file_ok")
        .map(|s| s.trim() == "true")
        .unwrap_or(false);
    let env_count = kv
        .get("env_count")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let shm_type = kv.get("shm_type").cloned().unwrap_or_default();
    Ok(json!({
        "file_ok": file_ok,
        "env_count": env_count,
        "env_ok": env_count >= 1,
        "shm_type": shm_type,
        "present_in_fix_memory": file_ok && env_count >= 1,
    }))
}

fn count_occurrences_stream(path: &Path, needle: &[u8]) -> Result<u64, String> {
    use std::io::Read;
    if needle.is_empty() {
        return Ok(0);
    }
    let mut f = fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    let mut carry: Vec<u8> = Vec::new();
    let mut count = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        let mut window = Vec::with_capacity(carry.len() + n);
        window.extend_from_slice(&carry);
        window.extend_from_slice(&buf[..n]);
        let mut i = 0usize;
        while i + needle.len() <= window.len() {
            if &window[i..i + needle.len()] == needle {
                count += 1;
                i += needle.len();
            } else {
                i += 1;
            }
        }
        let keep = needle.len().saturating_sub(1).min(window.len());
        carry = window[window.len() - keep..].to_vec();
    }
    Ok(count)
}

fn bin_version(bin: &Path, args: &[&str]) -> String {
    Command::new(bin)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".to_string())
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

fn http_code_script(url: &str, timeout_s: u64) -> String {
    format!(
        r#"if command -v curl >/dev/null 2>&1; then
out=$(curl -s -m {timeout_s} -o /dev/null -w 'http=%{{http_code}}' {url} 2>&1); rc=$?; echo "$out rc=$rc"
else
out=$(python3 - {url} {timeout_s} <<'PY'
import sys, socket, urllib.request, urllib.error
url = sys.argv[1]
timeout = float(sys.argv[2])
try:
    try:
        r = urllib.request.urlopen(url, timeout=timeout)
        code = r.status
    except urllib.error.HTTPError as e:
        code = e.code
    print("http=%d" % code)
    sys.exit(0)
except Exception as e:
    print("http=000")
    msg = str(e).lower()
    if isinstance(e, (socket.timeout, TimeoutError)) or "timed out" in msg:
        sys.exit(28)
    if isinstance(e, ConnectionRefusedError) or "refused" in msg:
        sys.exit(7)
    sys.exit(6)
PY
); rc=$?; echo "$out rc=$rc"
fi"#,
        url = sh_quote(url)
    )
}

fn curl_probe(guest: &Guest, url: &str, timeout_s: u64) -> Result<(String, String), String> {
    let raw = guest
        .exec_ok(&http_code_script(url, timeout_s))?
        .trim()
        .to_string();
    Ok((classify_curl_output(&raw), raw))
}

fn http_status(guest: &Guest, url: &str, timeout_s: u64) -> String {
    match guest.exec_ok(&http_code_script(url, timeout_s)) {
        Ok(raw) => raw
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("http="))
            .unwrap_or("000")
            .to_string(),
        Err(_) => "000".to_string(),
    }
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
                "network_members": b.network_members,
                "public_ports": b.public_ports,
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
    pub isolate: bool,
    pub state: Option<PathBuf>,
    pub vx_bin: Option<String>,
    pub guest: GuestOptions,
}

pub const CONTAIN_SCOPE_STATEMENT: &str = "vx machine egress <machine> eth0 --none cuts outbound internet only (per net device): curl to the internet times out and external DNS returns NXDOMAIN; it does NOT isolate the machine from same-network peers (they stay reachable in both directions) — use a separate network or unplug/network move for lateral isolation";
pub const CONTAIN_ISOLATE_STATEMENT: &str = "vx machine egress <machine> eth0 --none cuts outbound internet only; with --isolate, twin contain additionally runs vx machine unplug <machine> eth0: the net device is removed, the machine keeps running, the local app still answers 200 (OCI vx exec or EFI serial console), internet/DNS and same-network peers are unreachable in both directions; restore by plugging a new network (vx machine plug <machine> net eth0 <network>)";

fn net_device_count(machine: &Value) -> Result<u64, String> {
    let devices = machine
        .get("shape")
        .and_then(|s| s.get("devices"))
        .and_then(|d| d.as_array())
        .ok_or_else(|| {
            "machine JSON has no shape.devices array; cannot count net devices".to_string()
        })?;
    Ok(devices
        .iter()
        .filter(|d| d.get("kind").and_then(|k| k.as_str()) == Some("net"))
        .count() as u64)
}

/// Capture the EFI serial console for a few seconds via a pty (`script`).
/// Used after `vx machine unplug` because host->guest SSH depends on the net.
fn console_capture(vx: &Vx, machine_id: &str, seconds: u64) -> String {
    let cmd = format!(
        "{} machine console {}",
        sh_quote(&vx.bin),
        sh_quote(machine_id)
    );
    let script = format!(
        "(sleep 1; printf '\n'; sleep 1; printf '\n'; sleep {}) | timeout {} script -q -e -c {} /dev/null",
        seconds + 1,
        seconds + 2,
        sh_quote(&cmd)
    );
    Command::new("bash")
        .args(["-c", &script])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

fn parse_unplug_monitor(console: &str, since_unix: u64) -> Option<Value> {
    let mut lines: Vec<(u64, String)> = Vec::new();
    for line in console.lines() {
        let clean = line.replace('\r', "");
        if let Some(idx) = clean.find("TWIN_UNPLUG_MON ") {
            let rest = &clean[idx + "TWIN_UNPLUG_MON ".len()..];
            let mut app = String::new();
            let mut c2 = String::new();
            let mut net = String::new();
            let mut dns = String::new();
            let mut t = 0u64;
            for tok in rest.split_whitespace() {
                if let Some(v) = tok.strip_prefix("app=") {
                    app = v.to_string();
                } else if let Some(v) = tok.strip_prefix("c2=") {
                    c2 = v.to_string();
                } else if let Some(v) = tok.strip_prefix("net=") {
                    net = v.to_string();
                } else if let Some(v) = tok.strip_prefix("dns=") {
                    dns = v.to_string();
                } else if let Some(v) = tok.strip_prefix("t=") {
                    t = v.parse::<u64>().unwrap_or(0);
                }
            }
            if t >= since_unix {
                lines.push((
                    t,
                    json!({"app": app, "c2": c2, "net": net, "dns": dns, "t": t}).to_string(),
                ));
            }
        }
    }
    lines.last().and_then(|(_, s)| serde_json::from_str(s).ok())
}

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
                    Some(url) => http_status(c2_guest, url, 3),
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

    // Optional full network isolation: unplug the net device after the egress
    // flip. The machine keeps running; OCI stays reachable via vx exec/fs, EFI
    // health is read from the serial console monitor armed before unplug.
    let mut isolate_obj = Value::Null;
    let mut isolate_ok = true;
    let mut restore_net_obj = Value::Null;
    let mut restore_ok = true;
    if opts.isolate {
        let c2_info = c2.as_ref().map(|(_, ip, _)| (ip.clone(), opts.c2_port));
        let mut monitor_armed = false;
        if guest.transport == Transport::Ssh {
            let c2_probe = match &c2_info {
                Some((ip, port)) => format!(
                    "if timeout 2 bash -c 'exec 3<>/dev/tcp/{ip}/{port}' 2>/dev/null; then c2=ok; else c2=fail; fi"
                ),
                None => "c2=skipped".to_string(),
            };
            let script = format!(
                r#"cat > /tmp/twin-unplug-monitor.sh <<'SH'
#!/bin/bash
while true; do
  app=$(curl -s -m 2 -o /dev/null -w '%{{http_code}}' {health} 2>/dev/null || echo 000)
  {c2_probe}
  if timeout 2 bash -c 'exec 3<>/dev/tcp/1.1.1.1/80' 2>/dev/null; then net=ok; else net=fail; fi
  if getent hosts {dns} >/dev/null 2>&1; then dns=ok; else dns=fail; fi
  echo "TWIN_UNPLUG_MON app=$app c2=$c2 net=$net dns=$dns t=$(date +%s)" > /dev/ttyS0 2>/dev/null || true
  sleep 1
done
SH
chmod 755 /tmp/twin-unplug-monitor.sh
pkill -f twin-unplug-monitor.sh 2>/dev/null || true
nohup setsid /tmp/twin-unplug-monitor.sh >/dev/null 2>&1 &
sleep 1
echo MONITOR_ARMED=1"#,
                health = sh_quote(&opts.local_health_url),
                c2_probe = c2_probe,
                dns = sh_quote(&opts.dns_name)
            );
            monitor_armed = guest
                .exec(&script)
                .map(|r| r.status == 0 && r.stdout.contains("MONITOR_ARMED=1"))
                .unwrap_or(false);
        }
        let mg_before_unplug = vx.machine_get(&machine_id).map_err(vx_fail)?;
        let net_devices_before_unplug = net_device_count(&mg_before_unplug).map_err(vx_fail)?;
        let t_unplug = Instant::now();
        vx.run_ok(&["machine", "unplug", &machine_id, &opts.net])
            .map_err(vx_fail)?;
        let unplug_ms = t_unplug.elapsed().as_millis() as u64;
        let unplug_start_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        std::thread::sleep(Duration::from_secs(2));
        let mg_unplug = vx.machine_get(&machine_id).map_err(vx_fail)?;
        let phase_unplug = opt_str(&mg_unplug, "phase");
        let net_devices_unplug = net_device_count(&mg_unplug).map_err(vx_fail)?;

        let mut iso_health = String::from("fail");
        let mut iso_curl = String::from("fail");
        let mut iso_curl_raw = String::new();
        let mut iso_dns = String::from("fail");
        let mut iso_dns_raw = String::new();
        let mut iso_peer_out = String::from("skipped");
        let mut iso_peer_in = String::from("skipped");
        let mut iso_beacon = String::new();
        let mut iso_console = String::new();
        let mut iso_console_mon = Value::Null;
        if guest.transport == Transport::Vx {
            let (h_cls, h_raw) = curl_probe(&guest, &opts.local_health_url, 3).map_err(vx_fail)?;
            iso_health = h_cls
                .strip_prefix("allowed_http_")
                .unwrap_or(&h_cls)
                .to_string();
            iso_curl_raw = h_raw;
            let (c_cls, c_raw) = curl_probe(&guest, &opts.external_url, 3).map_err(vx_fail)?;
            iso_curl = c_cls;
            iso_curl_raw = format!("{iso_curl_raw}; external: {c_raw}");
            let (d_cls, d_raw, _d_rc) = dns_probe(&guest, &opts.dns_name).map_err(vx_fail)?;
            iso_dns = d_cls;
            iso_dns_raw = d_raw;
            iso_beacon = beacon_pid(&guest, &opts.beacon_process);
            let (po, pi) = peer_checks(&guest, &c2);
            iso_peer_out = po;
            iso_peer_in = pi;
        } else {
            // EFI: SSH is cut by unplug; read the serial console monitor.
            iso_console = console_capture(&vx, &machine_id, 5);
            iso_console_mon =
                parse_unplug_monitor(&iso_console, unplug_start_unix).unwrap_or(Value::Null);
            if !iso_console_mon.is_null() {
                iso_health = opt_str(&iso_console_mon, "app");
                iso_peer_out = opt_str(&iso_console_mon, "c2");
                iso_dns = opt_str(&iso_console_mon, "dns");
                iso_curl = if opt_str(&iso_console_mon, "net") == "ok" {
                    "allowed".to_string()
                } else {
                    "blocked".to_string()
                };
            }
            if let Some((_, _, c2_guest)) = &c2
                && let Some(url) = &opts.peer_health_url
            {
                iso_peer_in = http_status(c2_guest, url, 3);
            }
        }
        // Peer -> original must fail in both directions after unplug.
        if iso_peer_in == "skipped"
            && let Some((_, _, c2_guest)) = &c2
            && let Some(url) = &opts.peer_health_url
        {
            iso_peer_in = http_status(c2_guest, url, 3);
        }
        let peer_in_failed =
            iso_peer_in == "000" || iso_peer_in.is_empty() || iso_peer_in == "skipped";
        let peer_out_failed = iso_peer_out == "fail" || iso_peer_out == "skipped";
        let external_failed = iso_curl.starts_with("blocked")
            || iso_curl.starts_with("fail")
            || iso_curl.starts_with("nxdomain");
        let dns_failed = iso_dns == "nxdomain" || iso_dns == "fail";
        isolate_ok = phase_unplug == "running"
            && net_devices_before_unplug >= 1
            && net_devices_unplug == 0
            && iso_health == "200"
            && external_failed
            && dns_failed
            && peer_out_failed
            && peer_in_failed
            && (opts.beacon_process.is_none()
                || guest.transport != Transport::Vx
                || !iso_beacon.is_empty());
        isolate_obj = json!({
            "unplug_ms": unplug_ms,
            "phase_after_unplug": phase_unplug,
            "net_devices_before_unplug": net_devices_before_unplug,
            "net_devices_after_unplug": net_devices_unplug,
            "local_health": iso_health,
            "external_curl_result": iso_curl,
            "external_curl_raw": iso_curl_raw,
            "dns_result": iso_dns,
            "dns_raw": iso_dns_raw,
            "peer_victim_to_c2": iso_peer_out,
            "peer_c2_to_victim_http": iso_peer_in,
            "peer_in_failed": peer_in_failed,
            "peer_out_failed": peer_out_failed,
            "beacon_pid_after_unplug": iso_beacon,
            "efi_serial_monitor_armed": monitor_armed,
            "efi_serial_monitor": iso_console_mon,
            "efi_console_tail": if iso_console.is_empty() { Value::Null } else { Value::String(iso_console.chars().rev().take(1200).collect::<String>().chars().rev().collect()) },
            "isolate_ok": isolate_ok,
        });
        if opts.restore {
            // Restore by plugging a fresh network (new address; egress all).
            let new_net_name = format!("twin-restore-{}", unix_secs());
            let (net_json, _) = vx
                .json(&["network", "create", "--name", &new_net_name, "--json"])
                .map_err(vx_fail)?;
            let new_net_id = opt_str(&net_json, "id");
            let t_r = Instant::now();
            vx.run_ok(&[
                "machine",
                "plug",
                &machine_id,
                "net",
                &opts.net,
                &new_net_id,
            ])
            .map_err(vx_fail)?;
            let restore_ms = t_r.elapsed().as_millis() as u64;
            let (egress_restored, restored_bool) =
                read_egress(&vx, &machine_id, &opts.net).map_err(vx_fail)?;
            // Wait for the guest to get its new address and answer.
            let mut new_guest: Option<Guest> = None;
            let mut new_ip = String::new();
            let deadline = Instant::now() + Duration::from_secs(90);
            while Instant::now() < deadline {
                if let Ok(mg2) = vx.machine_get(&machine_id) {
                    let ip2 = machine_ip(&mg2);
                    if !ip2.is_empty() {
                        new_ip = ip2.clone();
                        if let Ok(g2) = Guest::connect(&vx, &machine_id, &mg2, &opts.guest)
                            && g2.wait_ready(Duration::from_secs(8)).is_ok()
                        {
                            new_guest = Some(g2);
                            break;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            let mut restore_curl_cls = String::from("fail");
            let mut restore_dns_cls = String::from("fail");
            let mut restore_health = String::from("fail");
            if let Some(g2) = &new_guest {
                let probe_deadline = Instant::now() + Duration::from_secs(30);
                loop {
                    let (rc2, _rr) = curl_probe(g2, &opts.external_url, 5).map_err(vx_fail)?;
                    restore_curl_cls = rc2;
                    let (rd2, _dr, _rc) = dns_probe(g2, &opts.dns_name).map_err(vx_fail)?;
                    restore_dns_cls = rd2;
                    let (rh2, _hr) = curl_probe(g2, &opts.local_health_url, 3).map_err(vx_fail)?;
                    restore_health = rh2
                        .strip_prefix("allowed_http_")
                        .unwrap_or(&rh2)
                        .to_string();
                    if (restore_curl_cls.starts_with("allowed")
                        && restore_dns_cls == "resolved"
                        && restore_health == "200")
                        || Instant::now() >= probe_deadline
                    {
                        break;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                if guest.transport == Transport::Ssh {
                    let _ = g2.exec("pkill -f twin-unplug-monitor.sh 2>/dev/null || true");
                }
            }
            let restore_ok2 = restored_bool
                && egress_restored == "all"
                && restore_curl_cls.starts_with("allowed")
                && restore_dns_cls == "resolved"
                && restore_health == "200";
            restore_ok = restore_ok && restore_ok2;
            restore_net_obj = json!({
                "restore_network_id": new_net_id,
                "restore_network_name": new_net_name,
                "restore_address": new_ip,
                "restore_ms": restore_ms,
                "egress_restored": egress_restored,
                "restore_curl_result": restore_curl_cls,
                "restore_dns_result": restore_dns_cls,
                "restore_local_health": restore_health,
                "restore_ok": restore_ok2,
                "restore_method": "vx machine plug <machine> net eth0 <fresh-network> (new address; egress all)",
            });
        }
    }

    // Optional restore to egress all and verify recovery.
    let mut restore_obj = Value::Null;
    if opts.restore && !opts.isolate {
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
        "restore": if opts.isolate { restore_net_obj.clone() } else { restore_obj.clone() },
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
    let pass = pre_ok && contained_ok && (!opts.isolate || isolate_ok) && restore_ok;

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
        "lateral_isolation": opts.isolate && isolate_ok,
        "isolate_requested": opts.isolate,
        "isolate_ok": if opts.isolate { Value::Bool(isolate_ok) } else { Value::Null },
        "isolate_checks": isolate_obj,
        "restore_network": restore_net_obj,
        "scope_statement": if opts.isolate { CONTAIN_ISOLATE_STATEMENT } else { CONTAIN_SCOPE_STATEMENT },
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
    pub yara_x_bin: Option<PathBuf>,
    pub vol_bin: Option<PathBuf>,
    pub isf: Option<PathBuf>,
    pub avml: Option<PathBuf>,
    pub dumps_dir: PathBuf,
    pub keep_dumps: bool,
    pub pre_fix_yara_hits: Option<u64>,
    pub pre_fix_yara_strings: Option<u64>,
    pub pre_fix_dump_sha256: Option<String>,
    pub warm_reboot_diagnostic: bool,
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

fn run_yara(yara_bin: &Path, rules: &Path, dump: &Path) -> Result<(u64, u64, String, u64), String> {
    let t0 = Instant::now();
    let out = std::process::Command::new(yara_bin)
        .arg("-s")
        .arg("-w")
        .arg(rules)
        .arg(dump)
        .output()
        .map_err(|e| format!("cannot run {}: {e}", yara_bin.display()))?;
    let wall_ms = t0.elapsed().as_millis() as u64;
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
    Ok((rule_hits, string_hits, text, wall_ms))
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

    // 6. Cold-boot clean-memory proof (pass gate when --yara-proof is set):
    //    plant a random memory-only marker in the patched fix fork, stop it
    //    (memory discarded), copy its patched disks, create a fresh machine
    //    WITHOUT `--point` on a fresh network (`eth0=none`) so virtax backs
    //    guest RAM with fresh anonymous zero-filled pages, probe, acquire a
    //    dump, and require YARA 4.6.0 + YARA-X 1.25.0 zero hits, Vol3 pslist
    //    beacon 0 and zero occurrences of the marker. Warm reboot is kept
    //    only as an opt-in diagnostic and is never a pass gate.
    let yara_proof_requested = opts.yara_proof.is_some();
    let mut yara_proof_obj = Value::Null;
    let mut yara_proof_ok = true;
    if let Some(yp) = &opts.yara_proof {
        let avml_path = resolve_avml_path(yp.avml.as_deref()).map_err(io_fail)?;
        let yara_bin = crate::stages::resolve_yara(yp.yara_bin.as_deref());
        let yara_x_bin = yara_x::resolve_yara_x(yp.yara_x_bin.as_deref()).map_err(io_fail)?;
        let vol_bin = yp.vol_bin.clone().ok_or_else(|| {
            io_fail("--yara-proof needs --vol-bin for the cold-boot Volatility pslist check")
        })?;
        let isf = yp.isf.clone().ok_or_else(|| {
            io_fail("--yara-proof needs --isf for the cold-boot Volatility pslist check")
        })?;
        let rules_sha256 = sha256_file(&yp.rules).map(|(h, _)| h).unwrap_or_default();
        let (yara_bin_sha256, _) = sha256_file(&yara_bin).map_err(io_fail)?;
        let yara_version = bin_version(&yara_bin, &["--version"]);
        let avml_version = bin_version(&avml_path, &["--version"]);
        fs::create_dir_all(&yp.dumps_dir)
            .map_err(|e| io_fail(format!("cannot create {}: {e}", yp.dumps_dir.display())))?;

        // Plant a random marker in the fix fork's memory only (tmpfs file +
        // process environment), verify it is present, then stop the fork.
        let marker_token = random_marker_token().map_err(vx_fail)?;
        let marker_check = plant_memory_marker(&fix.guest, &marker_token).map_err(vx_fail)?;
        let marker_present = marker_check
            .get("present_in_fix_memory")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let marker_token_sha256 = sha256_hex(marker_token.as_bytes());
        let fix_boot_id = fix
            .guest
            .exec("cat /proc/sys/kernel/random/boot_id 2>/dev/null")
            .map(|r| r.stdout.trim().to_string())
            .unwrap_or_default();
        let _ = fix.guest.exec("sync");
        let t_stop = Instant::now();
        let _ = vx.run(&["machine", "stop", &fix.twin_id, "--wait"]);
        let _ = vx.run(&["machine", "wait", &fix.twin_id, "stopped"]);
        let stop_ms = t_stop.elapsed().as_millis() as u64;
        let fix_after = vx.machine_get(&fix.twin_id).map_err(vx_fail)?;
        let fix_phase_after_stop = opt_str(&fix_after, "phase");

        let mut source_disks_info: Vec<Value> = Vec::new();
        let mut source_boot_disk_id = String::new();
        let mut source_boot_disk_size = 0u64;
        for (dn, did) in &fix.disk_copy_ids {
            let dg = vx
                .json(&["disk", "get", did, "--json"])
                .ok()
                .map(|(v, _)| v)
                .unwrap_or(Value::Null);
            let size = dg.get("size").and_then(|s| s.as_u64()).unwrap_or(0);
            if *dn == info.boot_name {
                source_boot_disk_id = did.clone();
                source_boot_disk_size = size;
            }
            source_disks_info.push(json!({
                "name": dn,
                "disk_id": did,
                "size_bytes": size,
            }));
        }

        // Cold boot from the copied patched disks, with no --point.
        let cold = cold_boot_branch(
            &vx,
            &info,
            &fix.disk_copy_ids,
            &format!("twin-cold-{ts}"),
            &format!("twin-cold-iso-{ts}"),
            &opts.guest,
        )
        .map_err(vx_fail)?;
        let cold_boot_id = cold
            .guest
            .exec("cat /proc/sys/kernel/random/boot_id 2>/dev/null")
            .map(|r| r.stdout.trim().to_string())
            .unwrap_or_default();
        let cold_kernel = cold
            .guest
            .exec("uname -r 2>/dev/null")
            .map(|r| r.stdout.trim().to_string())
            .unwrap_or_default();
        let cold_cmdline = cold
            .guest
            .exec("cat /proc/cmdline 2>/dev/null")
            .map(|r| r.stdout.trim().to_string())
            .unwrap_or_default();

        let t_probe = Instant::now();
        let mut probe_cold = String::new();
        let mut patched_cold_ok = false;
        for _ in 0..120 {
            if let Ok(r) = cold.guest.exec(&opts.probe_script) {
                probe_cold = r.stdout.trim().to_string();
                if probe_matches(&probe_cold, &opts.patched_expect) {
                    patched_cold_ok = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        let probe_cold_ms = t_probe.elapsed().as_millis() as u64;

        let d_cold = acquire_from_guest(
            &cold.guest,
            &avml_path,
            "/var/tmp/twin-cold.lime",
            &yp.dumps_dir.join("proof-cold.lime"),
        )
        .map_err(vx_fail)?;
        let (yara_hits_cold, yara_strings_cold, yara_text_cold, yara_wall_ms_cold) =
            run_yara(&yara_bin, &yp.rules, &d_cold.path).map_err(vx_fail)?;
        let yara_out_path = yp.dumps_dir.join("proof-cold.yara.txt");
        let _ = fs::write(&yara_out_path, &yara_text_cold);
        let (yara_out_sha, yara_out_bytes) = sha256_file(&yara_out_path).map_err(io_fail)?;
        let yr_out = yp.dumps_dir.join("proof-cold.yara_x.json");
        let yr_err = yp.dumps_dir.join("proof-cold.yara_x.err");
        let yr_time = yp.dumps_dir.join("proof-cold.yara_x.time");
        let yr_scan = yara_x::scan(
            &yara_x_bin,
            &yp.rules,
            &d_cold.path,
            &yr_out,
            &yr_err,
            &yr_time,
        )
        .map_err(vx_fail)?;
        let (ps_rows_cold, ps_beacon_cold) =
            vol3_pslist_rows(&vol_bin, &isf, &d_cold.path, &opts.beacon_process)
                .map_err(vx_fail)?;
        let marker_occ =
            count_occurrences_stream(&d_cold.path, marker_token.as_bytes()).map_err(vx_fail)?;
        let prefix_occ =
            count_occurrences_stream(&d_cold.path, b"TWIN_COLD_MARKER_").map_err(vx_fail)?;
        let cold_dump_marker_zero = marker_occ == 0 && prefix_occ == 0;
        let boot_id_changed = !cold_boot_id.is_empty() && cold_boot_id != fix_boot_id;
        let yara_clean_cold = yara_hits_cold == 0
            && yara_strings_cold == 0
            && yr_scan.rc == 0
            && yr_scan.rule_hits == 0
            && yr_scan.string_hits == 0;
        let cold_pslist_ok = ps_rows_cold > 0 && ps_beacon_cold == 0;
        yara_proof_ok = marker_present
            && fix_phase_after_stop == "stopped"
            && patched_cold_ok
            && boot_id_changed
            && d_cold.hash_match
            && yara_clean_cold
            && cold_pslist_ok
            && cold_dump_marker_zero;

        // Opt-in warm-reboot diagnostic: never part of proof_ok/pass.
        let mut warm_diag = Value::Null;
        let mut warm_dump_path: Option<PathBuf> = None;
        if yp.warm_reboot_diagnostic {
            let boot_before = proof
                .guest
                .exec("cat /proc/sys/kernel/random/boot_id 2>/dev/null")
                .map(|r| r.stdout.trim().to_string())
                .unwrap_or_default();
            let _ = proof
                .guest
                .exec("systemctl --no-block reboot >/dev/null 2>&1 || true");
            std::thread::sleep(Duration::from_secs(3));
            let t_wr = Instant::now();
            let mut boot_after = String::new();
            let deadline = Instant::now() + Duration::from_secs(150);
            while Instant::now() < deadline {
                if let Ok(r) = proof
                    .guest
                    .exec("cat /proc/sys/kernel/random/boot_id 2>/dev/null")
                    && r.status == 0
                {
                    let bid = r.stdout.trim().to_string();
                    if !bid.is_empty() && (boot_before.is_empty() || bid != boot_before) {
                        boot_after = bid;
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            let warm_reboot_ms = t_wr.elapsed().as_millis() as u64;
            let mut probe_warm = String::new();
            if !boot_after.is_empty() {
                for _ in 0..60 {
                    if let Ok(r) = proof.guest.exec(&opts.probe_script) {
                        probe_warm = r.stdout.trim().to_string();
                        if probe_warm.contains("app=200") {
                            break;
                        }
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
            if !boot_after.is_empty() {
                let d_warm = acquire_from_guest(
                    &proof.guest,
                    &avml_path,
                    "/var/tmp/twin-warm.lime",
                    &yp.dumps_dir.join("proof-warm.lime"),
                )
                .map_err(vx_fail)?;
                let (wh, ws, _, wwall) =
                    run_yara(&yara_bin, &yp.rules, &d_warm.path).map_err(vx_fail)?;
                let wr_out = yp.dumps_dir.join("proof-warm.yara_x.json");
                let wr_err = yp.dumps_dir.join("proof-warm.yara_x.err");
                let wr_time = yp.dumps_dir.join("proof-warm.yara_x.time");
                let wscan = yara_x::scan(
                    &yara_x_bin,
                    &yp.rules,
                    &d_warm.path,
                    &wr_out,
                    &wr_err,
                    &wr_time,
                )
                .map_err(vx_fail)?;
                let (wps_rows, wps_beacon) =
                    vol3_pslist_rows(&vol_bin, &isf, &d_warm.path, &opts.beacon_process)
                        .map_err(vx_fail)?;
                warm_diag = json!({
                    "diagnostic_only": true,
                    "not_a_pass_gate": true,
                    "warm_reboot_ms": warm_reboot_ms,
                    "boot_id_before": boot_before,
                    "boot_id_after": boot_after,
                    "probe_after_warm_reboot": probe_warm,
                    "dump_sha256": d_warm.sha256,
                    "dump_size_bytes": d_warm.size_bytes,
                    "hash_match": d_warm.hash_match,
                    "yara_rule_hits": wh,
                    "yara_string_hits": ws,
                    "yara_wall_ms": wwall,
                    "yara_x_rule_hits": wscan.rule_hits,
                    "yara_x_string_hits": wscan.string_hits,
                    "pslist_rows": wps_rows,
                    "pslist_beacon_rows": wps_beacon,
                });
                warm_dump_path = Some(d_warm.path);
            } else {
                warm_diag = json!({
                    "diagnostic_only": true,
                    "not_a_pass_gate": true,
                    "warm_reboot_ms": warm_reboot_ms,
                    "boot_id_before": boot_before,
                    "boot_id_after": boot_after,
                    "ssh_back": false,
                });
            }
        }

        let cold_prov = create_provenance(&cold.create_request);
        yara_proof_obj = json!({
            "boot_kind": cold_prov.boot_kind,
            "point_id": cold_prov.point_id,
            "memory_backing": cold_prov.memory_backing,
            "rules": yp.rules.to_string_lossy(),
            "rules_sha256": rules_sha256,
            "pre_fix": {
                "yara_rule_hits": yp.pre_fix_yara_hits,
                "yara_string_hits": yp.pre_fix_yara_strings,
                "dump_sha256": yp.pre_fix_dump_sha256,
            },
            "marker": {
                "token_sha256": marker_token_sha256,
                "fix_memory": marker_check,
                "present_in_fix_memory": marker_present,
                "fix_boot_id": fix_boot_id,
                "fix_stopped": fix_phase_after_stop == "stopped",
                "stop_ms": stop_ms,
                "occurrences_in_cold_dump": marker_occ,
                "prefix_occurrences_in_cold_dump": prefix_occ,
                "zero_in_cold_dump": cold_dump_marker_zero,
            },
            "cold_boot": {
                "fork_id": cold.twin_id,
                "fork_ip": cold.ip,
                "network_id": cold.network_id,
                "network_name": cold.network_name,
                "network_fresh": cold.network_created,
                "network_members": cold.network_members,
                "public_ports": cold.public_ports,
                "egress": cold.egress,
                "create_request": cold.create_request,
                "created_with_point": cold_prov.created_with_point,
                "source_boot_disk_id": source_boot_disk_id,
                "source_boot_disk_size_bytes": source_boot_disk_size,
                "source_disks": source_disks_info,
                "disk_copy_ms": cold.disk_copy_ms,
                "create_ms": cold.fork_ms,
                "guest_ready_ms": cold.guest_ready_ms,
                "probe_ms": probe_cold_ms,
                "boot_id": cold_boot_id,
                "boot_id_before": fix_boot_id,
                "boot_id_changed": boot_id_changed,
                "boot_id_changed_note": "supporting evidence only: a warm reboot also changes boot_id; the gate is the point-free cold create, marker absence and clean dumps",
                "kernel_release": cold_kernel,
                "cmdline": cold_cmdline,
                "probe": probe_cold,
                "probe_matches_patched_expect": patched_cold_ok,
                "dump_path": d_cold.path.to_string_lossy(),
                "dump_size_bytes": d_cold.size_bytes,
                "dump_sha256": d_cold.sha256,
                "sha256_in_guest": d_cold.sha256_in_guest,
                "hash_match": d_cold.hash_match,
                "avml_wall_ms": d_cold.avml_wall_ms,
                "copyout_ms": d_cold.copyout_ms,
                "avml_sha256": d_cold.avml_sha256,
                "avml_version": avml_version,
                "yara": {
                    "version": yara_version,
                    "binary": yara_bin.to_string_lossy(),
                    "binary_sha256": yara_bin_sha256,
                    "rules_sha256": rules_sha256,
                    "rule_hits": yara_hits_cold,
                    "string_hits": yara_strings_cold,
                    "wall_ms": yara_wall_ms_cold,
                    "output_file": "proof-cold.yara.txt",
                    "output_sha256": yara_out_sha,
                    "output_bytes": yara_out_bytes,
                },
                "yara_x": {
                    "version": yr_scan.version,
                    "binary": yara_x_bin.to_string_lossy(),
                    "binary_sha256": yr_scan.binary_sha256,
                    "rules_sha256": rules_sha256,
                    "rule_hits": yr_scan.rule_hits,
                    "string_hits": yr_scan.string_hits,
                    "rules_matched": yr_scan.rules_matched,
                    "wall_ms": yr_scan.wall_ms,
                    "max_rss_kb": yr_scan.max_rss_kb,
                    "rc": yr_scan.rc,
                    "output_file": "proof-cold.yara_x.json",
                    "output_sha256": yr_scan.output_sha256,
                    "output_bytes": yr_scan.output_bytes,
                },
                "pslist_rows": ps_rows_cold,
                "pslist_beacon_rows": ps_beacon_cold,
                "marker_occurrences": marker_occ,
                "marker_prefix_occurrences": prefix_occ,
                "yara_clean": yara_hits_cold == 0,
                "yara_x_clean": yr_scan.rule_hits == 0,
                "marker_zero": cold_dump_marker_zero,
            },
            "warm_reboot_diagnostic": warm_diag,
            "yara_clean_cold": yara_clean_cold,
            "marker_zero": cold_dump_marker_zero,
            "proof_ok": yara_proof_ok,
            "note": "Cold boot is the clean-memory pass gate: the patched disk is booted as a fresh machine with no --point on a fresh network (eth0=none), so virtax backs guest RAM with fresh anonymous zero-filled pages; the dump must show 0 YARA 4.6.0 hits, 0 YARA-X 1.25.0 hits, 0 Vol3 beacon processes and 0 occurrences of a random marker planted only in the stopped fix fork's memory. Provenance fields (created_with_point, boot_kind, memory_backing, egress) are derived from the recorded vx machine create request; boot_id_changed is supporting evidence only. Warm reboot is an opt-in diagnostic (warm_reboot_diagnostic), never a pass gate.",
        });
        if !yp.keep_dumps {
            let _ = fs::remove_file(&d_cold.path);
            let _ = fs::remove_file(&yara_out_path);
            let _ = fs::remove_file(&yr_out);
            if let Some(w) = &warm_dump_path {
                let _ = fs::remove_file(w);
            }
        }
        teardown_branch(&vx, &cold);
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

    #[test]
    fn net_device_count_fails_closed_when_devices_missing() {
        assert!(net_device_count(&json!({})).is_err());
        assert!(net_device_count(&json!({"shape": {}})).is_err());
        assert!(net_device_count(&json!({"shape": {"devices": "not-an-array"}})).is_err());
        let machine =
            json!({"shape": {"devices": [{"kind": "net"}, {"kind": "disk"}, {"kind": "net"}]}});
        assert_eq!(net_device_count(&machine).unwrap(), 2);
    }

    #[test]
    fn create_provenance_is_derived_from_create_request() {
        let cold = vec![
            "machine".to_string(),
            "create".to_string(),
            "dsk_1".to_string(),
            "--net".to_string(),
            "eth0=net_1".to_string(),
            "--egress".to_string(),
            "eth0=none".to_string(),
            "--wait".to_string(),
            "--json".to_string(),
        ];
        let p = create_provenance(&cold);
        assert!(!p.created_with_point);
        assert_eq!(p.point_id, None);
        assert_eq!(p.boot_kind, "cold");
        assert_eq!(p.memory_backing, "fresh_anonymous");
        assert_eq!(
            create_arg_value(&cold, "--egress").as_deref(),
            Some("eth0=none")
        );

        let with_point = vec![
            "machine".to_string(),
            "create".to_string(),
            "dsk_1".to_string(),
            "--point".to_string(),
            "pnt_1".to_string(),
            "--egress".to_string(),
            "eth0=none".to_string(),
        ];
        let p = create_provenance(&with_point);
        assert!(p.created_with_point);
        assert_eq!(p.point_id.as_deref(), Some("pnt_1"));
        assert_eq!(p.boot_kind, "point_restore");
        assert_eq!(p.memory_backing, "point");
    }
}
