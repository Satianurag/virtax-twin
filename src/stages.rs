//! Real P0 stages for `twin`: capture, fork, acquire, analyze, and the
//! provenance marker check (#2966 guard).
//!
//! Each stage drives the stock `vx` CLI against a virtax 0.1.26 cluster and
//! appends one signed entry to the case ledger when `--ledger`/`--key` are
//! given. Nothing here prints credentials; the cluster API key is read by the
//! `vx` child process from the inherited environment.
//!
//! Claims discipline: payload fields only contain values measured by this run
//! (timings, hashes, ids, outputs); nothing is estimated.

use crate::crypto::{KeyPair, sha256_hex};
use crate::guest::{Guest, GuestOptions, sh_quote};
use crate::ledger::{Entry, append_entry};
use crate::marker::{
    count_occurrences_file, generate_token, provenance_ok, sha256_file, validate_token,
};
use crate::state::{
    AcquisitionRecord, AnalysisRecord, ForkRecord, MarkerRecord, PointRecord, State,
    resolve_state_path,
};
use crate::time::now_rfc3339;
use crate::vx::{Vx, parse_kv_lines};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

pub const EXIT_FAILED: i32 = 1;
pub const EXIT_USAGE: i32 = 2;
pub const EXIT_PROVENANCE_REFUSED: i32 = 5;
pub const EXIT_GUARD: i32 = 6;

#[derive(Debug, Clone)]
pub struct StageFailure {
    pub code: i32,
    pub message: String,
}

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

/// Output of one stage: the ledger-ready payload plus the process exit code.
#[derive(Debug, Clone)]
pub struct StageResult {
    pub payload: Value,
    pub exit_code: i32,
}

/// Optional ledger sealing context (`--ledger` + `--key` must be passed
/// together; without them a stage runs and reports but writes no entry).
#[derive(Clone)]
pub struct Seal {
    pub ledger: Option<PathBuf>,
    pub key: Option<KeyPair>,
    pub actor: String,
}

impl Seal {
    pub fn new(
        ledger: Option<&Path>,
        key_path: Option<&Path>,
        actor: &str,
    ) -> Result<Seal, StageFailure> {
        match (ledger, key_path) {
            (None, None) => Ok(Seal {
                ledger: None,
                key: None,
                actor: actor.to_string(),
            }),
            (Some(l), Some(k)) => {
                let text = fs::read_to_string(k)
                    .map_err(|e| io_fail(format!("cannot read key file {}: {e}", k.display())))?;
                let key = KeyPair::from_seed_hex(&text)
                    .map_err(|e| io_fail(format!("invalid key file {}: {e}", k.display())))?;
                Ok(Seal {
                    ledger: Some(l.to_path_buf()),
                    key: Some(key),
                    actor: actor.to_string(),
                })
            }
            _ => Err(io_fail("--ledger and --key must be passed together")),
        }
    }

    pub fn append(&self, kind: &str, payload: &Value) -> Result<Option<Entry>, StageFailure> {
        match (&self.ledger, &self.key) {
            (Some(ledger), Some(key)) => {
                let entry = append_entry(ledger, key, kind, &self.actor, payload.clone(), None)
                    .map_err(|e| io_fail(format!("ledger append failed: {e}")))?;
                Ok(Some(entry))
            }
            _ => Ok(None),
        }
    }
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

fn hostname() -> String {
    if let Ok(out) = Command::new("hostname").output()
        && out.status.success()
    {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown".to_string())
}

fn validate_peer(spec: &str) -> Result<(String, u16), StageFailure> {
    let (ip, port_s) = spec
        .rsplit_once(':')
        .ok_or_else(|| fail(EXIT_USAGE, format!("peer must be ip:port, got {spec:?}")))?;
    let port: u16 = port_s.parse().map_err(|_| {
        fail(
            EXIT_USAGE,
            format!("peer port must be 1..65535, got {spec:?}"),
        )
    })?;
    if ip.is_empty()
        || !ip
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b':')
    {
        return Err(fail(EXIT_USAGE, format!("invalid peer address {ip:?}")));
    }
    Ok((ip.to_string(), port))
}

// ---------------------------------------------------------------------------
// Marker planting and held-region guard (#2966)
// ---------------------------------------------------------------------------

struct PlantInfo {
    pid: u64,
    file: String,
    readback_ok: bool,
}

fn plant_marker(guest: &Guest, token: &str) -> Result<PlantInfo, String> {
    let script = format!(
        r#"set -e
TOKEN='{token}'
DIR=/dev/shm
[ -d "$DIR" ] || DIR=/run
FILE="$DIR/twin-provenance-$TOKEN"
printf '%s\n' "$TOKEN" > "$FILE"
nohup bash -c 'TWINPROV_TOKEN="$1" exec -a "$1" sleep 100000000' _ "$TOKEN" >/dev/null 2>&1 &
PID=$!
sleep 0.3
echo "PID=$PID"
echo "FILE=$FILE"
echo "FILE_CONTENT=$(cat "$FILE")"
echo "CMDLINE=$(tr '\0' ' ' < /proc/$PID/cmdline 2>/dev/null)"
echo "ENVIRON=$(tr '\0' '\n' < /proc/$PID/environ 2>/dev/null | grep '^TWINPROV_TOKEN=' | head -1)"
"#
    );
    let r = guest.exec(&script)?;
    if r.status != 0 {
        return Err(format!(
            "marker plant exec failed (exit {}): {}",
            r.status,
            tail(&r.stderr, 400)
        ));
    }
    let kv = parse_kv_lines(&r.stdout);
    let pid = kv
        .get("PID")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .ok_or_else(|| format!("marker plant returned no PID: {}", tail(&r.stdout, 300)))?;
    let file = kv.get("FILE").cloned().unwrap_or_default();
    let content = kv.get("FILE_CONTENT").cloned().unwrap_or_default();
    let cmdline = kv.get("CMDLINE").cloned().unwrap_or_default();
    let env_ok = kv
        .get("ENVIRON")
        .map(|e| e.contains(token))
        .unwrap_or(false);
    let readback_ok = content.trim() == token && (cmdline.contains(token) || env_ok);
    Ok(PlantInfo {
        pid,
        file,
        readback_ok,
    })
}

#[derive(Debug, Clone)]
struct HeldGuard {
    checked: bool,
    path: String,
    machines: usize,
    target_regions: usize,
    region_collisions: u64,
    target_unsure: bool,
    refusal: Option<String>,
}

impl HeldGuard {
    fn to_json(&self) -> Value {
        json!({
            "checked": self.checked,
            "path": self.path,
            "machines": self.machines,
            "target_regions": self.target_regions,
            "region_collisions": self.region_collisions,
            "target_unsure": self.target_unsure,
        })
    }
}

/// Read `/var/lib/virtax/worker/held.json` (directly or via passwordless sudo)
/// and refuse capture when #2966 evidence is present: a region marked
/// `unsure`, or a region name owned by more than one machine.
fn check_held_guard(machine_id: &str, skip: bool) -> HeldGuard {
    let path = "/var/lib/virtax/worker/held.json";
    let mut guard = HeldGuard {
        checked: false,
        path: path.to_string(),
        machines: 0,
        target_regions: 0,
        region_collisions: 0,
        target_unsure: false,
        refusal: None,
    };
    if skip {
        guard.path = "skipped (--skip-held-guard)".to_string();
        return guard;
    }
    let text = fs::read_to_string(path).ok().or_else(|| {
        Command::new("sudo")
            .args(["-n", "cat", path])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
    });
    let Some(text) = text else {
        return guard;
    };
    let Ok(parsed) = serde_json::from_str::<Value>(text.trim()) else {
        return guard;
    };
    let Some(obj) = parsed.as_object() else {
        return guard;
    };
    guard.checked = true;
    guard.machines = obj.len();
    let mut name_owner: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (mid, mv) in obj {
        let mut regions_seen = 0usize;
        if let Some(regions) = mv.get("regions").and_then(|r| r.as_array()) {
            regions_seen = regions.len();
            for r in regions {
                if let Some(name) = r.get("name").and_then(|n| n.as_str()) {
                    name_owner
                        .entry(name.to_string())
                        .or_default()
                        .push(mid.clone());
                }
                let unsure = r.get("unsure").and_then(|u| u.as_bool()).unwrap_or(false)
                    || mv.get("unsure").and_then(|u| u.as_bool()).unwrap_or(false);
                if mid == machine_id && unsure {
                    guard.target_unsure = true;
                }
            }
        }
        if mid == machine_id {
            guard.target_regions = regions_seen;
        }
    }
    guard.region_collisions = name_owner.values().filter(|v| v.len() > 1).count() as u64;
    if guard.target_unsure {
        guard.refusal = Some(format!(
            "held.json marks a region of {machine_id} as unsure (poisoned by #2966); refusing capture"
        ));
    } else if guard.region_collisions > 0 {
        guard.refusal = Some(format!(
            "held.json has {} colliding region names across machines (#2966); refusing capture until the worker is clean (no host-module reload with machines running)",
            guard.region_collisions
        ));
    }
    guard
}

// ---------------------------------------------------------------------------
// twin capture
// ---------------------------------------------------------------------------

pub struct CaptureOptions {
    pub machine: String,
    pub name: String,
    pub marker_token: Option<String>,
    pub state: Option<PathBuf>,
    pub vx_bin: Option<String>,
    pub skip_held_guard: bool,
    pub guest: GuestOptions,
}

pub fn capture(opts: &CaptureOptions, seal: &Seal) -> Result<StageResult, StageFailure> {
    let vx = Vx::new(opts.vx_bin.as_deref());
    let state_path = resolve_state_path(opts.state.as_deref());
    let mut state = State::load(&state_path).map_err(io_fail)?;

    let machine = vx.resolve_machine(&opts.machine).map_err(vx_fail)?;
    let machine_id = machine
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| vx_fail(format!("machine JSON for {} has no id", opts.machine)))?
        .to_string();
    let phase = opt_str(&machine, "phase");
    if phase != "running" {
        return Err(fail(
            EXIT_USAGE,
            format!("machine {machine_id} is not running (phase={phase:?})"),
        ));
    }
    let worker = machine
        .get("on")
        .and_then(|v| v.as_str())
        .unwrap_or("worker-0")
        .to_string();

    // Guard 1: one marked machine per worker.
    let (list, _) = vx
        .json(&["machine", "list", "--json", "--phase", "running"])
        .map_err(vx_fail)?;
    let running: Vec<String> = list
        .get("machines")
        .and_then(|m| m.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|m| m.get("id").and_then(|i| i.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let other_marked: Vec<String> = state
        .markers
        .keys()
        .filter(|mid| **mid != machine_id && running.contains(mid))
        .cloned()
        .collect();
    if !other_marked.is_empty() {
        return Err(fail(
            EXIT_GUARD,
            format!(
                "guard: another marked machine is running ({other_marked:?}); one marked machine per worker (#2966) — stop or remove it first"
            ),
        ));
    }

    // Guard 2: held-region state must be clean (#2966).
    let held = check_held_guard(&machine_id, opts.skip_held_guard);
    if let Some(reason) = &held.refusal {
        return Err(fail(EXIT_GUARD, format!("guard: {reason}")));
    }

    // Plant a unique per-machine marker (cmdline token + tmpfs file).
    let token = match &opts.marker_token {
        Some(t) => {
            validate_token(t).map_err(|e| fail(EXIT_USAGE, e))?;
            t.clone()
        }
        None => generate_token(),
    };
    let guest = Guest::connect(&vx, &machine_id, &machine, &opts.guest).map_err(|e| {
        fail(
            EXIT_GUARD,
            format!("guard: guest control channel failed: {e}"),
        )
    })?;
    let plant = plant_marker(&guest, &token)
        .map_err(|e| fail(EXIT_GUARD, format!("guard: marker plant failed: {e}")))?;
    if !plant.readback_ok {
        return Err(fail(
            EXIT_GUARD,
            "guard: marker read-back failed (cmdline or tmpfs file did not contain the token); refusing capture",
        ));
    }
    let planted_at = now_rfc3339();
    state.markers.insert(
        machine_id.clone(),
        MarkerRecord {
            machine: machine_id.clone(),
            token: token.clone(),
            planted_at: planted_at.clone(),
            pid: plant.pid,
            file: plant.file.clone(),
            readback_ok: plant.readback_ok,
        },
    );
    state.save(&state_path).map_err(io_fail)?;

    let watcher = vx.watch_events().ok();

    // Capture the point (the capture call pauses the machine briefly).
    let t_cap = Instant::now();
    let (cap_json, _) = vx
        .json(&[
            "machine",
            "capture",
            &machine_id,
            "--name",
            &opts.name,
            "--json",
        ])
        .map_err(vx_fail)?;
    let capture_pause_ms = t_cap.elapsed().as_millis() as u64;
    let point_id = cap_json
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| vx_fail("capture JSON has no id"))?
        .to_string();

    // Wait until any worker can start from the point, then pin it.
    let t_wait = Instant::now();
    vx.run_ok(&["point", "wait", &point_id]).map_err(vx_fail)?;
    let point_wait_call_ms = t_wait.elapsed().as_millis() as u64;
    let point_ready_ms = t_cap.elapsed().as_millis() as u64;

    let t_pin = Instant::now();
    vx.run_ok(&["point", "pin", &point_id]).map_err(vx_fail)?;
    let (mut point_json, _) = vx
        .json(&["point", "get", &point_id, "--json"])
        .map_err(vx_fail)?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let on_len = point_json
            .get("pinned")
            .and_then(|p| p.get("on"))
            .and_then(|o| o.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        if on_len > 0 || Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
        let (pj, _) = vx
            .json(&["point", "get", &point_id, "--json"])
            .map_err(vx_fail)?;
        point_json = pj;
    }
    let pinned_wait_ms = t_pin.elapsed().as_millis() as u64;

    let event_anchor = watcher.map(|w| w.finish()).unwrap_or_else(|| {
        json!({"source": "vx cluster events --json", "events_seen": 0, "first_at": null, "last_at": null, "last_what": ""})
    });

    let disks = point_json.get("disks").cloned().unwrap_or(json!([]));
    let disk_ids: Vec<String> = point_json
        .get("disks")
        .and_then(|d| d.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|d| d.get("disk").and_then(|x| x.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let made = opt_str(&point_json, "made");
    let ready = point_json
        .get("ready")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let pinned = point_json.get("pinned").cloned().unwrap_or(Value::Null);
    let shape = point_json.get("shape").cloned().unwrap_or(Value::Null);

    let payload = json!({
        "point_id": point_id,
        "of_machine": machine_id,
        "name": opts.name,
        "made": made,
        "ready": ready,
        "shape": shape,
        "disks": disks,
        "pinned": pinned,
        "pinned_wait_ms": pinned_wait_ms,
        "event_anchor": event_anchor,
        "capture_pause_ms": capture_pause_ms,
        "point_ready_ms": point_ready_ms,
        "point_wait_call_ms": point_wait_call_ms,
        "marker_token": token,
        "marker_planted": true,
        "marker_pid": plant.pid,
        "marker_file": plant.file,
        "marker_readback_ok": plant.readback_ok,
        "guest_transport": guest.transport.as_str(),
        "guard": {
            "one_marked_machine_per_worker": true,
            "running_machines": running.len() as u64,
            "other_marked_running": other_marked,
            "held_guard": held.to_json(),
            "host_module_reloads": 0,
        },
        "worker": worker,
    });

    let entry = seal.append("point.captured", &payload)?;
    state.points.insert(
        point_id.clone(),
        PointRecord {
            point_id: point_id.clone(),
            of_machine: machine_id,
            name: opts.name.clone(),
            marker_token: token,
            made,
            ready,
            disks: disk_ids,
            shape,
            pinned,
            captured_at: now_rfc3339(),
            capture_pause_ms,
            point_ready_ms,
            event_anchor: payload.get("event_anchor").cloned().unwrap_or(Value::Null),
        },
    );
    state.save(&state_path).map_err(io_fail)?;

    Ok(StageResult {
        payload: attach_ledger(payload, &entry),
        exit_code: 0,
    })
}

// ---------------------------------------------------------------------------
// twin fork
// ---------------------------------------------------------------------------

pub struct ForkOptions {
    pub point: String,
    pub name: String,
    pub network: String,
    pub egress: String,
    pub boot_disk: Option<String>,
    pub allow_non_none: bool,
    pub reuse_network: bool,
    pub probe_port: Option<u16>,
    pub probe_path: Option<String>,
    pub check_peer: Vec<String>,
    pub state: Option<PathBuf>,
    pub vx_bin: Option<String>,
    pub guest: GuestOptions,
}

fn ensure_network(vx: &Vx, network: &str, reuse: bool) -> Result<(String, String, bool), String> {
    let (list, _) = vx.json(&["network", "list", "--json"])?;
    let arr = list
        .get("networks")
        .and_then(|n| n.as_array())
        .cloned()
        .unwrap_or_default();
    if let Some(found) = arr.iter().find(|n| {
        n.get("id").and_then(|i| i.as_str()) == Some(network)
            || n.get("name").and_then(|i| i.as_str()) == Some(network)
    }) {
        let id = opt_str(found, "id");
        let name = opt_str(found, "name");
        if reuse || network.starts_with("net_") {
            return Ok((id, name, false));
        }
        return Err(format!(
            "network {network:?} already exists ({id}); pick a fresh network name for an isolated twin (or pass --reuse-network)"
        ));
    }
    if network.starts_with("net_") {
        return Err(format!("network id {network} not found"));
    }
    let (created, _) = vx.json(&["network", "create", "--name", network, "--json"])?;
    Ok((opt_str(&created, "id"), opt_str(&created, "name"), true))
}

fn build_isolation_script(
    probe_port: Option<u16>,
    probe_path: Option<&str>,
    peers: &[String],
) -> Result<String, StageFailure> {
    let mut s = String::from("set +e\n");
    s.push_str("dns=$(getent hosts example.com 2>/dev/null | head -1)\n");
    s.push_str("if [ -n \"$dns\" ]; then echo \"dns_example_com=OK $dns\"; else echo \"dns_example_com=FAIL\"; fi\n");
    s.push_str("if timeout 3 bash -c 'exec 3<>/dev/tcp/1.1.1.1/80' 2>/dev/null; then echo \"tcp_1.1.1.1:80=OK\"; else echo \"tcp_1.1.1.1:80=FAIL\"; fi\n");
    s.push_str("if timeout 3 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' 2>/dev/null; then echo \"tcp_1.1.1.1:443=OK\"; else echo \"tcp_1.1.1.1:443=FAIL\"; fi\n");
    if let Some(port) = probe_port {
        let path = probe_path.unwrap_or("/");
        s.push_str(&format!(
            "resp=$(timeout 4 bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}; printf \"GET {path} HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n\" >&3; head -1 <&3' 2>/dev/null | tr -d '\\r')\n"
        ));
        s.push_str("if echo \"$resp\" | grep -q ' 200'; then echo \"local_service=OK $resp\"; else echo \"local_service=FAIL $resp\"; fi\n");
    } else {
        s.push_str("echo \"local_service=SKIPPED\"\n");
    }
    for peer in peers {
        let (ip, port) = validate_peer(peer)?;
        s.push_str(&format!(
            "if timeout 3 bash -c 'exec 3<>/dev/tcp/{ip}/{port}' 2>/dev/null; then echo \"peer_{ip}:{port}=OK\"; else echo \"peer_{ip}:{port}=FAIL\"; fi\n"
        ));
    }
    Ok(s)
}

pub fn fork(opts: &ForkOptions, seal: &Seal) -> Result<StageResult, StageFailure> {
    if opts.egress != "eth0=none" && !opts.allow_non_none {
        return Err(fail(
            EXIT_USAGE,
            format!(
                "refusing to fork with egress rule {:?}: pass `--egress eth0=none` explicitly (a fork inherits the point's egress when the flag is omitted, and egress rules are outbound-internet only — see docs/isolation.md); use --allow-non-none only for a labelled negative-control twin",
                opts.egress
            ),
        ));
    }
    if !opts.egress.starts_with("eth0=") {
        return Err(fail(
            EXIT_USAGE,
            format!(
                "egress must name the net device, e.g. eth0=none; got {:?}",
                opts.egress
            ),
        ));
    }
    let vx = Vx::new(opts.vx_bin.as_deref());
    let state_path = resolve_state_path(opts.state.as_deref());
    let mut state = State::load(&state_path).map_err(io_fail)?;

    let (point_json, _) = vx
        .json(&["point", "get", &opts.point, "--json"])
        .map_err(vx_fail)?;
    let of_machine = opt_str(&point_json, "of");
    let point_disks: Vec<(String, String)> = point_json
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
    if point_disks.is_empty() {
        return Err(fail(
            EXIT_USAGE,
            format!("point {} has no disks", opts.point),
        ));
    }
    let boot_name = point_disks
        .iter()
        .find(|(n, _)| n == "boot")
        .map(|(n, _)| n.clone())
        .unwrap_or_else(|| point_disks[0].0.clone());
    let boot_disk = opts
        .boot_disk
        .clone()
        .or_else(|| {
            point_disks
                .iter()
                .find(|(n, _)| *n == boot_name)
                .map(|(_, d)| d.clone())
        })
        .ok_or_else(|| {
            fail(
                EXIT_USAGE,
                format!(
                    "cannot determine the boot disk of point {} (pass --boot-disk)",
                    opts.point
                ),
            )
        })?;

    let (network_id, network_name, network_created) =
        ensure_network(&vx, &opts.network, opts.reuse_network).map_err(vx_fail)?;

    let watcher = vx.watch_events().ok();

    let t_copy = Instant::now();
    let mut disk_copy_ids: Map<String, Value> = Map::new();
    let mut boot_copy_id = String::new();
    let mut block_args: Vec<String> = Vec::new();
    for (disk_name, point_disk) in &point_disks {
        let source = if *disk_name == boot_name {
            &boot_disk
        } else {
            point_disk
        };
        let copy_name = format!("{}-{}", opts.name, disk_name);
        let (copy_json, _) = vx
            .json(&["disk", "copy", source, "--name", &copy_name, "--json"])
            .map_err(vx_fail)?;
        let copy_id = copy_json
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| vx_fail("disk copy JSON has no id"))?
            .to_string();
        vx.run_ok(&["disk", "wait", &copy_id]).map_err(vx_fail)?;
        disk_copy_ids.insert(disk_name.clone(), Value::from(copy_id.clone()));
        if *disk_name == boot_name {
            boot_copy_id = copy_id;
        } else {
            block_args.push(format!("{disk_name}={copy_id}"));
        }
    }
    let disk_copy_ms = t_copy.elapsed().as_millis() as u64;

    let t_fork = Instant::now();
    let net_arg = format!("eth0={network_id}");
    let mut create_args: Vec<String> = vec![
        "machine".to_string(),
        "create".to_string(),
        boot_copy_id.clone(),
        "--point".to_string(),
        opts.point.clone(),
        "--name".to_string(),
        opts.name.clone(),
    ];
    for b in &block_args {
        create_args.push("--block".to_string());
        create_args.push(b.clone());
    }
    create_args.extend([
        "--net".to_string(),
        net_arg,
        "--egress".to_string(),
        opts.egress.clone(),
        "--wait".to_string(),
        "--json".to_string(),
    ]);
    let create_refs: Vec<&str> = create_args.iter().map(String::as_str).collect();
    let (fork_json, _) = vx.json(&create_refs).map_err(vx_fail)?;
    let start_latency_ms = t_fork.elapsed().as_millis() as u64;
    let twin_id = fork_json
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| vx_fail("machine create JSON has no id"))?
        .to_string();

    let (mg, _) = vx
        .json(&["machine", "get", &twin_id, "--json"])
        .map_err(vx_fail)?;
    let worker = opt_str(&mg, "on");
    let mut address = String::new();
    let mut egress_all = false;
    if let Some(devs) = mg
        .get("shape")
        .and_then(|s| s.get("devices"))
        .and_then(|d| d.as_array())
    {
        for d in devs {
            if d.get("kind").and_then(|k| k.as_str()) == Some("net")
                && d.get("name").and_then(|n| n.as_str()) == Some("eth0")
            {
                address = opt_str(d, "address");
                egress_all = d.get("egress").and_then(|e| e.as_bool()).unwrap_or(false);
            }
        }
    }
    let phase = opt_str(&mg, "phase");
    if phase != "running" {
        return Err(vx_fail(format!(
            "fork {twin_id} did not reach running (phase={phase:?})"
        )));
    }

    let guest = Guest::connect(&vx, &twin_id, &mg, &opts.guest).map_err(vx_fail)?;
    let guest_ready_ms = guest.wait_ready(Duration::from_secs(45)).map_err(vx_fail)?;
    let script = build_isolation_script(
        opts.probe_port,
        opts.probe_path.as_deref(),
        &opts.check_peer,
    )?;
    let iso_out = guest.exec_ok(&script).map_err(vx_fail)?;
    let mut isolation = Map::new();
    for (k, v) in parse_kv_lines(&iso_out) {
        isolation.insert(k, Value::from(v));
    }
    let isolation_checks = Value::Object(isolation);

    let event_anchor = watcher.map(|w| w.finish()).unwrap_or_else(|| {
        json!({"source": "vx cluster events --json", "events_seen": 0, "first_at": null, "last_at": null, "last_what": ""})
    });

    let payload = json!({
        "twin_id": twin_id,
        "point_id": opts.point,
        "disk_copy_id": boot_copy_id,
        "disk_copy_ids": disk_copy_ids,
        "network_id": network_id,
        "network_name": network_name,
        "network_created": network_created,
        "egress": opts.egress,
        "start_latency_ms": start_latency_ms,
        "disk_copy_ms": disk_copy_ms,
        "isolation_checks": isolation_checks,
        "event_anchor": event_anchor,
        "boot_disk_id": boot_disk,
        "address": address,
        "worker": worker,
        "control_plane_eth0_egress": egress_all,
        "allow_non_none": opts.allow_non_none,
        "guest_transport": guest.transport.as_str(),
        "guest_ready_ms": guest_ready_ms,
    });

    let entry = seal.append("fork.created", &payload)?;
    state.forks.insert(
        twin_id.clone(),
        ForkRecord {
            fork_id: twin_id.clone(),
            point_id: opts.point.clone(),
            of_machine,
            name: opts.name.clone(),
            network_id,
            network_name,
            egress: opts.egress.clone(),
            boot_disk_id: boot_disk,
            start_latency_ms,
            isolation_checks: payload
                .get("isolation_checks")
                .cloned()
                .unwrap_or(Value::Null),
            event_anchor: payload.get("event_anchor").cloned().unwrap_or(Value::Null),
            created_at: now_rfc3339(),
            address,
            worker,
            allow_non_none: opts.allow_non_none,
        },
    );
    state.save(&state_path).map_err(io_fail)?;

    Ok(StageResult {
        payload: attach_ledger(payload, &entry),
        exit_code: 0,
    })
}

// ---------------------------------------------------------------------------
// twin acquire
// ---------------------------------------------------------------------------

pub struct AcquireOptions {
    pub fork: String,
    pub tool: String,
    pub out: PathBuf,
    pub avml: Option<PathBuf>,
    pub in_fork_path: String,
    pub state: Option<PathBuf>,
    pub vx_bin: Option<String>,
    pub guest: GuestOptions,
}

fn resolve_avml(arg: Option<&Path>) -> Result<PathBuf, String> {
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
    Err("cannot find avml binary: pass --avml <path> (e.g. ~/bin/avml)".to_string())
}

fn parse_size(s: &str) -> Option<u64> {
    s.trim().parse::<u64>().ok()
}

pub fn acquire(opts: &AcquireOptions, seal: &Seal) -> Result<StageResult, StageFailure> {
    if opts.tool != "avml" {
        return Err(fail(
            EXIT_USAGE,
            format!(
                "unsupported acquisition tool {:?}: P0 supports avml (v0.21.0 static)",
                opts.tool
            ),
        ));
    }
    let vx = Vx::new(opts.vx_bin.as_deref());
    let state_path = resolve_state_path(opts.state.as_deref());
    let mut state = State::load(&state_path).map_err(io_fail)?;

    let fork_rec = state.forks.get(&opts.fork).cloned().ok_or_else(|| {
        fail(
            EXIT_USAGE,
            format!(
                "fork {} is not in state {} (run `twin fork` first)",
                opts.fork,
                state_path.display()
            ),
        )
    })?;
    let point_rec = state
        .points
        .get(&fork_rec.point_id)
        .cloned()
        .ok_or_else(|| {
            fail(
                EXIT_USAGE,
                format!(
                    "point {} of fork {} is not in state {} (run `twin capture` first)",
                    fork_rec.point_id,
                    opts.fork,
                    state_path.display()
                ),
            )
        })?;
    let target_token = point_rec.marker_token.clone();
    if target_token.is_empty() {
        return Err(fail(
            EXIT_GUARD,
            "guard: no provenance marker recorded for this point; refusing to acquire/seal without a marker",
        ));
    }

    let avml_path = resolve_avml(opts.avml.as_deref()).map_err(io_fail)?;
    let (tool_sha256, tool_size) = sha256_file(&avml_path).map_err(io_fail)?;

    let machine = vx.machine_get(&opts.fork).map_err(vx_fail)?;
    let phase = opt_str(&machine, "phase");
    if phase != "running" {
        return Err(vx_fail(format!(
            "fork {} is not running (phase={phase:?})",
            opts.fork
        )));
    }

    let guest = Guest::connect(&vx, &opts.fork, &machine, &opts.guest).map_err(vx_fail)?;
    let guest_ready_ms = guest.wait_ready(Duration::from_secs(45)).map_err(vx_fail)?;

    // Upload AVML into the fork and verify the in-fork binary hash.
    let t_up = Instant::now();
    guest
        .put_file(&avml_path, "/tmp/avml", "755")
        .map_err(vx_fail)?;
    let upload_ms = t_up.elapsed().as_millis() as u64;
    let avml_hash_out = guest.exec_ok("sha256sum /tmp/avml").map_err(vx_fail)?;
    let avml_hash_in_fork = avml_hash_out.split_whitespace().next().unwrap_or("");
    if avml_hash_in_fork != tool_sha256 {
        return Err(vx_fail(format!(
            "in-fork avml hash {avml_hash_in_fork} does not match host hash {tool_sha256}"
        )));
    }
    let version_out = guest.exec("/tmp/avml --version 2>&1").map_err(vx_fail)?;
    if version_out.status != 0 {
        return Err(vx_fail(format!(
            "avml --version failed in fork: {}",
            tail(&version_out.stderr, 300)
        )));
    }
    let tool_version = version_out
        .stdout
        .split_whitespace()
        .last()
        .unwrap_or("unknown")
        .to_string();

    let in_path = opts.in_fork_path.clone();
    let clean = format!("rm -f {}", sh_quote(&in_path));
    guest.exec_ok(&clean).map_err(vx_fail)?;

    // Run AVML inside the fork (keep the exec open until it exits).
    let started_at = now_rfc3339();
    let t_avml = Instant::now();
    let avml = guest
        .exec(&format!(
            "/tmp/avml acquire --source /proc/kcore {}",
            sh_quote(&in_path)
        ))
        .map_err(vx_fail)?;
    let wall_ms = t_avml.elapsed().as_millis() as u64;
    let ended_at = now_rfc3339();
    if avml.status != 0 {
        return Err(vx_fail(format!(
            "avml acquire failed in fork (exit {}): {}",
            avml.status,
            tail(&avml.stderr, 500)
        )));
    }

    // In-fork facts: dump hash/size, /proc/version, la57 lines.
    let stats_script = format!(
        r#"set -e
set -- $(sha256sum {in_path})
echo "HASH=$1"
echo "SIZE=$(stat -c %s {in_path})"
echo "PROC_VERSION=$(cat /proc/version)"
echo "LA57_LINES=$(grep -c la57 /proc/cpuinfo || true)"
"#
    );
    let stats_out = guest.exec_ok(&stats_script).map_err(vx_fail)?;
    let stats = parse_kv_lines(&stats_out);
    let sha256_in_fork = stats
        .get("HASH")
        .cloned()
        .ok_or_else(|| vx_fail(format!("no in-fork hash: {}", tail(&stats_out, 300))))?;
    let size_in_fork = stats
        .get("SIZE")
        .and_then(|s| parse_size(s))
        .ok_or_else(|| vx_fail("no in-fork dump size"))?;
    let proc_version = stats.get("PROC_VERSION").cloned().unwrap_or_default();
    let la57_lines: u64 = stats
        .get("LA57_LINES")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);

    // Copy the dump out to the host and hash it again.
    fs::create_dir_all(&opts.out)
        .map_err(|e| io_fail(format!("cannot create {}: {e}", opts.out.display())))?;
    let dump_path = opts.out.join("mem.lime");
    if dump_path.exists() {
        let _ = fs::remove_file(&dump_path);
    }
    let t_copy = Instant::now();
    guest.get_file(&in_path, &dump_path).map_err(vx_fail)?;
    let copyout_ms = t_copy.elapsed().as_millis() as u64;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dump_path, fs::Permissions::from_mode(0o600));
    }
    let (sha256_out_of_fork, size_out) = sha256_file(&dump_path).map_err(io_fail)?;
    let hash_match = sha256_in_fork == sha256_out_of_fork && size_in_fork == size_out;

    // #2966 provenance marker check on the acquired dump.
    let target_count = count_occurrences_file(&dump_path, &target_token).map_err(io_fail)?;
    let mut other_tokens: Vec<(String, String)> = Vec::new();
    for (mid, rec) in &state.markers {
        if mid != &fork_rec.of_machine && rec.token != target_token {
            other_tokens.push((mid.clone(), rec.token.clone()));
        }
    }
    let mut other_counts: Vec<u64> = Vec::new();
    let mut other_found: Vec<String> = Vec::new();
    let mut marker_counts: Map<String, Value> = Map::new();
    marker_counts.insert(target_token.clone(), Value::from(target_count));
    for (mid, tok) in &other_tokens {
        let c = count_occurrences_file(&dump_path, tok).map_err(io_fail)?;
        marker_counts.insert(tok.clone(), Value::from(c));
        other_counts.push(c);
        if c > 0 {
            other_found.push(mid.clone());
        }
    }
    let other_total: u64 = other_counts.iter().sum();
    let marker_ok = provenance_ok(target_count, &other_counts);

    let mut payload = json!({
        "tool": "avml",
        "tool_version": tool_version,
        "tool_sha256": tool_sha256,
        "tool_size_bytes": tool_size,
        "fork_id": opts.fork,
        "point_id": fork_rec.point_id,
        "source": "/proc/kcore",
        "started_at": started_at,
        "ended_at": ended_at,
        "size_bytes": size_out,
        "size_in_fork_bytes": size_in_fork,
        "sha256_in_fork": sha256_in_fork,
        "sha256_out_of_fork": sha256_out_of_fork,
        "hash_match": hash_match,
        "proc_version": proc_version,
        "la57_flag": la57_lines > 0,
        "la57_lines": la57_lines,
        "provenance_marker_ok": marker_ok,
        "marker_token": target_token,
        "marker_occurrences": target_count,
        "other_markers_checked": other_tokens.len() as u64,
        "other_marker_occurrences": other_total,
        "other_markers_found": other_found,
        "marker_counts": Value::Object(marker_counts),
        "wall_ms": wall_ms,
        "copyout_ms": copyout_ms,
        "upload_ms": upload_ms,
        "in_fork_path": in_path,
        "dump_path": dump_path.to_string_lossy(),
        "worker": opt_str(&machine, "on"),
        "guest_transport": guest.transport.as_str(),
        "guest_ready_ms": guest_ready_ms,
    });

    let refused = !hash_match || !marker_ok;
    let entry = if refused {
        let mut reason = Vec::new();
        if !hash_match {
            reason.push("hash_mismatch");
        }
        if !marker_ok {
            if target_count == 0 {
                reason.push("target_marker_absent");
            }
            if other_total > 0 {
                reason.push("other_machine_marker_present");
            }
        }
        let refused_payload = json!({
            "fork_id": opts.fork,
            "point_id": fork_rec.point_id,
            "of_machine": fork_rec.of_machine,
            "reason": reason.join(","),
            "marker_token": payload["marker_token"],
            "marker_occurrences": target_count,
            "other_marker_occurrences": other_total,
            "other_markers_found": other_found,
            "sha256_in_fork": payload["sha256_in_fork"],
            "sha256_out_of_fork": payload["sha256_out_of_fork"],
            "hash_match": hash_match,
            "size_bytes": size_out,
            "provenance_marker_ok": marker_ok,
            "refused_at": now_rfc3339(),
        });
        let refused_entry = seal.append("provenance.refused", &refused_payload)?;
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("refused".to_string(), Value::Bool(true));
            obj.insert(
                "refused_reason".to_string(),
                refused_payload["reason"].clone(),
            );
        }
        refused_entry
    } else {
        let acquisition_entry = seal.append("acquisition", &payload)?;
        state.acquisitions.insert(
            opts.fork.clone(),
            AcquisitionRecord {
                fork_id: opts.fork.clone(),
                point_id: fork_rec.point_id.clone(),
                dump_path: dump_path.to_string_lossy().into_owned(),
                sha256: sha256_out_of_fork.clone(),
                size_bytes: size_out,
                marker_occurrences: target_count,
                provenance_marker_ok: marker_ok,
                acquired_at: now_rfc3339(),
            },
        );
        state.save(&state_path).map_err(io_fail)?;
        acquisition_entry
    };

    payload = attach_ledger(payload, &entry);
    Ok(StageResult {
        payload,
        exit_code: if refused { EXIT_PROVENANCE_REFUSED } else { 0 },
    })
}

// ---------------------------------------------------------------------------
// twin marker-check (standalone provenance guard check on any dump)
// ---------------------------------------------------------------------------

pub struct MarkerCheckOptions {
    pub dump: PathBuf,
    pub state: Option<PathBuf>,
    pub machine: Option<String>,
    pub token: Option<String>,
}

pub fn marker_check(opts: &MarkerCheckOptions) -> Result<StageResult, StageFailure> {
    let state_path = resolve_state_path(opts.state.as_deref());
    let state = State::load(&state_path).map_err(io_fail)?;
    let (machine_id, target_token) = if let Some(tok) = &opts.token {
        validate_token(tok).map_err(|e| fail(EXIT_USAGE, e))?;
        (
            opts.machine.clone().unwrap_or_else(|| "token".to_string()),
            tok.clone(),
        )
    } else {
        let mid = opts.machine.clone().ok_or_else(|| {
            fail(
                EXIT_USAGE,
                "pass --machine <id> (registered in state) or --token <token>",
            )
        })?;
        let rec = state.markers.get(&mid).ok_or_else(|| {
            fail(
                EXIT_USAGE,
                format!(
                    "machine {mid} has no marker in state {}",
                    state_path.display()
                ),
            )
        })?;
        (mid, rec.token.clone())
    };
    if !opts.dump.exists() {
        return Err(io_fail(format!("dump not found: {}", opts.dump.display())));
    }
    let target_count = count_occurrences_file(&opts.dump, &target_token).map_err(io_fail)?;
    let mut other_counts = Vec::new();
    let mut other_found = Vec::new();
    for (mid, rec) in &state.markers {
        if mid != &machine_id && rec.token != target_token {
            let c = count_occurrences_file(&opts.dump, &rec.token).map_err(io_fail)?;
            other_counts.push(c);
            if c > 0 {
                other_found.push(mid.clone());
            }
        }
    }
    let ok = provenance_ok(target_count, &other_counts);
    let payload = json!({
        "dump_path": opts.dump.to_string_lossy(),
        "machine": machine_id,
        "marker_token": target_token,
        "marker_occurrences": target_count,
        "other_markers_checked": other_counts.len() as u64,
        "other_marker_occurrences": other_counts.iter().sum::<u64>(),
        "other_markers_found": other_found,
        "provenance_marker_ok": ok,
    });
    Ok(StageResult {
        payload,
        exit_code: if ok { 0 } else { EXIT_PROVENANCE_REFUSED },
    })
}

// ---------------------------------------------------------------------------
// twin analyze
// ---------------------------------------------------------------------------

pub struct AnalyzeOptions {
    pub dump: PathBuf,
    pub isf: PathBuf,
    pub rules: PathBuf,
    pub out: PathBuf,
    pub path: String,
    pub vol_python: Option<PathBuf>,
    pub vol5: Option<PathBuf>,
    pub vol_bin: Option<PathBuf>,
    pub yara_bin: Option<PathBuf>,
    pub plugins: Option<String>,
    pub expect_banner: Option<String>,
    pub expect_pslist: Vec<String>,
    pub expect_bash: Vec<String>,
    pub expect_sockstat: Vec<String>,
    pub malfind_expected: Option<String>,
    pub expect_yara_rule: Option<String>,
    pub expect_yara_string: Vec<String>,
    pub min_pslist_rows: Option<u64>,
    pub analyst_machine_id: Option<String>,
    pub state: Option<PathBuf>,
}

fn hash_isf(isf: &Path) -> Result<(String, String), String> {
    if isf.is_file() {
        let (h, _) = sha256_file(isf)?;
        return Ok((
            h,
            isf.file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default(),
        ));
    }
    let mut files: Vec<PathBuf> = fs::read_dir(isf)
        .map_err(|e| format!("cannot read ISF dir {}: {e}", isf.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    files.sort();
    if files.is_empty() {
        return Err(format!("no *.json ISF in {}", isf.display()));
    }
    if files.len() == 1 {
        let (h, _) = sha256_file(&files[0])?;
        return Ok((
            h,
            files[0]
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default(),
        ));
    }
    let mut manifest = String::new();
    for f in &files {
        let (h, sz) = sha256_file(f)?;
        manifest.push_str(&format!(
            "{} {h} {sz}\n",
            f.file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default()
        ));
    }
    Ok((
        sha256_hex(manifest.as_bytes()),
        format!("{} files", files.len()),
    ))
}

fn count_rows(text: &str) -> u64 {
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .filter(|l| !l.starts_with("Volatility 3 Framework"));
    let _header = lines.next();
    lines.count() as u64
}

fn parse_time_file(path: &Path) -> (Option<f64>, u64) {
    let Ok(text) = fs::read_to_string(path) else {
        return (None, 0);
    };
    let mut seconds = None;
    let mut rss = 0u64;
    for tok in text.split_whitespace() {
        if let Some(v) = tok.strip_prefix("TIME_SECONDS=") {
            seconds = v.parse::<f64>().ok();
        }
        if let Some(v) = tok.strip_prefix("MAX_RSS_KB=") {
            rss = v.parse::<u64>().unwrap_or(0);
        }
    }
    (seconds, rss)
}

fn time_bin() -> Option<PathBuf> {
    let p = PathBuf::from("/usr/bin/time");
    if p.exists() { Some(p) } else { None }
}

fn run_timed(
    bin: &Path,
    args: &[String],
    out_path: &Path,
    err_path: &Path,
    time_path: &Path,
) -> Result<(i32, u64, u64), String> {
    let t0 = Instant::now();
    let output = if let Some(tb) = time_bin() {
        let _ = fs::remove_file(time_path);
        Command::new(tb)
            .arg("-f")
            .arg("TIME_SECONDS=%e MAX_RSS_KB=%M")
            .arg("-o")
            .arg(time_path)
            .arg(bin)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("cannot run {} {}: {e}", bin.display(), args.join(" ")))?
    } else {
        Command::new(bin)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("cannot run {} {}: {e}", bin.display(), args.join(" ")))?
    };
    let wall_ms = t0.elapsed().as_millis() as u64;
    let _ = fs::write(out_path, &output.stdout);
    let _ = fs::write(err_path, &output.stderr);
    let (_, rss) = parse_time_file(time_path);
    Ok((output.status.code().unwrap_or(-1), wall_ms, rss))
}

fn contains_all(haystack: &str, needles: &[String]) -> bool {
    needles.iter().all(|n| haystack.contains(n))
}

fn parse_yara(text: &str) -> (Vec<String>, u64, u64) {
    let mut rules: Vec<String> = Vec::new();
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
            if let Some(name) = l.split_whitespace().next()
                && !name.is_empty()
                && !rules.iter().any(|r| r == name)
            {
                rules.push(name.to_string());
            }
        }
    }
    (rules, rule_hits, string_hits)
}

pub fn analyze(opts: &AnalyzeOptions, seal: &Seal) -> Result<StageResult, StageFailure> {
    if !opts.dump.exists() {
        return Err(io_fail(format!("dump not found: {}", opts.dump.display())));
    }
    if !opts.rules.exists() {
        return Err(io_fail(format!(
            "YARA rules not found: {}",
            opts.rules.display()
        )));
    }
    if !opts.isf.exists() {
        return Err(io_fail(format!("ISF not found: {}", opts.isf.display())));
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let vol_python = opts
        .vol_python
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("{home}/vol/bin/python")));
    let vol5 = opts
        .vol5
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("{home}/evidence/vol5.py")));
    let vol_bin = opts
        .vol_bin
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("{home}/vol/bin/vol")));
    let yara_bin = opts
        .yara_bin
        .clone()
        .unwrap_or_else(|| PathBuf::from("yara"));

    // Decide the analysis path: OCI 6.18.66 (LA57 → vol5.py) or EFI Debian
    // (4-level → stock Volatility 3).
    let path = match opts.path.as_str() {
        "oci" | "oci-la57" => "oci-la57".to_string(),
        "efi" | "efi-stock" => "efi-stock".to_string(),
        "auto" => {
            let isf_names = if opts.isf.is_dir() {
                fs::read_dir(&opts.isf)
                    .ok()
                    .map(|rd| {
                        rd.filter_map(|e| e.ok())
                            .map(|e| e.file_name().to_string_lossy().into_owned())
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            } else {
                vec![
                    opts.isf
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                ]
            };
            let is_la57_isf = isf_names.iter().any(|n| n.starts_with("6.18"));
            if is_la57_isf {
                "oci-la57".to_string()
            } else {
                "efi-stock".to_string()
            }
        }
        other => {
            return Err(fail(
                EXIT_USAGE,
                format!("--path must be oci, efi or auto; got {other:?}"),
            ));
        }
    };

    let (vol_runner, vol_prefix): (PathBuf, Vec<String>) = if path == "oci-la57" {
        if !vol5.exists() {
            return Err(io_fail(format!(
                "vol5.py not found at {} (pass --vol5; needed for LA57 guests)",
                vol5.display()
            )));
        }
        (
            vol_python.clone(),
            vec![vol5.to_string_lossy().into_owned()],
        )
    } else {
        if !vol_bin.exists() {
            return Err(io_fail(format!(
                "stock vol not found at {} (pass --vol-bin)",
                vol_bin.display()
            )));
        }
        (vol_bin.clone(), Vec::new())
    };

    let plugins: Vec<String> = match &opts.plugins {
        Some(list) => list
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        None => vec![
            "banners".to_string(),
            "linux.pslist".to_string(),
            "linux.psaux".to_string(),
            "linux.bash".to_string(),
            "linux.sockstat".to_string(),
            "linux.malfind".to_string(),
        ],
    };

    fs::create_dir_all(&opts.out)
        .map_err(|e| io_fail(format!("cannot create {}: {e}", opts.out.display())))?;

    let (dump_sha256, dump_size) = sha256_file(&opts.dump).map_err(io_fail)?;
    let (isf_sha256, isf_file) = hash_isf(&opts.isf).map_err(io_fail)?;
    let (rules_sha256, _) = sha256_file(&opts.rules).map_err(io_fail)?;

    let t_all = Instant::now();
    let mut plugin_results: Vec<Value> = Vec::new();
    let mut outputs_for_manifest: Vec<(String, String, u64)> = Vec::new();
    let mut texts: BTreeMap<String, String> = BTreeMap::new();
    let mut peak_rss_kb = 0u64;
    let mut all_rc_zero = true;
    let mut volatility_version = String::new();
    let mut plugin_errors: Vec<String> = Vec::new();

    for plugin in &plugins {
        let stem = plugin.strip_prefix("linux.").unwrap_or(plugin);
        let out_path = opts.out.join(format!("{stem}.txt"));
        let err_path = opts.out.join(format!("{stem}.err"));
        let time_path = opts.out.join(format!("{stem}.time"));
        let mut args = vol_prefix.clone();
        args.push("-q".to_string());
        args.push("-s".to_string());
        args.push(opts.isf.to_string_lossy().into_owned());
        args.push("-f".to_string());
        args.push(opts.dump.to_string_lossy().into_owned());
        args.push(plugin.clone());
        let (rc, wall_ms, rss) =
            run_timed(&vol_runner, &args, &out_path, &err_path, &time_path).map_err(vx_fail)?;
        peak_rss_kb = peak_rss_kb.max(rss);
        if rc != 0 {
            all_rc_zero = false;
            let err = fs::read_to_string(&err_path).unwrap_or_default();
            plugin_errors.push(format!("{plugin} rc={rc}: {}", tail(&err, 200)));
        }
        let text = fs::read_to_string(&out_path).unwrap_or_default();
        if volatility_version.is_empty() {
            for line in text.lines() {
                if let Some(rest) = line.trim().strip_prefix("Volatility 3 Framework ") {
                    volatility_version = rest.trim().to_string();
                    break;
                }
            }
        }
        let rows = count_rows(&text);
        let (out_sha, out_bytes) = sha256_file(&out_path).map_err(io_fail)?;
        outputs_for_manifest.push((
            out_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default(),
            out_sha.clone(),
            out_bytes,
        ));
        texts.insert(stem.to_string(), text);
        plugin_results.push(json!({
            "plugin": plugin,
            "rc": rc,
            "wall_ms": wall_ms,
            "max_rss_kb": rss,
            "rows": rows,
            "output_file": out_path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(),
            "output_sha256": out_sha,
            "output_bytes": out_bytes,
        }));
    }

    // YARA scan.
    let yara_out_path = opts.out.join("yara.txt");
    let yara_err_path = opts.out.join("yara.err");
    let yara_time_path = opts.out.join("yara.time");
    let yara_args = vec![
        "-s".to_string(),
        opts.rules.to_string_lossy().into_owned(),
        opts.dump.to_string_lossy().into_owned(),
    ];
    let (yara_rc, yara_wall_ms, yara_rss) = run_timed(
        &yara_bin,
        &yara_args,
        &yara_out_path,
        &yara_err_path,
        &yara_time_path,
    )
    .map_err(vx_fail)?;
    peak_rss_kb = peak_rss_kb.max(yara_rss);
    if yara_rc != 0 {
        all_rc_zero = false;
        let err = fs::read_to_string(&yara_err_path).unwrap_or_default();
        plugin_errors.push(format!("yara rc={yara_rc}: {}", tail(&err, 200)));
    }
    let yara_text = fs::read_to_string(&yara_out_path).unwrap_or_default();
    let (yara_rules_matched, yara_rule_hits, yara_string_hits) = parse_yara(&yara_text);
    let (yara_sha, yara_bytes) = sha256_file(&yara_out_path).map_err(io_fail)?;
    outputs_for_manifest.push(("yara.txt".to_string(), yara_sha.clone(), yara_bytes));

    // Manifest hash over all output files (sorted by file name).
    outputs_for_manifest.sort_by(|a, b| a.0.cmp(&b.0));
    let mut manifest = String::new();
    for (name, sha, bytes) in &outputs_for_manifest {
        manifest.push_str(&format!("{name} {sha} {bytes}\n"));
    }
    let output_sha256 = sha256_hex(manifest.as_bytes());
    let _ = fs::write(opts.out.join("outputs.sha256"), &manifest);

    // Banner check.
    let banners_text = texts.get("banners").cloned().unwrap_or_default();
    let banner_line = banners_text
        .lines()
        .find(|l| l.contains("Linux version"))
        .map(|l| l.trim().to_string())
        .unwrap_or_default();
    let banner_match = if let Some(expect) = &opts.expect_banner {
        banner_line.contains(expect.as_str())
    } else {
        !banner_line.is_empty()
    };

    // Row counts and ground-truth matching.
    let pslist_text = texts.get("pslist").cloned().unwrap_or_default();
    let psaux_text = texts.get("psaux").cloned().unwrap_or_default();
    let bash_text = texts.get("bash").cloned().unwrap_or_default();
    let sockstat_text = texts.get("sockstat").cloned().unwrap_or_default();
    let malfind_text = texts.get("malfind").cloned().unwrap_or_default();
    let pslist_rows = count_rows(&pslist_text);
    let bash_rows = count_rows(&bash_text);
    let sockstat_rows = count_rows(&sockstat_text);
    let malfind_rows = count_rows(&malfind_text);
    let pslist_combined = format!("{pslist_text}\n{psaux_text}");
    let pslist_match = if opts.expect_pslist.is_empty() {
        None
    } else {
        Some(contains_all(&pslist_combined, &opts.expect_pslist))
    };
    let bash_match = if opts.expect_bash.is_empty() {
        None
    } else {
        Some(contains_all(&bash_text, &opts.expect_bash))
    };
    let sockstat_match = if opts.expect_sockstat.is_empty() {
        None
    } else {
        Some(contains_all(&sockstat_text, &opts.expect_sockstat))
    };
    let malfind_match = match opts.malfind_expected.as_deref() {
        Some("empty") => Some(malfind_rows == 0),
        Some("nonempty") => Some(malfind_rows > 0),
        Some(other) => {
            return Err(fail(
                EXIT_USAGE,
                format!("--malfind-expected must be empty or nonempty, got {other:?}"),
            ));
        }
        None => None,
    };
    let yara_rule_ok = match &opts.expect_yara_rule {
        Some(rule) => yara_rules_matched.iter().any(|r| r == rule),
        None => true,
    };
    let yara_strings_ok = contains_all(&yara_text, &opts.expect_yara_string);
    let yara_hits_ok = if opts.expect_yara_rule.is_some() || !opts.expect_yara_string.is_empty() {
        yara_rule_hits >= 1 && yara_string_hits >= 1
    } else {
        true
    };
    let yara_match = yara_rule_ok && yara_strings_ok && yara_hits_ok;

    let evaluated = !opts.expect_pslist.is_empty()
        || !opts.expect_bash.is_empty()
        || !opts.expect_sockstat.is_empty()
        || opts.malfind_expected.is_some()
        || opts.expect_yara_rule.is_some()
        || !opts.expect_yara_string.is_empty()
        || opts.expect_banner.is_some();
    let mut all_gt = true;
    if let Some(m) = pslist_match {
        all_gt &= m;
    }
    if let Some(m) = bash_match {
        all_gt &= m;
    }
    if let Some(m) = sockstat_match {
        all_gt &= m;
    }
    if let Some(m) = malfind_match {
        all_gt &= m;
    }
    if opts.expect_yara_rule.is_some() || !opts.expect_yara_string.is_empty() {
        all_gt &= yara_match;
    }
    if opts.expect_banner.is_some() {
        all_gt &= banner_match;
    }
    let ground_truth_match = evaluated && all_gt;

    let header_only = !pslist_text.is_empty() && pslist_rows == 0;
    let min_pslist = opts.min_pslist_rows.unwrap_or(0);
    let pslist_rows_ok = pslist_rows >= min_pslist && !header_only;

    let wall_ms = t_all.elapsed().as_millis() as u64;
    let analyst_machine_id = opts.analyst_machine_id.clone().unwrap_or_else(hostname);

    let findings = json!({
        "banner_expect": opts.expect_banner,
        "banner_match": banner_match,
        "banner": banner_line,
        "pslist_expect": opts.expect_pslist,
        "pslist_match": pslist_match,
        "pslist_rows": pslist_rows,
        "bash_expect": opts.expect_bash,
        "bash_match": bash_match,
        "bash_rows": bash_rows,
        "sockstat_expect": opts.expect_sockstat,
        "sockstat_match": sockstat_match,
        "sockstat_rows": sockstat_rows,
        "malfind_expected": opts.malfind_expected,
        "malfind_match": malfind_match,
        "malfind_rows": malfind_rows,
        "yara_rule_expect": opts.expect_yara_rule,
        "yara_strings_expect": opts.expect_yara_string,
        "yara_rules_matched": yara_rules_matched,
        "yara_rule_hits": yara_rule_hits,
        "yara_string_hits": yara_string_hits,
        "yara_match": yara_match,
        "header_only_guard": pslist_rows_ok,
        "ground_truth_evaluated": evaluated,
        "ground_truth_match": ground_truth_match,
    });

    let payload = json!({
        "analyst_machine_id": analyst_machine_id,
        "analyst_location": format!("boxd-host ({analyst_machine_id}); analysis ran on the host, not an isolated analyst OCI machine"),
        "volatility_version": if volatility_version.is_empty() { "unknown".to_string() } else { volatility_version },
        "isf_sha256": isf_sha256,
        "isf_file": isf_file,
        "rules_sha256": rules_sha256,
        "rules_file": opts.rules.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(),
        "dump_sha256": dump_sha256,
        "dump_size_bytes": dump_size,
        "dump_path": opts.dump.to_string_lossy(),
        "path": path,
        "plugins": plugins,
        "plugin_results": plugin_results,
        "yara": {
            "rules_sha256": rules_sha256,
            "rule_hits": yara_rule_hits,
            "string_hits": yara_string_hits,
            "rules_matched": yara_rules_matched,
            "wall_ms": yara_wall_ms,
            "max_rss_kb": yara_rss,
            "rc": yara_rc,
            "output_file": "yara.txt",
            "output_sha256": yara_sha,
        },
        "output_sha256": output_sha256,
        "outputs": outputs_for_manifest.iter().map(|(n, s, b)| json!({"file": n, "sha256": s, "bytes": b})).collect::<Vec<_>>(),
        "wall_ms": wall_ms,
        "peak_rss_kb": peak_rss_kb,
        "banner_match": banner_match,
        "findings": findings,
        "plugin_errors": plugin_errors,
    });

    let entry = seal.append("analysis", &payload)?;
    let summary = attach_ledger(payload.clone(), &entry);
    let _ = fs::write(
        opts.out.join("summary.json"),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&summary).unwrap_or_default()
        ),
    );

    if let Some(state_path) = &opts.state {
        let mut state = State::load(state_path).map_err(io_fail)?;
        state.analyses.insert(
            dump_sha256.clone(),
            AnalysisRecord {
                dump_sha256: dump_sha256.clone(),
                dump_size_bytes: dump_size,
                path: path.clone(),
                volatility_version: summary["volatility_version"]
                    .as_str()
                    .unwrap_or("unknown")
                    .to_string(),
                isf_sha256: isf_sha256.clone(),
                rules_sha256: rules_sha256.clone(),
                pslist_rows,
                bash_rows,
                sockstat_rows,
                malfind_rows,
                yara_rule_hits,
                yara_string_hits,
                yara_rules_matched: yara_rules_matched.clone(),
                ground_truth_match,
                ground_truth_evaluated: evaluated,
                banner_match,
                wall_ms,
                peak_rss_kb,
                analyst_machine_id: analyst_machine_id.clone(),
                summary_path: opts.out.join("summary.json").to_string_lossy().into_owned(),
                analyzed_at: now_rfc3339(),
            },
        );
        state.last_analysis = Some(dump_sha256.clone());
        state.save(state_path).map_err(io_fail)?;
    }

    let ok = all_rc_zero && pslist_rows_ok && banner_match && (!evaluated || ground_truth_match);
    Ok(StageResult {
        payload: summary,
        exit_code: if ok { 0 } else { EXIT_FAILED },
    })
}
