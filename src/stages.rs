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

use crate::coverage;
use crate::crypto::{KeyPair, PublicKey, sha256_hex};
use crate::guest::{Guest, GuestOptions, sh_quote};
use crate::ledger::{Entry, append_entry, parse_entries};
use crate::marker::{
    POST_MARKER_PREFIX, PRE_MARKER_PREFIX, count_occurrences_file, generate_token,
    plant_branch_token, plant_post_marker, plant_pre_marker, probe_fork_memory, provenance_ok,
    read_boot_identity, scan_guest_for_token, scan_witness_dump, sha256_file, token_sha256,
    validate_token, validate_witness_token,
};
use crate::state::{
    AcquisitionRecord, AnalysisRecord, ForkRecord, MarkerRecord, PointRecord, ProofRecord, State,
    resolve_state_path,
};
use crate::time::now_rfc3339;
use crate::verify::{VerifyOptions, verify_str};
use crate::vx::{Vx, parse_kv_lines};
use crate::yara_x;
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
        if matches!(kind, "acquisition" | "analysis") {
            let point_id = payload
                .get("point_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty());
            self.require_point_proof(point_id, kind)?;
        }
        match (&self.ledger, &self.key) {
            (Some(ledger), Some(key)) => {
                let entry = append_entry(ledger, key, kind, &self.actor, payload.clone(), None)
                    .map_err(|e| io_fail(format!("ledger append failed: {e}")))?;
                Ok(Some(entry))
            }
            _ => Ok(None),
        }
    }

    /// Verify the ledger under the case key and return its entries. Any
    /// hash/signature/chain failure is a guard failure: proof entries from a
    /// ledger that does not verify are never trusted.
    fn verified_entries(&self) -> Result<Vec<Entry>, StageFailure> {
        let Some(ledger) = &self.ledger else {
            return Ok(Vec::new());
        };
        let text = match fs::read_to_string(ledger) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(io_fail(format!(
                    "cannot read ledger {}: {e}",
                    ledger.display()
                )));
            }
        };
        if text.trim().is_empty() {
            return Ok(Vec::new());
        }
        let Some(key) = &self.key else {
            return Err(io_fail(format!(
                "ledger {} is present but no --key was supplied to verify proof entries",
                ledger.display()
            )));
        };
        let pubkey = PublicKey::from_hex(&key.public_hex())
            .map_err(|e| io_fail(format!("invalid ledger public key: {e}")))?;
        let report = verify_str(&text, &pubkey, None, &VerifyOptions::default());
        if !report.ok {
            let (code, message) = report
                .failure
                .map(|f| (f.code, f.message))
                .unwrap_or_else(|| ("unknown".to_string(), "verification failed".to_string()));
            return Err(fail(
                EXIT_GUARD,
                format!(
                    "guard: refusing to trust ledger {} because it fails verification: [{code}] {message}",
                    ledger.display()
                ),
            ));
        }
        parse_entries(&text)
            .map_err(|e| io_fail(format!("cannot parse ledger {}: {e}", ledger.display())))
    }

    pub fn point_proof_status(&self, point_id: &str) -> Result<Option<(bool, bool)>, StageFailure> {
        let entries = self.verified_entries()?;
        Ok(point_proof_status(&entries, point_id))
    }

    /// LAB-C1 invariant: no `acquisition` or `analysis` entry may be sealed
    /// unless a prior `point.proof` entry for that point has
    /// `memory_resumed=true` or `cold_fallback_authorized=true`, its proof
    /// teardown succeeded, and it matches the ledger's `point.captured` entry
    /// (marker SHA-256, boot_id, of_machine). `point_id` is mandatory when a
    /// ledger is present.
    pub fn require_point_proof(
        &self,
        point_id: Option<&str>,
        what: &str,
    ) -> Result<(), StageFailure> {
        let Some(ledger) = &self.ledger else {
            return Ok(());
        };
        let Some(point_id) = point_id.filter(|s| !s.is_empty()) else {
            return Err(fail(
                EXIT_GUARD,
                format!(
                    "guard: refusing to seal {what} without a point_id bound to a prior point.proof in {}",
                    ledger.display()
                ),
            ));
        };
        let entries = self.verified_entries()?;
        if ledger_proof_allows(&entries, Some(point_id)) {
            return Ok(());
        }
        Err(fail(
            EXIT_GUARD,
            format!(
                "guard: refusing to seal {what} for point {point_id}: no valid prior point.proof entry with memory_resumed=true or cold_fallback_authorized=true, successful teardown, and matching point.captured binding in {} (run `twin point-proof ...` first, or pass --allow-cold-fallback to authorise a cold fallback explicitly)",
                ledger.display()
            ),
        ))
    }
}

fn captured_entry_for<'a>(entries: &'a [Entry], point_id: &str) -> Option<&'a Entry> {
    entries.iter().rev().find(|e| {
        e.kind == "point.captured"
            && e.payload.get("point_id").and_then(|v| v.as_str()) == Some(point_id)
    })
}

fn captured_marker_sha256(captured: &Value) -> Option<String> {
    if let Some(sha) = captured
        .get("marker_sha256")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        return Some(sha.to_string());
    }
    captured
        .get("marker_token")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(token_sha256)
}

fn proof_matches_captured(entries: &[Entry], proof: &Value) -> bool {
    let Some(point_id) = proof
        .get("point_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let Some(captured) = captured_entry_for(entries, point_id) else {
        return false;
    };
    let cap = &captured.payload;
    let cap_sha = captured_marker_sha256(cap);
    let proof_sha = proof
        .get("marker_sha256")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    if cap_sha.as_deref() != proof_sha {
        return false;
    }
    let cap_boot = cap.get("boot_id").and_then(|v| v.as_str()).unwrap_or("");
    let proof_boot = proof
        .get("point_boot_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if cap_boot.is_empty() || cap_boot != proof_boot {
        return false;
    }
    let cap_machine = cap.get("of_machine").and_then(|v| v.as_str()).unwrap_or("");
    let proof_machine = proof
        .get("of_machine")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if cap_machine.is_empty() || cap_machine != proof_machine {
        return false;
    }
    true
}

fn proof_entry_authorizes(entries: &[Entry], entry: &Entry) -> Option<(bool, bool)> {
    let teardown_ok = [
        "proof_fork_removed",
        "disk_copies_removed",
        "network_removed",
    ]
    .iter()
    .all(|key| {
        entry
            .payload
            .get(*key)
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    });
    if !teardown_ok {
        return None;
    }
    let resumed = entry
        .payload
        .get("memory_resumed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let authorized = entry
        .payload
        .get("cold_fallback_authorized")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !(resumed || authorized) {
        return None;
    }
    if !proof_matches_captured(entries, &entry.payload) {
        return None;
    }
    Some((resumed, authorized))
}

/// LAB-C1 gate over ledger entries: a `point.proof` entry for `point_id` with
/// `memory_resumed=true` or `cold_fallback_authorized=true`, successful
/// teardown (`proof_fork_removed && disk_copies_removed && network_removed`),
/// and a matching `point.captured` entry in the same ledger. `None` matches
/// nothing (point binding is mandatory).
pub fn ledger_proof_allows(entries: &[Entry], point_id: Option<&str>) -> bool {
    let Some(point_id) = point_id.filter(|s| !s.is_empty()) else {
        return false;
    };
    entries.iter().any(|e| {
        e.kind == "point.proof"
            && e.payload.get("point_id").and_then(|v| v.as_str()) == Some(point_id)
            && proof_entry_authorizes(entries, e).is_some()
    })
}

/// Status of the latest valid proof/authorization for one point:
/// `Some((memory_resumed, cold_fallback_authorized))`.
pub fn point_proof_status(entries: &[Entry], point_id: &str) -> Option<(bool, bool)> {
    let mut out: Option<(bool, bool)> = None;
    for e in entries {
        if e.kind != "point.proof"
            || e.payload.get("point_id").and_then(|v| v.as_str()) != Some(point_id)
        {
            continue;
        }
        if let Some(status) = proof_entry_authorizes(entries, e) {
            out = Some(status);
        }
    }
    out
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
    fstype: String,
    readback_ok: bool,
}

fn plant_marker(guest: &Guest, token: &str) -> Result<PlantInfo, String> {
    let script = format!(
        r#"set -e
umask 077
TOKEN='{token}'
DIR=/dev/shm
[ -d "$DIR" ] || DIR=/run
FILE="$DIR/twin-provenance-$TOKEN"
FSTYPE=$(stat -f -c %T "$DIR" 2>/dev/null || echo unknown)
printf '%s\n' "$TOKEN" > "$FILE"
chmod 600 "$FILE"
nohup bash -c 'TWINPROV_TOKEN="$1" exec -a "$1" sleep 100000000' _ "$TOKEN" >/dev/null 2>&1 &
PID=$!
sleep 0.3
echo "PID=$PID"
echo "FILE=$FILE"
echo "FSTYPE=$FSTYPE"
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
    let fstype = kv.get("FSTYPE").cloned().unwrap_or_default();
    let content = kv.get("FILE_CONTENT").cloned().unwrap_or_default();
    let cmdline = kv.get("CMDLINE").cloned().unwrap_or_default();
    let env_ok = kv
        .get("ENVIRON")
        .map(|e| e.contains(token))
        .unwrap_or(false);
    let memory_only_fs = matches!(fstype.as_str(), "tmpfs" | "ramfs");
    let memory_dir = file.starts_with("/dev/shm/") || file.starts_with("/run/");
    let readback_ok = content.trim() == token
        && (cmdline.contains(token) || env_ok)
        && memory_only_fs
        && memory_dir;
    Ok(PlantInfo {
        pid,
        file,
        fstype,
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
            "guard: marker read-back failed (cmdline/tmpfs readback missing or marker dir was not tmpfs/ramfs); refusing capture",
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

    // LAB-D2: capture-time boot identity and the memory-only pre marker.
    let boot = read_boot_identity(&guest).map_err(|e| {
        fail(
            EXIT_GUARD,
            format!("guard: cannot read guest boot identity: {e}"),
        )
    })?;
    let pre_marker = plant_pre_marker(&guest).map_err(|e| {
        fail(
            EXIT_GUARD,
            format!("guard: pre-capture witness marker failed: {e}"),
        )
    })?;
    if !pre_marker.readback_ok {
        return Err(fail(
            EXIT_GUARD,
            "guard: pre-capture witness marker read-back failed (memory-only tmpfs file or process readback missing); refusing capture",
        ));
    }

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

    // LAB-D2: plant the post-capture witness marker immediately after the
    // capture RPC and point-ready wait return, before pin or any fork.
    let post_marker = plant_post_marker(&guest).map_err(|e| {
        fail(
            EXIT_GUARD,
            format!("guard: post-capture witness marker failed: {e}"),
        )
    })?;
    let post_marker_written_at = now_rfc3339();
    if !post_marker.readback_ok {
        return Err(fail(
            EXIT_GUARD,
            "guard: post-capture witness marker read-back failed (memory-only tmpfs file or process readback missing); refusing to seal point",
        ));
    }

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
        "marker_sha256": token_sha256(&token),
        "marker_planted": true,
        "marker_pid": plant.pid,
        "marker_file": plant.file,
        "marker_fstype": plant.fstype,
        "marker_readback_ok": plant.readback_ok,
        "pre_marker_sha256": pre_marker.sha256,
        "post_marker_sha256": post_marker.sha256,
        "post_marker_written_at": post_marker_written_at,
        "pre_marker_planted": pre_marker.readback_ok,
        "pre_marker_pid": pre_marker.pid,
        "pre_marker_file": pre_marker.file,
        "post_marker_planted": post_marker.readback_ok,
        "post_marker_pid": post_marker.pid,
        "post_marker_file": post_marker.file,
        "boot_id": boot.boot_id,
        "uptime_s": boot.uptime_s,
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
            pre_marker_token: pre_marker.token,
            post_marker_token: post_marker.token,
            pre_marker_sha256: pre_marker.sha256,
            post_marker_sha256: post_marker.sha256,
            post_marker_written_at,
            boot_id: boot.boot_id,
            uptime_s: boot.uptime_s,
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
    pub allow_cold_fallback: bool,
    pub reuse_network: bool,
    pub probe_port: Option<u16>,
    pub probe_path: Option<String>,
    pub check_peer: Vec<String>,
    pub state: Option<PathBuf>,
    pub vx_bin: Option<String>,
    pub guest: GuestOptions,
}

fn teardown_fork_resources_status(
    vx: &Vx,
    twin_id: &str,
    disk_copy_ids: &Map<String, Value>,
    network_id: &str,
    network_created: bool,
) -> (bool, bool, bool) {
    let mut fork_removed = twin_id.is_empty();
    if !twin_id.is_empty() {
        let _ = vx.run(&["machine", "stop", twin_id]);
        let _ = vx.run(&["machine", "wait", twin_id, "stopped"]);
        let r = vx.run(&["machine", "remove", twin_id]);
        fork_removed = matches!(r, Ok(rr) if rr.status == 0);
    }
    let mut disks_removed = true;
    for (_, disk) in disk_copy_ids {
        if let Some(d) = disk.as_str() {
            let r = vx.run(&["disk", "remove", d]);
            if !matches!(r, Ok(rr) if rr.status == 0) {
                disks_removed = false;
            }
        }
    }
    let mut network_removed = true;
    if network_created && !network_id.is_empty() {
        let r = vx.run(&["network", "remove", network_id]);
        network_removed = matches!(r, Ok(rr) if rr.status == 0);
    }
    (fork_removed, disks_removed, network_removed)
}

fn teardown_fork_resources(
    vx: &Vx,
    twin_id: &str,
    disk_copy_ids: &Map<String, Value>,
    network_id: &str,
    network_created: bool,
) {
    let _ = teardown_fork_resources_status(vx, twin_id, disk_copy_ids, network_id, network_created);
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
            if !reuse {
                let members = vx.network_members(&id)?;
                if !members.is_empty() {
                    return Err(format!(
                        "preflight failed closed: network {id} already has {} member(s) ({}) — an isolated fork requires a freshly created network with no other members",
                        members.len(),
                        members.join(",")
                    ));
                }
            }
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

fn parse_eth0_egress(mg: &Value, context: &str) -> Result<(String, bool, usize), String> {
    let devices = mg
        .get("shape")
        .and_then(|s| s.get("devices"))
        .and_then(|d| d.as_array())
        .ok_or_else(|| format!("{context}: machine get JSON has no shape.devices array"))?;
    let mut net_count = 0usize;
    let mut eth0: Option<&Value> = None;
    for d in devices {
        if d.get("kind").and_then(|k| k.as_str()) == Some("net") {
            net_count += 1;
            if d.get("name").and_then(|n| n.as_str()) == Some("eth0") {
                eth0 = Some(d);
            }
        }
    }
    if net_count != 1 {
        return Err(format!(
            "{context}: expected exactly one net device (eth0) on the fresh network, found {net_count}"
        ));
    }
    let eth0 =
        eth0.ok_or_else(|| format!("{context}: net device eth0 not found in shape.devices"))?;
    let egress = eth0
        .get("egress")
        .and_then(|e| e.as_bool())
        .ok_or_else(|| format!("{context}: eth0 has no explicit boolean egress field"))?;
    Ok((opt_str(eth0, "address"), egress, net_count))
}

fn internet_egress_probe_ok(checks: &Map<String, Value>) -> bool {
    ["dns_example_com", "tcp_1.1.1.1:80", "tcp_1.1.1.1:443"]
        .iter()
        .all(|key| {
            checks
                .get(*key)
                .and_then(|v| v.as_str())
                .map(|s| s.starts_with("FAIL"))
                .unwrap_or(false)
        })
}

fn build_isolation_script(
    probe_port: Option<u16>,
    probe_path: Option<&str>,
    peers: &[String],
) -> Result<String, StageFailure> {
    let mut s = String::from("set +e\n");
    s.push_str("dns=$(timeout 3 getent hosts example.com 2>/dev/null | head -1)\n");
    s.push_str("if [ -n \"$dns\" ]; then echo \"dns_example_com=OK $dns\"; else echo \"dns_example_com=FAIL\"; fi\n");
    s.push_str("if timeout 3 bash -c 'exec 3<>/dev/tcp/1.1.1.1/80' 2>/dev/null; then echo \"tcp_1.1.1.1:80=OK\"; else echo \"tcp_1.1.1.1:80=FAIL\"; fi\n");
    s.push_str("if timeout 3 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' 2>/dev/null; then echo \"tcp_1.1.1.1:443=OK\"; else echo \"tcp_1.1.1.1:443=FAIL\"; fi\n");
    s.push_str("gw_hex=$(awk '$2==\"00000000\" {print $3; exit}' /proc/net/route 2>/dev/null)\n");
    s.push_str("gw=\"\"\n");
    s.push_str("if [ -n \"$gw_hex\" ] && [ ${#gw_hex} -eq 8 ]; then printf -v gw '%d.%d.%d.%d' \"0x${gw_hex:6:2}\" \"0x${gw_hex:4:2}\" \"0x${gw_hex:2:2}\" \"0x${gw_hex:0:2}\"; fi\n");
    s.push_str("echo \"gateway=$gw\"\n");
    s.push_str("if [ -n \"$gw\" ] && ping -c1 -W1 \"$gw\" >/dev/null 2>&1; then echo \"gateway_ping=OK\"; else echo \"gateway_ping=FAIL\"; fi\n");
    for port in [22u16, 80, 443] {
        s.push_str(&format!(
            "if [ -n \"$gw\" ] && timeout 2 bash -c 'exec 3<>/dev/tcp/'\"$gw\"'/{port}' 2>/dev/null; then echo \"gateway_tcp_{port}=OK\"; else echo \"gateway_tcp_{port}=FAIL\"; fi\n"
        ));
    }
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

    // LAB-C1: refuse to fork from a point without a valid restore proof unless
    // the caller explicitly authorises a cold fallback. When the flag skips
    // the proof, a point.proof authorization entry is sealed so every
    // authorizing ledger carries a point.proof entry.
    let proof_status = if seal.ledger.is_some() {
        seal.point_proof_status(&opts.point)?
    } else {
        None
    };
    let mut cold_auth_payload: Option<Value> = None;
    let (point_proof_checked, point_proof_ok, proof_memory_resumed, cold_fallback_authorized) =
        if seal.ledger.is_none() {
            (false, false, false, false)
        } else {
            match proof_status {
                Some((resumed, authorized)) => (true, true, resumed, authorized),
                None if opts.allow_cold_fallback => {
                    let entries = seal.verified_entries()?;
                    let ledger_display = seal
                        .ledger
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default();
                    let captured = captured_entry_for(&entries, &opts.point).ok_or_else(|| {
                        fail(
                            EXIT_GUARD,
                            format!(
                                "guard: cannot authorise cold fallback for point {}: no point.captured entry for that point in ledger {ledger_display} (capture the point in this case first)",
                                opts.point
                            ),
                        )
                    })?;
                    let cap = &captured.payload;
                    let cap_machine = cap.get("of_machine").and_then(|v| v.as_str()).unwrap_or("");
                    if cap_machine.is_empty() || cap_machine != of_machine {
                        return Err(fail(
                            EXIT_GUARD,
                            format!(
                                "guard: point.captured of_machine {cap_machine:?} does not match point {} of_machine {of_machine:?}",
                                opts.point
                            ),
                        ));
                    }
                    let cap_sha = captured_marker_sha256(cap).ok_or_else(|| {
                        fail(
                            EXIT_GUARD,
                            format!(
                                "guard: point.captured for {} has no marker token/hash; refusing cold-fallback authorization",
                                opts.point
                            ),
                        )
                    })?;
                    let cap_boot = cap
                        .get("boot_id")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            fail(
                                EXIT_GUARD,
                                format!(
                                    "guard: point.captured for {} has no boot_id (legacy capture); re-capture the point before forking",
                                    opts.point
                                ),
                            )
                        })?
                        .to_string();
                    let cap_uptime = cap.get("uptime_s").and_then(|v| v.as_u64()).unwrap_or(0);
                    cold_auth_payload = Some(json!({
                        "point_id": opts.point,
                        "of_machine": of_machine,
                        "proof_fork_id": "",
                        "memory_resumed": false,
                        "marker_present": false,
                        "marker_sha256": cap_sha,
                        "marker_file": false,
                        "marker_process": false,
                        "boot_id": "",
                        "point_boot_id": cap_boot,
                        "boot_id_matches": false,
                        "uptime_s": 0,
                        "point_uptime_s": cap_uptime,
                        "uptime_ok": false,
                        "cold_fallback": true,
                        "cold_fallback_authorized": true,
                        "allow_cold_fallback": true,
                        "failure_reason": "proof_skipped_by_flag",
                        "proof_skipped": true,
                        "fork_ms": 0,
                        "disk_copy_ms": 0,
                        "guest_ready_ms": 0,
                        "proof_ms": 0,
                        "ms": 0,
                        "network_id": "",
                        "network_name": "",
                        "network_fresh": false,
                        "network_members": 0,
                        "public_port_count": 0,
                        "egress": "eth0=none",
                        "disk_copy_ids": {},
                        "proof_fork_removed": true,
                        "disk_copies_removed": true,
                        "network_removed": true,
                        "guest_transport": "",
                        "proven_at": now_rfc3339(),
                    }));
                    (true, false, false, true)
                }
                None => {
                    return Err(fail(
                        EXIT_GUARD,
                        format!(
                            "guard: no valid point.proof for point {} in the case ledger; run `twin point-proof --point {} --network <fresh-net> --case <dir> --ledger <ledger> --key <key>` first, or pass --allow-cold-fallback to proceed explicitly with a cold fallback",
                            opts.point, opts.point
                        ),
                    ));
                }
            }
        };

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
            .map_err(|e| {
                teardown_fork_resources(&vx, "", &disk_copy_ids, &network_id, network_created);
                vx_fail(e)
            })?;
        let copy_id = copy_json
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                teardown_fork_resources(&vx, "", &disk_copy_ids, &network_id, network_created);
                vx_fail("disk copy JSON has no id")
            })?
            .to_string();
        disk_copy_ids.insert(disk_name.clone(), Value::from(copy_id.clone()));
        if let Err(e) = vx.run_ok(&["disk", "wait", &copy_id]) {
            teardown_fork_resources(&vx, "", &disk_copy_ids, &network_id, network_created);
            return Err(vx_fail(e));
        }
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
    let (fork_json, _) = vx.json(&create_refs).map_err(|e| {
        teardown_fork_resources(&vx, "", &disk_copy_ids, &network_id, network_created);
        vx_fail(e)
    })?;
    let start_latency_ms = t_fork.elapsed().as_millis() as u64;
    let twin_id = fork_json
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            teardown_fork_resources(&vx, "", &disk_copy_ids, &network_id, network_created);
            vx_fail("machine create JSON has no id")
        })?
        .to_string();

    let (mg, _) = vx
        .json(&["machine", "get", &twin_id, "--json"])
        .map_err(|e| {
            teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
            vx_fail(e)
        })?;
    let worker = opt_str(&mg, "on");
    let (address, egress_all, _) = parse_eth0_egress(&mg, "fork").map_err(|e| {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        vx_fail(format!("preflight failed closed: {e}"))
    })?;
    let phase = opt_str(&mg, "phase");
    if phase != "running" {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        return Err(vx_fail(format!(
            "fork {twin_id} did not reach running (phase={phase:?})"
        )));
    }
    // Isolation assertions: the fresh network has exactly this fork as its
    // only member, and no public port routes to the fork.
    let member_ids = vx.network_members(&network_id).map_err(|e| {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        vx_fail(e)
    })?;
    if network_created && (member_ids.len() != 1 || member_ids[0] != twin_id) {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        return Err(vx_fail(format!(
            "preflight failed closed: fresh network {network_id} members are {:?}, expected only fork {twin_id}",
            member_ids
        )));
    }
    if !network_created && !member_ids.iter().any(|m| m == &twin_id) {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        return Err(vx_fail(format!(
            "preflight failed closed: fork {twin_id} is not a member of reused network {network_id} (members {:?})",
            member_ids
        )));
    }
    let ports = vx.machine_public_ports(&twin_id).map_err(|e| {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        vx_fail(e)
    })?;
    if !ports.is_empty() {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        return Err(vx_fail(format!(
            "preflight failed closed: fork {twin_id} has {} public port(s) routed to it: {}",
            ports.len(),
            serde_json::to_string(&ports).unwrap_or_default()
        )));
    }
    if opts.egress == "eth0=none" && egress_all {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        return Err(vx_fail(format!(
            "preflight failed closed: fork {twin_id} reports control-plane eth0 egress all while --egress eth0=none was requested"
        )));
    }

    let guest = Guest::connect(&vx, &twin_id, &mg, &opts.guest).map_err(|e| {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        vx_fail(e)
    })?;
    let guest_ready_ms = guest.wait_ready(Duration::from_secs(45)).map_err(|e| {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        vx_fail(e)
    })?;

    // LAB-D2: per-fork unique branch token in the fork's memory only; assert it
    // is present in the fork and absent on the original and any running siblings.
    let t_branch = Instant::now();
    let branch = plant_branch_token(&guest).map_err(|e| {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        vx_fail(format!("branch token plant failed in fork {twin_id}: {e}"))
    })?;
    let branch_sha = branch.sha256.clone();
    if !branch.readback_ok {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        return Err(fail(
            EXIT_GUARD,
            format!("guard: branch token read-back failed in fork {twin_id}; refusing fork"),
        ));
    }
    let own_probe = scan_guest_for_token(&guest, &branch.token).map_err(|e| {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        vx_fail(format!(
            "branch token self-check failed in fork {twin_id}: {e}"
        ))
    })?;
    if !own_probe.found {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        return Err(fail(
            EXIT_GUARD,
            format!(
                "guard: branch token not found in fork {twin_id} memory after plant; refusing fork"
            ),
        ));
    }
    let original_mg = vx.resolve_machine(&of_machine).map_err(|e| {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        fail(
            EXIT_GUARD,
            format!("guard: cannot resolve original {of_machine} for branch token check: {e}"),
        )
    })?;
    let original_guest =
        Guest::connect(&vx, &of_machine, &original_mg, &opts.guest).map_err(|e| {
            teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
            fail(
                EXIT_GUARD,
                format!(
                    "guard: cannot connect to original {of_machine} for branch token check: {e}"
                ),
            )
        })?;
    let original_probe = scan_guest_for_token(&original_guest, &branch.token).map_err(|e| {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        fail(
            EXIT_GUARD,
            format!("guard: branch token scan on original {of_machine} failed: {e}"),
        )
    })?;
    if original_probe.found {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        return Err(fail(
            EXIT_GUARD,
            format!(
                "guard: branch token {branch_sha} leaked to original {of_machine}; refusing fork"
            ),
        ));
    }
    let running_now: Vec<String> = match vx
        .json(&["machine", "list", "--json", "--phase", "running"])
    {
        Ok((v, _)) => {
            let Some(arr) = v.get("machines").and_then(|m| m.as_array()) else {
                teardown_fork_resources(
                    &vx,
                    &twin_id,
                    &disk_copy_ids,
                    &network_id,
                    network_created,
                );
                return Err(fail(
                    EXIT_GUARD,
                    "guard: cannot discover running siblings for branch token check: machine list JSON has no machines array",
                ));
            };
            arr.iter()
                .filter_map(|m| m.get("id").and_then(|i| i.as_str()).map(str::to_string))
                .collect()
        }
        Err(e) => {
            teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
            return Err(fail(
                EXIT_GUARD,
                format!(
                    "guard: cannot discover running siblings for branch token check: machine list --phase running failed: {e}"
                ),
            ));
        }
    };
    let sibling_ids: Vec<String> = state
        .forks
        .keys()
        .filter(|id| **id != twin_id && running_now.iter().any(|r| r == *id))
        .cloned()
        .collect();
    let mut siblings_with_token: Vec<String> = Vec::new();
    for sid in &sibling_ids {
        let smg = vx.machine_get(sid).map_err(|e| {
            teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
            fail(
                EXIT_GUARD,
                format!("guard: cannot read sibling {sid} for branch token check: {e}"),
            )
        })?;
        let sguest = Guest::connect(&vx, sid, &smg, &opts.guest).map_err(|e| {
            teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
            fail(
                EXIT_GUARD,
                format!("guard: cannot connect to sibling {sid} for branch token check: {e}"),
            )
        })?;
        let sprobe = scan_guest_for_token(&sguest, &branch.token).map_err(|e| {
            teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
            fail(
                EXIT_GUARD,
                format!("guard: branch token scan on sibling {sid} failed: {e}"),
            )
        })?;
        if sprobe.found {
            siblings_with_token.push(sid.clone());
        }
    }
    if !siblings_with_token.is_empty() {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        return Err(fail(
            EXIT_GUARD,
            format!(
                "guard: branch token leaked to sibling fork(s) {siblings_with_token:?}; refusing fork"
            ),
        ));
    }
    let branch_check_ms = t_branch.elapsed().as_millis() as u64;
    let branch_token_unique =
        own_probe.found && !original_probe.found && siblings_with_token.is_empty();

    let script = match build_isolation_script(
        opts.probe_port,
        opts.probe_path.as_deref(),
        &opts.check_peer,
    ) {
        Ok(s) => s,
        Err(e) => {
            teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
            return Err(e);
        }
    };
    let iso_out = guest.exec_ok(&script).map_err(|e| {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        vx_fail(e)
    })?;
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
        "network_fresh": network_created,
        "network_members": member_ids.len(),
        "network_member_ids": member_ids,
        "public_ports": Vec::<Value>::new(),
        "public_port_count": 0,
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
        "allow_cold_fallback": opts.allow_cold_fallback,
        "point_proof_checked": point_proof_checked,
        "point_proof_ok": point_proof_ok,
        "point_proof_memory_resumed": proof_memory_resumed,
        "cold_fallback_authorized": cold_fallback_authorized,
        "branch_token_sha256": branch_sha,
        "branch_token_planted": branch.readback_ok,
        "branch_token_found_in_fork": own_probe.found,
        "branch_token_found_in_original": original_probe.found,
        "original_checked": true,
        "siblings_checked": sibling_ids.len() as u64,
        "sibling_discovery_ok": true,
        "siblings_with_token": siblings_with_token,
        "branch_token_unique": branch_token_unique,
        "branch_check_ms": branch_check_ms,
        "guest_transport": guest.transport.as_str(),
        "guest_ready_ms": guest_ready_ms,
    });

    if let Some(auth_payload) = &cold_auth_payload {
        seal.append("point.proof", auth_payload).inspect_err(|_| {
            teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        })?;
    }
    let entry = seal.append("fork.created", &payload).inspect_err(|_| {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
    })?;
    state.forks.insert(
        twin_id.clone(),
        ForkRecord {
            fork_id: twin_id.clone(),
            point_id: opts.point.clone(),
            of_machine,
            name: opts.name.clone(),
            network_id: network_id.clone(),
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
            network_fresh: network_created,
            network_members: member_ids.len() as u64,
            point_proof_ok,
            cold_fallback_authorized,
            branch_token_sha256: branch_sha,
            branch_token_unique,
            sibling_discovery_ok: true,
        },
    );
    if let Err(e) = state.save(&state_path) {
        teardown_fork_resources(&vx, &twin_id, &disk_copy_ids, &network_id, network_created);
        return Err(io_fail(e));
    }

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
    pub memcap: Option<PathBuf>,
    pub full_zero: bool,
    pub in_fork_path: String,
    pub state: Option<PathBuf>,
    pub vx_bin: Option<String>,
    pub guest: GuestOptions,
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

pub fn resolve_yara(arg: Option<&Path>) -> PathBuf {
    if let Some(p) = arg {
        if p.components().count() > 1 || p.exists() {
            return p.to_path_buf();
        }
        if let Some(found) = find_in_path(&p.to_string_lossy()) {
            return found;
        }
        return p.to_path_buf();
    }
    if let Ok(home) = std::env::var("HOME") {
        for rel in ["bin/yara", "tf5/bin/yara"] {
            let p = PathBuf::from(format!("{home}/{rel}"));
            if p.is_file() {
                return p;
            }
        }
    }
    find_in_path("yara").unwrap_or_else(|| PathBuf::from("yara"))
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

fn resolve_memcap(arg: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = arg {
        if p.exists() {
            return Ok(p.to_path_buf());
        }
        return Err(format!("twin-memcap binary not found: {}", p.display()));
    }
    if let Ok(home) = std::env::var("HOME") {
        for rel in ["bin/twin-memcap", "tf5/twin-memcap", "twin-memcap"] {
            let p = PathBuf::from(format!("{home}/{rel}"));
            if p.exists() {
                return Ok(p);
            }
        }
    }
    for rel in ["bin/twin-memcap", "tools/twin-memcap/twin-memcap"] {
        let p = PathBuf::from(rel);
        if p.exists() {
            return Ok(p);
        }
    }
    Err(
        "cannot find twin-memcap binary: pass --memcap <path> or build tools/twin-memcap/build.sh"
            .to_string(),
    )
}

fn parse_size(s: &str) -> Option<u64> {
    s.trim().parse::<u64>().ok()
}

pub fn acquire(opts: &AcquireOptions, seal: &Seal) -> Result<StageResult, StageFailure> {
    let tool_requested = if opts.full_zero {
        "memcap".to_string()
    } else {
        opts.tool.clone()
    };
    if !matches!(tool_requested.as_str(), "avml" | "memcap" | "auto") {
        return Err(fail(
            EXIT_USAGE,
            format!(
                "unsupported acquisition tool {:?}: use auto, avml (AVML 0.22.0 coverage mode) or memcap (full-zero twin-memcap)",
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
    if point_rec.pre_marker_token.is_empty() || point_rec.post_marker_token.is_empty() {
        return Err(fail(
            EXIT_GUARD,
            format!(
                "guard: point {} has no pre/post witness markers (captured by an older version); re-capture the point with `twin capture` before acquiring",
                fork_rec.point_id
            ),
        ));
    }
    // LAB-C1: fail early (before uploading tools or acquiring) when the case
    // ledger has no valid restore proof or explicit cold-fallback authorization.
    seal.require_point_proof(Some(&fork_rec.point_id), "acquisition")?;

    let memcap_path = resolve_memcap(opts.memcap.as_deref());
    let use_memcap = match tool_requested.as_str() {
        "memcap" => true,
        "avml" => false,
        _ => memcap_path.is_ok(),
    };
    let avml_path = if use_memcap {
        None
    } else {
        Some(resolve_avml(opts.avml.as_deref()).map_err(io_fail)?)
    };
    let memcap_path = if use_memcap {
        Some(memcap_path.map_err(io_fail)?)
    } else {
        memcap_path.ok()
    };
    let (tool_name, tool_path) = if use_memcap {
        (
            "twin-memcap".to_string(),
            memcap_path.clone().expect("memcap path"),
        )
    } else {
        ("avml".to_string(), avml_path.clone().expect("avml path"))
    };
    let (tool_sha256, tool_size) = sha256_file(&tool_path).map_err(io_fail)?;
    let (memcap_sha256, _) = match &memcap_path {
        Some(p) => {
            let (h, s) = sha256_file(p).map_err(io_fail)?;
            (h, s)
        }
        None => (String::new(), 0),
    };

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

    // Upload the acquisition tool and the coverage helper into the fork and
    // verify their in-fork hashes.
    let t_up = Instant::now();
    if use_memcap {
        guest
            .put_file(&tool_path, "/tmp/twin-memcap", "755")
            .map_err(vx_fail)?;
        let h = guest
            .exec_ok("sha256sum /tmp/twin-memcap")
            .map_err(vx_fail)?;
        let h_in = h.split_whitespace().next().unwrap_or("");
        if h_in != tool_sha256 {
            return Err(vx_fail(format!(
                "in-fork twin-memcap hash {h_in} does not match host hash {tool_sha256}"
            )));
        }
    } else {
        guest
            .put_file(&tool_path, "/tmp/avml", "755")
            .map_err(vx_fail)?;
        let h = guest.exec_ok("sha256sum /tmp/avml").map_err(vx_fail)?;
        let h_in = h.split_whitespace().next().unwrap_or("");
        if h_in != tool_sha256 {
            return Err(vx_fail(format!(
                "in-fork avml hash {h_in} does not match host hash {tool_sha256}"
            )));
        }
        if let Some(mp) = &memcap_path {
            guest
                .put_file(mp, "/tmp/twin-memcap", "755")
                .map_err(vx_fail)?;
            let h2 = guest
                .exec_ok("sha256sum /tmp/twin-memcap")
                .map_err(vx_fail)?;
            let h2_in = h2.split_whitespace().next().unwrap_or("");
            if h2_in != memcap_sha256 {
                return Err(vx_fail(format!(
                    "in-fork twin-memcap hash {h2_in} does not match host hash {memcap_sha256}"
                )));
            }
        }
    }
    let upload_ms = t_up.elapsed().as_millis() as u64;
    let version_out = guest
        .exec(if use_memcap {
            "/tmp/twin-memcap --version 2>&1"
        } else {
            "/tmp/avml --version 2>&1"
        })
        .map_err(vx_fail)?;
    if version_out.status != 0 {
        return Err(vx_fail(format!(
            "{} --version failed in fork: {}",
            tool_name,
            tail(&version_out.stderr, 300)
        )));
    }
    let tool_version = version_out
        .stdout
        .split_whitespace()
        .last()
        .unwrap_or("unknown")
        .to_string();

    // Save /proc/iomem System RAM ranges and /proc/kcore PT_LOAD physical
    // ranges before acquisition (coverage manifest inputs).
    let inspect_out = guest.exec_ok("/tmp/twin-memcap inspect").map_err(vx_fail)?;
    let inspect_json: Value = serde_json::from_str(inspect_out.trim()).map_err(|e| {
        vx_fail(format!(
            "twin-memcap inspect returned invalid JSON ({e}): {}",
            tail(&inspect_out, 300)
        ))
    })?;
    let inspect_path = opts.out.join("inspect.json");
    fs::create_dir_all(&opts.out)
        .map_err(|e| io_fail(format!("cannot create {}: {e}", opts.out.display())))?;
    let inspect_text = format!(
        "{}\n",
        serde_json::to_string_pretty(&inspect_json).unwrap_or_default()
    );
    fs::write(&inspect_path, &inspect_text)
        .map_err(|e| io_fail(format!("cannot write {}: {e}", inspect_path.display())))?;
    let (inspect_sha256, _) = sha256_file(&inspect_path).map_err(io_fail)?;

    let in_path = opts.in_fork_path.clone();
    let clean = format!("rm -f {}", sh_quote(&in_path));
    guest.exec_ok(&clean).map_err(vx_fail)?;

    // Run the acquisition tool inside the fork (keep the exec open until it exits).
    let started_at = now_rfc3339();
    let t_avml = Instant::now();
    let acq_cmd = if use_memcap {
        format!("/tmp/twin-memcap acquire {}", sh_quote(&in_path))
    } else {
        format!(
            "/tmp/avml acquire --source /proc/kcore {}",
            sh_quote(&in_path)
        )
    };
    let avml = guest.exec(&acq_cmd).map_err(vx_fail)?;
    let wall_ms = t_avml.elapsed().as_millis() as u64;
    let ended_at = now_rfc3339();
    if avml.status != 0 {
        return Err(vx_fail(format!(
            "{} acquire failed in fork (exit {}): {}",
            tool_name,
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

    // Coverage manifest: parse the LiME records and prove every emitted record
    // lies inside System RAM; for any omitted System RAM range (AVML elides
    // all-zero 16 MiB chunks) read /proc/kcore and require it to be all zero.
    let (lime_records, bytes_emitted, headers_bytes) = coverage::parse_lime_records(&dump_path)
        .map_err(|e| vx_fail(format!("coverage failed closed: {e}")))?;
    let ram_ranges = inspect_json
        .get("system_ram_ranges")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut ram_pairs: Vec<[u64; 2]> = Vec::new();
    for r in &ram_ranges {
        if let Some(pair) = r.as_array()
            && pair.len() == 2
            && let (Some(s), Some(e)) = (pair[0].as_u64(), pair[1].as_u64())
        {
            ram_pairs.push([s, e]);
        }
    }
    let omitted = coverage::omitted_ranges(&ram_pairs, &lime_records);
    let mut omitted_nonzero = false;
    if !omitted.is_empty() && !use_memcap {
        let mp = memcap_path.clone().ok_or_else(|| {
            vx_fail(
                "coverage failed closed: omitted System RAM ranges need twin-memcap to prove they are all-zero (pass --memcap)".to_string(),
            )
        })?;
        if !memcap_sha256.is_empty() && mp != tool_path {
            // already uploaded above as /tmp/twin-memcap
        }
        let mut args: Vec<String> = Vec::new();
        for r in &omitted {
            args.push(r[0].to_string());
            args.push(r[1].to_string());
        }
        let check_cmd = format!("/tmp/twin-memcap check-zero {}", args.join(" "));
        let check = guest.exec(&check_cmd).map_err(vx_fail)?;
        if check.status == 3 || check.stdout.contains("NONZERO=1") {
            omitted_nonzero = true;
        } else if check.status != 0 || !check.stdout.contains("ZERO=1") {
            return Err(vx_fail(format!(
                "coverage failed closed: twin-memcap check-zero failed (exit {}): {}",
                check.status,
                tail(&check.stderr, 300)
            )));
        }
    } else if !omitted.is_empty() {
        omitted_nonzero = true;
    }
    let coverage_report = coverage::build_coverage(
        &tool_name,
        &tool_version,
        &inspect_json,
        &lime_records,
        bytes_emitted,
        headers_bytes,
        &sha256_out_of_fork,
        size_out,
        omitted_nonzero,
    )
    .map_err(vx_fail)?;
    let coverage_path = opts.out.join("coverage.json");
    let coverage_text = format!(
        "{}\n",
        serde_json::to_string_pretty(&coverage_report).unwrap_or_default()
    );
    fs::write(&coverage_path, &coverage_text)
        .map_err(|e| io_fail(format!("cannot write {}: {e}", coverage_path.display())))?;
    let (coverage_sha256, coverage_bytes) = sha256_file(&coverage_path).map_err(io_fail)?;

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

    // LAB-D2: pre/post-capture witness markers on the same dump bytes that are
    // hashed into the acquisition ledger entry.
    let witness = scan_witness_dump(
        &dump_path,
        &point_rec.pre_marker_token,
        &point_rec.post_marker_token,
    )
    .map_err(io_fail)?;
    let pre_marker_ok = witness.pre_marker_ok;
    let post_marker_absent = witness.post_marker_absent;
    let point_in_time_ok = witness.point_in_time_ok;

    let mut payload = json!({
        "tool": tool_name,
        "tool_version": tool_version,
        "tool_sha256": tool_sha256,
        "tool_size_bytes": tool_size,
        "memcap_sha256": memcap_sha256,
        "full_zero": use_memcap,
        "coverage_path": coverage_path.to_string_lossy(),
        "coverage_sha256": coverage_sha256,
        "coverage_bytes": coverage_bytes,
        "coverage_ok": coverage_report.coverage_ok,
        "coverage": {
            "coverage": coverage_report.coverage,
            "system_ram_ranges": coverage_report.system_ram_ranges,
            "system_ram_bytes": coverage_report.system_ram_bytes,
            "kcore_segments": coverage_report.kcore_segments,
            "record_count": coverage_report.record_count,
            "bytes_emitted": coverage_report.bytes_emitted,
            "headers_bytes": coverage_report.headers_bytes,
            "zero_chunks_elided_count": coverage_report.zero_chunks_elided.len(),
            "omitted_ranges_count": coverage_report.omitted_ranges.len(),
            "omitted_nonzero": coverage_report.omitted_nonzero,
        },
        "inspect_sha256": inspect_sha256,
        "inspect_path": inspect_path.to_string_lossy(),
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
        "pre_marker_sha256": point_rec.pre_marker_sha256,
        "post_marker_sha256": point_rec.post_marker_sha256,
        "post_marker_written_at": point_rec.post_marker_written_at,
        "pre_marker_occurrences": witness.pre_occurrences,
        "post_marker_occurrences": witness.post_occurrences,
        "pre_marker_ok": pre_marker_ok,
        "post_marker_absent": post_marker_absent,
        "point_in_time_ok": point_in_time_ok,
        "wall_ms": wall_ms,
        "copyout_ms": copyout_ms,
        "upload_ms": upload_ms,
        "in_fork_path": in_path,
        "dump_path": dump_path.to_string_lossy(),
        "worker": opt_str(&machine, "on"),
        "guest_transport": guest.transport.as_str(),
        "guest_ready_ms": guest_ready_ms,
    });

    let refused = !hash_match || !marker_ok || !point_in_time_ok;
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
        if !pre_marker_ok {
            if point_rec.pre_marker_token.is_empty() {
                reason.push("witness_pre_marker_missing_in_state");
            } else {
                reason.push("pre_marker_absent");
            }
        }
        if !post_marker_absent {
            if point_rec.post_marker_token.is_empty() {
                reason.push("witness_post_marker_missing_in_state");
            } else {
                reason.push("post_marker_present");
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
            "pre_marker_ok": pre_marker_ok,
            "post_marker_absent": post_marker_absent,
            "point_in_time_ok": point_in_time_ok,
            "pre_marker_occurrences": witness.pre_occurrences,
            "post_marker_occurrences": witness.post_occurrences,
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
                pre_marker_ok,
                post_marker_absent,
                point_in_time_ok,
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
    pub pre_token: Option<String>,
    pub post_token: Option<String>,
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
    let witness_scan = match (&opts.pre_token, &opts.post_token) {
        (Some(pre), Some(post)) => {
            validate_witness_token(pre, PRE_MARKER_PREFIX).map_err(|e| fail(EXIT_USAGE, e))?;
            validate_witness_token(post, POST_MARKER_PREFIX).map_err(|e| fail(EXIT_USAGE, e))?;
            Some(scan_witness_dump(&opts.dump, pre, post).map_err(io_fail)?)
        }
        (None, None) => None,
        _ => {
            return Err(fail(
                EXIT_USAGE,
                "--pre-token and --post-token must be passed together (both witness tokens are required for the point-in-time check)",
            ));
        }
    };
    let mut payload = json!({
        "dump_path": opts.dump.to_string_lossy(),
        "machine": machine_id,
        "marker_token": target_token,
        "marker_occurrences": target_count,
        "other_markers_checked": other_counts.len() as u64,
        "other_marker_occurrences": other_counts.iter().sum::<u64>(),
        "other_markers_found": other_found,
        "provenance_marker_ok": ok,
    });
    let mut exit_ok = ok;
    if let Some(ws) = &witness_scan
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("pre_marker_ok".into(), Value::Bool(ws.pre_marker_ok));
        obj.insert(
            "post_marker_absent".into(),
            Value::Bool(ws.post_marker_absent),
        );
        obj.insert("point_in_time_ok".into(), Value::Bool(ws.point_in_time_ok));
        obj.insert(
            "pre_marker_occurrences".into(),
            Value::from(ws.pre_occurrences),
        );
        obj.insert(
            "post_marker_occurrences".into(),
            Value::from(ws.post_occurrences),
        );
        exit_ok = ok && ws.point_in_time_ok;
    }
    Ok(StageResult {
        payload,
        exit_code: if exit_ok { 0 } else { EXIT_PROVENANCE_REFUSED },
    })
}

// ---------------------------------------------------------------------------
// twin point-proof (LAB-C1): prove a fork from the point resumed memory
// ---------------------------------------------------------------------------

pub struct PointProofOptions {
    pub point: String,
    pub network: String,
    pub case_dir: PathBuf,
    pub state: Option<PathBuf>,
    pub vx_bin: Option<String>,
    pub guest: GuestOptions,
    pub allow_cold_fallback: bool,
}

/// Measured signals from the proof fork (before any AVML).
#[derive(Debug, Clone, Default)]
pub struct ProofSignals {
    pub scan_ok: bool,
    pub marker_present: bool,
    pub marker_file: bool,
    pub marker_process: bool,
    pub fork_boot_id: String,
    pub fork_uptime_s: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofDecision {
    pub memory_resumed: bool,
    pub cold_fallback: bool,
    pub cold_fallback_authorized: bool,
    pub boot_id_matches: bool,
    pub uptime_ok: bool,
    pub failure_reason: String,
    pub exit_code: i32,
}

/// Decide whether the proof fork resumed the captured memory:
/// `memory_resumed = marker_present && boot_id_matches && uptime_ok`.
/// A cold fallback (boot_id changed / uptime reset and the memory-only marker
/// absent) is refused with exit 6 unless `--allow-cold-fallback` was passed.
/// A wrong/missing marker while boot_id/uptime still match is always a proof
/// failure (never authorised by the cold-fallback flag).
pub fn evaluate_point_proof(
    point_boot_id: &str,
    point_uptime_s: u64,
    signals: &ProofSignals,
    allow_cold_fallback: bool,
) -> ProofDecision {
    let boot_id_matches = !point_boot_id.is_empty()
        && !signals.fork_boot_id.is_empty()
        && signals.fork_boot_id == point_boot_id;
    let uptime_ok = !point_boot_id.is_empty() && signals.fork_uptime_s >= point_uptime_s;
    let marker_present = signals.scan_ok && signals.marker_present;
    if marker_present && boot_id_matches && uptime_ok {
        return ProofDecision {
            memory_resumed: true,
            cold_fallback: false,
            cold_fallback_authorized: false,
            boot_id_matches,
            uptime_ok,
            failure_reason: String::new(),
            exit_code: 0,
        };
    }
    let boot_changed = !point_boot_id.is_empty()
        && !signals.fork_boot_id.is_empty()
        && (signals.fork_boot_id != point_boot_id || signals.fork_uptime_s < point_uptime_s);
    if signals.scan_ok && !marker_present && boot_changed {
        let reason = if signals.fork_boot_id != point_boot_id {
            "boot_id_changed"
        } else {
            "uptime_reset"
        };
        let authorized = allow_cold_fallback;
        return ProofDecision {
            memory_resumed: false,
            cold_fallback: true,
            cold_fallback_authorized: authorized,
            boot_id_matches,
            uptime_ok,
            failure_reason: reason.to_string(),
            exit_code: if authorized { 0 } else { EXIT_GUARD },
        };
    }
    let reason = if point_boot_id.is_empty() {
        "point_boot_id_missing"
    } else if !signals.scan_ok {
        "marker_scan_failed"
    } else if !marker_present && boot_id_matches {
        "marker_mismatch"
    } else if marker_present && !boot_id_matches {
        "marker_present_boot_id_mismatch"
    } else {
        "proof_failed"
    };
    ProofDecision {
        memory_resumed: false,
        cold_fallback: false,
        cold_fallback_authorized: false,
        boot_id_matches,
        uptime_ok,
        failure_reason: reason.to_string(),
        exit_code: EXIT_GUARD,
    }
}

/// `twin point-proof`: fork from the point on a fresh network with egress none,
/// read the capture-time marker from fork memory via the guest channel before
/// any AVML, assert resumed memory (marker present, boot_id unchanged, uptime
/// not reset), tear the proof fork down, write `proof.json` and seal a
/// `point.proof` ledger entry. Exit 0 resumed/authorized, 6 refusal/proof
/// failure, 2 usage/IO.
pub fn point_proof(opts: &PointProofOptions, seal: &Seal) -> Result<StageResult, StageFailure> {
    let t_all = Instant::now();
    let vx = Vx::new(opts.vx_bin.as_deref());
    let state_path = resolve_state_path(opts.state.as_deref());
    let mut state = State::load(&state_path).map_err(io_fail)?;

    let (point_json, _) = vx
        .json(&["point", "get", &opts.point, "--json"])
        .map_err(|e| fail(EXIT_USAGE, format!("point-proof: {e}")))?;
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
            format!("point-proof: point {} has no disks", opts.point),
        ));
    }
    let boot_name = point_disks
        .iter()
        .find(|(n, _)| n == "boot")
        .map(|(n, _)| n.clone())
        .unwrap_or_else(|| point_disks[0].0.clone());
    if of_machine.is_empty() {
        return Err(fail(
            EXIT_USAGE,
            format!("point-proof: point {} has no of_machine", opts.point),
        ));
    }
    let point_rec = state.points.get(&opts.point).cloned().ok_or_else(|| {
        fail(
            EXIT_USAGE,
            format!(
                "point-proof: point {} is not in state {}; run `twin capture` first",
                opts.point,
                state_path.display()
            ),
        )
    })?;
    if point_rec.boot_id.is_empty()
        || point_rec.pre_marker_token.is_empty()
        || point_rec.post_marker_token.is_empty()
    {
        return Err(fail(
            EXIT_GUARD,
            format!(
                "point-proof: point {} has no capture-time boot_id or pre/post witness markers (captured by an older version); re-capture the point with `twin capture`",
                opts.point
            ),
        ));
    }
    let marker_token = if !point_rec.marker_token.is_empty() {
        point_rec.marker_token.clone()
    } else {
        state
            .markers
            .get(&of_machine)
            .map(|m| m.token.clone())
            .unwrap_or_default()
    };
    if marker_token.is_empty() {
        return Err(fail(
            EXIT_USAGE,
            format!(
                "point-proof: no capture-time marker recorded for point {} (state {}); run `twin capture` first",
                opts.point,
                state_path.display()
            ),
        ));
    }
    validate_token(&marker_token).map_err(|e| fail(EXIT_USAGE, format!("point-proof: {e}")))?;
    let point_boot_id = point_rec.boot_id.clone();
    let point_uptime_s = point_rec.uptime_s;
    let marker_sha256 = token_sha256(&marker_token);

    // Bind the proof to the signed point.captured entry for this point in this
    // ledger: state.json is mutable, the verified ledger is the anchor.
    let ledger_entries = seal.verified_entries()?;
    let captured = captured_entry_for(&ledger_entries, &opts.point).ok_or_else(|| {
        fail(
            EXIT_GUARD,
            format!(
                "point-proof: point {} has no point.captured entry in the case ledger; capture the point in this case before proving it",
                opts.point
            ),
        )
    })?;
    let cap = &captured.payload;
    let cap_machine = cap.get("of_machine").and_then(|v| v.as_str()).unwrap_or("");
    if cap_machine.is_empty() || cap_machine != of_machine || cap_machine != point_rec.of_machine {
        return Err(fail(
            EXIT_GUARD,
            format!(
                "point-proof: of_machine mismatch for point {} (ledger point.captured {cap_machine:?}, point {of_machine:?}, state {:?}); refusing proof",
                opts.point, point_rec.of_machine
            ),
        ));
    }
    let cap_sha = captured_marker_sha256(cap).ok_or_else(|| {
        fail(
            EXIT_GUARD,
            format!(
                "point-proof: point.captured for {} has no marker token/hash; refusing proof",
                opts.point
            ),
        )
    })?;
    if cap_sha != marker_sha256 {
        return Err(fail(
            EXIT_GUARD,
            format!(
                "point-proof: capture-time marker in state for point {} does not match the ledger point.captured marker hash; refusing proof",
                opts.point
            ),
        ));
    }
    let cap_boot = cap.get("boot_id").and_then(|v| v.as_str()).unwrap_or("");
    if cap_boot.is_empty() || cap_boot != point_boot_id {
        return Err(fail(
            EXIT_GUARD,
            format!(
                "point-proof: capture-time boot_id in state for point {} does not match the ledger point.captured boot_id; refusing proof",
                opts.point
            ),
        ));
    }
    let cap_uptime = cap.get("uptime_s").and_then(|v| v.as_u64());
    if cap_uptime != Some(point_uptime_s) {
        return Err(fail(
            EXIT_GUARD,
            format!(
                "point-proof: capture-time uptime in state for point {} does not match the ledger point.captured uptime_s; refusing proof",
                opts.point
            ),
        ));
    }

    // Proof fork always gets a freshly created network and egress none.
    let (network_id, network_name, network_created) = ensure_network(&vx, &opts.network, false)
        .map_err(|e| fail(EXIT_USAGE, format!("point-proof: {e}")))?;
    if !network_created {
        return Err(fail(
            EXIT_USAGE,
            format!(
                "point-proof requires a freshly created network; {} already exists ({network_id})",
                opts.network
            ),
        ));
    }

    // Disk copies for every point disk (boot + seed), like twin fork.
    let t_copy = Instant::now();
    let mut disk_copy_ids: Map<String, Value> = Map::new();
    let mut boot_copy_id = String::new();
    let mut block_args: Vec<String> = Vec::new();
    for (disk_name, point_disk) in &point_disks {
        let copy_name = format!("proof-{}-{}", opts.point, disk_name);
        let (copy_json, _) =
            match vx.json(&["disk", "copy", point_disk, "--name", &copy_name, "--json"]) {
                Ok(v) => v,
                Err(e) => {
                    teardown_fork_resources_status(
                        &vx,
                        "",
                        &disk_copy_ids,
                        &network_id,
                        network_created,
                    );
                    return Err(fail(
                        EXIT_USAGE,
                        format!("point-proof: disk copy failed: {e}"),
                    ));
                }
            };
        let copy_id = opt_str(&copy_json, "id");
        if copy_id.is_empty() {
            teardown_fork_resources_status(&vx, "", &disk_copy_ids, &network_id, network_created);
            return Err(fail(EXIT_USAGE, "point-proof: disk copy JSON has no id"));
        }
        if let Err(e) = vx.run_ok(&["disk", "wait", &copy_id]) {
            disk_copy_ids.insert(disk_name.clone(), Value::from(copy_id.clone()));
            teardown_fork_resources_status(&vx, "", &disk_copy_ids, &network_id, network_created);
            return Err(fail(
                EXIT_USAGE,
                format!("point-proof: disk wait failed: {e}"),
            ));
        }
        disk_copy_ids.insert(disk_name.clone(), Value::from(copy_id.clone()));
        if *disk_name == boot_name {
            boot_copy_id = copy_id;
        } else {
            block_args.push(format!("{disk_name}={copy_id}"));
        }
    }
    let disk_copy_ms = t_copy.elapsed().as_millis() as u64;

    // Proof fork: --point, fresh network, egress eth0=none, no public port.
    let proof_name = format!("twin-{}-proof", opts.point);
    let mut create_args: Vec<String> = vec![
        "machine".into(),
        "create".into(),
        boot_copy_id.clone(),
        "--point".into(),
        opts.point.clone(),
        "--name".into(),
        proof_name.clone(),
    ];
    for b in &block_args {
        create_args.push("--block".into());
        create_args.push(b.clone());
    }
    create_args.extend([
        "--net".into(),
        format!("eth0={network_id}"),
        "--egress".into(),
        "eth0=none".into(),
        "--wait".into(),
        "--json".into(),
    ]);
    let create_refs: Vec<&str> = create_args.iter().map(String::as_str).collect();
    let t_fork = Instant::now();
    let (fork_json, _) = match vx.json(&create_refs) {
        Ok(v) => v,
        Err(e) => {
            teardown_fork_resources_status(&vx, "", &disk_copy_ids, &network_id, network_created);
            return Err(fail(
                EXIT_USAGE,
                format!("point-proof: proof fork create failed: {e}"),
            ));
        }
    };
    let fork_ms = t_fork.elapsed().as_millis() as u64;
    let proof_fork_id = opt_str(&fork_json, "id");
    if proof_fork_id.is_empty() {
        teardown_fork_resources_status(&vx, "", &disk_copy_ids, &network_id, network_created);
        return Err(fail(
            EXIT_USAGE,
            "point-proof: proof fork create JSON has no id",
        ));
    }
    if proof_fork_id == of_machine {
        teardown_fork_resources_status(
            &vx,
            &proof_fork_id,
            &disk_copy_ids,
            &network_id,
            network_created,
        );
        return Err(fail(
            EXIT_GUARD,
            format!(
                "point-proof: proof fork id {proof_fork_id} equals the original machine id; refusing proof"
            ),
        ));
    }

    // Isolation assertions on the proof fork.
    let (mg, _) = match vx.json(&["machine", "get", &proof_fork_id, "--json"]) {
        Ok(v) => v,
        Err(e) => {
            teardown_fork_resources_status(
                &vx,
                &proof_fork_id,
                &disk_copy_ids,
                &network_id,
                network_created,
            );
            return Err(fail(
                EXIT_USAGE,
                format!("point-proof: machine get failed: {e}"),
            ));
        }
    };
    let phase = opt_str(&mg, "phase");
    if phase != "running" {
        teardown_fork_resources_status(
            &vx,
            &proof_fork_id,
            &disk_copy_ids,
            &network_id,
            network_created,
        );
        return Err(fail(
            EXIT_GUARD,
            format!(
                "point-proof: proof fork {proof_fork_id} did not reach running (phase={phase:?})"
            ),
        ));
    }
    let member_ids = match vx.network_members(&network_id) {
        Ok(v) => v,
        Err(e) => {
            teardown_fork_resources_status(
                &vx,
                &proof_fork_id,
                &disk_copy_ids,
                &network_id,
                network_created,
            );
            return Err(fail(
                EXIT_USAGE,
                format!("point-proof: network member readback failed: {e}"),
            ));
        }
    };
    if member_ids.len() != 1 || member_ids[0] != proof_fork_id {
        teardown_fork_resources_status(
            &vx,
            &proof_fork_id,
            &disk_copy_ids,
            &network_id,
            network_created,
        );
        return Err(fail(
            EXIT_GUARD,
            format!(
                "point-proof: fresh network {network_id} members are {member_ids:?}, expected only proof fork {proof_fork_id}"
            ),
        ));
    }
    let ports = match vx.machine_public_ports(&proof_fork_id) {
        Ok(v) => v,
        Err(e) => {
            teardown_fork_resources_status(
                &vx,
                &proof_fork_id,
                &disk_copy_ids,
                &network_id,
                network_created,
            );
            return Err(fail(
                EXIT_USAGE,
                format!("point-proof: public port readback failed: {e}"),
            ));
        }
    };
    if !ports.is_empty() {
        teardown_fork_resources_status(
            &vx,
            &proof_fork_id,
            &disk_copy_ids,
            &network_id,
            network_created,
        );
        return Err(fail(
            EXIT_GUARD,
            format!(
                "point-proof: proof fork {proof_fork_id} has {} public port(s) routed to it",
                ports.len()
            ),
        ));
    }
    let (_proof_address, egress_all, _net_devices) = match parse_eth0_egress(&mg, "point-proof") {
        Ok(v) => v,
        Err(e) => {
            teardown_fork_resources_status(
                &vx,
                &proof_fork_id,
                &disk_copy_ids,
                &network_id,
                network_created,
            );
            return Err(fail(
                EXIT_GUARD,
                format!("point-proof: isolation readback failed closed: {e}"),
            ));
        }
    };
    if egress_all {
        teardown_fork_resources_status(
            &vx,
            &proof_fork_id,
            &disk_copy_ids,
            &network_id,
            network_created,
        );
        return Err(fail(
            EXIT_GUARD,
            format!(
                "point-proof: proof fork {proof_fork_id} reports eth0 egress all while --egress eth0=none was requested"
            ),
        ));
    }

    // Guest channel: read the marker from fork memory BEFORE any AVML.
    let guest = match Guest::connect(&vx, &proof_fork_id, &mg, &opts.guest) {
        Ok(g) => g,
        Err(e) => {
            teardown_fork_resources_status(
                &vx,
                &proof_fork_id,
                &disk_copy_ids,
                &network_id,
                network_created,
            );
            return Err(fail(
                EXIT_USAGE,
                format!("point-proof: guest connect failed: {e}"),
            ));
        }
    };
    let guest_ready_ms = match guest.wait_ready(Duration::from_secs(120)) {
        Ok(v) => v,
        Err(e) => {
            teardown_fork_resources_status(
                &vx,
                &proof_fork_id,
                &disk_copy_ids,
                &network_id,
                network_created,
            );
            return Err(fail(
                EXIT_USAGE,
                format!("point-proof: proof fork guest not ready: {e}"),
            ));
        }
    };
    let iso_script = match build_isolation_script(None, None, &[]) {
        Ok(s) => s,
        Err(e) => {
            teardown_fork_resources_status(
                &vx,
                &proof_fork_id,
                &disk_copy_ids,
                &network_id,
                network_created,
            );
            return Err(e);
        }
    };
    let iso_out = match guest.exec_ok(&iso_script) {
        Ok(v) => v,
        Err(e) => {
            teardown_fork_resources_status(
                &vx,
                &proof_fork_id,
                &disk_copy_ids,
                &network_id,
                network_created,
            );
            return Err(fail(
                EXIT_GUARD,
                format!("point-proof: guest egress probe failed: {e}"),
            ));
        }
    };
    let mut isolation = Map::new();
    for (k, v) in parse_kv_lines(&iso_out) {
        isolation.insert(k, Value::from(v));
    }
    let egress_probe_ok = internet_egress_probe_ok(&isolation);
    let isolation_checks = Value::Object(isolation);
    if !egress_probe_ok {
        teardown_fork_resources_status(
            &vx,
            &proof_fork_id,
            &disk_copy_ids,
            &network_id,
            network_created,
        );
        return Err(fail(
            EXIT_GUARD,
            format!(
                "point-proof: proof fork {proof_fork_id} reports internet egress ({}) while --egress eth0=none was requested",
                isolation_checks
            ),
        ));
    }
    let probe = match probe_fork_memory(&guest, &marker_token) {
        Ok(p) => p,
        Err(e) => {
            teardown_fork_resources_status(
                &vx,
                &proof_fork_id,
                &disk_copy_ids,
                &network_id,
                network_created,
            );
            return Err(fail(
                EXIT_USAGE,
                format!("point-proof: fork memory probe failed: {e}"),
            ));
        }
    };
    let signals = ProofSignals {
        scan_ok: probe.scan_ok,
        marker_present: probe.marker_present(),
        marker_file: probe.marker_file,
        marker_process: probe.marker_process,
        fork_boot_id: probe.boot_id.clone(),
        fork_uptime_s: probe.uptime_s,
    };
    let decision = evaluate_point_proof(
        &point_boot_id,
        point_uptime_s,
        &signals,
        opts.allow_cold_fallback,
    );

    // Always tear the proof fork, disk copies and fresh network down before sealing.
    let (proof_fork_removed, disk_copies_removed, network_removed) = teardown_fork_resources_status(
        &vx,
        &proof_fork_id,
        &disk_copy_ids,
        &network_id,
        network_created,
    );
    let proof_ms = t_all.elapsed().as_millis() as u64;
    let proven_at = now_rfc3339();
    let teardown_ok = proof_fork_removed && disk_copies_removed && network_removed;
    let memory_resumed = decision.memory_resumed && teardown_ok;
    let cold_fallback_authorized = decision.cold_fallback_authorized && teardown_ok;
    let proof_ok = memory_resumed || cold_fallback_authorized;
    let failure_reason = if !teardown_ok {
        "teardown_failed".to_string()
    } else {
        decision.failure_reason.clone()
    };
    let payload = json!({
        "point_id": opts.point,
        "of_machine": of_machine,
        "proof_fork_id": proof_fork_id,
        "memory_resumed": memory_resumed,
        "marker_present": signals.marker_present,
        "marker_sha256": marker_sha256,
        "marker_file": signals.marker_file,
        "marker_process": signals.marker_process,
        "boot_id": signals.fork_boot_id,
        "point_boot_id": point_boot_id,
        "boot_id_matches": decision.boot_id_matches,
        "uptime_s": signals.fork_uptime_s,
        "point_uptime_s": point_uptime_s,
        "uptime_ok": decision.uptime_ok,
        "cold_fallback": decision.cold_fallback,
        "cold_fallback_authorized": cold_fallback_authorized,
        "allow_cold_fallback": opts.allow_cold_fallback,
        "failure_reason": failure_reason,
        "proof_skipped": false,
        "proof_ok": proof_ok,
        "teardown_ok": teardown_ok,
        "fork_ms": fork_ms,
        "disk_copy_ms": disk_copy_ms,
        "guest_ready_ms": guest_ready_ms,
        "proof_ms": proof_ms,
        "ms": proof_ms,
        "network_id": network_id,
        "network_name": network_name,
        "network_fresh": true,
        "network_members": 1,
        "public_port_count": 0,
        "egress": "eth0=none",
        "egress_probe_ok": true,
        "isolation_checks": isolation_checks,
        "disk_copy_ids": disk_copy_ids,
        "proof_fork_removed": proof_fork_removed,
        "disk_copies_removed": disk_copies_removed,
        "network_removed": network_removed,
        "guest_transport": guest.transport.as_str(),
        "proven_at": proven_at,
    });
    let entry = seal.append("point.proof", &payload)?;
    let payload = attach_ledger(payload, &entry);

    fs::create_dir_all(&opts.case_dir).map_err(|e| {
        io_fail(format!(
            "cannot create case dir {}: {e}",
            opts.case_dir.display()
        ))
    })?;
    let proof_path = opts.case_dir.join("proof.json");
    let proof_text = format!(
        "{}\n",
        serde_json::to_string_pretty(&payload).unwrap_or_default()
    );
    fs::write(&proof_path, &proof_text)
        .map_err(|e| io_fail(format!("cannot write {}: {e}", proof_path.display())))?;

    state.proofs.insert(
        opts.point.clone(),
        ProofRecord {
            point_id: opts.point.clone(),
            proof_fork_id: payload["proof_fork_id"].as_str().unwrap_or("").to_string(),
            memory_resumed,
            cold_fallback: decision.cold_fallback,
            cold_fallback_authorized,
            marker_sha256: payload["marker_sha256"].as_str().unwrap_or("").to_string(),
            boot_id: payload["boot_id"].as_str().unwrap_or("").to_string(),
            fork_ms,
            proven_at: payload["proven_at"].as_str().unwrap_or("").to_string(),
            proof_fork_removed,
            disk_copies_removed,
            network_removed,
            teardown_ok,
            proof_ok,
        },
    );
    state.save(&state_path).map_err(io_fail)?;

    // A proof fork that could not be fully torn down must never authorise
    // fork/acquire (the ledger entry is also non-authorizing) and must exit 6.
    let exit_code = if !teardown_ok {
        if decision.exit_code != 0 {
            decision.exit_code
        } else {
            EXIT_GUARD
        }
    } else {
        decision.exit_code
    };
    Ok(StageResult { payload, exit_code })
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
    pub yara_x_bin: Option<PathBuf>,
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
    pub point: Option<String>,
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

fn yara_version(bin: &Path) -> String {
    Command::new(bin)
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".to_string())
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
    // LAB-C1: no analysis entry may be sealed without a prior restore proof
    // bound to the acquisition point of this exact dump.
    let dump_canonical = fs::canonicalize(&opts.dump).map_err(|e| {
        io_fail(format!(
            "cannot resolve dump path {}: {e}",
            opts.dump.display()
        ))
    })?;
    let state_loaded = match &opts.state {
        Some(p) => Some(State::load(p).map_err(io_fail)?),
        None => None,
    };
    let mut analysis_point_id = String::new();
    if let Some(point) = &opts.point {
        if point.is_empty() {
            return Err(fail(EXIT_USAGE, "--point must be non-empty"));
        }
        analysis_point_id = point.clone();
    }
    if analysis_point_id.is_empty()
        && let Some(st) = &state_loaded
    {
        for acq in st.acquisitions.values() {
            let acq_canonical = fs::canonicalize(&acq.dump_path).ok();
            let matches = acq_canonical.as_deref() == Some(dump_canonical.as_path())
                || Path::new(&acq.dump_path) == opts.dump;
            if matches {
                analysis_point_id = acq.point_id.clone();
                break;
            }
        }
    }
    if seal.ledger.is_some() {
        if analysis_point_id.is_empty() {
            if opts.state.is_none() && opts.point.is_none() {
                return Err(fail(
                    EXIT_USAGE,
                    "analyze: --ledger requires --state <state.json> (to bind the dump to its acquisition point) or --point <pnt>",
                ));
            }
            return Err(fail(
                EXIT_GUARD,
                format!(
                    "guard: refusing to seal analysis for dump {}: cannot resolve its acquisition point from state{}; pass --point <pnt> if the dump belongs to a proven point",
                    opts.dump.display(),
                    opts.state
                        .as_ref()
                        .map(|p| format!(" {}", p.display()))
                        .unwrap_or_default()
                ),
            ));
        }
        seal.require_point_proof(Some(&analysis_point_id), "analysis")?;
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
    let yara_bin = resolve_yara(opts.yara_bin.as_deref());
    let yara_x_bin = yara_x::resolve_yara_x(opts.yara_x_bin.as_deref()).map_err(io_fail)?;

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

    // YARA-X 1.25.0 dual scan (independent second engine over the same dump).
    let yara_x_out_path = opts.out.join("yara_x.json");
    let yara_x_err_path = opts.out.join("yara_x.err");
    let yara_x_time_path = opts.out.join("yara_x.time");
    let yara_x_scan = yara_x::scan(
        &yara_x_bin,
        &opts.rules,
        &opts.dump,
        &yara_x_out_path,
        &yara_x_err_path,
        &yara_x_time_path,
    )
    .map_err(vx_fail)?;
    peak_rss_kb = peak_rss_kb.max(yara_x_scan.max_rss_kb);
    if yara_x_scan.rc != 0 {
        all_rc_zero = false;
        let err = fs::read_to_string(&yara_x_err_path).unwrap_or_default();
        plugin_errors.push(format!("yara-x rc={}: {}", yara_x_scan.rc, tail(&err, 200)));
    }
    outputs_for_manifest.push((
        "yara_x.json".to_string(),
        yara_x_scan.output_sha256.clone(),
        yara_x_scan.output_bytes,
    ));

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
    let yara_x_rule_ok = match &opts.expect_yara_rule {
        Some(rule) => yara_x_scan.rules_matched.iter().any(|r| r == rule),
        None => true,
    };
    let yara_x_strings_ok = contains_all(&yara_x_scan.raw_text, &opts.expect_yara_string);
    let yara_x_hits_ok = if opts.expect_yara_rule.is_some() || !opts.expect_yara_string.is_empty() {
        yara_x_scan.rule_hits >= 1 && yara_x_scan.string_hits >= 1
    } else {
        true
    };
    let yara_x_match = yara_x_rule_ok && yara_x_strings_ok && yara_x_hits_ok;
    let yara_agreement = if opts.expect_yara_rule.is_some() || !opts.expect_yara_string.is_empty() {
        yara_match && yara_x_match
    } else {
        true
    };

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
        all_gt &= yara_agreement;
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
        "yara_x_rules_matched": yara_x_scan.rules_matched,
        "yara_x_rule_hits": yara_x_scan.rule_hits,
        "yara_x_string_hits": yara_x_scan.string_hits,
        "yara_x_match": yara_x_match,
        "yara_agreement": yara_agreement,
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
        "point_id": analysis_point_id,
        "path": path,
        "plugins": plugins,
        "plugin_results": plugin_results,
        "yara": {
            "version": yara_version(&yara_bin),
            "binary": yara_bin.to_string_lossy(),
            "binary_sha256": sha256_file(&yara_bin).map(|(h, _)| h).unwrap_or_default(),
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
        "yara_x": {
            "version": yara_x_scan.version,
            "binary": yara_x_bin.to_string_lossy(),
            "binary_sha256": yara_x_scan.binary_sha256,
            "rules_sha256": rules_sha256,
            "rule_hits": yara_x_scan.rule_hits,
            "string_hits": yara_x_scan.string_hits,
            "rules_matched": yara_x_scan.rules_matched,
            "wall_ms": yara_x_scan.wall_ms,
            "max_rss_kb": yara_x_scan.max_rss_kb,
            "rc": yara_x_scan.rc,
            "output_file": "yara_x.json",
            "output_sha256": yara_x_scan.output_sha256,
            "output_bytes": yara_x_scan.output_bytes,
            "agreement": yara_agreement,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KeyPair;
    use crate::ledger::{ZERO_HASH, init_ledger, make_entry};

    fn signals_resumed() -> ProofSignals {
        ProofSignals {
            scan_ok: true,
            marker_present: true,
            marker_file: true,
            marker_process: true,
            fork_boot_id: "boot-1".into(),
            fork_uptime_s: 500,
        }
    }

    #[test]
    fn point_proof_resumed_memory_passes() {
        let d = evaluate_point_proof("boot-1", 100, &signals_resumed(), false);
        assert!(d.memory_resumed);
        assert!(!d.cold_fallback);
        assert!(!d.cold_fallback_authorized);
        assert_eq!(d.exit_code, 0);
        assert_eq!(d.failure_reason, "");
    }

    #[test]
    fn point_proof_cold_fallback_refused_without_flag_and_authorized_with_flag() {
        let signals = ProofSignals {
            scan_ok: true,
            marker_present: false,
            marker_file: false,
            marker_process: false,
            fork_boot_id: "boot-cold".into(),
            fork_uptime_s: 3,
        };
        let refused = evaluate_point_proof("boot-1", 500, &signals, false);
        assert!(!refused.memory_resumed);
        assert!(refused.cold_fallback);
        assert!(!refused.cold_fallback_authorized);
        assert_eq!(refused.exit_code, EXIT_GUARD);
        assert_eq!(refused.failure_reason, "boot_id_changed");
        let authorized = evaluate_point_proof("boot-1", 500, &signals, true);
        assert!(!authorized.memory_resumed);
        assert!(authorized.cold_fallback);
        assert!(authorized.cold_fallback_authorized);
        assert_eq!(authorized.exit_code, 0);
    }

    #[test]
    fn point_proof_wrong_marker_fails_even_with_flag() {
        let signals = ProofSignals {
            scan_ok: true,
            marker_present: false,
            marker_file: false,
            marker_process: false,
            fork_boot_id: "boot-1".into(),
            fork_uptime_s: 600,
        };
        for allow in [false, true] {
            let d = evaluate_point_proof("boot-1", 100, &signals, allow);
            assert!(!d.memory_resumed);
            assert!(!d.cold_fallback);
            assert!(!d.cold_fallback_authorized);
            assert_eq!(d.exit_code, EXIT_GUARD);
            assert_eq!(d.failure_reason, "marker_mismatch");
        }
    }

    #[test]
    fn point_proof_marker_present_boot_changed_fails() {
        let signals = ProofSignals {
            scan_ok: true,
            marker_present: true,
            marker_file: true,
            marker_process: true,
            fork_boot_id: "boot-2".into(),
            fork_uptime_s: 600,
        };
        let d = evaluate_point_proof("boot-1", 100, &signals, true);
        assert!(!d.memory_resumed);
        assert!(!d.cold_fallback);
        assert_eq!(d.exit_code, EXIT_GUARD);
        assert_eq!(d.failure_reason, "marker_present_boot_id_mismatch");
    }

    #[test]
    fn point_proof_missing_identity_scan_failure_and_low_uptime_fail_closed() {
        let s = signals_resumed();
        let d = evaluate_point_proof("", 0, &s, true);
        assert!(!d.memory_resumed && !d.cold_fallback && d.exit_code == EXIT_GUARD);
        assert_eq!(d.failure_reason, "point_boot_id_missing");
        let mut scan_bad = s.clone();
        scan_bad.scan_ok = false;
        let d2 = evaluate_point_proof("boot-1", 100, &scan_bad, true);
        assert!(!d2.memory_resumed && !d2.cold_fallback && d2.exit_code == EXIT_GUARD);
        assert_eq!(d2.failure_reason, "marker_scan_failed");
        let mut low_uptime = s;
        low_uptime.fork_uptime_s = 50;
        let d3 = evaluate_point_proof("boot-1", 100, &low_uptime, false);
        assert!(!d3.memory_resumed && !d3.cold_fallback && d3.exit_code == EXIT_GUARD);
    }

    fn entry(key: &KeyPair, seq: u64, kind: &str, payload: Value) -> Entry {
        make_entry(
            key,
            "case-rel",
            seq,
            ZERO_HASH,
            "2026-12-30T00:00:00Z",
            kind,
            "test",
            payload,
        )
        .unwrap()
    }

    fn captured_payload(point_id: &str) -> Value {
        let token = "TWINPROV_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        json!({
            "point_id": point_id,
            "of_machine": "mch_victim",
            "marker_token": token,
            "marker_sha256": token_sha256(token),
            "boot_id": "boot-1",
            "uptime_s": 100
        })
    }

    fn proof_payload(
        point_id: &str,
        memory_resumed: bool,
        cold_fallback_authorized: bool,
    ) -> Value {
        let token = "TWINPROV_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        json!({
            "point_id": point_id,
            "of_machine": "mch_victim",
            "marker_sha256": token_sha256(token),
            "point_boot_id": "boot-1",
            "memory_resumed": memory_resumed,
            "cold_fallback": cold_fallback_authorized,
            "cold_fallback_authorized": cold_fallback_authorized,
            "proof_fork_removed": true,
            "disk_copies_removed": true,
            "network_removed": true
        })
    }

    #[test]
    fn proof_gate_accepts_only_resumed_or_authorized() {
        let key = KeyPair::generate();
        let captured = entry(&key, 1, "point.captured", captured_payload("pnt_1"));
        let failed = entry(&key, 2, "point.proof", proof_payload("pnt_1", false, false));
        assert!(!ledger_proof_allows(
            &[captured.clone(), failed.clone()],
            Some("pnt_1")
        ));
        assert_eq!(
            point_proof_status(&[captured.clone(), failed], "pnt_1"),
            None
        );
        let resumed = entry(&key, 3, "point.proof", proof_payload("pnt_1", true, false));
        assert!(ledger_proof_allows(
            &[captured.clone(), resumed.clone()],
            Some("pnt_1")
        ));
        assert!(!ledger_proof_allows(
            &[captured.clone(), resumed.clone()],
            Some("pnt_2")
        ));
        assert!(!ledger_proof_allows(
            &[captured.clone(), resumed.clone()],
            None
        ));
        assert!(!ledger_proof_allows(
            std::slice::from_ref(&resumed),
            Some("pnt_1")
        ));
        assert_eq!(
            point_proof_status(&[captured.clone(), resumed], "pnt_1"),
            Some((true, false))
        );
        let authorized = entry(&key, 4, "point.proof", proof_payload("pnt_1", false, true));
        assert!(ledger_proof_allows(
            &[captured.clone(), authorized.clone()],
            Some("pnt_1")
        ));
        assert_eq!(
            point_proof_status(&[captured.clone(), authorized], "pnt_1"),
            Some((false, true))
        );
        let fork_auth = entry(
            &key,
            5,
            "fork.created",
            json!({"point_id":"pnt_1","cold_fallback_authorized":true}),
        );
        assert!(!ledger_proof_allows(
            &[captured.clone(), fork_auth.clone()],
            Some("pnt_1")
        ));
        assert_eq!(
            point_proof_status(&[captured.clone(), fork_auth], "pnt_1"),
            None
        );
    }

    #[test]
    fn proof_gate_requires_teardown_and_captured_binding() {
        let key = KeyPair::generate();
        let captured = entry(&key, 1, "point.captured", captured_payload("pnt_1"));
        for flag in [
            "proof_fork_removed",
            "disk_copies_removed",
            "network_removed",
        ] {
            let mut payload = proof_payload("pnt_1", true, false);
            payload[flag] = Value::Bool(false);
            let bad = entry(&key, 2, "point.proof", payload);
            assert!(
                !ledger_proof_allows(&[captured.clone(), bad.clone()], Some("pnt_1")),
                "{flag}=false must not authorize"
            );
            assert_eq!(point_proof_status(&[captured.clone(), bad], "pnt_1"), None);
        }
        let mut bad_marker = proof_payload("pnt_1", true, false);
        bad_marker["marker_sha256"] = Value::from("00".repeat(32));
        let bad_marker = entry(&key, 2, "point.proof", bad_marker);
        assert!(!ledger_proof_allows(
            &[captured.clone(), bad_marker],
            Some("pnt_1")
        ));
        let mut bad_boot = proof_payload("pnt_1", true, false);
        bad_boot["point_boot_id"] = Value::from("boot-other");
        let bad_boot = entry(&key, 3, "point.proof", bad_boot);
        assert!(!ledger_proof_allows(
            &[captured.clone(), bad_boot],
            Some("pnt_1")
        ));
        let mut bad_machine = proof_payload("pnt_1", true, false);
        bad_machine["of_machine"] = Value::from("mch_other");
        let bad_machine = entry(&key, 4, "point.proof", bad_machine);
        assert!(!ledger_proof_allows(
            &[captured, bad_machine],
            Some("pnt_1")
        ));
    }

    #[test]
    fn seal_append_gates_acquisition_and_analysis_on_point_proof() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = dir.path().join("ledger.jsonl");
        let key = KeyPair::generate();
        init_ledger(
            &ledger,
            "case-rel",
            &key,
            "test",
            json!({}),
            Some("2026-12-30T00:00:00Z"),
        )
        .unwrap();
        let seal = Seal {
            ledger: Some(ledger.clone()),
            key: Some(key),
            actor: "test".into(),
        };
        let acq = json!({"fork_id":"mch_1","point_id":"pnt_1","sha256":"aa"});
        let err = seal.append("acquisition", &acq).unwrap_err();
        assert_eq!(err.code, EXIT_GUARD);
        assert!(err.message.contains("point.proof"));
        let an = json!({"dump_sha256":"aa","point_id":"pnt_1"});
        assert_eq!(seal.append("analysis", &an).unwrap_err().code, EXIT_GUARD);
        assert_eq!(
            seal.append("analysis", &json!({"dump_sha256":"aa"}))
                .unwrap_err()
                .code,
            EXIT_GUARD
        );
        seal.append("point.captured", &captured_payload("pnt_1"))
            .unwrap();
        seal.append("point.proof", &proof_payload("pnt_1", false, false))
            .unwrap();
        assert_eq!(
            seal.append("acquisition", &acq).unwrap_err().code,
            EXIT_GUARD
        );
        let mut teardown_bad = proof_payload("pnt_1", true, false);
        teardown_bad["proof_fork_removed"] = Value::Bool(false);
        seal.append("point.proof", &teardown_bad).unwrap();
        assert_eq!(
            seal.append("acquisition", &acq).unwrap_err().code,
            EXIT_GUARD
        );
        seal.append("point.proof", &proof_payload("pnt_1", false, true))
            .unwrap();
        seal.append("acquisition", &acq).unwrap();
        seal.append("analysis", &an).unwrap();
        let text = fs::read_to_string(&ledger).unwrap();
        let entries = parse_entries(&text).unwrap();
        assert_eq!(entries.last().unwrap().kind, "analysis");
    }
}
