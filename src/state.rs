//! Per-case stage state shared between `twin capture`, `twin fork`, `twin
//! acquire` and `twin analyze`.
//!
//! The state file is a convenience index only; the sealed ledger remains the
//! audit record. It holds provenance markers (machine → random token), points,
//! forks and acquired dumps. No credentials ever go into it.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct State {
    #[serde(default)]
    pub markers: BTreeMap<String, MarkerRecord>,
    #[serde(default)]
    pub points: BTreeMap<String, PointRecord>,
    #[serde(default)]
    pub forks: BTreeMap<String, ForkRecord>,
    #[serde(default)]
    pub acquisitions: BTreeMap<String, AcquisitionRecord>,
    #[serde(default)]
    pub analyses: BTreeMap<String, AnalysisRecord>,
    #[serde(default)]
    pub proofs: BTreeMap<String, ProofRecord>,
    #[serde(default)]
    pub last_analysis: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofRecord {
    pub point_id: String,
    pub proof_fork_id: String,
    pub memory_resumed: bool,
    pub cold_fallback: bool,
    pub cold_fallback_authorized: bool,
    pub marker_sha256: String,
    pub boot_id: String,
    pub fork_ms: u64,
    pub proven_at: String,
    #[serde(default)]
    pub proof_fork_removed: bool,
    #[serde(default)]
    pub disk_copies_removed: bool,
    #[serde(default)]
    pub network_removed: bool,
    #[serde(default)]
    pub teardown_ok: bool,
    #[serde(default)]
    pub proof_ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarkerRecord {
    pub machine: String,
    pub token: String,
    pub planted_at: String,
    pub pid: u64,
    pub file: String,
    pub readback_ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PointRecord {
    pub point_id: String,
    pub of_machine: String,
    pub name: String,
    pub marker_token: String,
    pub made: String,
    pub ready: bool,
    pub disks: Vec<String>,
    pub shape: Value,
    pub pinned: Value,
    pub captured_at: String,
    pub capture_pause_ms: u64,
    pub point_ready_ms: u64,
    pub event_anchor: Value,
    #[serde(default)]
    pub pre_marker_token: String,
    #[serde(default)]
    pub post_marker_token: String,
    #[serde(default)]
    pub pre_marker_sha256: String,
    #[serde(default)]
    pub post_marker_sha256: String,
    #[serde(default)]
    pub post_marker_written_at: String,
    #[serde(default)]
    pub boot_id: String,
    #[serde(default)]
    pub uptime_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForkRecord {
    pub fork_id: String,
    pub point_id: String,
    pub of_machine: String,
    pub name: String,
    pub network_id: String,
    pub network_name: String,
    pub egress: String,
    pub boot_disk_id: String,
    pub start_latency_ms: u64,
    pub isolation_checks: Value,
    pub event_anchor: Value,
    pub created_at: String,
    pub address: String,
    pub worker: String,
    pub allow_non_none: bool,
    #[serde(default)]
    pub network_fresh: bool,
    #[serde(default)]
    pub network_members: u64,
    #[serde(default)]
    pub point_proof_ok: bool,
    #[serde(default)]
    pub cold_fallback_authorized: bool,
    #[serde(default)]
    pub branch_token_sha256: String,
    #[serde(default)]
    pub branch_token_unique: bool,
    #[serde(default)]
    pub sibling_discovery_ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcquisitionRecord {
    pub fork_id: String,
    pub point_id: String,
    pub dump_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub marker_occurrences: u64,
    pub provenance_marker_ok: bool,
    pub acquired_at: String,
    #[serde(default)]
    pub pre_marker_ok: bool,
    #[serde(default)]
    pub post_marker_absent: bool,
    #[serde(default)]
    pub point_in_time_ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisRecord {
    pub dump_sha256: String,
    pub dump_size_bytes: u64,
    pub path: String,
    pub volatility_version: String,
    pub isf_sha256: String,
    pub rules_sha256: String,
    pub pslist_rows: u64,
    pub bash_rows: u64,
    pub sockstat_rows: u64,
    pub malfind_rows: u64,
    pub yara_rule_hits: u64,
    pub yara_string_hits: u64,
    pub yara_rules_matched: Vec<String>,
    pub ground_truth_match: bool,
    pub ground_truth_evaluated: bool,
    pub banner_match: bool,
    pub wall_ms: u64,
    pub peak_rss_kb: u64,
    pub analyst_machine_id: String,
    pub summary_path: String,
    pub analyzed_at: String,
}

impl State {
    pub fn load(path: &Path) -> Result<State, String> {
        match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|e| format!("invalid state file {}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
            Err(e) => Err(format!("cannot read state {}: {e}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        let text = serde_json::to_string_pretty(self)
            .map_err(|e| format!("cannot serialize state: {e}"))?;
        fs::write(path, format!("{text}\n"))
            .map_err(|e| format!("cannot write state {}: {e}", path.display()))
    }
}

/// Resolve `--state`: explicit path, `TWIN_STATE`, then `twin-state.json`.
pub fn resolve_state_path(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(p) = std::env::var("TWIN_STATE")
        && !p.is_empty()
    {
        return PathBuf::from(p);
    }
    PathBuf::from("twin-state.json")
}
