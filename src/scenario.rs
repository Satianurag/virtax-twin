//! Scenario profile loader for `twin incident`.
//!
//! `scenario/ground_truth.json` holds the controlled-scenario expectations.
//! Top-level fields describe the OCI P0 scenario; `profiles.<name>` holds a
//! named profile (e.g. `dvwa-beacon`: EFI Debian 13, values folded from
//! `results/boxd/p1-scenario.json` and the 2026-12-29 P1 run on twin-b).
//! One scenario file drives the whole incident run.

use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct ScenarioFile {
    #[serde(default)]
    pub profiles: BTreeMap<String, Scenario>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Victim {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub machine_id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub image: String,
    #[serde(default)]
    pub image_sha256: String,
    #[serde(default)]
    pub kernel: String,
    #[serde(default)]
    pub network: String,
    #[serde(default = "default_service_port")]
    pub service_port: u16,
    #[serde(default = "default_health_url")]
    pub health_url: String,
    #[serde(default = "default_ssh_user")]
    pub guest_user: String,
}

fn default_service_port() -> u16 {
    8080
}
fn default_health_url() -> String {
    "http://127.0.0.1:8080/login.php".to_string()
}
fn default_ssh_user() -> String {
    "twin".to_string()
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct MockC2 {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default = "default_c2_port")]
    pub port: u16,
    #[serde(default = "default_c2_log")]
    pub log: String,
    #[serde(default = "default_control_network")]
    pub network: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub machine_id: String,
}

fn default_c2_port() -> u16 {
    4444
}
fn default_c2_log() -> String {
    "/var/log/mock_c2.jsonl".to_string()
}
fn default_control_network() -> String {
    "p1-open".to_string()
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Beacon {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub marker: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub log: String,
    #[serde(default)]
    pub process: String,
    #[serde(default)]
    pub pid_recorded: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Persistence {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub sha256: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct YaraSpec {
    #[serde(default = "default_rule_file")]
    pub rule_file: String,
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub strings: Vec<String>,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub repo_sha256: String,
}

fn default_rule_file() -> String {
    "scenario/rules/twin_beacon.yar".to_string()
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct AnalysisSpec {
    #[serde(default)]
    pub isf: String,
    #[serde(default)]
    pub isf_sha256: String,
    #[serde(default)]
    pub volatility: String,
    #[serde(default)]
    pub yara: String,
    #[serde(default)]
    pub expect_banner: String,
    #[serde(default)]
    pub pslist_expect: Vec<String>,
    #[serde(default)]
    pub malfind_expected: String,
    #[serde(default)]
    pub min_pslist_rows: u64,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ReplaySpec {
    #[serde(default = "default_iso_prefix")]
    pub isolated_network_prefix: String,
    #[serde(default = "default_control_network")]
    pub control_network: String,
    #[serde(default = "default_control_egress")]
    pub control_egress: String,
    #[serde(default = "default_window")]
    pub window_seconds: u64,
}

fn default_iso_prefix() -> String {
    "twin-iso".to_string()
}
fn default_control_egress() -> String {
    "eth0=all".to_string()
}
fn default_window() -> u64 {
    10
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ContainmentSpec {
    #[serde(default = "default_eth0")]
    pub net: String,
    #[serde(default = "default_external_url")]
    pub external_url: String,
    #[serde(default = "default_dns_name")]
    pub dns_name: String,
    #[serde(default)]
    pub local_health_url: String,
    #[serde(default)]
    pub beacon_process: String,
    #[serde(default)]
    pub scope: String,
}

fn default_eth0() -> String {
    "eth0".to_string()
}
fn default_external_url() -> String {
    "http://1.1.1.1/".to_string()
}
fn default_dns_name() -> String {
    "example.com".to_string()
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RemediationSpec {
    #[serde(default)]
    pub patch_description: String,
    #[serde(default)]
    pub patch_script: String,
    #[serde(default)]
    pub probe_script: String,
    #[serde(default)]
    pub patched_expect: Vec<String>,
    #[serde(default)]
    pub unpatched_expect: Vec<String>,
    #[serde(default)]
    pub patched_label: String,
    #[serde(default)]
    pub unpatched_label: String,
    #[serde(default)]
    pub beacon_process: String,
    #[serde(default)]
    pub beacon_path: String,
    #[serde(default)]
    pub cron_path: String,
    #[serde(default)]
    pub yara_proof_enabled: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Scenario {
    #[serde(default)]
    pub scenario: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub victim: Victim,
    #[serde(default)]
    pub mock_c2: MockC2,
    #[serde(default)]
    pub beacon: Beacon,
    #[serde(default)]
    pub persistence: Persistence,
    #[serde(default)]
    pub bash_history_ground_truth: Vec<String>,
    #[serde(default)]
    pub yara: YaraSpec,
    #[serde(default)]
    pub analysis: AnalysisSpec,
    #[serde(default)]
    pub replay: ReplaySpec,
    #[serde(default)]
    pub containment: ContainmentSpec,
    #[serde(default)]
    pub remediation: RemediationSpec,
    #[serde(default)]
    pub p1_measured: Value,
}

pub fn load_scenario(path: &Path, name: &str) -> Result<Scenario, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("cannot read scenario file {}: {e}", path.display()))?;
    let raw: Value = serde_json::from_str(&text)
        .map_err(|e| format!("invalid scenario JSON {}: {e}", path.display()))?;
    let profile = raw
        .get("profiles")
        .and_then(|p| p.get(name))
        .cloned()
        .or_else(|| {
            if raw.get("scenario").and_then(|s| s.as_str()) == Some(name) {
                Some(raw.clone())
            } else {
                None
            }
        })
        .ok_or_else(|| {
            let names: Vec<String> = raw
                .get("profiles")
                .and_then(|p| p.as_object())
                .map(|o| o.keys().cloned().collect())
                .unwrap_or_default();
            format!(
                "scenario profile {name:?} not found in {} (profiles: {})",
                path.display(),
                names.join(", ")
            )
        })?;
    let sc: Scenario = serde_json::from_value(profile)
        .map_err(|e| format!("scenario profile {name:?} is invalid: {e}"))?;
    if sc.victim.name.is_empty() {
        return Err(format!("scenario profile {name:?} has no victim.name"));
    }
    if sc.mock_c2.name.is_empty() {
        return Err(format!("scenario profile {name:?} has no mock_c2.name"));
    }
    Ok(sc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_repo_scenario_profile() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("scenario/ground_truth.json");
        let sc = load_scenario(&path, "dvwa-beacon").expect("profile dvwa-beacon loads");
        assert_eq!(sc.victim.name, "p1-victim");
        assert_eq!(sc.mock_c2.name, "p1-c2");
        assert_eq!(sc.mock_c2.port, 4444);
        assert_eq!(sc.mock_c2.network, "p1-open");
        assert!(sc.remediation.patch_script.contains("pkill"));
        assert!(!sc.remediation.probe_script.is_empty());
        assert!(sc.remediation.yara_proof_enabled);
        assert!(load_scenario(&path, "does-not-exist").is_err());
    }
}
