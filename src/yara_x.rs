//! YARA-X 1.25.0 second-scanner integration.
//!
//! YARA 4.6.0 stays the primary/canonical rule engine; YARA-X runs as an
//! independent implementation over the same dump and rule file. The analysis
//! stage requires both scanners to agree on the expected scenario rule and
//! strings before ground_truth_match is true.

use crate::marker::sha256_file;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

pub struct YaraXScan {
    pub version: String,
    pub rules_matched: Vec<String>,
    pub rule_hits: u64,
    pub string_hits: u64,
    pub rc: i32,
    pub wall_ms: u64,
    pub max_rss_kb: u64,
    pub binary_sha256: String,
    pub output_sha256: String,
    pub output_bytes: u64,
    pub raw_text: String,
}

pub fn resolve_yara_x(arg: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = arg {
        if p.exists() {
            return Ok(p.to_path_buf());
        }
        return Err(format!("YARA-X binary not found: {}", p.display()));
    }
    if let Ok(home) = std::env::var("HOME") {
        for rel in ["bin/yr", "yr"] {
            let p = PathBuf::from(format!("{home}/{rel}"));
            if p.exists() {
                return Ok(p);
            }
        }
    }
    for rel in ["bin/yr", "yr"] {
        let p = PathBuf::from(rel);
        if p.exists() {
            return Ok(p);
        }
    }
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            let p = PathBuf::from(dir).join("yr");
            if p.exists() {
                return Ok(p);
            }
        }
    }
    Err("cannot find YARA-X `yr` binary: pass --yara-x <path> (e.g. ~/bin/yr)".to_string())
}

/// Parse `yr scan -s --output-format json` output.
pub fn parse_json(text: &str) -> Result<(String, Vec<String>, u64, u64), String> {
    let v: Value =
        serde_json::from_str(text.trim()).map_err(|e| format!("invalid YARA-X JSON: {e}"))?;
    let version = v
        .get("version")
        .and_then(|x| x.as_str())
        .unwrap_or("unknown")
        .to_string();
    let mut rules: Vec<String> = Vec::new();
    let mut rule_hits = 0u64;
    let mut string_hits = 0u64;
    if let Some(matches) = v.get("matches").and_then(|m| m.as_array()) {
        for m in matches {
            rule_hits += 1;
            if let Some(rule) = m.get("rule").and_then(|r| r.as_str())
                && !rule.is_empty()
                && !rules.iter().any(|r| r == rule)
            {
                rules.push(rule.to_string());
            }
            if let Some(strings) = m.get("strings").and_then(|s| s.as_array()) {
                string_hits += strings.len() as u64;
            }
        }
    }
    Ok((version, rules, rule_hits, string_hits))
}

fn parse_time_file(path: &Path) -> u64 {
    let text = fs::read_to_string(path).unwrap_or_default();
    for tok in text.split_whitespace() {
        if let Some(v) = tok.strip_prefix("MAX_RSS_KB=") {
            return v.parse::<u64>().unwrap_or(0);
        }
    }
    0
}

#[allow(clippy::too_many_arguments)]
pub fn scan(
    yr_bin: &Path,
    rules: &Path,
    dump: &Path,
    out_path: &Path,
    err_path: &Path,
    time_path: &Path,
) -> Result<YaraXScan, String> {
    let (binary_sha256, _) = sha256_file(yr_bin)?;
    let args = vec![
        "scan".to_string(),
        "-s".to_string(),
        "--output-format".to_string(),
        "json".to_string(),
        rules.to_string_lossy().into_owned(),
        dump.to_string_lossy().into_owned(),
    ];
    let t0 = Instant::now();
    let time_bin = PathBuf::from("/usr/bin/time");
    let output = if time_bin.exists() {
        let _ = fs::remove_file(time_path);
        Command::new(&time_bin)
            .arg("-f")
            .arg("TIME_SECONDS=%e MAX_RSS_KB=%M")
            .arg("-o")
            .arg(time_path)
            .arg(yr_bin)
            .args(&args)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("cannot run {}: {e}", yr_bin.display()))?
    } else {
        Command::new(yr_bin)
            .args(&args)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("cannot run {}: {e}", yr_bin.display()))?
    };
    let wall_ms = t0.elapsed().as_millis() as u64;
    let max_rss_kb = parse_time_file(time_path);
    let _ = fs::write(out_path, &output.stdout);
    let _ = fs::write(err_path, &output.stderr);
    let rc = output.status.code().unwrap_or(-1);
    let raw_text = String::from_utf8_lossy(&output.stdout).into_owned();
    let (output_sha256, output_bytes) = sha256_file(out_path)?;
    let (version, rules_matched, rule_hits, string_hits) = if rc == 0 {
        parse_json(&raw_text)?
    } else {
        ("unknown".to_string(), Vec::new(), 0, 0)
    };
    Ok(YaraXScan {
        version,
        rules_matched,
        rule_hits,
        string_hits,
        rc,
        wall_ms,
        max_rss_kb,
        binary_sha256,
        output_sha256,
        output_bytes,
        raw_text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_yara_x_json_matches_and_strings() {
        let text = r#"{
          "version": "1.25.0",
          "matches": [
            {"rule": "Twin_Benign_Beacon_Strings", "file": "/tmp/d.lime",
             "strings": [
               {"identifier": "$marker", "offset": 10, "match": "TWIN_BENIGN_BEACON_MARKER_7f3a9c"},
               {"identifier": "$proto", "offset": 20, "match": "TWIN-BENIGN-BEACON v1"}
             ]}
          ]
        }"#;
        let (v, rules, rh, sh) = parse_json(text).unwrap();
        assert_eq!(v, "1.25.0");
        assert_eq!(rules, vec!["Twin_Benign_Beacon_Strings".to_string()]);
        assert_eq!(rh, 1);
        assert_eq!(sh, 2);
        let (_, rules0, rh0, sh0) = parse_json(r#"{"version":"1.25.0","matches":[]}"#).unwrap();
        assert!(rules0.is_empty());
        assert_eq!(rh0, 0);
        assert_eq!(sh0, 0);
        assert!(parse_json("not json").is_err());
    }
}
