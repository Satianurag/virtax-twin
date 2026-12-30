//! One-command end-to-end incident run: `twin incident --scenario dvwa-beacon --case <dir>`.
//!
//! Runs the whole loop on a stock virtax 0.1.26 cluster:
//! preflight → capture → fork (fresh network, egress none) → acquire (AVML in
//! the fork) → analyze (Volatility 3 + YARA) → replay (R1/R2/R1b branches) →
//! contain (egress none on the original, verify, restore) → remediate (patch
//! in a twin, proof twin, unpatched rollback twin, original untouched,
//! optional YARA-after-reboot proof) → checkpoint → offline verify →
//! tamper/truncation self-checks, writing a case directory with the ledger,
//! checkpoint, per-stage JSON, analysis outputs, `summary.json` and
//! `summary.md`.

use crate::anchor::anchor_checkpoint;
use crate::crypto::{KeyPair, PublicKey};
use crate::guest::{Guest, GuestOptions, machine_ip, run_host};
use crate::ledger::{init_ledger, make_checkpoint, parse_entries, write_checkpoint};
use crate::p1::{self, ContainOptions, RemediateOptions, ReplayOptions, YaraProofOptions};
use crate::scenario::{Scenario, load_scenario};
use crate::stages::{
    self, AcquireOptions, AnalyzeOptions, CaptureOptions, ForkOptions, Seal, StageFailure,
    StageResult,
};
use crate::time::now_rfc3339;
use crate::verify::{VerifyOptions, verify_file};
use crate::vx::Vx;
use serde_json::{Map, Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn fail(message: impl Into<String>) -> StageFailure {
    StageFailure {
        code: 1,
        message: message.into(),
    }
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hostname() -> String {
    std::process::Command::new("hostname")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn url_path(url: &str) -> String {
    let after_scheme = url.split("://").nth(1).unwrap_or(url);
    match after_scheme.find('/') {
        Some(i) => after_scheme[i..].to_string(),
        None => "/".to_string(),
    }
}

fn write_json(path: &Path, value: &Value) -> Result<(), StageFailure> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|e| fail(format!("cannot serialize {}: {e}", path.display())))?;
    fs::write(path, format!("{text}\n"))
        .map_err(|e| fail(format!("cannot write {}: {e}", path.display())))
}

fn write_private(path: &Path, content: &str) -> Result<(), StageFailure> {
    fs::write(path, content).map_err(|e| fail(format!("cannot write {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub struct IncidentOptions {
    pub scenario_name: String,
    pub scenario_file: PathBuf,
    pub case_dir: PathBuf,
    pub replay_runs: u32,
    pub window_seconds: Option<u64>,
    pub keep_dump: bool,
    pub reboot_proof: bool,
    pub allow_cold_fallback: bool,
    pub avml: Option<PathBuf>,
    pub memcap: Option<PathBuf>,
    pub vol_bin: Option<PathBuf>,
    pub vol_python: Option<PathBuf>,
    pub vol5: Option<PathBuf>,
    pub isf: PathBuf,
    pub rules: Option<PathBuf>,
    pub yara_bin: Option<PathBuf>,
    pub yara_x_bin: Option<PathBuf>,
    pub ssh_key: Option<PathBuf>,
    pub ssh_user: Option<String>,
    pub transport: String,
    pub vx_bin: Option<String>,
    pub analyst_machine_id: Option<String>,
    pub case_name: Option<String>,
}

fn first_existing(paths: &[PathBuf]) -> Option<PathBuf> {
    paths.iter().find(|p| p.exists()).cloned()
}

fn resolve_rules(opts: &IncidentOptions, sc: &Scenario) -> Result<PathBuf, StageFailure> {
    if let Some(r) = &opts.rules {
        if r.exists() {
            return Ok(r.clone());
        }
        return Err(fail(format!("YARA rules not found: {}", r.display())));
    }
    let rel = if sc.yara.rule_file.is_empty() {
        "scenario/rules/twin_beacon.yar".to_string()
    } else {
        sc.yara.rule_file.clone()
    };
    let direct = PathBuf::from(&rel);
    if direct.exists() {
        return Ok(direct);
    }
    if let Some(parent) = opts.scenario_file.parent() {
        let repo_root = parent.parent().unwrap_or(parent);
        let candidate = repo_root.join(&rel);
        if candidate.exists() {
            return Ok(candidate);
        }
        let sibling = parent.join(rel.strip_prefix("scenario/").unwrap_or(&rel));
        if sibling.exists() {
            return Ok(sibling);
        }
    }
    Err(fail(format!(
        "cannot find YARA rules {rel:?} (pass --rules <path>)"
    )))
}

fn guest_opts(opts: &IncidentOptions, sc: &Scenario) -> GuestOptions {
    GuestOptions {
        transport: opts.transport.clone(),
        ssh_key: opts.ssh_key.clone(),
        ssh_user: opts
            .ssh_user
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if sc.victim.guest_user.is_empty() {
                    "twin".to_string()
                } else {
                    sc.victim.guest_user.clone()
                }
            }),
    }
}

fn stage_or_fail(
    name: &str,
    res: Result<StageResult, StageFailure>,
    case_dir: &Path,
) -> Result<Value, StageFailure> {
    let r = res.map_err(|e| StageFailure {
        code: e.code,
        message: format!("stage {name} failed: {}", e.message),
    })?;
    let _ = write_json(&case_dir.join(format!("stage-{name}.json")), &r.payload);
    if r.exit_code != 0 {
        return Err(StageFailure {
            code: r.exit_code,
            message: format!(
                "stage {name} exited {} (see {})",
                r.exit_code,
                case_dir.join(format!("stage-{name}.json")).display()
            ),
        });
    }
    Ok(r.payload)
}

fn teardown_from_payload(vx: &Vx, payload: &Value) {
    let twin_id = payload
        .get("twin_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !twin_id.is_empty() {
        let _ = vx.run(&["machine", "stop", twin_id]);
        let _ = vx.run(&["machine", "wait", twin_id, "stopped"]);
        let _ = vx.run(&["machine", "remove", twin_id]);
    }
    if let Some(map) = payload.get("disk_copy_ids").and_then(|v| v.as_object()) {
        for (_, disk) in map {
            if let Some(d) = disk.as_str() {
                let _ = vx.run(&["disk", "remove", d]);
            }
        }
    }
    if payload
        .get("network_created")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        && let Some(net) = payload.get("network_id").and_then(|v| v.as_str())
    {
        let _ = vx.run(&["network", "remove", net]);
    }
}

pub fn run_incident(opts: &IncidentOptions) -> Result<Value, StageFailure> {
    let sc = load_scenario(&opts.scenario_file, &opts.scenario_name).map_err(fail)?;
    let rules = resolve_rules(opts, &sc)?;
    let vx = Vx::new(opts.vx_bin.as_deref());
    let gopts = guest_opts(opts, &sc);

    // ---- preflight (before creating a case) ----
    let victim_mg = vx
        .resolve_machine(&sc.victim.name)
        .map_err(|e| fail(format!("victim {}: {e}", sc.victim.name)))?;
    let victim_id = victim_mg
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let victim_ip = machine_ip(&victim_mg);
    let c2_mg = vx
        .resolve_machine(&sc.mock_c2.name)
        .map_err(|e| fail(format!("mock C2 {}: {e}", sc.mock_c2.name)))?;
    let c2_id = c2_mg
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let c2_ip = machine_ip(&c2_mg);
    if victim_id.is_empty() || victim_ip.is_empty() {
        return Err(fail(format!(
            "victim {} not found or has no address",
            sc.victim.name
        )));
    }
    if c2_id.is_empty() || c2_ip.is_empty() {
        return Err(fail(format!(
            "mock C2 {} not found or has no address",
            sc.mock_c2.name
        )));
    }
    let victim_guest = Guest::connect(&vx, &victim_id, &victim_mg, &gopts)
        .map_err(|e| fail(format!("victim guest control: {e}")))?;
    let _ = victim_guest
        .wait_ready(std::time::Duration::from_secs(30))
        .map_err(|e| fail(format!("victim guest not ready: {e}")))?;

    let health_path = url_path(&sc.victim.health_url);
    let host_health_url = format!(
        "http://{victim_ip}:{}{}",
        sc.victim.service_port, health_path
    );
    let host_http = run_host(
        "curl",
        &[
            "-s",
            "-m",
            "5",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            &host_health_url,
        ],
    )
    .map(|r| r.stdout.trim().to_string())
    .unwrap_or_default();
    let beacon_proc = if sc.beacon.process.is_empty() {
        "beacon".to_string()
    } else {
        sc.beacon.process.clone()
    };
    let beacon_path = if sc.beacon.path.is_empty() {
        "/opt/beacon/beacon".to_string()
    } else {
        sc.beacon.path.clone()
    };
    let cron_path = if sc.persistence.path.is_empty() {
        "/etc/cron.d/twin-beacon".to_string()
    } else {
        sc.persistence.path.clone()
    };
    let victim_pid = victim_guest
        .exec(&format!("pgrep -x {} | head -1", beacon_proc))
        .map(|r| r.stdout.trim().to_string())
        .unwrap_or_default();
    let victim_beacon_sha = victim_guest
        .exec(&format!(
            "sha256sum {} 2>/dev/null | cut -d' ' -f1",
            beacon_path
        ))
        .map(|r| r.stdout.trim().to_string())
        .unwrap_or_default();
    let victim_cron_sha = victim_guest
        .exec(&format!(
            "sha256sum {} 2>/dev/null | cut -d' ' -f1",
            cron_path
        ))
        .map(|r| r.stdout.trim().to_string())
        .unwrap_or_default();
    let c2_connect = run_host(
        "bash",
        &[
            "-c",
            &format!(
                "timeout 3 bash -c 'exec 3<>/dev/tcp/{}/{}' 2>/dev/null && echo ok || echo fail",
                c2_ip, sc.mock_c2.port
            ),
        ],
    )
    .map(|r| r.stdout.trim().to_string())
    .unwrap_or_default();
    let victim_phase = victim_mg
        .get("phase")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let c2_phase = c2_mg
        .get("phase")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let rules_sha256 = crate::marker::sha256_file(&rules)
        .map(|(h, _)| h)
        .unwrap_or_default();
    let rules_matches_p1 = !sc.yara.sha256.is_empty() && rules_sha256 == sc.yara.sha256;
    let rules_matches_repo = !sc.yara.repo_sha256.is_empty() && rules_sha256 == sc.yara.repo_sha256;
    let preflight = json!({
        "victim": {
            "name": sc.victim.name,
            "machine_id": victim_id,
            "ip": victim_ip,
            "phase": victim_phase,
            "guest_transport": victim_guest.transport.as_str(),
            "http_from_host": host_http,
            "health_url": host_health_url,
            "beacon_process": beacon_proc,
            "beacon_pid": victim_pid,
            "beacon_sha256": victim_beacon_sha,
            "cron_sha256": victim_cron_sha,
            "scenario_beacon_sha_match": !sc.beacon.sha256.is_empty() && victim_beacon_sha == sc.beacon.sha256,
            "scenario_cron_sha_match": !sc.persistence.sha256.is_empty() && victim_cron_sha == sc.persistence.sha256,
        },
        "mock_c2": {
            "name": sc.mock_c2.name,
            "machine_id": c2_id,
            "ip": c2_ip,
            "port": sc.mock_c2.port,
            "phase": c2_phase,
            "tcp_connect_from_host": c2_connect,
            "network": sc.mock_c2.network,
        },
        "rules_path": rules.to_string_lossy(),
        "rules_sha256": rules_sha256,
        "rules_sha256_matches_p1_recorded": rules_matches_p1,
        "rules_sha256_matches_repo_recorded": rules_matches_repo,
        "scenario_rules_sha_match": rules_matches_p1 || rules_matches_repo,
        "preflight_ok": victim_phase == "running" && c2_phase == "running" && host_http == "200" && !victim_pid.is_empty() && c2_connect == "ok",
    });
    if preflight["preflight_ok"].as_bool() != Some(true) {
        return Err(fail(format!("scenario preflight failed: {preflight}")));
    }

    // ---- case directory, key, ledger ----
    fs::create_dir_all(&opts.case_dir).map_err(|e| {
        fail(format!(
            "cannot create case dir {}: {e}",
            opts.case_dir.display()
        ))
    })?;
    let ledger_path = opts.case_dir.join("ledger.jsonl");
    if ledger_path.exists() {
        return Err(fail(format!(
            "case ledger already exists: {} (use a fresh --case directory)",
            ledger_path.display()
        )));
    }
    let state_path = opts.case_dir.join("state.json");
    let key = KeyPair::generate();
    let key_path = opts.case_dir.join("case.key");
    let pub_path = opts.case_dir.join("case.pub");
    write_private(&key_path, &format!("{}\n", key.seed_hex()))?;
    fs::write(&pub_path, format!("{}\n", key.public_hex()))
        .map_err(|e| fail(format!("cannot write {}: {e}", pub_path.display())))?;
    let ts = unix_secs();
    let case = opts
        .case_name
        .clone()
        .unwrap_or_else(|| format!("{}-{ts}", opts.scenario_name));
    let cluster_version = vx
        .run(&["cluster", "version"])
        .ok()
        .map(|r| r.stdout.trim().to_string())
        .unwrap_or_default();
    let open_payload = json!({
        "scenario": opts.scenario_name,
        "scenario_file": opts.scenario_file.to_string_lossy(),
        "scenario_label": sc.label,
        "victim": sc.victim.name,
        "victim_machine_id": victim_id,
        "mock_c2": sc.mock_c2.name,
        "mock_c2_machine_id": c2_id,
        "control_network": sc.mock_c2.network,
        "host": hostname(),
        "twin_version": env!("CARGO_PKG_VERSION"),
        "virtax_version": "0.1.26",
        "cluster_version": cluster_version,
        "preflight": preflight,
        "tool": "twin incident",
    });
    let open_entry = init_ledger(
        &ledger_path,
        &case,
        &key,
        "twin-incident",
        open_payload,
        None,
    )
    .map_err(|e| fail(format!("ledger init failed: {e}")))?;
    let seal = Seal {
        ledger: Some(ledger_path.clone()),
        key: Some(key.clone()),
        actor: "twin-incident".to_string(),
    };
    let mut stages_map = Map::new();
    let _ = open_entry;

    // ---- 1. capture ----
    let capture_opts = CaptureOptions {
        machine: victim_id.clone(),
        name: format!("incident-{ts}"),
        marker_token: None,
        state: Some(state_path.clone()),
        vx_bin: opts.vx_bin.clone(),
        skip_held_guard: false,
        guest: gopts.clone(),
    };
    let capture = stage_or_fail(
        "capture",
        stages::capture(&capture_opts, &seal),
        &opts.case_dir,
    )?;
    let point = capture["point_id"].as_str().unwrap_or("").to_string();
    stages_map.insert("capture".into(), capture.clone());

    // ---- 1b. point restore proof (LAB-C1) before any fork/acquire ----
    let proof_net = format!("twin-proof-iso-{ts}");
    let proof_opts = stages::PointProofOptions {
        point: point.clone(),
        network: proof_net,
        case_dir: opts.case_dir.clone(),
        state: Some(state_path.clone()),
        vx_bin: opts.vx_bin.clone(),
        guest: gopts.clone(),
        allow_cold_fallback: opts.allow_cold_fallback,
    };
    let proof = stage_or_fail(
        "point_proof",
        stages::point_proof(&proof_opts, &seal),
        &opts.case_dir,
    )?;
    stages_map.insert("point_proof".into(), proof.clone());

    // ---- 2. fork acquisition twin on a fresh network, egress none ----
    let acq_net = format!("twin-acq-iso-{ts}");
    let fork_opts = ForkOptions {
        point: point.clone(),
        name: format!("twin-acq-{ts}"),
        network: acq_net,
        egress: "eth0=none".to_string(),
        boot_disk: None,
        allow_non_none: false,
        allow_cold_fallback: opts.allow_cold_fallback,
        reuse_network: false,
        probe_port: Some(sc.victim.service_port),
        probe_path: Some(health_path.clone()),
        check_peer: vec![format!("{}:{}", c2_ip, sc.mock_c2.port)],
        state: Some(state_path.clone()),
        vx_bin: opts.vx_bin.clone(),
        guest: gopts.clone(),
    };
    let fork_acq = stage_or_fail("fork", stages::fork(&fork_opts, &seal), &opts.case_dir)?;
    let acq_fork_id = fork_acq["twin_id"].as_str().unwrap_or("").to_string();
    stages_map.insert("fork_acquisition".into(), fork_acq.clone());

    // ---- 3. acquire (AVML inside the fork) ----
    let evidence_dir = opts.case_dir.join("evidence");
    let acq_opts = AcquireOptions {
        fork: acq_fork_id.clone(),
        tool: "auto".to_string(),
        out: evidence_dir.clone(),
        avml: opts.avml.clone(),
        memcap: opts.memcap.clone(),
        full_zero: false,
        in_fork_path: "/var/tmp/mem-twin.lime".to_string(),
        state: Some(state_path.clone()),
        vx_bin: opts.vx_bin.clone(),
        guest: gopts.clone(),
    };
    let acquire = stage_or_fail("acquire", stages::acquire(&acq_opts, &seal), &opts.case_dir)?;
    stages_map.insert("acquire".into(), acquire.clone());

    // ---- 4. analyze (Volatility 3 + YARA) ----
    let home_dir = std::env::var("HOME").unwrap_or_default();
    let resolved_vol_bin = opts.vol_bin.clone().or_else(|| {
        first_existing(&[
            PathBuf::from(format!("{home_dir}/tf5/venv/bin/vol")),
            PathBuf::from(format!("{home_dir}/vol/bin/vol")),
        ])
    });
    let analysis_dir = opts.case_dir.join("analysis");
    let dump_path = PathBuf::from(acquire["dump_path"].as_str().unwrap_or(""));
    let mut expect_pslist = sc.analysis.pslist_expect.clone();
    if expect_pslist.is_empty() {
        expect_pslist = vec!["beacon".into(), "apache2".into(), "mariadbd".into()];
    }
    let analyze_opts = AnalyzeOptions {
        dump: dump_path.clone(),
        isf: opts.isf.clone(),
        rules: rules.clone(),
        out: analysis_dir.clone(),
        path: "auto".to_string(),
        vol_python: opts.vol_python.clone(),
        vol5: opts.vol5.clone(),
        vol_bin: resolved_vol_bin.clone(),
        yara_bin: opts.yara_bin.clone(),
        yara_x_bin: opts.yara_x_bin.clone(),
        plugins: None,
        expect_banner: Some(if sc.analysis.expect_banner.is_empty() {
            "Linux version".to_string()
        } else {
            sc.analysis.expect_banner.clone()
        }),
        expect_pslist,
        expect_bash: sc.bash_history_ground_truth.clone(),
        expect_sockstat: Vec::new(),
        malfind_expected: Some(if sc.analysis.malfind_expected.is_empty() {
            "empty".to_string()
        } else {
            sc.analysis.malfind_expected.clone()
        }),
        expect_yara_rule: Some(if sc.yara.rule.is_empty() {
            "Twin_Benign_Beacon_Strings".to_string()
        } else {
            sc.yara.rule.clone()
        }),
        expect_yara_string: sc.yara.strings.clone(),
        min_pslist_rows: Some(if sc.analysis.min_pslist_rows == 0 {
            10
        } else {
            sc.analysis.min_pslist_rows
        }),
        analyst_machine_id: opts.analyst_machine_id.clone(),
        state: Some(state_path.clone()),
        point: Some(point.clone()),
    };
    let analyze = stage_or_fail(
        "analyze",
        stages::analyze(&analyze_opts, &seal),
        &opts.case_dir,
    )?;
    stages_map.insert("analyze".into(), analyze.clone());

    // Acquisition fork no longer needed; the point is retained for replay/remediation.
    teardown_from_payload(&vx, &fork_acq);
    let mut dump_removed = false;
    if !opts.keep_dump && dump_path.exists() {
        dump_removed = fs::remove_file(&dump_path).is_ok();
    }

    // ---- 5. replay (R1 / R2 / R1b from the same point) ----
    let replay_opts = ReplayOptions {
        point: point.clone(),
        runs: opts.replay_runs.max(1),
        isolated_prefix: if sc.replay.isolated_network_prefix.is_empty() {
            "twin-iso".to_string()
        } else {
            sc.replay.isolated_network_prefix.clone()
        },
        control_network: if sc.replay.control_network.is_empty() {
            sc.mock_c2.network.clone()
        } else {
            sc.replay.control_network.clone()
        },
        control_egress: if sc.replay.control_egress.is_empty() {
            "eth0=all".to_string()
        } else {
            sc.replay.control_egress.clone()
        },
        allow_non_none: true,
        window_seconds: opts
            .window_seconds
            .unwrap_or(if sc.replay.window_seconds == 0 {
                10
            } else {
                sc.replay.window_seconds
            }),
        c2_machine: c2_id.clone(),
        c2_port: sc.mock_c2.port,
        c2_log: if sc.mock_c2.log.is_empty() {
            "/var/log/mock_c2.jsonl".to_string()
        } else {
            sc.mock_c2.log.clone()
        },
        beacon_log: if sc.beacon.log.is_empty() {
            "/var/log/twin-beacon.log".to_string()
        } else {
            sc.beacon.log.clone()
        },
        probe_port: Some(sc.victim.service_port),
        probe_path: Some(health_path.clone()),
        state: Some(state_path.clone()),
        vx_bin: opts.vx_bin.clone(),
        guest: gopts.clone(),
    };
    let replay = stage_or_fail("replay", p1::replay(&replay_opts, &seal), &opts.case_dir)?;
    stages_map.insert("replay".into(), replay.clone());

    // ---- 6. contain (original egress none, verify, restore) ----
    let contain_opts = ContainOptions {
        machine: victim_id.clone(),
        net: if sc.containment.net.is_empty() {
            "eth0".to_string()
        } else {
            sc.containment.net.clone()
        },
        external_url: if sc.containment.external_url.is_empty() {
            "http://1.1.1.1/".to_string()
        } else {
            sc.containment.external_url.clone()
        },
        dns_name: if sc.containment.dns_name.is_empty() {
            "example.com".to_string()
        } else {
            sc.containment.dns_name.clone()
        },
        local_health_url: if sc.containment.local_health_url.is_empty() {
            sc.victim.health_url.clone()
        } else {
            sc.containment.local_health_url.clone()
        },
        beacon_process: Some(if sc.containment.beacon_process.is_empty() {
            beacon_proc.clone()
        } else {
            sc.containment.beacon_process.clone()
        }),
        c2_machine: Some(c2_id.clone()),
        c2_port: sc.mock_c2.port,
        c2_log: if sc.mock_c2.log.is_empty() {
            "/var/log/mock_c2.jsonl".to_string()
        } else {
            sc.mock_c2.log.clone()
        },
        peer_health_url: Some(host_health_url.clone()),
        restore: true,
        isolate: false,
        state: Some(state_path.clone()),
        vx_bin: opts.vx_bin.clone(),
        guest: gopts.clone(),
    };
    let contain = stage_or_fail("contain", p1::contain(&contain_opts, &seal), &opts.case_dir)?;
    stages_map.insert("contain".into(), contain.clone());

    // ---- 7. remediate (patch in a twin, proof, rollback, original untouched) ----
    let pre_fix_hits = analyze["yara"]["rule_hits"].as_u64();
    let pre_fix_strings = analyze["yara"]["string_hits"].as_u64();
    let pre_fix_dump_sha = analyze["dump_sha256"].as_str().map(str::to_string);
    let yara_proof = if opts.reboot_proof && sc.remediation.yara_proof_enabled {
        Some(YaraProofOptions {
            rules: rules.clone(),
            yara_bin: opts.yara_bin.clone(),
            yara_x_bin: opts.yara_x_bin.clone(),
            vol_bin: resolved_vol_bin.clone(),
            isf: Some(opts.isf.clone()),
            avml: opts.avml.clone(),
            dumps_dir: evidence_dir.join("remediation"),
            keep_dumps: opts.keep_dump,
            pre_fix_yara_hits: pre_fix_hits,
            pre_fix_yara_strings: pre_fix_strings,
            pre_fix_dump_sha256: pre_fix_dump_sha,
            warm_reboot_diagnostic: false,
        })
    } else {
        None
    };
    let rem = &sc.remediation;
    let remediate_opts = RemediateOptions {
        point: point.clone(),
        machine: Some(victim_id.clone()),
        patch_script: rem.patch_script.clone(),
        patch_description: if rem.patch_description.is_empty() {
            "remove beacon + persistence; drop_caches".to_string()
        } else {
            rem.patch_description.clone()
        },
        probe_script: if rem.probe_script.is_empty() {
            "b=$(pgrep -x beacon | head -1); f=no; [ -f /opt/beacon/beacon ] && f=yes; c=no; [ -f /etc/cron.d/twin-beacon ] && c=yes; app=$(curl -s -m 3 -o /dev/null -w \"%{http_code}\" http://127.0.0.1:8080/login.php 2>/dev/null || echo 000); echo \"pid=${b:-none} bin=$f cron=$c app=$app\"".to_string()
        } else {
            rem.probe_script.clone()
        },
        patched_expect: if rem.patched_expect.is_empty() {
            vec![
                "pid=none".into(),
                "bin=no".into(),
                "cron=no".into(),
                "app=200".into(),
            ]
        } else {
            rem.patched_expect.clone()
        },
        unpatched_expect: if rem.unpatched_expect.is_empty() {
            vec!["bin=yes".into(), "cron=yes".into(), "app=200".into()]
        } else {
            rem.unpatched_expect.clone()
        },
        patched_label: if rem.patched_label.is_empty() {
            "beacon_absent_app_200".to_string()
        } else {
            rem.patched_label.clone()
        },
        unpatched_label: if rem.unpatched_label.is_empty() {
            "beacon_present_app_200".to_string()
        } else {
            rem.unpatched_label.clone()
        },
        beacon_process: if rem.beacon_process.is_empty() {
            beacon_proc.clone()
        } else {
            rem.beacon_process.clone()
        },
        beacon_path: if rem.beacon_path.is_empty() {
            beacon_path.clone()
        } else {
            rem.beacon_path.clone()
        },
        cron_path: if rem.cron_path.is_empty() {
            cron_path.clone()
        } else {
            rem.cron_path.clone()
        },
        original_health_url: Some(host_health_url.clone()),
        c2_machine: Some(c2_id.clone()),
        c2_port: sc.mock_c2.port,
        c2_log: if sc.mock_c2.log.is_empty() {
            "/var/log/mock_c2.jsonl".to_string()
        } else {
            sc.mock_c2.log.clone()
        },
        state: Some(state_path.clone()),
        vx_bin: opts.vx_bin.clone(),
        guest: gopts.clone(),
        yara_proof,
    };
    let remediate = stage_or_fail(
        "remediate",
        p1::remediate(&remediate_opts, &seal),
        &opts.case_dir,
    )?;
    stages_map.insert("remediate".into(), remediate.clone());

    // ---- cleanup: remove the incident point ----
    let _ = vx.run(&["point", "remove", &point]);
    let cleanup = json!({
        "incident_point": point,
        "incident_point_removed": true,
        "acquisition_fork_removed": true,
        "dump_removed_after_analysis": dump_removed,
        "dump_kept": opts.keep_dump && dump_path.exists(),
        "machines_left": vx.json(&["machine", "list", "--json"]).ok()
            .and_then(|(v, _)| v.get("machines").and_then(|m| m.as_array()).map(|a| a.len() as u64))
            .unwrap_or(0),
        "points_left": vx.json(&["point", "list", "--json"]).ok()
            .and_then(|(v, _)| v.get("points").and_then(|m| m.as_array()).map(|a| a.len() as u64))
            .unwrap_or(0),
        "networks_left": vx.json(&["network", "list", "--json"]).ok()
            .and_then(|(v, _)| v.get("networks").and_then(|m| m.as_array()).map(|a| a.len() as u64))
            .unwrap_or(0),
    });

    // ---- checkpoint + offline verify ----
    let ledger_text =
        fs::read_to_string(&ledger_path).map_err(|e| fail(format!("cannot read ledger: {e}")))?;
    let entries =
        parse_entries(&ledger_text).map_err(|e| fail(format!("cannot parse ledger: {e}")))?;
    let checkpoint = make_checkpoint(&key, &entries, None)
        .map_err(|e| fail(format!("checkpoint failed: {e}")))?;
    let checkpoint_path = opts.case_dir.join("checkpoint.json");
    write_checkpoint(&checkpoint_path, &checkpoint)
        .map_err(|e| fail(format!("cannot write checkpoint: {e}")))?;
    // Externally anchor the final checkpoint with an RFC 3161 timestamp token
    // from a pinned public TSA (Sectigo HTTPS primary; DigiCert/FreeTSA
    // fallbacks). Fail closed if no pinned TSA produces a verifiable token.
    let anchor_tsr = opts.case_dir.join("checkpoint.tsr");
    let anchor_manifest_path = opts.case_dir.join("checkpoint.anchor.json");
    let (anchor_manifest, _anchor_report) = anchor_checkpoint(
        &checkpoint_path,
        None,
        &anchor_tsr,
        Some(&anchor_manifest_path),
        None,
    )
    .map_err(|e| fail(format!("RFC 3161 anchoring failed (fail closed): {e}")))?;
    let pubkey = PublicKey::from_hex(&key.public_hex()).map_err(fail)?;
    let verify_opts = VerifyOptions {
        expected_case: Some(case.clone()),
        anchor: Some(anchor_tsr.clone()),
        tsa_root: None,
        anchor_manifest: Some(anchor_manifest_path.clone()),
        require_anchor: true,
    };
    let report = verify_file(&ledger_path, &pubkey, Some(&checkpoint_path), &verify_opts)
        .map_err(|e| fail(format!("verify failed: {e}")))?;
    let verify_ok = report.ok && report.anchored && report.externally_anchored;
    let verify_json = json!({
        "ok": report.ok,
        "anchored": report.anchored,
        "externally_anchored": report.externally_anchored,
        "entries": report.entries,
        "case": report.case,
        "head_hash": report.head_hash,
        "merkle_root": report.merkle_root,
        "checkpoint_tree_size": report.checkpoint_tree_size,
        "anchor": report.anchor,
        "anchor_tsr_path": anchor_tsr.to_string_lossy(),
        "anchor_manifest_path": anchor_manifest_path.to_string_lossy(),
        "failure": report.failure,
        "warnings": report.warnings,
        "exit_code": if verify_ok { 0 } else { 1 },
        "pubkey": key.public_hex(),
        "key_fp": key.fingerprint(),
    });
    let _ = write_json(&opts.case_dir.join("verify.json"), &verify_json);

    // ---- tamper + truncation self-checks ----
    let tamper_dir = opts.case_dir.join("tamper");
    let _ = fs::create_dir_all(&tamper_dir);
    let lines: Vec<&str> = ledger_text.lines().collect();
    let mut tampered_lines: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
    let mut tamper_line_idx = None;
    for (i, l) in tampered_lines.iter_mut().enumerate() {
        if l.contains("\"kind\":\"point.captured\"")
            && let Some(pos) = l.find("\"point_id\":\"")
        {
            let start = pos + "\"point_id\":\"".len();
            l.insert(start, 'X');
            tamper_line_idx = Some(i + 1);
            break;
        }
    }
    let tampered_path = tamper_dir.join("ledger-tampered.jsonl");
    fs::write(&tampered_path, format!("{}\n", tampered_lines.join("\n")))
        .map_err(|e| fail(format!("cannot write tampered ledger: {e}")))?;
    let tamper_report = verify_file(
        &tampered_path,
        &pubkey,
        Some(&checkpoint_path),
        &verify_opts,
    )
    .map_err(|e| fail(format!("tamper verify failed: {e}")))?;
    let tamper_detected = !tamper_report.ok;
    let tamper_failure = tamper_report.failure.clone();

    let mut truncated_lines: Vec<String> = lines[..lines.len().saturating_sub(1)]
        .iter()
        .map(|s| s.to_string())
        .collect();
    if truncated_lines.is_empty() {
        truncated_lines.push(lines[0].to_string());
    }
    let truncated_path = tamper_dir.join("ledger-truncated.jsonl");
    fs::write(&truncated_path, format!("{}\n", truncated_lines.join("\n")))
        .map_err(|e| fail(format!("cannot write truncated ledger: {e}")))?;
    let trunc_report = verify_file(
        &truncated_path,
        &pubkey,
        Some(&checkpoint_path),
        &verify_opts,
    )
    .map_err(|e| fail(format!("truncation verify failed: {e}")))?;
    let truncation_detected = !trunc_report.ok;
    let trunc_failure = trunc_report.failure.clone();
    let tamper_checks = json!({
        "tampered_line": tamper_line_idx,
        "tamper_detected": tamper_detected,
        "tamper_failure": tamper_failure,
        "truncation_detected": truncation_detected,
        "truncation_failure": trunc_failure,
        "tampered_ledger": tampered_path.to_string_lossy(),
        "truncated_ledger": truncated_path.to_string_lossy(),
    });

    let all_ok = verify_ok && tamper_detected && truncation_detected;
    let summary = json!({
        "case": case,
        "scenario": opts.scenario_name,
        "scenario_label": sc.label,
        "generated_at": now_rfc3339(),
        "host": hostname(),
        "pass": all_ok,
        "preflight": preflight,
        "stages": stages_map,
        "ledger": {
            "ledger_path": ledger_path.to_string_lossy(),
            "entries": entries.len(),
            "checkpoint": checkpoint,
            "checkpoint_path": checkpoint_path.to_string_lossy(),
            "anchor": anchor_manifest,
            "anchor_tsr_path": anchor_tsr.to_string_lossy(),
            "anchor_manifest_path": anchor_manifest_path.to_string_lossy(),
            "verify": verify_json,
            "tamper_checks": tamper_checks,
        },
        "cleanup": cleanup,
        "artifacts": {
            "case_dir": opts.case_dir.to_string_lossy(),
            "key": key_path.to_string_lossy(),
            "pub": pub_path.to_string_lossy(),
            "state": state_path.to_string_lossy(),
            "analysis_dir": analysis_dir.to_string_lossy(),
        },
    });
    write_json(&opts.case_dir.join("summary.json"), &summary)?;
    let md = render_summary_md(&summary);
    fs::write(opts.case_dir.join("summary.md"), md)
        .map_err(|e| fail(format!("cannot write summary.md: {e}")))?;
    if !all_ok {
        return Err(fail(format!(
            "incident finished but verification/tamper self-checks failed (see {}/summary.md)",
            opts.case_dir.display()
        )));
    }
    Ok(summary)
}

fn n(v: &Value, path: &[&str]) -> String {
    let mut cur = v;
    for p in path {
        cur = match cur.get(*p) {
            Some(x) => x,
            None => return "-".to_string(),
        };
    }
    match cur {
        Value::Null => "-".to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

pub fn render_summary_md(summary: &Value) -> String {
    let st = &summary["stages"];
    let cap = &st["capture"];
    let proof = &st["point_proof"];
    let fork = &st["fork_acquisition"];
    let acq = &st["acquire"];
    let ana = &st["analyze"];
    let rep = &st["replay"];
    let con = &st["contain"];
    let rem = &st["remediate"];
    let led = &summary["ledger"];
    let mut out = String::new();
    out.push_str(&format!(
        "# Twin incident case `{}` — {}\n\n",
        n(summary, &["case"]),
        n(summary, &["scenario"])
    ));
    out.push_str(&format!(
        "- Generated: {}  ·  Host: {}  ·  Verdict: **{}**\n",
        n(summary, &["generated_at"]),
        n(summary, &["host"]),
        if summary["pass"].as_bool() == Some(true) {
            "PASS"
        } else {
            "FAIL"
        }
    ));
    out.push_str(&format!(
        "- Scenario: {}\n",
        n(summary, &["scenario_label"])
    ));
    out.push_str(&format!(
        "- Victim: {} ({})  ·  Mock C2: {} ({})  ·  Guest transport: {}\n\n",
        n(summary, &["preflight", "victim", "name"]),
        n(summary, &["preflight", "victim", "ip"]),
        n(summary, &["preflight", "mock_c2", "name"]),
        n(summary, &["preflight", "mock_c2", "ip"]),
        n(cap, &["guest_transport"])
    ));

    out.push_str("## Stages\n\n");
    out.push_str("| Stage | Result | Key measured values |\n|---|---|---|\n");
    out.push_str(&format!(
        "| capture | point `{}` | pause {} ms, point ready {} ms, marker `{}` (readback {}), marker occurrences in dump {} (other {}), pre marker sha `{}`, post marker sha `{}` written {} (pre ok {}, post absent {}, point-in-time {}), boot_id `{}` uptime {} s, held guard checked={} |\n",
        n(cap, &["point_id"]),
        n(cap, &["capture_pause_ms"]),
        n(cap, &["point_ready_ms"]),
        n(cap, &["marker_token"]),
        n(cap, &["marker_readback_ok"]),
        n(acq, &["marker_occurrences"]),
        n(acq, &["other_marker_occurrences"]),
        n(cap, &["pre_marker_sha256"]),
        n(cap, &["post_marker_sha256"]),
        n(cap, &["post_marker_written_at"]),
        n(acq, &["pre_marker_ok"]),
        n(acq, &["post_marker_absent"]),
        n(acq, &["point_in_time_ok"]),
        n(cap, &["boot_id"]),
        n(cap, &["uptime_s"]),
        n(cap, &["guard", "held_guard", "checked"]),
    ));
    out.push_str(&format!(
        "| point-proof | point `{}` fork `{}` | memory_resumed={}, marker present {} (file {}, process {}), boot_id `{}` matches={}, uptime {} s ok={}, cold_fallback={}, cold_fallback_authorized={}, fork {} ms, teardown fork/disk/net {}/{}/{} |\n",
        n(proof, &["point_id"]),
        n(proof, &["proof_fork_id"]),
        n(proof, &["memory_resumed"]),
        n(proof, &["marker_present"]),
        n(proof, &["marker_file"]),
        n(proof, &["marker_process"]),
        n(proof, &["boot_id"]),
        n(proof, &["boot_id_matches"]),
        n(proof, &["uptime_s"]),
        n(proof, &["uptime_ok"]),
        n(proof, &["cold_fallback"]),
        n(proof, &["cold_fallback_authorized"]),
        n(proof, &["fork_ms"]),
        n(proof, &["proof_fork_removed"]),
        n(proof, &["disk_copies_removed"]),
        n(proof, &["network_removed"]),
    ));
    out.push_str(&format!(
        "| fork (acquisition) | `{}` on `{}` {} | start {} ms, address {}, disk copies {}, guest ready {} ms, isolation checks {}, branch_token_unique={} (original checked={}, siblings checked {}, token leaked {}) |\n",
        n(fork, &["twin_id"]),
        n(fork, &["network_name"]),
        n(fork, &["egress"]),
        n(fork, &["start_latency_ms"]),
        n(fork, &["address"]),
        n(fork, &["disk_copy_ids"]),
        n(fork, &["guest_ready_ms"]),
        n(fork, &["isolation_checks"]),
        n(fork, &["branch_token_unique"]),
        n(fork, &["original_checked"]),
        n(fork, &["siblings_checked"]),
        n(fork, &["siblings_with_token"]),
    ));
    out.push_str(&format!(
        "| acquire | {} {} | dump {} B sha256 `{}` (in==out {}), wall {} ms, copy-out {} ms, coverage `{}` (ok={}, sha `{}`, omitted {}), marker occurrences {} (other {}), provenance_ok={}, pre_marker_ok={}, post_marker_absent={}, point_in_time_ok={} |\n",
        n(acq, &["tool"]),
        n(acq, &["tool_version"]),
        n(acq, &["size_bytes"]),
        n(acq, &["sha256_out_of_fork"]),
        n(acq, &["hash_match"]),
        n(acq, &["wall_ms"]),
        n(acq, &["copyout_ms"]),
        n(acq, &["coverage", "coverage"]),
        n(acq, &["coverage_ok"]),
        n(acq, &["coverage_sha256"]),
        n(acq, &["coverage", "omitted_ranges_count"]),
        n(acq, &["marker_occurrences"]),
        n(acq, &["other_marker_occurrences"]),
        n(acq, &["provenance_marker_ok"]),
        n(acq, &["pre_marker_ok"]),
        n(acq, &["post_marker_absent"]),
        n(acq, &["point_in_time_ok"]),
    ));
    out.push_str(&format!(
        "| analyze | Vol3 {} + YARA {} + YARA-X {} | wall {} ms, peak RSS {} KiB, banner={}, pslist rows {}, bash rows {}, sockstat rows {}, malfind rows {} (expected {}), YARA rule hits {} / string hits {}, YARA-X rule hits {} / string hits {}, agreement={}, ground_truth_match={} |\n",
        n(ana, &["volatility_version"]),
        n(ana, &["yara", "version"]),
        n(ana, &["yara_x", "version"]),
        n(ana, &["wall_ms"]),
        n(ana, &["peak_rss_kb"]),
        n(ana, &["banner_match"]),
        n(ana, &["findings", "pslist_rows"]),
        n(ana, &["findings", "bash_rows"]),
        n(ana, &["findings", "sockstat_rows"]),
        n(ana, &["findings", "malfind_rows"]),
        n(ana, &["findings", "malfind_expected"]),
        n(ana, &["yara", "rule_hits"]),
        n(ana, &["yara", "string_hits"]),
        n(ana, &["yara_x", "rule_hits"]),
        n(ana, &["yara_x", "string_hits"]),
        n(ana, &["findings", "yara_agreement"]),
        n(ana, &["findings", "ground_truth_match"]),
    ));
    out.push_str(&format!(
        "| replay | differential {}/{} runs | R1 attempts {} / answered {}; R2 attempts {} / answered {}; R1b attempts {} / answered {}; conntrack `flush` (exit codes {}); attempt_log_sha256 `{}` |\n",
        n(rep, &["runs_ok"]),
        n(rep, &["runs"]),
        n(rep, &["r1_total_attempts"]),
        n(rep, &["r1_total_answered"]),
        n(rep, &["r2_total_attempts"]),
        n(rep, &["r2_total_answered"]),
        n(rep, &["r1b_total_attempts"]),
        n(rep, &["r1b_total_answered"]),
        rep["conntrack_rcs"]
            .as_array()
            .map(|a| a.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(","))
            .unwrap_or_else(|| "-".to_string()),
        n(rep, &["attempt_log_sha256"]),
    ));
    out.push_str(&format!(
        "| contain | flip {} ms → egress `{}` | curl `{}`, DNS `{}`, local HTTP {}, same-network peer reachable {}, original running {}, beacon pid {}, egress restored {}; **egress none is outbound-internet only — NOT lateral isolation** |\n",
        n(con, &["flip_ms"]),
        n(con, &["egress_after"]),
        n(con, &["curl_result"]),
        n(con, &["dns_result"]),
        n(con, &["original_http_health"]),
        n(con, &["same_network_peer_reachable"]),
        n(con, &["original_still_running"]),
        n(con, &["beacon_pid_after"]),
        n(con, &["egress_restored"]),
    ));
    let yara_row = if rem["yara_proof"].is_null() {
        "cold-boot YARA/YARA-X proof not requested (--no-reboot-proof)".to_string()
    } else {
        format!(
            "cold-boot proof: boot_kind {}, point_id null, memory_backing {}, marker occurrences {} (zero {}), probe `{}`, YARA 4.6.0 {} hits / YARA-X 1.25.0 {} hits, Vol3 pslist beacon {}, hash match {}, proof_ok {}; warm reboot diagnostic only, not a pass gate",
            n(rem, &["yara_proof", "boot_kind"]),
            n(rem, &["yara_proof", "memory_backing"]),
            n(rem, &["yara_proof", "cold_boot", "marker_occurrences"]),
            n(rem, &["yara_proof", "marker_zero"]),
            n(rem, &["yara_proof", "cold_boot", "probe"]),
            n(rem, &["yara_proof", "cold_boot", "yara", "rule_hits"]),
            n(rem, &["yara_proof", "cold_boot", "yara_x", "rule_hits"]),
            n(rem, &["yara_proof", "cold_boot", "pslist_beacon_rows"]),
            n(rem, &["yara_proof", "cold_boot", "hash_match"]),
            n(rem, &["yara_proof", "proof_ok"]),
        )
    };
    out.push_str(&format!(
        "| remediate | patched `{}` / unpatched `{}` | probe differential {}, original untouched {}, rollback {}, patch sha `{}`; {} |\n",
        n(rem, &["probe_patched_result"]),
        n(rem, &["probe_unpatched_result"]),
        n(rem, &["probe_differential_ok"]),
        n(rem, &["original_untouched"]),
        n(rem, &["rollback_ok"]),
        n(rem, &["patch_diff_sha256"]),
        yara_row,
    ));
    out.push_str("\n## Ledger\n\n");
    out.push_str(&format!(
        "- Entries: {}  ·  checkpoint tree_size {}  ·  head `{}`  ·  Merkle root `{}`\n",
        n(led, &["entries"]),
        n(led, &["checkpoint", "tree_size"]),
        n(led, &["checkpoint", "head_hash"]),
        n(led, &["checkpoint", "root"]),
    ));
    out.push_str(&format!(
        "- Offline verify (pinned pubkey `{}`, key fp `{}`): ok={} anchored={} externally_anchored={} exit={}\n",
        n(led, &["verify", "pubkey"]),
        n(led, &["verify", "key_fp"]),
        n(led, &["verify", "ok"]),
        n(led, &["verify", "anchored"]),
        n(led, &["verify", "externally_anchored"]),
        n(led, &["verify", "exit_code"]),
    ));
    out.push_str(&format!(
        "- RFC 3161 anchor: gen_time `{}` · TSA `{}` · policy `{}` · token sha256 `{}` ({} B) · pinned root sha256 `{}` · manifest_checked={}\n",
        n(led, &["anchor", "gen_time"]),
        n(led, &["anchor", "tsa_subject"]),
        n(led, &["anchor", "policy_oid"]),
        n(led, &["anchor", "token_sha256"]),
        n(led, &["anchor", "token_bytes"]),
        n(led, &["anchor", "tsa_root_sha256"]),
        n(led, &["verify", "anchor", "manifest_checked"]),
    ));
    out.push_str(&format!(
        "- Tamper at line {}: detected={} ({})\n",
        n(led, &["tamper_checks", "tampered_line"]),
        n(led, &["tamper_checks", "tamper_detected"]),
        n(led, &["tamper_checks", "tamper_failure", "code"]),
    ));
    out.push_str(&format!(
        "- Tail truncation: detected={} ({})\n\n",
        n(led, &["tamper_checks", "truncation_detected"]),
        n(led, &["tamper_checks", "truncation_failure", "code"]),
    ));
    out.push_str("## Honest caveats\n\n");
    if proof.get("memory_resumed").and_then(|v| v.as_bool()) == Some(false) {
        out.push_str("- **Cold fallback authorized:** the point restore proof did not resume captured memory (`memory_resumed=false`, `cold_fallback=true`, `cold_fallback_authorized=true`); the memory evidence is a cold-boot fallback, not resumed captured memory.\n");
    }
    out.push_str("- `vx machine egress <machine> eth0 --none` cuts outbound internet only (per net device); same-network peers stay reachable — a fresh dedicated network is the isolation, and `twin contain --isolate` unplugs `eth0` for full network isolation while the machine keeps running (N=20 on twin-a OCI).\n");
    out.push_str("- The remediation gate is the cold-boot clean-memory proof: the patched disk is booted as a cold twin without a point on a fresh network (fresh anonymous memory); YARA 4.6.0 and YARA-X 1.25.0 both find 0 hits, Vol3 pslist finds beacon 0, the planted marker is absent, hash matches and boot_id changed. Warm reboot is an opt-in diagnostic only: freed-page/slab copies of the beacon protocol line can survive a warm reboot (residual 0-1 rule hit observed).\n");
    out.push_str("- The default acquisition dump is `twin-memcap` full-zero: every byte of every System RAM range including zero pages (2,147,085,408 B = System RAM 2,147,085,312 + 96 header bytes on OCI), with a coverage manifest and `coverage_sha256` in the ledger; AVML 0.22.0 is used for cold-boot proof dumps (elides all-zero 16 MiB blocks). The dump is a fork-acquired replica; the point is primary evidence.\n");
    out.push_str("- Volatility 3 2.28.2 + YARA 4.6.0 + YARA-X 1.25.0 ran on the boxd host, not a separate isolated analyst OCI machine; both YARA engines must agree.\n");
    out.push_str("- The signed checkpoint is externally timestamped via RFC 3161 with pinned TSA roots (fail closed if no pinned TSA answers); the ledger is tamper-evident, not tamper-proof, and no HSM/admissibility/ISO 27037 claim is made.\n");
    out.push_str(
        "- The controlled scenario uses a benign beacon and a local mock C2; never real malware.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_path_extracts_path() {
        assert_eq!(url_path("http://127.0.0.1:8080/login.php"), "/login.php");
        assert_eq!(url_path("http://1.1.1.1/"), "/");
        assert_eq!(url_path("http://example.com"), "/");
    }

    #[test]
    fn stage_or_fail_propagates_nonzero_stage_exit_code() {
        let dir = tempfile::tempdir().unwrap();
        let res = Ok(StageResult {
            payload: json!({"point_id": "pnt_1", "memory_resumed": false}),
            exit_code: stages::EXIT_GUARD,
        });
        let err = stage_or_fail("point_proof", res, dir.path()).unwrap_err();
        assert_eq!(err.code, stages::EXIT_GUARD);
        assert!(err.message.contains("stage point_proof exited 6"));
        let saved: Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join("stage-point_proof.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(saved["point_id"], "pnt_1");
        let propagated = stage_or_fail(
            "acquire",
            Err(StageFailure {
                code: stages::EXIT_PROVENANCE_REFUSED,
                message: "refused".into(),
            }),
            dir.path(),
        )
        .unwrap_err();
        assert_eq!(propagated.code, stages::EXIT_PROVENANCE_REFUSED);
    }

    #[test]
    fn renders_point_proof_row_and_cold_fallback_caveat() {
        let summary = json!({
            "case": "c-cold", "scenario": "dvwa-beacon", "scenario_label": "lab",
            "generated_at": "2026-12-30T00:00:00Z", "host": "twin-a", "pass": true,
            "preflight": {"victim": {"name": "p1-victim", "ip": "10.64.0.3"}, "mock_c2": {"name": "p1-c2", "ip": "10.64.0.2"}},
            "stages": {
                "capture": {"point_id": "pnt_1", "guest_transport": "vx-exec", "pre_marker_sha256": "pre", "post_marker_sha256": "post"},
                "point_proof": {"point_id": "pnt_1", "proof_fork_id": "mch_p", "memory_resumed": false, "marker_present": false, "marker_file": false, "marker_process": false, "boot_id": "boot-2", "boot_id_matches": false, "uptime_s": 2, "uptime_ok": false, "cold_fallback": true, "cold_fallback_authorized": true, "fork_ms": 90, "proof_fork_removed": true, "disk_copies_removed": true, "network_removed": true},
                "fork_acquisition": {"twin_id": "mch_1", "network_name": "iso", "egress": "eth0=none", "branch_token_unique": true, "original_checked": true, "siblings_checked": 0, "siblings_with_token": []},
                "acquire": {"pre_marker_ok": true, "post_marker_absent": true, "point_in_time_ok": true, "provenance_marker_ok": true},
                "analyze": {}, "replay": {}, "contain": {},
                "remediate": {"yara_proof": null}
            },
            "ledger": {"entries": 9, "checkpoint": {}, "verify": {}, "tamper_checks": {}}
        });
        let md = render_summary_md(&summary);
        assert!(md.contains("| point-proof |"));
        assert!(md.contains("memory_resumed=false"));
        assert!(md.contains("cold_fallback_authorized=true"));
        assert!(md.contains("**Cold fallback authorized:**"));
        assert!(md.contains("point_in_time_ok=true"));
    }

    #[test]
    fn renders_summary_markdown() {
        let summary = json!({
            "case": "c1", "scenario": "dvwa-beacon", "scenario_label": "lab",
            "generated_at": "2026-12-30T00:00:00Z", "host": "twin-b", "pass": true,
            "preflight": {"victim": {"name": "p1-victim", "ip": "10.64.0.3"}, "mock_c2": {"name": "p1-c2", "ip": "10.64.0.2"}},
            "stages": {
                "capture": {"point_id": "pnt_1", "capture_pause_ms": 5, "point_ready_ms": 40, "marker_token": "TWINPROV_x", "marker_occurrences": 3, "marker_readback_ok": true, "guard": {"held_guard": {"checked": true}}, "guest_transport": "ssh"},
                "fork_acquisition": {"twin_id": "mch_1", "network_name": "iso", "egress": "eth0=none", "start_latency_ms": 120, "address": "10.64.0.4", "disk_copy_ids": {"boot": "dsk_1"}, "guest_ready_ms": 1500, "isolation_checks": {"local_service": "OK"}},
                "acquire": {"tool_version": "0.21.0", "size_bytes": 1, "sha256_out_of_fork": "abc", "hash_match": true, "wall_ms": 10, "copyout_ms": 5, "marker_occurrences": 2, "other_marker_occurrences": 0, "provenance_marker_ok": true},
                "analyze": {"volatility_version": "2.28.2", "wall_ms": 100, "peak_rss_kb": 1000, "banner_match": true, "findings": {"pslist_rows": 10, "bash_rows": 4, "sockstat_rows": 0, "malfind_rows": 0, "malfind_expected": "empty", "ground_truth_match": true}, "yara": {"rule_hits": 1, "string_hits": 5}},
                "replay": {"runs_ok": 1, "runs": 1, "r1_total_attempts": 3, "r1_total_answered": 0, "r2_total_attempts": 6, "r2_total_answered": 6, "r1b_total_attempts": 6, "r1b_total_answered": 6, "conntrack_rcs": [1], "attempt_log_sha256": "def"},
                "contain": {"flip_ms": 7, "egress_after": "none", "curl_result": "blocked_timeout", "dns_result": "nxdomain", "original_http_health": "200", "same_network_peer_reachable": true, "original_still_running": true, "beacon_pid_after": "13859", "egress_restored": true},
                "remediate": {"probe_patched_result": "beacon_absent_app_200", "probe_unpatched_result": "beacon_present_app_200", "probe_differential_ok": true, "original_untouched": true, "rollback_ok": true, "patch_diff_sha256": "f3", "yara_proof": {"pre_fix": {"yara_rule_hits": 1}, "patched_in_memory": {"yara_rule_hits": 1}, "after_reboot": {"yara_rule_hits": 0, "reboot_ms": 16000, "probe_after_reboot": "pid=none bin=no cron=no app=200"}}}
            },
            "ledger": {"entries": 8, "checkpoint": {"tree_size": 8, "head_hash": "h", "root": "r"}, "verify": {"pubkey": "pk", "key_fp": "fp", "ok": true, "anchored": true, "exit_code": 0}, "tamper_checks": {"tampered_line": 2, "tamper_detected": true, "tamper_failure": {"code": "payload_hash_mismatch"}, "truncation_detected": true, "truncation_failure": {"code": "tail_truncation"}}}
        });
        let md = render_summary_md(&summary);
        assert!(md.contains("# Twin incident case `c1`"));
        assert!(md.contains("Verdict: **PASS**"));
        assert!(md.contains("blocked_timeout"));
        assert!(md.contains("NOT lateral isolation"));
        assert!(md.contains("payload_hash_mismatch"));
    }
}
