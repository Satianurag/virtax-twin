//! End-to-end CLI round-trip: keygen -> init -> append -> checkpoint -> verify,
//! plus cross-checking against the independent Python reference verifier.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_twin");

fn run(args: &[String]) -> Output {
    Command::new(BIN).args(args).output().expect("run twin")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn reference_script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("scripts")
        .join("verify_reference.py")
}

fn run_reference(args: &[String]) -> Output {
    Command::new("python3")
        .arg(reference_script())
        .args(args)
        .output()
        .expect("run python3 scripts/verify_reference.py")
}

struct Case {
    dir: TempDir,
    ledger: PathBuf,
    checkpoint: PathBuf,
    pubkey: String,
}

fn build_case() -> Case {
    let dir = tempfile::tempdir().expect("tempdir");
    let prefix = dir.path().join("keys").join("case-1");
    let out = run(&[
        "keygen".into(),
        "--out".into(),
        prefix.display().to_string(),
    ]);
    assert_eq!(code(&out), 0, "stderr={}", stderr(&out));
    let key_path = PathBuf::from(format!("{}.key", prefix.display()));
    let pub_path = PathBuf::from(format!("{}.pub", prefix.display()));
    assert!(key_path.exists() && pub_path.exists());
    let pubkey = fs::read_to_string(&pub_path).unwrap().trim().to_string();
    assert_eq!(pubkey.len(), 64);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "key file must be 0600");
    }

    let pubkey_cmd = run(&[
        "pubkey".into(),
        "--key".into(),
        key_path.display().to_string(),
    ]);
    assert_eq!(code(&pubkey_cmd), 0);
    assert!(stdout(&pubkey_cmd).contains(&format!("pubkey={pubkey}")));

    let ledger = dir.path().join("case").join("ledger.jsonl");
    let out = run(&[
        "ledger".into(),
        "init".into(),
        "--ledger".into(),
        ledger.display().to_string(),
        "--case".into(),
        "incident-1".into(),
        "--key".into(),
        key_path.display().to_string(),
        "--payload".into(),
        "{\"cluster_version\":\"0.1.26\",\"note\":\"scaffold roundtrip\"}".into(),
        "--time".into(),
        "2026-12-30T00:00:00Z".into(),
    ]);
    assert_eq!(code(&out), 0, "stderr={}", stderr(&out));
    assert!(stdout(&out).contains("APPENDED seq=0 kind=case.open"));

    let steps = [
        (
            "point.captured",
            "{\"point_id\":\"p-1\",\"machine\":\"victim\"}",
        ),
        (
            "fork.created",
            "{\"twin_id\":\"t-1\",\"point_id\":\"p-1\",\"egress\":\"eth0=none\"}",
        ),
        ("acquisition", "{\"tool\":\"avml\",\"sha256\":\"deadbeef\"}"),
        ("analysis", "{\"volatility\":\"3\",\"yara_hits\":1}"),
    ];
    for (i, (kind, payload)) in steps.iter().enumerate() {
        let out = run(&[
            "ledger".into(),
            "append".into(),
            "--ledger".into(),
            ledger.display().to_string(),
            "--key".into(),
            key_path.display().to_string(),
            "--kind".into(),
            (*kind).into(),
            "--payload".into(),
            (*payload).into(),
            "--time".into(),
            format!("2026-12-30T00:00:0{}Z", i + 1),
        ]);
        assert_eq!(code(&out), 0, "stderr={}", stderr(&out));
        assert!(stdout(&out).contains(&format!("APPENDED seq={}", i + 1)));
    }

    let checkpoint = dir.path().join("case").join("checkpoint.json");
    let out = run(&[
        "ledger".into(),
        "checkpoint".into(),
        "--ledger".into(),
        ledger.display().to_string(),
        "--key".into(),
        key_path.display().to_string(),
        "--out".into(),
        checkpoint.display().to_string(),
        "--time".into(),
        "2026-12-30T00:00:09Z".into(),
    ]);
    assert_eq!(code(&out), 0, "stderr={}", stderr(&out));
    assert!(stdout(&out).contains("CHECKPOINT case=incident-1 tree_size=5"));

    Case {
        dir,
        ledger,
        checkpoint,
        pubkey,
    }
}

#[test]
fn cli_roundtrip_and_show_and_proof() {
    let case = build_case();
    let out = run(&[
        "verify".into(),
        "--ledger".into(),
        case.ledger.display().to_string(),
        "--pubkey".into(),
        format!(
            "@{}",
            case.dir.path().join("keys").join("case-1.pub").display()
        ),
        "--checkpoint".into(),
        case.checkpoint.display().to_string(),
    ]);
    assert_eq!(code(&out), 0, "stderr={}", stderr(&out));
    assert!(stdout(&out).contains("VERIFIED case=incident-1 entries=5"));

    let show = run(&[
        "ledger".into(),
        "show".into(),
        "--ledger".into(),
        case.ledger.display().to_string(),
        "--json".into(),
    ]);
    assert_eq!(code(&show), 0);
    let entries: Value = serde_json::from_str(&stdout(&show)).unwrap();
    assert_eq!(entries.as_array().unwrap().len(), 5);
    assert_eq!(entries[0]["kind"], "case.open");
    assert_eq!(entries[4]["kind"], "analysis");

    let proof_out = case.dir.path().join("proof-2.json");
    let proof = run(&[
        "ledger".into(),
        "proof".into(),
        "--ledger".into(),
        case.ledger.display().to_string(),
        "--seq".into(),
        "2".into(),
        "--out".into(),
        proof_out.display().to_string(),
    ]);
    assert_eq!(code(&proof), 0, "stderr={}", stderr(&proof));
    let proof_json: Value = serde_json::from_str(&fs::read_to_string(&proof_out).unwrap()).unwrap();
    assert_eq!(proof_json["seq"], 2);
    assert_eq!(proof_json["tree_size"], 5);
    assert_eq!(proof_json["path"].as_array().unwrap().len(), 3);
    // Root in the proof equals the root in the checkpoint.
    let cp: Value = serde_json::from_str(&fs::read_to_string(&case.checkpoint).unwrap()).unwrap();
    assert_eq!(proof_json["root"], cp["root"]);
}

#[test]
fn reference_verifier_accepts_clean_ledger_and_rejects_tamper() {
    let case = build_case();
    let args = vec![
        "--ledger".to_string(),
        case.ledger.display().to_string(),
        "--pubkey".to_string(),
        format!(
            "@{}",
            case.dir.path().join("keys").join("case-1.pub").display()
        ),
        "--checkpoint".to_string(),
        case.checkpoint.display().to_string(),
    ];
    let out = run_reference(&args);
    assert_eq!(
        code(&out),
        0,
        "stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stdout(&out).contains("REFERENCE-VERIFIED"),
        "{}",
        stdout(&out)
    );

    // Tamper payload of entry seq 2 (line 3) and check the independent verifier fails at the exact entry.
    let text = fs::read_to_string(&case.ledger).unwrap();
    let tampered = text.replacen("\"twin_id\":\"t-1\"", "\"twin_id\":\"t-X\"", 1);
    assert_ne!(text, tampered);
    let tampered_path = case.dir.path().join("tampered.jsonl");
    fs::write(&tampered_path, &tampered).unwrap();
    let out = run_reference(&[
        "--ledger".into(),
        tampered_path.display().to_string(),
        "--pubkey".into(),
        case.pubkey.clone(),
        "--checkpoint".into(),
        case.checkpoint.display().to_string(),
    ]);
    assert_eq!(
        code(&out),
        1,
        "stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    let err = stderr(&out);
    assert!(err.contains("line=3 "), "{err}");
    assert!(err.contains("seq=2 "), "{err}");
    assert!(err.contains("payload_hash_mismatch"), "{err}");

    // Truncate the tail and check the independent verifier reports tail truncation.
    let truncated: String = text.lines().take(4).map(|l| format!("{l}\n")).collect();
    let truncated_path = case.dir.path().join("truncated.jsonl");
    fs::write(&truncated_path, truncated).unwrap();
    let out = run_reference(&[
        "--ledger".into(),
        truncated_path.display().to_string(),
        "--pubkey".into(),
        case.pubkey.clone(),
        "--checkpoint".into(),
        case.checkpoint.display().to_string(),
    ]);
    assert_eq!(
        code(&out),
        1,
        "stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert!(stderr(&out).contains("tail_truncation"), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("missing seq 4..4"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn stages_are_real_fork_guard_refuses_open_egress_and_p1_is_real() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state.json");

    let capture = run(&[
        "capture".into(),
        "--machine".into(),
        "victim".into(),
        "--name".into(),
        "incident-1".into(),
        "--state".into(),
        state.display().to_string(),
        "--vx".into(),
        "/nonexistent/vx".into(),
        "--json".into(),
    ]);
    assert_ne!(
        code(&capture),
        0,
        "capture must be a real stage, not a plan"
    );
    assert!(
        stderr(&capture).contains("cannot run"),
        "{}",
        stderr(&capture)
    );

    let fork = run(&[
        "fork".into(),
        "--point".into(),
        "p-1".into(),
        "--name".into(),
        "acq-1".into(),
        "--network".into(),
        "net-twin".into(),
        "--egress".into(),
        "eth0=all".into(),
        "--vx".into(),
        "/nonexistent/vx".into(),
    ]);
    assert_eq!(code(&fork), 2);
    assert!(
        stderr(&fork).contains("refusing to fork"),
        "{}",
        stderr(&fork)
    );

    let fork_ok = run(&[
        "fork".into(),
        "--point".into(),
        "p-1".into(),
        "--name".into(),
        "acq-1".into(),
        "--network".into(),
        "net-twin".into(),
        "--egress".into(),
        "eth0=none".into(),
        "--state".into(),
        state.display().to_string(),
        "--vx".into(),
        "/nonexistent/vx".into(),
    ]);
    assert_ne!(code(&fork_ok), 4, "fork is no longer a stub plan");
    assert!(
        stderr(&fork_ok).contains("cannot run"),
        "{}",
        stderr(&fork_ok)
    );

    let replay = run(&[
        "replay".into(),
        "--point".into(),
        "p-1".into(),
        "--control-network".into(),
        "replay-open".into(),
        "--allow-non-none".into(),
        "--c2-machine".into(),
        "p1-c2".into(),
        "--state".into(),
        state.display().to_string(),
        "--vx".into(),
        "/nonexistent/vx".into(),
        "--json".into(),
    ]);
    assert_ne!(code(&replay), 4, "P1 replay is no longer a stub plan");
    assert!(
        stderr(&replay).contains("cannot run"),
        "{}",
        stderr(&replay)
    );

    let contain = run(&[
        "contain".into(),
        "--machine".into(),
        "victim".into(),
        "--vx".into(),
        "/nonexistent/vx".into(),
        "--json".into(),
    ]);
    assert_ne!(code(&contain), 4, "P1 contain is no longer a stub plan");
    assert!(
        stderr(&contain).contains("cannot run"),
        "{}",
        stderr(&contain)
    );

    let remediate = run(&[
        "remediate".into(),
        "--point".into(),
        "p-1".into(),
        "--vx".into(),
        "/nonexistent/vx".into(),
        "--json".into(),
    ]);
    assert_ne!(code(&remediate), 4, "P1 remediate is no longer a stub plan");
    assert!(
        stderr(&remediate).contains("cannot run"),
        "{}",
        stderr(&remediate)
    );

    let replay_no_opt_in = run(&[
        "replay".into(),
        "--point".into(),
        "p-1".into(),
        "--control-network".into(),
        "replay-open".into(),
        "--c2-machine".into(),
        "p1-c2".into(),
        "--vx".into(),
        "/nonexistent/vx".into(),
    ]);
    assert_eq!(
        code(&replay_no_opt_in),
        2,
        "R2 negative control requires --allow-non-none"
    );
    assert!(
        stderr(&replay_no_opt_in).contains("allow-non-none"),
        "{}",
        stderr(&replay_no_opt_in)
    );
}

#[test]
fn marker_check_accepts_target_and_refuses_missing_or_other() {
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("state.json");
    let state = serde_json::json!({
        "markers": {
            "mch_a": {
                "machine": "mch_a",
                "token": "TWINPROV_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "planted_at": "2026-12-30T00:00:00Z",
                "pid": 1,
                "file": "/dev/shm/twin-provenance-x",
                "readback_ok": true
            }
        },
        "points": {},
        "forks": {},
        "acquisitions": {}
    });
    fs::write(&state_path, state.to_string()).unwrap();

    let dump = dir.path().join("dump.bin");
    fs::write(&dump, b"....TWINPROV_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa....").unwrap();
    let ok = run(&[
        "marker-check".into(),
        "--dump".into(),
        dump.display().to_string(),
        "--state".into(),
        state_path.display().to_string(),
        "--machine".into(),
        "mch_a".into(),
        "--json".into(),
    ]);
    assert_eq!(code(&ok), 0, "stderr={}", stderr(&ok));
    let p: Value = serde_json::from_str(&stdout(&ok)).unwrap();
    assert_eq!(p["provenance_marker_ok"], Value::Bool(true));
    assert_eq!(p["marker_occurrences"], 1);

    let wrong = dir.path().join("wrong.bin");
    fs::write(&wrong, b"no marker here").unwrap();
    let refused = run(&[
        "marker-check".into(),
        "--dump".into(),
        wrong.display().to_string(),
        "--state".into(),
        state_path.display().to_string(),
        "--machine".into(),
        "mch_a".into(),
        "--json".into(),
    ]);
    assert_eq!(code(&refused), 5);
    let p2: Value = serde_json::from_str(&stdout(&refused)).unwrap();
    assert_eq!(p2["provenance_marker_ok"], Value::Bool(false));

    let state2 = serde_json::json!({
        "markers": {
            "mch_a": {
                "machine": "mch_a",
                "token": "TWINPROV_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "planted_at": "2026-12-30T00:00:00Z",
                "pid": 1,
                "file": "/dev/shm/twin-provenance-x",
                "readback_ok": true
            },
            "mch_b": {
                "machine": "mch_b",
                "token": "TWINPROV_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "planted_at": "2026-12-30T00:00:00Z",
                "pid": 2,
                "file": "/dev/shm/twin-provenance-y",
                "readback_ok": true
            }
        },
        "points": {},
        "forks": {},
        "acquisitions": {}
    });
    let state2_path = dir.path().join("state2.json");
    fs::write(&state2_path, state2.to_string()).unwrap();
    let both = dir.path().join("both.bin");
    fs::write(
        &both,
        b"TWINPROV_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa TWINPROV_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    )
    .unwrap();
    let refused2 = run(&[
        "marker-check".into(),
        "--dump".into(),
        both.display().to_string(),
        "--state".into(),
        state2_path.display().to_string(),
        "--machine".into(),
        "mch_a".into(),
        "--json".into(),
    ]);
    assert_eq!(code(&refused2), 5);
    let p3: Value = serde_json::from_str(&stdout(&refused2)).unwrap();
    assert_eq!(p3["provenance_marker_ok"], Value::Bool(false));
    assert_eq!(p3["other_marker_occurrences"], 1);
}

#[test]
fn ledger_bench_reports_local_scope() {
    let out = run(&[
        "ledger".into(),
        "bench".into(),
        "--entries".into(),
        "25".into(),
    ]);
    assert_eq!(code(&out), 0, "stderr={}", stderr(&out));
    let summary: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(summary["entries"], 25);
    assert_eq!(summary["verify_ok"], Value::Bool(true));
    assert!(
        summary["scope"]
            .as_str()
            .unwrap()
            .contains("not-tier1-evidence")
    );
}
