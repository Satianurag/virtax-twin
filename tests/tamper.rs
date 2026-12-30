//! Tamper suite for the Virtax Twin evidence ledger and offline verifier.
//!
//! Every case mutates a sealed 6-entry case ledger in a specific way and asserts
//! that `twin verify` fails at the exact line / seq with the exact failure code,
//! or (for the unanchored case) reports that truncation cannot be detected
//! without an out-of-band checkpoint.

use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;
use virtax_twin::crypto::KeyPair;
use virtax_twin::ledger::{
    Entry, ZERO_HASH, compute_entry_hash, compute_payload_hash, entry_line, entry_sig_message,
    make_checkpoint, make_entry, write_checkpoint,
};

const BIN: &str = env!("CARGO_BIN_EXE_twin");

struct Fixture {
    dir: TempDir,
    ledger: PathBuf,
    checkpoint: PathBuf,
    key: KeyPair,
    pubkey: String,
    entries: Vec<Entry>,
}

impl Fixture {
    fn new(n: u64) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let ledger = dir.path().join("ledger.jsonl");
        let checkpoint = dir.path().join("checkpoint.json");
        let key = KeyPair::generate();
        let mut prev = ZERO_HASH.to_string();
        let mut entries = Vec::new();
        for i in 0..n {
            let kind = match i {
                0 => "case.open",
                1 => "point.captured",
                2 => "fork.created",
                3 => "acquisition",
                4 => "analysis",
                _ => "replay",
            };
            let entry = make_entry(
                &key,
                "case-tamper",
                i,
                &prev,
                "2026-12-30T00:00:00Z",
                kind,
                "operator",
                json!({"step": i, "note": "sealed value", "n": i}),
            )
            .expect("make entry");
            prev = entry.entry_hash.clone();
            entries.push(entry);
        }
        let text: String = entries
            .iter()
            .map(|e| entry_line(e).expect("entry line"))
            .collect();
        fs::write(&ledger, text).expect("write ledger");
        let cp = make_checkpoint(&key, &entries, Some("2026-12-30T00:00:10Z")).expect("checkpoint");
        write_checkpoint(&checkpoint, &cp).expect("write checkpoint");
        let pubkey = key.public_hex();
        Self {
            dir,
            ledger,
            checkpoint,
            key,
            pubkey,
            entries,
        }
    }

    fn lines(&self) -> Vec<String> {
        fs::read_to_string(&self.ledger)
            .expect("read ledger")
            .lines()
            .map(|l| l.to_string())
            .collect()
    }

    fn write_variant(&self, name: &str, lines: &[String]) -> PathBuf {
        let path = self.dir.path().join(name);
        let mut text = lines
            .iter()
            .map(|l| l.trim_end_matches('\n'))
            .collect::<Vec<_>>()
            .join("\n");
        text.push('\n');
        fs::write(&path, text).expect("write variant");
        path
    }

    fn verify(
        &self,
        ledger: &Path,
        checkpoint: Option<&Path>,
        pubkey: &str,
        extra: &[&str],
    ) -> Output {
        let mut args: Vec<String> = vec![
            "verify".into(),
            "--ledger".into(),
            ledger.display().to_string(),
            "--pubkey".into(),
            pubkey.into(),
        ];
        if let Some(cp) = checkpoint {
            args.push("--checkpoint".into());
            args.push(cp.display().to_string());
        }
        for e in extra {
            args.push((*e).to_string());
        }
        run(&args)
    }
}

fn run(args: &[String]) -> Output {
    Command::new(BIN).args(args).output().expect("run twin")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn flip_first_hex(s: &str) -> String {
    let mut chars: Vec<char> = s.chars().collect();
    chars[0] = if chars[0] == '0' { '1' } else { '0' };
    chars.into_iter().collect()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn assert_fails_at(
    o: &Output,
    expected_code: &str,
    expected_line: Option<usize>,
    expected_seq: Option<u64>,
) {
    assert_eq!(
        code(o),
        1,
        "expected exit 1, stdout={} stderr={}",
        stdout(o),
        stderr(o)
    );
    let err = stderr(o);
    assert!(
        err.contains(&format!("code={expected_code}")),
        "expected code={expected_code}, stderr={err}"
    );
    if let Some(line) = expected_line {
        assert!(
            err.contains(&format!("line={line} ")),
            "expected line={line}, stderr={err}"
        );
    }
    if let Some(seq) = expected_seq {
        assert!(
            err.contains(&format!("seq={seq} ")),
            "expected seq={seq}, stderr={err}"
        );
    }
}

#[test]
fn clean_ledger_verifies_anchored() {
    let f = Fixture::new(6);
    let out = f.verify(&f.ledger, Some(&f.checkpoint), &f.pubkey, &[]);
    assert_eq!(code(&out), 0, "stderr={}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("VERIFIED"), "{text}");
    assert!(text.contains("entries=6"), "{text}");
    assert!(text.contains("checkpoint_tree_size=6"), "{text}");

    // `twin ledger verify` is the same command.
    let out = run(&[
        "ledger".into(),
        "verify".into(),
        "--ledger".into(),
        f.ledger.display().to_string(),
        "--pubkey".into(),
        f.pubkey.clone(),
        "--checkpoint".into(),
        f.checkpoint.display().to_string(),
    ]);
    assert_eq!(code(&out), 0, "stderr={}", stderr(&out));
}

#[test]
fn edit_payload_byte_fails_at_exact_entry() {
    let f = Fixture::new(6);
    let mut lines = f.lines();
    lines[3] = lines[3].replace("\"note\":\"sealed value\"", "\"note\":\"sealed Xalue\"");
    assert_ne!(lines[3], f.lines()[3], "mutation must change the line");
    let path = f.write_variant("edited-payload.jsonl", &lines);
    let out = f.verify(&path, Some(&f.checkpoint), &f.pubkey, &[]);
    assert_fails_at(&out, "payload_hash_mismatch", Some(4), Some(3));
    assert!(stderr(&out).contains("payload was modified after sealing"));
}

#[test]
fn edit_kind_byte_fails_at_exact_entry() {
    let f = Fixture::new(6);
    let mut lines = f.lines();
    lines[2] = lines[2].replace("\"kind\":\"fork.created\"", "\"kind\":\"fork.createX\"");
    let path = f.write_variant("edited-kind.jsonl", &lines);
    let out = f.verify(&path, Some(&f.checkpoint), &f.pubkey, &[]);
    assert_fails_at(&out, "entry_hash_mismatch", Some(3), Some(2));
}

#[test]
fn edit_signature_byte_fails_at_exact_entry() {
    let f = Fixture::new(6);
    let mut lines = f.lines();
    let mut value: Value = serde_json::from_str(&lines[2]).expect("json");
    let sig = value["sig"].as_str().expect("sig").to_string();
    value["sig"] = Value::String(flip_first_hex(&sig));
    lines[2] = serde_json::to_string(&value).expect("json");
    let path = f.write_variant("edited-sig.jsonl", &lines);
    let out = f.verify(&path, Some(&f.checkpoint), &f.pubkey, &[]);
    assert_fails_at(&out, "signature_invalid", Some(3), Some(2));
}

#[test]
fn reorder_entries_fails_at_first_out_of_order_line() {
    let f = Fixture::new(6);
    let mut lines = f.lines();
    lines.swap(2, 3);
    let path = f.write_variant("reordered.jsonl", &lines);
    let out = f.verify(&path, Some(&f.checkpoint), &f.pubkey, &[]);
    assert_fails_at(&out, "seq_mismatch", Some(3), Some(3));
}

#[test]
fn delete_middle_entry_fails_at_gap() {
    let f = Fixture::new(6);
    let mut lines = f.lines();
    lines.remove(2);
    let path = f.write_variant("deleted-middle.jsonl", &lines);
    let out = f.verify(&path, Some(&f.checkpoint), &f.pubkey, &[]);
    assert_fails_at(&out, "seq_mismatch", Some(3), Some(3));
}

#[test]
fn duplicate_last_entry_fails_at_exact_line() {
    let f = Fixture::new(6);
    let mut lines = f.lines();
    let last = lines[5].clone();
    lines.push(last);
    let path = f.write_variant("duplicated-last.jsonl", &lines);
    let out = f.verify(&path, Some(&f.checkpoint), &f.pubkey, &[]);
    assert_fails_at(&out, "seq_mismatch", Some(7), Some(5));
}

#[test]
fn truncate_tail_fails_with_checkpoint() {
    let f = Fixture::new(6);
    let mut lines = f.lines();
    lines.pop();
    let path = f.write_variant("truncated-tail.jsonl", &lines);
    let out = f.verify(&path, Some(&f.checkpoint), &f.pubkey, &[]);
    assert_eq!(code(&out), 1, "stderr={}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("code=tail_truncation"), "{err}");
    assert!(err.contains("ledger has 5 entries"), "{err}");
    assert!(err.contains("checkpoint commits to 6 entries"), "{err}");
    assert!(err.contains("missing seq 5..5"), "{err}");
}

#[test]
fn truncate_tail_without_checkpoint_is_unanchored() {
    let f = Fixture::new(6);
    let mut lines = f.lines();
    lines.pop();
    let path = f.write_variant("truncated-unanchored.jsonl", &lines);
    let out = f.verify(&path, None, &f.pubkey, &[]);
    assert_eq!(
        code(&out),
        3,
        "stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    assert!(text.contains("UNANCHORED"), "{text}");
    assert!(text.contains("tail truncation is not detectable"), "{text}");

    let out = f.verify(&path, None, &f.pubkey, &["--allow-unanchored"]);
    assert_eq!(code(&out), 0, "stderr={}", stderr(&out));
    assert!(stdout(&out).contains("OK (unanchored)"));
}

#[test]
fn resign_with_wrong_key_fails_at_entry_zero_and_pinning_is_why() {
    let f = Fixture::new(6);
    let attacker = KeyPair::generate();
    let mut prev = ZERO_HASH.to_string();
    let mut entries = Vec::new();
    let mut lines = Vec::new();
    for i in 0..6u64 {
        let entry = make_entry(
            &attacker,
            "case-tamper",
            i,
            &prev,
            "2026-12-30T00:00:00Z",
            "test.event",
            "operator",
            json!({"i": i}),
        )
        .expect("entry");
        prev = entry.entry_hash.clone();
        lines.push(entry_line(&entry).expect("line"));
        entries.push(entry);
    }
    let ledger = f.write_variant("attacker-resigned.jsonl", &lines);
    let cp = make_checkpoint(&attacker, &entries, Some("2026-12-30T00:00:11Z")).expect("cp");
    let cp_path = f.dir.path().join("attacker-checkpoint.json");
    write_checkpoint(&cp_path, &cp).expect("write cp");

    // Pinned key is the original case key: the attacker's re-signed chain fails at entry 0.
    let out = f.verify(&ledger, Some(&cp_path), &f.pubkey, &[]);
    assert_fails_at(&out, "key_mismatch", Some(1), Some(0));

    // With the attacker's own key pinned, their forged ledger is self-consistent —
    // which is exactly why the public key must be pinned out-of-band.
    let out = f.verify(&ledger, Some(&cp_path), &attacker.public_hex(), &[]);
    assert_eq!(code(&out), 0, "stderr={}", stderr(&out));
    assert!(stdout(&out).contains("VERIFIED"));
}

#[test]
fn tamper_and_resign_with_real_key_is_caught_by_checkpoint() {
    let f = Fixture::new(6);
    let mut entries = f.entries.clone();
    entries[2].payload = json!({"step": 2, "note": "rewritten value", "n": 2});
    entries[2].payload_hash = compute_payload_hash(&entries[2].payload).expect("payload hash");
    let mut prev = entries[1].entry_hash.clone();
    for entry in entries.iter_mut().skip(2) {
        entry.prev = prev.clone();
        entry.entry_hash = compute_entry_hash(
            &entry.case,
            entry.seq,
            &entry.prev,
            &entry.time,
            &entry.kind,
            &entry.actor,
            &entry.payload_hash,
        )
        .expect("entry hash");
        let msg = entry_sig_message(&entry.entry_hash).expect("sig msg");
        entry.sig = f.key.sign_hex(&msg);
        entry.key = f.key.public_hex();
        prev = entry.entry_hash.clone();
    }
    let lines: Vec<String> = entries
        .iter()
        .map(|e| entry_line(e).expect("line"))
        .collect();
    let path = f.write_variant("keyholder-rewrite.jsonl", &lines);

    // The chain itself is valid under the real key (the key holder rewrote history)...
    let unanchored = f.verify(&path, None, &f.pubkey, &["--allow-unanchored"]);
    assert_eq!(code(&unanchored), 0, "stderr={}", stderr(&unanchored));
    // ...but the checkpoint from before the rewrite still catches it.
    let out = f.verify(&path, Some(&f.checkpoint), &f.pubkey, &[]);
    assert_eq!(code(&out), 1, "stderr={}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("code=history_rewritten"), "{err}");
    assert!(err.contains("checkpoint head_hash mismatch"), "{err}");
}

#[test]
fn forged_append_signed_with_wrong_key_fails_at_exact_line() {
    let f = Fixture::new(6);
    let attacker = KeyPair::generate();
    let last = f.entries.last().expect("last");
    let forged = make_entry(
        &attacker,
        &last.case,
        6,
        &last.entry_hash,
        "2026-12-30T00:00:01Z",
        "sealed.forged",
        "operator",
        json!({"forged": true}),
    )
    .expect("forged");
    let mut lines = f.lines();
    lines.push(entry_line(&forged).expect("line"));
    let path = f.write_variant("forged-append.jsonl", &lines);
    let out = f.verify(&path, Some(&f.checkpoint), &f.pubkey, &[]);
    assert_fails_at(&out, "key_mismatch", Some(7), Some(6));
}

#[test]
fn wrong_pinned_pubkey_fails_at_entry_zero() {
    let f = Fixture::new(6);
    let other = KeyPair::generate();
    let out = f.verify(&f.ledger, Some(&f.checkpoint), &other.public_hex(), &[]);
    assert_fails_at(&out, "key_mismatch", Some(1), Some(0));
}

#[test]
fn tampered_checkpoint_body_and_signature_fail() {
    let f = Fixture::new(6);
    let original: Value =
        serde_json::from_str(&fs::read_to_string(&f.checkpoint).unwrap()).unwrap();

    // (a) edit the checkpoint body (root) -> checkpoint_hash mismatch
    let mut body_edit = original.clone();
    let root = body_edit["root"].as_str().unwrap().to_string();
    body_edit["root"] = Value::String(flip_first_hex(&root));
    let cp_body = f.dir.path().join("cp-body-tampered.json");
    fs::write(&cp_body, serde_json::to_string(&body_edit).unwrap()).unwrap();
    let out = f.verify(&f.ledger, Some(&cp_body), &f.pubkey, &[]);
    assert_eq!(code(&out), 1, "stderr={}", stderr(&out));
    assert!(
        stderr(&out).contains("code=checkpoint_hash_mismatch"),
        "{}",
        stderr(&out)
    );

    // (b) edit the checkpoint signature -> checkpoint_signature_invalid
    let mut sig_edit = original.clone();
    let sig = sig_edit["sig"].as_str().unwrap().to_string();
    sig_edit["sig"] = Value::String(flip_first_hex(&sig));
    let cp_sig = f.dir.path().join("cp-sig-tampered.json");
    fs::write(&cp_sig, serde_json::to_string(&sig_edit).unwrap()).unwrap();
    let out = f.verify(&f.ledger, Some(&cp_sig), &f.pubkey, &[]);
    assert_eq!(code(&out), 1, "stderr={}", stderr(&out));
    assert!(
        stderr(&out).contains("code=checkpoint_signature_invalid"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn checkpoint_from_longer_ledger_detects_truncation_naming_missing_seq() {
    let f7 = Fixture::new(7);
    let mut lines = f7.lines();
    lines.pop();
    let truncated = f7.write_variant("six-of-seven.jsonl", &lines);
    let out = f7.verify(&truncated, Some(&f7.checkpoint), &f7.pubkey, &[]);
    assert_eq!(code(&out), 1, "stderr={}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("code=tail_truncation"), "{err}");
    assert!(err.contains("missing seq 6..6"), "{err}");
}

#[test]
fn ledger_longer_than_checkpoint_is_rejected() {
    let f = Fixture::new(6);
    let out = run(&[
        "ledger".into(),
        "append".into(),
        "--ledger".into(),
        f.ledger.display().to_string(),
        "--key".into(),
        f.dir.path().join("unused.key").display().to_string(),
        "--kind".into(),
        "x".into(),
        "--payload".into(),
        "{}".into(),
    ]);
    // No key file exists -> usage error, ledger untouched (sanity check that append did not run).
    assert_eq!(code(&out), 2);

    // Append a valid entry with the real key through the library helper path via CLI key file.
    let key_path = f.dir.path().join("case.key");
    fs::write(&key_path, format!("{}\n", f.key.seed_hex())).unwrap();
    let out = run(&[
        "ledger".into(),
        "append".into(),
        "--ledger".into(),
        f.ledger.display().to_string(),
        "--key".into(),
        key_path.display().to_string(),
        "--kind".into(),
        "late.entry".into(),
        "--payload".into(),
        "{\"late\":true}".into(),
    ]);
    assert_eq!(code(&out), 0, "stderr={}", stderr(&out));
    let out = f.verify(&f.ledger, Some(&f.checkpoint), &f.pubkey, &[]);
    assert_eq!(code(&out), 1, "stderr={}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("code=ledger_longer_than_checkpoint"), "{err}");
    assert!(err.contains("entries seq 6..6 are not covered"), "{err}");
}

#[test]
fn corrupt_json_line_fails_at_exact_line() {
    let f = Fixture::new(6);
    let mut lines = f.lines();
    let half = lines[2].len() / 2;
    lines[2].truncate(half);
    let path = f.write_variant("corrupt-json.jsonl", &lines);
    let out = f.verify(&path, Some(&f.checkpoint), &f.pubkey, &[]);
    assert_eq!(code(&out), 1, "stderr={}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("code=invalid_json"), "{err}");
    assert!(err.contains("line=3 "), "{err}");
}

#[test]
fn json_report_on_failure_is_machine_readable() {
    let f = Fixture::new(6);
    let mut lines = f.lines();
    lines[3] = lines[3].replace("\"note\":\"sealed value\"", "\"note\":\"sealed Xalue\"");
    let path = f.write_variant("edited-json-report.jsonl", &lines);
    let out = f.verify(&path, Some(&f.checkpoint), &f.pubkey, &["--json"]);
    assert_eq!(code(&out), 1);
    let report: Value = serde_json::from_str(&stdout(&out)).expect("json report");
    assert_eq!(report["ok"], Value::Bool(false));
    assert_eq!(report["exit_code"], json!(1));
    assert_eq!(report["failure"]["code"], json!("payload_hash_mismatch"));
    assert_eq!(report["failure"]["line"], json!(4));
    assert_eq!(report["failure"]["seq"], json!(3));
}

#[test]
fn float_payload_is_rejected_on_append() {
    let f = Fixture::new(6);
    let key_path = f.dir.path().join("case.key");
    fs::write(&key_path, format!("{}\n", f.key.seed_hex())).unwrap();
    let out = run(&[
        "ledger".into(),
        "append".into(),
        "--ledger".into(),
        f.ledger.display().to_string(),
        "--key".into(),
        key_path.display().to_string(),
        "--kind".into(),
        "bad.payload".into(),
        "--payload".into(),
        "{\"x\":1.5}".into(),
    ]);
    assert_eq!(
        code(&out),
        2,
        "stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    let err = stderr(&out);
    assert!(err.contains("floating-point"), "{err}");
}

#[test]
fn append_refuses_tampered_ledger() {
    let f = Fixture::new(6);
    let key_path = f.dir.path().join("case.key");
    fs::write(&key_path, format!("{}\n", f.key.seed_hex())).unwrap();
    let mut lines = f.lines();
    lines[1] = lines[1].replace("\"note\":\"sealed value\"", "\"note\":\"sealed Xalue\"");
    let tampered = f.write_variant("append-to-tampered.jsonl", &lines);
    let out = run(&[
        "ledger".into(),
        "append".into(),
        "--ledger".into(),
        tampered.display().to_string(),
        "--key".into(),
        key_path.display().to_string(),
        "--kind".into(),
        "x".into(),
        "--payload".into(),
        "{}".into(),
    ]);
    assert_eq!(
        code(&out),
        2,
        "stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("refusing to append"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn case_option_mismatch_fails() {
    let f = Fixture::new(6);
    let out = f.verify(
        &f.ledger,
        Some(&f.checkpoint),
        &f.pubkey,
        &["--case", "other-case"],
    );
    assert_fails_at(&out, "case_mismatch", Some(1), Some(0));
}

// ---------------------------------------------------------------------------
// RFC 3161 external anchor cases (fixtures under tests/fixtures/anchor)
// ---------------------------------------------------------------------------

const ANCHOR_SEED: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn anchor_fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/anchor")
}

fn verify_anchor_fixture(extra: &[String]) -> Output {
    let dir = anchor_fixture_dir();
    let pubkey = fs::read_to_string(dir.join("case.pub")).expect("fixture pubkey");
    let mut args: Vec<String> = vec![
        "verify".into(),
        "--ledger".into(),
        dir.join("ledger.jsonl").display().to_string(),
        "--pubkey".into(),
        pubkey.trim().to_string(),
        "--checkpoint".into(),
        dir.join("checkpoint.json").display().to_string(),
    ];
    args.extend(extra.iter().cloned());
    run(&args)
}

#[test]
fn anchor_fixture_verifies_offline_externally_anchored() {
    let dir = anchor_fixture_dir();
    let tsr = dir.join("checkpoint.tsr");
    let manifest = dir.join("checkpoint.anchor.json");
    let out = verify_anchor_fixture(&[
        "--anchor".into(),
        tsr.display().to_string(),
        "--anchor-manifest".into(),
        manifest.display().to_string(),
        "--require-anchor".into(),
        "--json".into(),
    ]);
    assert_eq!(
        code(&out),
        0,
        "stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    let report: Value = serde_json::from_str(&stdout(&out)).expect("json report");
    assert_eq!(report["ok"], Value::Bool(true));
    assert_eq!(report["anchored"], Value::Bool(true));
    assert_eq!(report["externally_anchored"], Value::Bool(true));
    assert_eq!(report["exit_code"], json!(0));
    assert_eq!(report["anchor"]["kind"], json!("rfc3161"));
    assert_eq!(report["anchor"]["hash_alg"], json!("sha256"));
    assert_eq!(report["anchor"]["manifest_checked"], Value::Bool(true));
    assert!(
        report["anchor"]["tsa_subject"]
            .as_str()
            .unwrap_or("")
            .contains("Sectigo")
    );
    assert_eq!(
        report["anchor"]["tsa_root_sha256"],
        json!("e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2")
    );
    assert_eq!(report["warnings"].as_array().map(|a| a.len()), Some(0));

    // Checkpoint-only verification keeps its exit 0 and adds the
    // external_anchor_absent warning.
    let out = verify_anchor_fixture(&["--json".into()]);
    assert_eq!(code(&out), 0, "stderr={}", stderr(&out));
    let report: Value = serde_json::from_str(&stdout(&out)).expect("json report");
    assert_eq!(report["ok"], Value::Bool(true));
    assert_eq!(report["externally_anchored"], Value::Bool(false));
    assert!(
        report["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("external_anchor_absent"))
    );
}

#[test]
fn anchor_mutated_token_fails_anchor_signature_invalid() {
    let dir = anchor_fixture_dir();
    let mut bytes = fs::read(dir.join("checkpoint.tsr")).expect("read token");
    let idx = bytes.len() - 40;
    bytes[idx] ^= 0x01;
    let tmp = tempfile::tempdir().expect("tempdir");
    let bad = tmp.path().join("mutated.tsr");
    fs::write(&bad, &bytes).expect("write mutated token");
    let out = verify_anchor_fixture(&[
        "--anchor".into(),
        bad.display().to_string(),
        "--require-anchor".into(),
    ]);
    assert_eq!(
        code(&out),
        1,
        "stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("code=anchor_signature_invalid"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn anchor_unpinned_root_and_unpinned_tsa_fail_chain_untrusted() {
    let dir = anchor_fixture_dir();
    let out = verify_anchor_fixture(&[
        "--anchor".into(),
        dir.join("checkpoint.tsr").display().to_string(),
        "--tsa-root".into(),
        dir.join("unpinned-root.pem").display().to_string(),
    ]);
    assert_eq!(code(&out), 1, "stderr={}", stderr(&out));
    assert!(
        stderr(&out).contains("code=anchor_chain_untrusted"),
        "{}",
        stderr(&out)
    );

    // A token signed by an unpinned TSA over the right checkpoint hash is
    // rejected against the pinned roots.
    let out = verify_anchor_fixture(&[
        "--anchor".into(),
        dir.join("attacker.tsr").display().to_string(),
        "--require-anchor".into(),
    ]);
    assert_eq!(code(&out), 1, "stderr={}", stderr(&out));
    assert!(
        stderr(&out).contains("code=anchor_chain_untrusted"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn anchor_old_token_vs_resigned_checkpoint_fails_message_imprint_mismatch() {
    let dir = anchor_fixture_dir();
    let tmp = tempfile::tempdir().expect("tempdir");
    let key = KeyPair::from_seed_hex(ANCHOR_SEED).expect("fixture key");
    let ledger_text = fs::read_to_string(dir.join("ledger.jsonl")).expect("ledger");
    let entries = virtax_twin::ledger::parse_entries(&ledger_text).expect("parse entries");
    let new_cp = make_checkpoint(&key, &entries, Some("2026-12-30T00:00:20Z")).expect("new cp");
    let cp_path = tmp.path().join("new-checkpoint.json");
    write_checkpoint(&cp_path, &new_cp).expect("write new cp");
    let pubkey = fs::read_to_string(dir.join("case.pub")).expect("pubkey");
    let out = run(&[
        "verify".into(),
        "--ledger".into(),
        dir.join("ledger.jsonl").display().to_string(),
        "--pubkey".into(),
        pubkey.trim().to_string(),
        "--checkpoint".into(),
        cp_path.display().to_string(),
        "--anchor".into(),
        dir.join("checkpoint.tsr").display().to_string(),
        "--require-anchor".into(),
    ]);
    assert_eq!(
        code(&out),
        1,
        "stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("code=anchor_message_imprint_mismatch"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn anchor_missing_with_require_anchor_fails_closed() {
    let out = verify_anchor_fixture(&["--require-anchor".into(), "--json".into()]);
    assert_eq!(
        code(&out),
        3,
        "stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    let report: Value = serde_json::from_str(&stdout(&out)).expect("json report");
    assert_eq!(report["ok"], Value::Bool(false));
    assert_eq!(report["externally_anchored"], Value::Bool(false));
    assert_eq!(report["exit_code"], json!(3));
    assert_eq!(report["failure"]["code"], json!("anchor_missing"));
}

#[test]
fn anchor_manifest_mismatch_fails() {
    let dir = anchor_fixture_dir();
    let tmp = tempfile::tempdir().expect("tempdir");
    let manifest_text = fs::read_to_string(dir.join("checkpoint.anchor.json")).expect("manifest");
    let mut manifest: Value = serde_json::from_str(&manifest_text).expect("manifest json");
    manifest["gen_time"] = json!("2026-12-30T00:00:00Z");
    let bad = tmp.path().join("bad.anchor.json");
    fs::write(&bad, serde_json::to_string(&manifest).unwrap()).expect("write manifest");
    let out = verify_anchor_fixture(&[
        "--anchor".into(),
        dir.join("checkpoint.tsr").display().to_string(),
        "--anchor-manifest".into(),
        bad.display().to_string(),
    ]);
    assert_eq!(
        code(&out),
        1,
        "stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("code=anchor_manifest_mismatch"),
        "{}",
        stderr(&out)
    );
}

fn write_manifest_variant(tmp: &TempDir, name: &str, mutate: impl FnOnce(&mut Value)) -> PathBuf {
    let dir = anchor_fixture_dir();
    let text = fs::read_to_string(dir.join("checkpoint.anchor.json")).expect("manifest");
    let mut manifest: Value = serde_json::from_str(&text).expect("manifest json");
    mutate(&mut manifest);
    let path = tmp.path().join(name);
    fs::write(&path, serde_json::to_string(&manifest).unwrap()).expect("write manifest");
    path
}

fn assert_manifest_mismatch(out: &Output) {
    assert_eq!(
        code(out),
        1,
        "stdout={} stderr={}",
        stdout(out),
        stderr(out)
    );
    let report: Value = serde_json::from_str(&stdout(out)).expect("json report");
    assert_eq!(report["ok"], Value::Bool(false));
    assert_eq!(report["exit_code"], json!(1));
    assert_eq!(report["failure"]["code"], json!("anchor_manifest_mismatch"));
}

fn verify_anchor_with_manifest(manifest: &Path) -> Output {
    let dir = anchor_fixture_dir();
    verify_anchor_fixture(&[
        "--anchor".into(),
        dir.join("checkpoint.tsr").display().to_string(),
        "--anchor-manifest".into(),
        manifest.display().to_string(),
        "--require-anchor".into(),
        "--json".into(),
    ])
}

#[test]
fn anchor_manifest_accepts_both_dn_spacing_variants() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for (name, subject) in [
        (
            "spaced.anchor.json",
            "C = GB, ST = Greater London, O = Sectigo Limited, CN = Sectigo Public Time Stamping Signer R37",
        ),
        (
            "compact.anchor.json",
            "C=GB, ST=Greater London, O=Sectigo Limited, CN=Sectigo Public Time Stamping Signer R37",
        ),
        (
            "lowercase.anchor.json",
            "c=GB, st=Greater London, o=Sectigo Limited, cn=Sectigo Public Time Stamping Signer R37",
        ),
    ] {
        let manifest = write_manifest_variant(&tmp, name, |m| {
            m["tsa_subject"] = json!(subject);
        });
        let out = verify_anchor_with_manifest(&manifest);
        assert_eq!(
            code(&out),
            0,
            "manifest={name} stdout={} stderr={}",
            stdout(&out),
            stderr(&out)
        );
        let report: Value = serde_json::from_str(&stdout(&out)).expect("json report");
        assert_eq!(report["ok"], Value::Bool(true));
        assert_eq!(report["anchor"]["manifest_checked"], Value::Bool(true));
        assert_eq!(report["externally_anchored"], Value::Bool(true));
    }
}

#[test]
fn anchor_manifest_tsa_subject_mismatch_fails() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let manifest = write_manifest_variant(&tmp, "subject.anchor.json", |m| {
        m["tsa_subject"] = json!("C=GB, ST=Greater London, O=Sectigo Limited, CN=Evil TSA Signer");
    });
    let out = verify_anchor_with_manifest(&manifest);
    assert_manifest_mismatch(&out);
}

#[test]
fn anchor_manifest_policy_oid_mismatch_fails() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let manifest = write_manifest_variant(&tmp, "policy.anchor.json", |m| {
        m["policy_oid"] = json!("1.2.3.4.5.6.7");
    });
    let out = verify_anchor_with_manifest(&manifest);
    assert_manifest_mismatch(&out);
}

#[test]
fn anchor_manifest_tsa_url_mismatch_fails() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let unknown = write_manifest_variant(&tmp, "url-unknown.anchor.json", |m| {
        m["tsa_url"] = json!("http://evil.example/tsa");
    });
    let out = verify_anchor_with_manifest(&unknown);
    assert_manifest_mismatch(&out);

    // A known endpoint whose pinned root is not the one that validated the token
    // is also rejected.
    let wrong_root = write_manifest_variant(&tmp, "url-wrong-root.anchor.json", |m| {
        m["tsa_url"] = json!("https://freetsa.org/tsr");
    });
    let out = verify_anchor_with_manifest(&wrong_root);
    assert_manifest_mismatch(&out);
}

#[test]
fn anchor_manifest_query_sha256_mismatch_fails() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let manifest = write_manifest_variant(&tmp, "query.anchor.json", |m| {
        m["query_sha256"] = json!("0".repeat(64));
    });
    let out = verify_anchor_with_manifest(&manifest);
    assert_manifest_mismatch(&out);
}

#[test]
fn anchor_require_without_checkpoint_exits_3_anchor_missing() {
    let dir = anchor_fixture_dir();
    let pubkey = fs::read_to_string(dir.join("case.pub")).expect("fixture pubkey");
    let out = run(&[
        "verify".into(),
        "--ledger".into(),
        dir.join("ledger.jsonl").display().to_string(),
        "--pubkey".into(),
        pubkey.trim().to_string(),
        "--require-anchor".into(),
        "--json".into(),
    ]);
    assert_eq!(
        code(&out),
        3,
        "stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    let report: Value = serde_json::from_str(&stdout(&out)).expect("json report");
    assert_eq!(report["ok"], Value::Bool(false));
    assert_eq!(report["anchored"], Value::Bool(false));
    assert_eq!(report["externally_anchored"], Value::Bool(false));
    assert_eq!(report["exit_code"], json!(3));
    assert_eq!(report["failure"]["code"], json!("anchor_missing"));
    assert!(
        report["failure"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("--checkpoint"),
        "{}",
        report["failure"]["message"]
    );

    let out = run(&[
        "verify".into(),
        "--ledger".into(),
        dir.join("ledger.jsonl").display().to_string(),
        "--pubkey".into(),
        pubkey.trim().to_string(),
        "--require-anchor".into(),
    ]);
    assert_eq!(code(&out), 3, "stderr={}", stderr(&out));
    assert!(
        stderr(&out).contains("code=anchor_missing"),
        "{}",
        stderr(&out)
    );
}
