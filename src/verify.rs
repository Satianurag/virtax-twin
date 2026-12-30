//! Offline verification of a ledger and (optionally) a pinned Merkle checkpoint.
//!
//! The verifier never trusts a key found inside the ledger directory: the
//! caller must pass the pinned public key out-of-band. Without a checkpoint the
//! chain can still be checked, but tail truncation cannot be detected; such a
//! result is reported as `unanchored`.

use crate::anchor::{AnchorReport, check_manifest, verify_tsr};
use crate::canonical::tcj;
use crate::crypto::{PublicKey, hex_decode_32, hex_decode_64, is_lower_hex, sha256};
use crate::ledger::{
    Checkpoint, DOMAIN_CHECKPOINT, DOMAIN_CHECKPOINT_SIG, DOMAIN_SIG, Entry, LEDGER_VERSION,
    ZERO_HASH, compute_entry_hash, compute_payload_hash, read_checkpoint,
};
use crate::merkle::merkle_root;
use crate::time::is_rfc3339_utc;
use serde::Serialize;
use serde_json::{Map, Value};
use std::fs;
use std::path::Path;

/// One verification failure, pinned to the exact line / seq where it occurred.
#[derive(Debug, Clone, Serialize)]
pub struct Failure {
    pub code: String,
    pub line: Option<usize>,
    pub seq: Option<u64>,
    pub message: String,
}

fn failure(code: &str, line: Option<usize>, seq: Option<u64>, message: String) -> Failure {
    Failure {
        code: code.to_string(),
        line,
        seq,
        message,
    }
}

/// Verification options.
#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    /// Require every entry to belong to this case id.
    pub expected_case: Option<String>,
    /// RFC 3161 timestamp token (`.tsr`) over the checkpoint hash.
    pub anchor: Option<std::path::PathBuf>,
    /// Optional pinned TSA root PEM to restrict verification to (must match a
    /// pinned fingerprint).
    pub tsa_root: Option<std::path::PathBuf>,
    /// Optional anchor manifest JSON to cross-check against the token.
    pub anchor_manifest: Option<std::path::PathBuf>,
    /// Fail closed when no anchor is supplied.
    pub require_anchor: bool,
}

/// Result of verifying a ledger (and checkpoint, when supplied).
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub ok: bool,
    pub anchored: bool,
    pub externally_anchored: bool,
    pub entries: usize,
    pub case: Option<String>,
    pub head_hash: Option<String>,
    pub merkle_root: Option<String>,
    pub checkpoint_tree_size: Option<u64>,
    pub anchor: Option<AnchorReport>,
    pub failure: Option<Failure>,
    pub warnings: Vec<String>,
}

fn failed_report(
    code: &str,
    line: Option<usize>,
    seq: Option<u64>,
    message: String,
    anchored: bool,
) -> Report {
    Report {
        ok: false,
        anchored,
        externally_anchored: false,
        entries: line.map(|l| l.saturating_sub(1)).unwrap_or(0),
        case: None,
        head_hash: None,
        merkle_root: None,
        checkpoint_tree_size: None,
        anchor: None,
        failure: Some(failure(code, line, seq, message)),
        warnings: Vec::new(),
    }
}

/// Verify ledger text against a pinned public key and optional checkpoint.
pub fn verify_str(
    ledger_text: &str,
    pubkey: &PublicKey,
    checkpoint: Option<&Checkpoint>,
    opts: &VerifyOptions,
) -> Report {
    verify_bytes(ledger_text.as_bytes(), pubkey, checkpoint, opts)
}

/// Verify raw ledger bytes against a pinned public key and optional checkpoint.
pub fn verify_bytes(
    ledger_bytes: &[u8],
    pubkey: &PublicKey,
    checkpoint: Option<&Checkpoint>,
    opts: &VerifyOptions,
) -> Report {
    let anchored = checkpoint.is_some();
    let mut lines: Vec<&[u8]> = ledger_bytes.split(|&b| b == b'\n').collect();
    if lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    if lines.is_empty() {
        return failed_report(
            "empty_ledger",
            None,
            None,
            "ledger has no entries".to_string(),
            anchored,
        );
    }

    let mut entries: Vec<(Entry, [u8; 32])> = Vec::with_capacity(lines.len());
    let mut expected_prev = ZERO_HASH.to_string();
    let mut ledger_case: Option<String> = None;

    for (idx, raw) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let expected_seq = idx as u64;
        if raw.is_empty() {
            return failed_report(
                "empty_line",
                Some(line_no),
                None,
                format!("empty line at line {line_no} (append-only ledger has a gap)"),
                anchored,
            );
        }
        let text = match std::str::from_utf8(raw) {
            Ok(t) => t,
            Err(_) => {
                return failed_report(
                    "invalid_utf8",
                    Some(line_no),
                    None,
                    format!("line {line_no} is not valid UTF-8"),
                    anchored,
                );
            }
        };
        let entry: Entry = match serde_json::from_str(text) {
            Ok(e) => e,
            Err(e) => {
                return failed_report(
                    "invalid_json",
                    Some(line_no),
                    None,
                    format!("invalid JSON or schema at line {line_no}: {e}"),
                    anchored,
                );
            }
        };
        if entry.v != LEDGER_VERSION {
            return failed_report(
                "unsupported_version",
                Some(line_no),
                Some(entry.seq),
                format!(
                    "unsupported entry version {} at line {line_no} (expected {LEDGER_VERSION})",
                    entry.v
                ),
                anchored,
            );
        }
        if entry.seq != expected_seq {
            return failed_report(
                "seq_mismatch",
                Some(line_no),
                Some(entry.seq),
                format!(
                    "seq mismatch at line {line_no}: expected seq {expected_seq}, found seq {} (entry reordered, removed, duplicated, or inserted)",
                    entry.seq
                ),
                anchored,
            );
        }
        if entry.prev != expected_prev {
            return failed_report(
                "prev_mismatch",
                Some(line_no),
                Some(entry.seq),
                format!(
                    "prev hash mismatch at line {line_no} seq {}: expected {expected_prev}, found {} (chain broken at this entry)",
                    entry.seq, entry.prev
                ),
                anchored,
            );
        }
        let payload_hash = match compute_payload_hash(&entry.payload) {
            Ok(h) => h,
            Err(e) => {
                return failed_report(
                    "payload_not_canonical",
                    Some(line_no),
                    Some(entry.seq),
                    format!("payload cannot be canonicalized: {e}"),
                    anchored,
                );
            }
        };
        if payload_hash != entry.payload_hash {
            return failed_report(
                "payload_hash_mismatch",
                Some(line_no),
                Some(entry.seq),
                format!(
                    "payload was modified after sealing (recomputed {payload_hash} != recorded {})",
                    entry.payload_hash
                ),
                anchored,
            );
        }
        let entry_hash = match compute_entry_hash(
            &entry.case,
            entry.seq,
            &entry.prev,
            &entry.time,
            &entry.kind,
            &entry.actor,
            &entry.payload_hash,
        ) {
            Ok(h) => h,
            Err(e) => {
                return failed_report(
                    "entry_not_canonical",
                    Some(line_no),
                    Some(entry.seq),
                    format!("entry body cannot be canonicalized: {e}"),
                    anchored,
                );
            }
        };
        if entry_hash != entry.entry_hash {
            return failed_report(
                "entry_hash_mismatch",
                Some(line_no),
                Some(entry.seq),
                format!(
                    "entry body was modified after sealing (recomputed {entry_hash} != recorded {})",
                    entry.entry_hash
                ),
                anchored,
            );
        }
        if entry.key != pubkey.hex() {
            return failed_report(
                "key_mismatch",
                Some(line_no),
                Some(entry.seq),
                format!(
                    "entry is signed with key {}, pinned key is {} (fingerprint {})",
                    entry.key,
                    pubkey.hex(),
                    pubkey.fingerprint()
                ),
                anchored,
            );
        }
        let sig_bytes = match hex_decode_64(&entry.sig) {
            Ok(b) => b,
            Err(e) => {
                return failed_report(
                    "signature_invalid",
                    Some(line_no),
                    Some(entry.seq),
                    format!("signature encoding invalid: {e}"),
                    anchored,
                );
            }
        };
        let hash_bytes = match hex_decode_32(&entry.entry_hash) {
            Ok(b) => b,
            Err(e) => {
                return failed_report(
                    "entry_hash_mismatch",
                    Some(line_no),
                    Some(entry.seq),
                    format!("entry_hash encoding invalid: {e}"),
                    anchored,
                );
            }
        };
        let mut msg = Vec::with_capacity(DOMAIN_SIG.len() + 32);
        msg.extend_from_slice(DOMAIN_SIG);
        msg.extend_from_slice(&hash_bytes);
        if !pubkey.verify(&msg, &sig_bytes) {
            return failed_report(
                "signature_invalid",
                Some(line_no),
                Some(entry.seq),
                format!(
                    "Ed25519 signature invalid under pinned key {} (entry modified or signed with another key)",
                    pubkey.fingerprint()
                ),
                anchored,
            );
        }
        if !is_rfc3339_utc(&entry.time) {
            return failed_report(
                "invalid_time",
                Some(line_no),
                Some(entry.seq),
                format!("invalid timestamp {:?}", entry.time),
                anchored,
            );
        }
        if entry.kind.is_empty() || entry.actor.is_empty() || entry.case.is_empty() {
            return failed_report(
                "invalid_field",
                Some(line_no),
                Some(entry.seq),
                "kind, actor, and case must be non-empty".to_string(),
                anchored,
            );
        }
        match &ledger_case {
            None => {
                ledger_case = Some(entry.case.clone());
                if let Some(expected) = &opts.expected_case
                    && &entry.case != expected
                {
                    return failed_report(
                        "case_mismatch",
                        Some(line_no),
                        Some(entry.seq),
                        format!(
                            "case mismatch: expected {expected:?}, found {:?}",
                            entry.case
                        ),
                        anchored,
                    );
                }
            }
            Some(c) => {
                if &entry.case != c {
                    return failed_report(
                        "case_mismatch",
                        Some(line_no),
                        Some(entry.seq),
                        format!(
                            "case changed mid-ledger: expected {c:?}, found {:?}",
                            entry.case
                        ),
                        anchored,
                    );
                }
            }
        }
        expected_prev = entry.entry_hash.clone();
        entries.push((entry, hash_bytes));
    }

    let entry_count = entries.len();
    let head_hash = entries.last().map(|(e, _)| e.entry_hash.clone());
    let case = ledger_case.clone();
    let all_hashes: Vec<[u8; 32]> = entries.iter().map(|(_, h)| *h).collect();
    let computed_root = hex::encode(merkle_root(&all_hashes));

    let mut report = Report {
        ok: true,
        anchored,
        externally_anchored: false,
        entries: entry_count,
        case,
        head_hash,
        merkle_root: Some(computed_root),
        checkpoint_tree_size: checkpoint.map(|c| c.tree_size),
        anchor: None,
        failure: None,
        warnings: Vec::new(),
    };

    if let Some(cp) = checkpoint
        && let Err(f) = verify_checkpoint(cp, &entries, pubkey)
    {
        report.ok = false;
        report.failure = Some(f);
    }
    report
}

fn verify_checkpoint(
    cp: &Checkpoint,
    entries: &[(Entry, [u8; 32])],
    pubkey: &PublicKey,
) -> Result<(), Failure> {
    if cp.v != LEDGER_VERSION {
        return Err(failure(
            "checkpoint_unsupported_version",
            None,
            None,
            format!("unsupported checkpoint version {}", cp.v),
        ));
    }
    let mut body = Map::new();
    body.insert("v".to_string(), Value::from(cp.v));
    body.insert("case".to_string(), Value::from(cp.case.clone()));
    body.insert("tree_size".to_string(), Value::from(cp.tree_size));
    body.insert("head_seq".to_string(), Value::from(cp.head_seq));
    body.insert("head_hash".to_string(), Value::from(cp.head_hash.clone()));
    body.insert("root".to_string(), Value::from(cp.root.clone()));
    body.insert("time".to_string(), Value::from(cp.time.clone()));
    let body_tcj = tcj(&Value::Object(body)).map_err(|e| {
        failure(
            "checkpoint_invalid",
            None,
            None,
            format!("checkpoint body cannot be canonicalized: {e}"),
        )
    })?;
    let mut data = DOMAIN_CHECKPOINT.to_vec();
    data.extend_from_slice(body_tcj.as_bytes());
    let expected_hash = hex::encode(sha256(&data));
    if expected_hash != cp.checkpoint_hash {
        return Err(failure(
            "checkpoint_hash_mismatch",
            None,
            None,
            "checkpoint body was modified after signing (checkpoint_hash mismatch)".to_string(),
        ));
    }
    let hash_bytes = hex_decode_32(&cp.checkpoint_hash).map_err(|e| {
        failure(
            "checkpoint_invalid",
            None,
            None,
            format!("checkpoint_hash encoding invalid: {e}"),
        )
    })?;
    let sig_bytes = hex_decode_64(&cp.sig).map_err(|e| {
        failure(
            "checkpoint_signature_invalid",
            None,
            None,
            format!("checkpoint signature encoding invalid: {e}"),
        )
    })?;
    let mut msg = Vec::with_capacity(DOMAIN_CHECKPOINT_SIG.len() + 32);
    msg.extend_from_slice(DOMAIN_CHECKPOINT_SIG);
    msg.extend_from_slice(&hash_bytes);
    if !pubkey.verify(&msg, &sig_bytes) {
        return Err(failure(
            "checkpoint_signature_invalid",
            None,
            None,
            format!(
                "checkpoint signature invalid under pinned key {} (checkpoint modified or signed with another key)",
                pubkey.fingerprint()
            ),
        ));
    }
    if cp.tree_size == 0 {
        return Err(failure(
            "checkpoint_invalid",
            None,
            None,
            "checkpoint commits to 0 entries".to_string(),
        ));
    }
    if cp.head_seq != cp.tree_size - 1 {
        return Err(failure(
            "checkpoint_invalid",
            None,
            Some(cp.head_seq),
            format!(
                "checkpoint head_seq {} != tree_size - 1 ({})",
                cp.head_seq,
                cp.tree_size - 1
            ),
        ));
    }
    if !is_rfc3339_utc(&cp.time) {
        return Err(failure(
            "checkpoint_invalid",
            None,
            None,
            format!("checkpoint timestamp invalid: {:?}", cp.time),
        ));
    }
    if !is_lower_hex(&cp.root, 64) {
        return Err(failure(
            "checkpoint_invalid",
            None,
            None,
            "checkpoint Merkle root is not 64 lowercase hex characters".to_string(),
        ));
    }
    let n = entries.len() as u64;
    if n < cp.tree_size {
        let last_seq = if n == 0 {
            "none".to_string()
        } else {
            (n - 1).to_string()
        };
        return Err(failure(
            "tail_truncation",
            None,
            Some(n),
            format!(
                "tail truncation: ledger has {n} entries (last seq {last_seq}), checkpoint commits to {} entries (missing seq {n}..{})",
                cp.tree_size,
                cp.tree_size - 1
            ),
        ));
    }
    if n > cp.tree_size {
        return Err(failure(
            "ledger_longer_than_checkpoint",
            None,
            Some(cp.tree_size),
            format!(
                "ledger has {n} entries, checkpoint commits to {} entries; entries seq {}..{} are not covered by the checkpoint",
                cp.tree_size,
                cp.tree_size,
                n - 1
            ),
        ));
    }
    let ledger_case = &entries[0].0.case;
    if &cp.case != ledger_case {
        return Err(failure(
            "checkpoint_case_mismatch",
            None,
            None,
            format!(
                "checkpoint is for case {:?}, ledger is case {:?}",
                cp.case, ledger_case
            ),
        ));
    }
    let t = cp.tree_size as usize;
    let actual_head = &entries[t - 1].0.entry_hash;
    if &cp.head_hash != actual_head {
        return Err(failure(
            "history_rewritten",
            None,
            Some(cp.head_seq),
            format!(
                "checkpoint head_hash mismatch: checkpoint commits to head {} at seq {}, ledger head is {} — history was rewritten after the checkpoint (or checkpoint belongs to another ledger)",
                cp.head_hash, cp.head_seq, actual_head
            ),
        ));
    }
    let hashes: Vec<[u8; 32]> = entries[..t].iter().map(|(_, h)| *h).collect();
    let recomputed_root = hex::encode(merkle_root(&hashes));
    if recomputed_root != cp.root {
        return Err(failure(
            "merkle_root_mismatch",
            None,
            Some(cp.head_seq),
            format!(
                "checkpoint Merkle root mismatch: recomputed {recomputed_root} != checkpoint {} — history was rewritten after the checkpoint",
                cp.root
            ),
        ));
    }
    Ok(())
}

/// Verify a ledger file on disk against a pinned public key and optional checkpoint file.
pub fn verify_file(
    ledger_path: &Path,
    pubkey: &PublicKey,
    checkpoint_path: Option<&Path>,
    opts: &VerifyOptions,
) -> Result<Report, String> {
    let bytes = fs::read(ledger_path)
        .map_err(|e| format!("cannot read ledger {}: {e}", ledger_path.display()))?;
    let checkpoint = match checkpoint_path {
        Some(path) => Some(
            read_checkpoint(path)
                .map_err(|e| format!("cannot read checkpoint {}: {e}", path.display()))?,
        ),
        None => None,
    };
    let mut report = verify_bytes(&bytes, pubkey, checkpoint.as_ref(), opts);
    if !report.ok {
        return Ok(report);
    }
    let cp = match checkpoint.as_ref() {
        Some(cp) => cp,
        None => {
            if opts.anchor.is_some() || opts.require_anchor {
                report.ok = false;
                report.failure = Some(failure(
                    "anchor_missing",
                    None,
                    None,
                    "--anchor/--require-anchor needs --checkpoint (the anchor timestamps checkpoint_hash)"
                        .to_string(),
                ));
            }
            return Ok(report);
        }
    };
    if let Some(anchor_path) = &opts.anchor {
        match verify_tsr(anchor_path, &cp.checkpoint_hash, opts.tsa_root.as_deref()) {
            Ok(mut info) => {
                if let Some(manifest_path) = &opts.anchor_manifest {
                    match check_manifest(manifest_path, &info, &cp.checkpoint_hash) {
                        Ok(()) => info.manifest_checked = true,
                        Err(f) => {
                            report.ok = false;
                            report.failure = Some(failure(&f.code, None, None, f.message));
                        }
                    }
                }
                if report.ok {
                    report.externally_anchored = true;
                }
                report.anchor = Some(info);
            }
            Err(f) => {
                report.ok = false;
                report.failure = Some(failure(&f.code, None, None, f.message));
            }
        }
    } else if opts.require_anchor {
        report.ok = false;
        report.failure = Some(failure(
            "anchor_missing",
            None,
            None,
            "--require-anchor: no RFC 3161 anchor supplied (pass --anchor <checkpoint.tsr>)"
                .to_string(),
        ));
    } else {
        report.warnings.push(
            "external_anchor_absent: no --anchor supplied; the checkpoint is signed but not externally timestamped (pass --anchor <checkpoint.tsr> or --require-anchor)".to_string(),
        );
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KeyPair;
    use crate::ledger::{ZERO_HASH, entry_line, make_checkpoint, make_entry};
    use serde_json::json;

    fn build(n: u64) -> (KeyPair, PublicKey, String, Vec<Entry>) {
        let key = KeyPair::generate();
        let pubkey = PublicKey::from_hex(&key.public_hex()).unwrap();
        let mut entries = Vec::new();
        let mut prev = ZERO_HASH.to_string();
        for i in 0..n {
            let e = make_entry(
                &key,
                "case-test",
                i,
                &prev,
                "2026-12-30T00:00:00Z",
                "test.event",
                "operator",
                json!({"i": i, "s": "value"}),
            )
            .unwrap();
            prev = e.entry_hash.clone();
            entries.push(e);
        }
        let text: String = entries.iter().map(|e| entry_line(e).unwrap()).collect();
        (key, pubkey, text, entries)
    }

    #[test]
    fn empty_ledger_fails() {
        let key = KeyPair::generate();
        let pubkey = PublicKey::from_hex(&key.public_hex()).unwrap();
        let report = verify_str("", &pubkey, None, &VerifyOptions::default());
        assert!(!report.ok);
        assert_eq!(report.failure.unwrap().code, "empty_ledger");
    }

    #[test]
    fn case_option_is_enforced() {
        let (_key, pubkey, text, _) = build(2);
        let opts = VerifyOptions {
            expected_case: Some("other-case".into()),
            ..VerifyOptions::default()
        };
        let report = verify_str(&text, &pubkey, None, &opts);
        assert!(!report.ok);
        let f = report.failure.unwrap();
        assert_eq!(f.code, "case_mismatch");
        assert_eq!(f.line, Some(1));
    }

    #[test]
    fn checkpoint_on_prefix_rejects_extended_ledger() {
        let (key, pubkey, text, entries) = build(3);
        let cp = make_checkpoint(&key, &entries[..2], Some("2026-12-30T00:00:05Z")).unwrap();
        let report = verify_str(&text, &pubkey, Some(&cp), &VerifyOptions::default());
        assert!(!report.ok);
        let f = report.failure.unwrap();
        assert_eq!(f.code, "ledger_longer_than_checkpoint");
    }
}
