//! Evidence ledger: entry and checkpoint formats, hashing, signing, and file I/O.
//!
//! Format specification: `docs/ledger.md`. Summary:
//! - `payload_hash = SHA-256("virtax-twin:payload:v1\n" || TCJ(payload))`
//! - `entry_hash   = SHA-256("virtax-twin:entry:v1\n" || TCJ(body))` where body is
//!   `{v, case, seq, prev, time, kind, actor, payload_hash}`
//! - `sig          = Ed25519("virtax-twin:sig:v1\n" || entry_hash_bytes)`
//! - checkpoint    = signed Merkle root + tree size + head hash over a prefix.

use crate::canonical::{CanonicalError, tcj};
use crate::crypto::{KeyPair, PublicKey, hex_decode_32, sha256};
use crate::merkle::merkle_root;
use crate::time::{is_rfc3339_utc, now_rfc3339};
use crate::verify::{VerifyOptions, verify_str};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

/// Current ledger / checkpoint format version.
pub const LEDGER_VERSION: u64 = 1;

/// `prev` value of the first entry (64 zeros).
pub const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub const DOMAIN_PAYLOAD: &[u8] = b"virtax-twin:payload:v1\n";
pub const DOMAIN_ENTRY: &[u8] = b"virtax-twin:entry:v1\n";
pub const DOMAIN_SIG: &[u8] = b"virtax-twin:sig:v1\n";
pub const DOMAIN_CHECKPOINT: &[u8] = b"virtax-twin:checkpoint:v1\n";
pub const DOMAIN_CHECKPOINT_SIG: &[u8] = b"virtax-twin:checkpoint-sig:v1\n";

#[derive(Debug)]
pub enum LedgerError {
    Io(std::io::Error),
    Json(serde_json::Error),
    Canonical(CanonicalError),
    Invalid(String),
    Refused(String),
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LedgerError::Io(e) => write!(f, "I/O error: {e}"),
            LedgerError::Json(e) => write!(f, "JSON error: {e}"),
            LedgerError::Canonical(e) => write!(f, "canonical JSON error: {e}"),
            LedgerError::Invalid(m) => write!(f, "invalid: {m}"),
            LedgerError::Refused(m) => write!(f, "refused: {m}"),
        }
    }
}

impl std::error::Error for LedgerError {}

impl From<std::io::Error> for LedgerError {
    fn from(e: std::io::Error) -> Self {
        LedgerError::Io(e)
    }
}

impl From<serde_json::Error> for LedgerError {
    fn from(e: serde_json::Error) -> Self {
        LedgerError::Json(e)
    }
}

impl From<CanonicalError> for LedgerError {
    fn from(e: CanonicalError) -> Self {
        LedgerError::Canonical(e)
    }
}

/// One append-only ledger entry (one JSON line).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub v: u64,
    pub case: String,
    pub seq: u64,
    pub prev: String,
    pub time: String,
    pub kind: String,
    pub actor: String,
    pub payload: Value,
    pub payload_hash: String,
    pub entry_hash: String,
    pub key: String,
    pub sig: String,
}

/// One signed Merkle checkpoint over the first `tree_size` entries.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub v: u64,
    pub case: String,
    pub tree_size: u64,
    pub head_seq: u64,
    pub head_hash: String,
    pub root: String,
    pub time: String,
    pub checkpoint_hash: String,
    pub sig: String,
}

/// `payload_hash` = SHA-256(domain || TCJ(payload)).
pub fn compute_payload_hash(payload: &Value) -> Result<String, CanonicalError> {
    let mut data = DOMAIN_PAYLOAD.to_vec();
    data.extend_from_slice(tcj(payload)?.as_bytes());
    Ok(hex::encode(sha256(&data)))
}

fn body_value(
    case: &str,
    seq: u64,
    prev: &str,
    time: &str,
    kind: &str,
    actor: &str,
    payload_hash: &str,
) -> Value {
    let mut map = Map::new();
    map.insert("v".to_string(), Value::from(LEDGER_VERSION));
    map.insert("case".to_string(), Value::from(case));
    map.insert("seq".to_string(), Value::from(seq));
    map.insert("prev".to_string(), Value::from(prev));
    map.insert("time".to_string(), Value::from(time));
    map.insert("kind".to_string(), Value::from(kind));
    map.insert("actor".to_string(), Value::from(actor));
    map.insert("payload_hash".to_string(), Value::from(payload_hash));
    Value::Object(map)
}

/// `entry_hash` = SHA-256(domain || TCJ(body)).
pub fn compute_entry_hash(
    case: &str,
    seq: u64,
    prev: &str,
    time: &str,
    kind: &str,
    actor: &str,
    payload_hash: &str,
) -> Result<String, CanonicalError> {
    let body = body_value(case, seq, prev, time, kind, actor, payload_hash);
    let mut data = DOMAIN_ENTRY.to_vec();
    data.extend_from_slice(tcj(&body)?.as_bytes());
    Ok(hex::encode(sha256(&data)))
}

/// Message signed for an entry: domain prefix || 32-byte entry hash.
pub fn entry_sig_message(entry_hash_hex: &str) -> Result<Vec<u8>, String> {
    let bytes = hex_decode_32(entry_hash_hex)?;
    let mut msg = Vec::with_capacity(DOMAIN_SIG.len() + 32);
    msg.extend_from_slice(DOMAIN_SIG);
    msg.extend_from_slice(&bytes);
    Ok(msg)
}

/// Build and sign a new entry (does not touch the filesystem).
#[allow(clippy::too_many_arguments)]
pub fn make_entry(
    key: &KeyPair,
    case: &str,
    seq: u64,
    prev: &str,
    time: &str,
    kind: &str,
    actor: &str,
    payload: Value,
) -> Result<Entry, LedgerError> {
    if case.is_empty() {
        return Err(LedgerError::Invalid("case must be non-empty".into()));
    }
    if kind.is_empty() {
        return Err(LedgerError::Invalid("kind must be non-empty".into()));
    }
    if actor.is_empty() {
        return Err(LedgerError::Invalid("actor must be non-empty".into()));
    }
    if !is_rfc3339_utc(time) {
        return Err(LedgerError::Invalid(format!(
            "time must be YYYY-MM-DDTHH:MM:SSZ, got {time:?}"
        )));
    }
    if !crate::crypto::is_lower_hex(prev, 64) {
        return Err(LedgerError::Invalid(
            "prev must be 64 lowercase hex characters".into(),
        ));
    }
    let payload_hash = compute_payload_hash(&payload)?;
    let entry_hash = compute_entry_hash(case, seq, prev, time, kind, actor, &payload_hash)?;
    let msg = entry_sig_message(&entry_hash).map_err(LedgerError::Invalid)?;
    let sig = key.sign_hex(&msg);
    Ok(Entry {
        v: LEDGER_VERSION,
        case: case.to_string(),
        seq,
        prev: prev.to_string(),
        time: time.to_string(),
        kind: kind.to_string(),
        actor: actor.to_string(),
        payload,
        payload_hash,
        entry_hash,
        key: key.public_hex(),
        sig,
    })
}

/// Canonical JSON line for one entry (with trailing newline).
pub fn entry_line(entry: &Entry) -> Result<String, LedgerError> {
    let value = serde_json::to_value(entry)?;
    Ok(format!("{}\n", tcj(&value)?))
}

/// Parse a ledger file's text into entries (assumes lines are well-formed).
pub fn parse_entries(text: &str) -> Result<Vec<Entry>, LedgerError> {
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    trimmed
        .split('\n')
        .map(|line| serde_json::from_str::<Entry>(line).map_err(LedgerError::from))
        .collect()
}

/// Create a new ledger file with its `case.open` entry (seq 0).
pub fn init_ledger(
    path: &Path,
    case: &str,
    key: &KeyPair,
    actor: &str,
    payload: Value,
    time: Option<&str>,
) -> Result<Entry, LedgerError> {
    if path.exists() {
        return Err(LedgerError::Refused(format!(
            "ledger already exists: {}",
            path.display()
        )));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let time_owned = time.map(str::to_string).unwrap_or_else(now_rfc3339);
    let entry = make_entry(
        key,
        case,
        0,
        ZERO_HASH,
        &time_owned,
        "case.open",
        actor,
        payload,
    )?;
    let line = entry_line(&entry)?;
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(line.as_bytes())?;
    file.sync_all()?;
    Ok(entry)
}

/// Append one entry to an existing ledger after re-verifying the whole chain.
/// Refuses to extend a ledger that fails verification under the key's public key.
pub fn append_entry(
    path: &Path,
    key: &KeyPair,
    kind: &str,
    actor: &str,
    payload: Value,
    time: Option<&str>,
) -> Result<Entry, LedgerError> {
    let existing = fs::read_to_string(path)?;
    if existing.is_empty() {
        return Err(LedgerError::Refused(format!(
            "ledger is empty: {} (run `twin ledger init` first)",
            path.display()
        )));
    }
    let pubkey = PublicKey::from_hex(&key.public_hex()).map_err(LedgerError::Invalid)?;
    let report = verify_str(&existing, &pubkey, None, &VerifyOptions::default());
    if !report.ok {
        let failure = report.failure.expect("failed report carries a failure");
        return Err(LedgerError::Refused(format!(
            "refusing to append to a ledger that fails verification: [{}] {}",
            failure.code, failure.message
        )));
    }
    let entries = parse_entries(&existing)?;
    let last = entries.last().expect("non-empty ledger has a last entry");
    let time_owned = time.map(str::to_string).unwrap_or_else(now_rfc3339);
    let entry = make_entry(
        key,
        &last.case,
        last.seq + 1,
        &last.entry_hash,
        &time_owned,
        kind,
        actor,
        payload,
    )?;
    let line = entry_line(&entry)?;
    let mut file = OpenOptions::new().append(true).open(path)?;
    file.write_all(line.as_bytes())?;
    file.sync_all()?;
    Ok(entry)
}

fn checkpoint_body_value(cp: &Checkpoint) -> Value {
    let mut map = Map::new();
    map.insert("v".to_string(), Value::from(cp.v));
    map.insert("case".to_string(), Value::from(cp.case.clone()));
    map.insert("tree_size".to_string(), Value::from(cp.tree_size));
    map.insert("head_seq".to_string(), Value::from(cp.head_seq));
    map.insert("head_hash".to_string(), Value::from(cp.head_hash.clone()));
    map.insert("root".to_string(), Value::from(cp.root.clone()));
    map.insert("time".to_string(), Value::from(cp.time.clone()));
    Value::Object(map)
}

/// `checkpoint_hash` = SHA-256(domain || TCJ(checkpoint body)).
pub fn compute_checkpoint_hash(cp: &Checkpoint) -> Result<String, CanonicalError> {
    let body = checkpoint_body_value(cp);
    let mut data = DOMAIN_CHECKPOINT.to_vec();
    data.extend_from_slice(tcj(&body)?.as_bytes());
    Ok(hex::encode(sha256(&data)))
}

/// Build and sign a checkpoint over verified entries.
pub fn make_checkpoint(
    key: &KeyPair,
    entries: &[Entry],
    time: Option<&str>,
) -> Result<Checkpoint, LedgerError> {
    if entries.is_empty() {
        return Err(LedgerError::Invalid(
            "cannot checkpoint an empty ledger".into(),
        ));
    }
    let mut hashes = Vec::with_capacity(entries.len());
    for entry in entries {
        let bytes = hex_decode_32(&entry.entry_hash).map_err(LedgerError::Invalid)?;
        hashes.push(bytes);
    }
    let last = entries.last().expect("non-empty");
    let time_owned = time.map(str::to_string).unwrap_or_else(now_rfc3339);
    let mut cp = Checkpoint {
        v: LEDGER_VERSION,
        case: last.case.clone(),
        tree_size: entries.len() as u64,
        head_seq: last.seq,
        head_hash: last.entry_hash.clone(),
        root: hex::encode(merkle_root(&hashes)),
        time: time_owned,
        checkpoint_hash: String::new(),
        sig: String::new(),
    };
    let cp_hash = compute_checkpoint_hash(&cp)?;
    cp.checkpoint_hash = cp_hash;
    let hash_bytes = hex_decode_32(&cp.checkpoint_hash).map_err(LedgerError::Invalid)?;
    let mut msg = DOMAIN_CHECKPOINT_SIG.to_vec();
    msg.extend_from_slice(&hash_bytes);
    cp.sig = key.sign_hex(&msg);
    Ok(cp)
}

/// Canonical JSON text of a checkpoint (with trailing newline).
pub fn checkpoint_to_text(cp: &Checkpoint) -> Result<String, LedgerError> {
    let value = serde_json::to_value(cp)?;
    Ok(format!("{}\n", tcj(&value)?))
}

/// Write a checkpoint file.
pub fn write_checkpoint(path: &Path, cp: &Checkpoint) -> Result<(), LedgerError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, checkpoint_to_text(cp)?)?;
    Ok(())
}

/// Parse a checkpoint from JSON text.
pub fn parse_checkpoint(text: &str) -> Result<Checkpoint, LedgerError> {
    let cp: Checkpoint = serde_json::from_str(text.trim())?;
    Ok(cp)
}

/// Read and parse a checkpoint file.
pub fn read_checkpoint(path: &Path) -> Result<Checkpoint, LedgerError> {
    parse_checkpoint(&fs::read_to_string(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn payload_hash_is_domain_separated_and_canonical() {
        let a = json!({"b": 2, "a": 1});
        let b = json!({"a": 1, "b": 2});
        assert_eq!(
            compute_payload_hash(&a).unwrap(),
            compute_payload_hash(&b).unwrap()
        );
        let mut data = DOMAIN_PAYLOAD.to_vec();
        data.extend_from_slice(b"{\"a\":1,\"b\":2}");
        assert_eq!(
            compute_payload_hash(&a).unwrap(),
            hex::encode(sha256(&data))
        );
        assert!(compute_payload_hash(&json!({"x": 0.5})).is_err());
    }

    #[test]
    fn entry_chain_and_checkpoint_roundtrip_in_memory() {
        let key = KeyPair::generate();
        let pubkey = PublicKey::from_hex(&key.public_hex()).unwrap();
        let mut entries = Vec::new();
        let mut prev = ZERO_HASH.to_string();
        for i in 0..4u64 {
            let e = make_entry(
                &key,
                "case-1",
                i,
                &prev,
                "2026-12-30T00:00:00Z",
                "test.event",
                "operator",
                json!({"i": i}),
            )
            .unwrap();
            prev = e.entry_hash.clone();
            entries.push(e);
        }
        let text: String = entries.iter().map(|e| entry_line(e).unwrap()).collect();
        let report = verify_str(&text, &pubkey, None, &VerifyOptions::default());
        assert!(report.ok, "{:?}", report.failure);
        assert_eq!(report.entries, 4);

        let cp = make_checkpoint(&key, &entries, Some("2026-12-30T00:00:01Z")).unwrap();
        let report = verify_str(&text, &pubkey, Some(&cp), &VerifyOptions::default());
        assert!(report.ok, "{:?}", report.failure);
        assert_eq!(report.merkle_root.as_deref(), Some(cp.root.as_str()));
    }

    #[test]
    fn append_refuses_tampered_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");
        let key = KeyPair::generate();
        init_ledger(
            &path,
            "c",
            &key,
            "op",
            json!({"x": 1}),
            Some("2026-12-30T00:00:00Z"),
        )
        .unwrap();
        append_entry(
            &path,
            &key,
            "k",
            "op",
            json!({"y": 2}),
            Some("2026-12-30T00:00:01Z"),
        )
        .unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let tampered = text.replacen("\"y\":2", "\"y\":9", 1);
        fs::write(&path, tampered).unwrap();
        let err = append_entry(&path, &key, "k", "op", json!({}), None).unwrap_err();
        assert!(matches!(err, LedgerError::Refused(_)), "{err}");
        assert!(err.to_string().contains("payload_hash_mismatch"), "{err}");
    }
}
