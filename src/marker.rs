//! Provenance marker generation, streaming SHA-256 and fast substring counts
//! used by the #2966 capture-provenance guard.

use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Generate a random per-machine marker token: `TWINPROV_<32 hex>`.
pub fn generate_token() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    format!("TWINPROV_{}", hex::encode(bytes))
}

/// Validate a caller-supplied marker token (keeps shell interpolation safe).
pub fn validate_token(token: &str) -> Result<(), String> {
    if token.len() < 12 || token.len() > 128 {
        return Err(format!(
            "marker token must be 12..=128 chars, got {}",
            token.len()
        ));
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err("marker token may only contain ASCII letters, digits and '_'".to_string());
    }
    if !token.contains("TWINPROV") {
        return Err("marker token must contain TWINPROV (keeps it distinct and searchable)".into());
    }
    Ok(())
}

/// Streaming SHA-256 and size of a file.
pub fn sha256_file(path: &Path) -> Result<(String, u64), String> {
    let mut file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut size = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), size))
}

/// Count non-overlapping occurrences of `needle` in `data` with
/// Boyer-Moore-Horspool.
pub fn count_in_bytes(data: &[u8], needle: &[u8]) -> u64 {
    let m = needle.len();
    if m == 0 || data.len() < m {
        return 0;
    }
    let mut skip = vec![m; 256];
    for (i, &b) in needle.iter().enumerate().take(m - 1) {
        skip[b as usize] = m - 1 - i;
    }
    let mut count = 0u64;
    let mut i = 0usize;
    while i + m <= data.len() {
        let mut j = m;
        while j > 0 && data[i + j - 1] == needle[j - 1] {
            j -= 1;
        }
        if j == 0 {
            count += 1;
            i += m;
        } else {
            let shift = skip[data[i + m - 1] as usize];
            i += shift.max(1);
        }
    }
    count
}

/// Count occurrences of a marker token in a (large) dump file, streaming in
/// 8 MiB chunks with a `needle.len() - 1` byte carry so matches spanning a
/// chunk boundary are counted exactly once.
pub fn count_occurrences_file(path: &Path, needle: &str) -> Result<u64, String> {
    let pat = needle.as_bytes();
    let m = pat.len();
    if m == 0 {
        return Err("empty marker token".into());
    }
    let mut file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut buf = vec![0u8; 8 * 1024 * 1024];
    let mut carry: Vec<u8> = Vec::new();
    let mut count = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        let mut data = Vec::with_capacity(carry.len() + n);
        data.extend_from_slice(&carry);
        data.extend_from_slice(&buf[..n]);
        count += count_in_bytes(&data, pat);
        let keep = (m - 1).min(data.len());
        carry = data[data.len() - keep..].to_vec();
    }
    Ok(count)
}

/// Provenance decision: the target machine's marker must appear and no other
/// registered machine's marker may appear.
pub fn provenance_ok(target_count: u64, other_counts: &[u64]) -> bool {
    target_count >= 1 && other_counts.iter().all(|&c| c == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_is_random_and_valid() {
        let a = generate_token();
        let b = generate_token();
        assert_ne!(a, b);
        validate_token(&a).unwrap();
        assert!(validate_token("bad token; rm -rf /").is_err());
    }

    #[test]
    fn bmh_counts_across_boundaries() {
        let needle = "TWINPROV_00112233445566778899aabbccddeeff";
        let mut data = Vec::new();
        data.extend_from_slice(b"xx");
        data.extend_from_slice(needle.as_bytes());
        data.extend_from_slice(b"yy");
        data.extend_from_slice(needle.as_bytes());
        data.extend_from_slice(&needle.as_bytes()[..needle.len() - 1]);
        assert_eq!(count_in_bytes(&data, needle.as_bytes()), 2);
        // Match spanning a chunk boundary must be counted once.
        let file = tempfile::tempdir().unwrap();
        let p = file.path().join("dump.bin");
        let mut blob = vec![b'z'; 8 * 1024 * 1024 - 5];
        blob.extend_from_slice(needle.as_bytes());
        blob.extend_from_slice(needle.as_bytes());
        std::fs::write(&p, &blob).unwrap();
        assert_eq!(count_occurrences_file(&p, needle).unwrap(), 2);
    }

    #[test]
    fn provenance_requires_target_and_no_other() {
        assert!(provenance_ok(1, &[]));
        assert!(!provenance_ok(0, &[]));
        assert!(!provenance_ok(1, &[1]));
        assert!(provenance_ok(5, &[0, 0]));
    }
}
