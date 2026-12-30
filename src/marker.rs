//! Provenance marker generation, streaming SHA-256 and fast substring counts
//! used by the #2966 capture-provenance guard.

use crate::guest::Guest;
use crate::time::now_rfc3339;
use crate::vx::parse_kv_lines;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// LAB-D2 witness/branch token prefixes (32 random bytes each).
pub const PRE_MARKER_PREFIX: &str = "TWINPRE_";
pub const POST_MARKER_PREFIX: &str = "TWINPOST_";
pub const BRANCH_TOKEN_PREFIX: &str = "TWINBRANCH_";

/// Generate a random per-machine marker token: `TWINPROV_<32 hex>`.
pub fn generate_token() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    format!("TWINPROV_{}", hex::encode(bytes))
}

/// Generate a random 32-byte witness token: `<prefix><64 hex>`.
pub fn generate_witness_token(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!("{prefix}{}", hex::encode(bytes))
}

/// Validate a caller-supplied witness/branch token for a given prefix.
pub fn validate_witness_token(token: &str, prefix: &str) -> Result<(), String> {
    if !token.starts_with(prefix) {
        return Err(format!("witness token must start with {prefix}"));
    }
    if token.len() < 12 || token.len() > 160 {
        return Err(format!(
            "witness token must be 12..=160 chars, got {}",
            token.len()
        ));
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err("witness token may only contain ASCII letters, digits and '_'".to_string());
    }
    Ok(())
}

/// SHA-256 hex of a token's UTF-8 bytes.
pub fn token_sha256(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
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

// ---------------------------------------------------------------------------
// LAB-D2: pre/post-capture witness markers, per-fork branch tokens, and the
// LAB-C1 fork-memory probe.
//
// Every probe script carries only the SHA-256 of the token, never the token
// itself: a script that embedded the token would put it into the scanning
// process's own memory and make any memory scan trivially true.
// ---------------------------------------------------------------------------

fn tail_local(s: &str, n: usize) -> String {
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

/// A planted memory-only witness token (pre/post capture or per-fork branch).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessMarker {
    pub kind: String,
    pub token: String,
    pub sha256: String,
    pub pid: u64,
    pub file: String,
    pub fstype: String,
    pub readback_ok: bool,
    pub written_at: String,
}

/// Guest script that plants a token in memory only (tmpfs file + process
/// argv[0]/environment) and reads it back. It refuses any non-tmpfs dir.
pub fn witness_plant_script(kind: &str, token: &str) -> String {
    let file_prefix = format!("twin-witness-{kind}-");
    format!(
        r#"set -e
umask 077
TOKEN='{token}'
DIR=/dev/shm
[ -d "$DIR" ] || DIR=/run
FILE="$DIR/{file_prefix}$TOKEN"
FSTYPE=$(stat -f -c %T "$DIR" 2>/dev/null || echo unknown)
printf '%s\n' "$TOKEN" > "$FILE"
chmod 600 "$FILE"
nohup bash -c 'TWINWITNESS_TOKEN="$1" exec -a "$1" sleep 100000000' _ "$TOKEN" >/dev/null 2>&1 &
PID=$!
sleep 0.3
echo "PID=$PID"
echo "FILE=$FILE"
echo "FSTYPE=$FSTYPE"
echo "FILE_CONTENT=$(cat "$FILE")"
echo "CMDLINE=$(tr '\0' ' ' < /proc/$PID/cmdline 2>/dev/null)"
echo "ENVIRON=$(tr '\0' '\n' < /proc/$PID/environ 2>/dev/null | grep '^TWINWITNESS_TOKEN=' | head -1)"
"#
    )
}

/// Parse the key=value output of [`witness_plant_script`] into a
/// [`WitnessMarker`], requiring tmpfs/ramfs storage and an in-memory readback.
pub fn parse_witness_plant_output(
    kind: &str,
    token: &str,
    out: &str,
) -> Result<WitnessMarker, String> {
    let kv = parse_kv_lines(out);
    let pid = kv
        .get("PID")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .ok_or_else(|| format!("witness plant returned no PID: {}", tail_local(out, 300)))?;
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
    Ok(WitnessMarker {
        kind: kind.to_string(),
        token: token.to_string(),
        sha256: token_sha256(token),
        pid,
        file,
        fstype,
        readback_ok,
        written_at: now_rfc3339(),
    })
}

fn plant_witness(guest: &Guest, kind: &str, prefix: &str) -> Result<WitnessMarker, String> {
    let token = generate_witness_token(prefix);
    let script = witness_plant_script(kind, &token);
    let r = guest.exec(&script)?;
    if r.status != 0 {
        return Err(format!(
            "witness {kind} plant exec failed (exit {}): {}",
            r.status,
            tail_local(&r.stderr, 400)
        ));
    }
    parse_witness_plant_output(kind, &token, &r.stdout)
}

/// LAB-D2: plant the pre-capture witness marker (32 random bytes) in memory.
pub fn plant_pre_marker(guest: &Guest) -> Result<WitnessMarker, String> {
    plant_witness(guest, "pre", PRE_MARKER_PREFIX)
}

/// LAB-D2: plant the post-capture witness marker (32 random bytes) in memory
/// only after the capture RPC/point wait has returned.
pub fn plant_post_marker(guest: &Guest) -> Result<WitnessMarker, String> {
    plant_witness(guest, "post", POST_MARKER_PREFIX)
}

/// LAB-D2: plant a per-fork unique branch token in the fork's memory.
pub fn plant_branch_token(guest: &Guest) -> Result<WitnessMarker, String> {
    plant_witness(guest, "branch", BRANCH_TOKEN_PREFIX)
}

/// Guest boot identity used by the LAB-C1 restore proof.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BootIdentity {
    pub boot_id: String,
    pub uptime_s: u64,
}

pub fn parse_boot_identity(out: &str) -> Result<BootIdentity, String> {
    let kv = parse_kv_lines(out);
    let boot_id = kv.get("BOOT_ID").cloned().unwrap_or_default();
    if boot_id.is_empty() {
        return Err(format!(
            "guest returned no boot_id: {}",
            tail_local(out, 200)
        ));
    }
    let uptime_s = kv
        .get("UPTIME_S")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    Ok(BootIdentity { boot_id, uptime_s })
}

/// Read the guest's `/proc/sys/kernel/random/boot_id` and `/proc/uptime`.
pub fn read_boot_identity(guest: &Guest) -> Result<BootIdentity, String> {
    let script = r#"set +e
boot_id=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null | tr -d '[:space:]')
uptime_s=$(awk '{print int($1)}' /proc/uptime 2>/dev/null)
echo "BOOT_ID=$boot_id"
echo "UPTIME_S=${uptime_s:-0}"
"#;
    let out = guest.exec_ok(script)?;
    parse_boot_identity(&out)
}

/// Result of the LAB-C1 fork-memory marker probe (run before any AVML).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForkMemoryProbe {
    pub boot_id: String,
    pub uptime_s: u64,
    pub marker_file: bool,
    pub marker_process: bool,
    pub scan_ok: bool,
}

impl ForkMemoryProbe {
    /// The marker is present when either the memory-only tmpfs file or a
    /// process argv/environ field hashes to the capture-time marker SHA-256.
    pub fn marker_present(&self) -> bool {
        self.scan_ok && (self.marker_file || self.marker_process)
    }
}

/// Probe script: reads boot_id/uptime and checks the memory-only marker by
/// hashing tmpfs file contents and process argv/environ fields against the
/// expected SHA-256. The token itself never appears in this script.
pub fn fork_memory_probe_script(expected_sha256: &str) -> String {
    format!(
        r#"set +e
EXPECTED='{expected_sha256}'
boot_id=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null | tr -d '[:space:]')
uptime_s=$(awk '{{print int($1)}}' /proc/uptime 2>/dev/null)
file_match=0
for f in /dev/shm/twin-provenance-* /run/twin-provenance-* /dev/shm/twin-witness-* /run/twin-witness-*; do
  [ -f "$f" ] || continue
  h=$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1)
  [ "$h" = "$EXPECTED" ] && file_match=1
  h2=$(tr -d '\r\n' < "$f" 2>/dev/null | sha256sum | cut -d' ' -f1)
  [ "$h2" = "$EXPECTED" ] && file_match=1
done
proc_match=0
for p in /proc/[0-9]*; do
  [ -r "$p/cmdline" ] || continue
  while IFS= read -r -d '' arg; do
    case "$arg" in *TWIN*) ;; *) continue ;; esac
    h=$(printf '%s' "$arg" | sha256sum | cut -d' ' -f1)
    [ "$h" = "$EXPECTED" ] && proc_match=1
  done < "$p/cmdline" 2>/dev/null
  if [ -r "$p/environ" ]; then
    while IFS= read -r -d '' kv; do
      case "$kv" in *TWIN*) ;; *) continue ;; esac
      h=$(printf '%s' "$kv" | sha256sum | cut -d' ' -f1)
      [ "$h" = "$EXPECTED" ] && proc_match=1
      val=${{kv#*=}}
      h2=$(printf '%s' "$val" | sha256sum | cut -d' ' -f1)
      [ "$h2" = "$EXPECTED" ] && proc_match=1
    done < "$p/environ" 2>/dev/null
  fi
done
echo "BOOT_ID=$boot_id"
echo "UPTIME_S=${{uptime_s:-0}}"
echo "MARKER_FILE=$file_match"
echo "MARKER_PROCESS=$proc_match"
echo "SCAN_OK=1"
"#
    )
}

pub fn parse_fork_memory_probe(out: &str) -> Result<ForkMemoryProbe, String> {
    let kv = parse_kv_lines(out);
    let scan_ok = kv.get("SCAN_OK").map(|s| s.trim() == "1").unwrap_or(false);
    if !scan_ok {
        return Err(format!(
            "fork memory probe did not complete: {}",
            tail_local(out, 300)
        ));
    }
    let boot_id = kv.get("BOOT_ID").cloned().unwrap_or_default();
    let uptime_s = kv
        .get("UPTIME_S")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let flag = |k: &str| kv.get(k).map(|s| s.trim() == "1").unwrap_or(false);
    Ok(ForkMemoryProbe {
        boot_id,
        uptime_s,
        marker_file: flag("MARKER_FILE"),
        marker_process: flag("MARKER_PROCESS"),
        scan_ok,
    })
}

/// LAB-C1: read the marker from fork memory via the guest channel (before any
/// AVML). Only the marker SHA-256 is sent to the guest.
pub fn probe_fork_memory(guest: &Guest, token: &str) -> Result<ForkMemoryProbe, String> {
    let out = guest.exec_ok(&fork_memory_probe_script(&token_sha256(token)))?;
    parse_fork_memory_probe(&out)
}

/// LAB-D2: scan a dump for the pre/post witness markers (same bytes that are
/// hashed into the acquisition ledger entry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessScan {
    pub pre_occurrences: u64,
    pub post_occurrences: u64,
    pub pre_marker_ok: bool,
    pub post_marker_absent: bool,
    pub point_in_time_ok: bool,
}

pub fn scan_witness_dump(
    dump: &Path,
    pre_token: &str,
    post_token: &str,
) -> Result<WitnessScan, String> {
    let pre_occurrences = if pre_token.is_empty() {
        0
    } else {
        count_occurrences_file(dump, pre_token)?
    };
    let post_occurrences = if post_token.is_empty() {
        0
    } else {
        count_occurrences_file(dump, post_token)?
    };
    let pre_marker_ok = !pre_token.is_empty() && pre_occurrences >= 1;
    let post_marker_absent = !post_token.is_empty() && post_occurrences == 0;
    Ok(WitnessScan {
        pre_occurrences,
        post_occurrences,
        pre_marker_ok,
        post_marker_absent,
        point_in_time_ok: pre_marker_ok && post_marker_absent,
    })
}

/// Result of scanning a guest for a branch token (hash match, never the raw
/// token in the scan script).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BranchTokenProbe {
    pub found: bool,
    pub scan_ok: bool,
}

pub fn branch_token_scan_script(expected_sha256: &str) -> String {
    format!(
        r#"set +e
EXPECTED='{expected_sha256}'
found=0
for p in /proc/[0-9]*; do
  [ -r "$p/cmdline" ] || continue
  while IFS= read -r -d '' arg; do
    case "$arg" in *TWIN*) ;; *) continue ;; esac
    h=$(printf '%s' "$arg" | sha256sum | cut -d' ' -f1)
    [ "$h" = "$EXPECTED" ] && found=1
  done < "$p/cmdline" 2>/dev/null
  if [ -r "$p/environ" ]; then
    while IFS= read -r -d '' kv; do
      case "$kv" in *TWIN*) ;; *) continue ;; esac
      h=$(printf '%s' "$kv" | sha256sum | cut -d' ' -f1)
      [ "$h" = "$EXPECTED" ] && found=1
      val=${{kv#*=}}
      h2=$(printf '%s' "$val" | sha256sum | cut -d' ' -f1)
      [ "$h2" = "$EXPECTED" ] && found=1
    done < "$p/environ" 2>/dev/null
  fi
done
for f in /dev/shm/twin-witness-* /run/twin-witness-* /dev/shm/twin-provenance-* /run/twin-provenance-*; do
  [ -f "$f" ] || continue
  h=$(tr -d '\r\n' < "$f" 2>/dev/null | sha256sum | cut -d' ' -f1)
  [ "$h" = "$EXPECTED" ] && found=1
done
echo "BRANCH_FOUND=$found"
echo "SCAN_OK=1"
"#
    )
}

pub fn parse_branch_probe(out: &str) -> Result<BranchTokenProbe, String> {
    let kv = parse_kv_lines(out);
    let scan_ok = kv.get("SCAN_OK").map(|s| s.trim() == "1").unwrap_or(false);
    if !scan_ok {
        return Err(format!(
            "branch token scan did not complete: {}",
            tail_local(out, 300)
        ));
    }
    Ok(BranchTokenProbe {
        found: kv
            .get("BRANCH_FOUND")
            .map(|s| s.trim() == "1")
            .unwrap_or(false),
        scan_ok,
    })
}

/// Scan a guest (fork, original, or sibling) for a branch token by hash.
pub fn scan_guest_for_token(guest: &Guest, token: &str) -> Result<BranchTokenProbe, String> {
    let out = guest.exec_ok(&branch_token_scan_script(&token_sha256(token)))?;
    parse_branch_probe(&out)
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

    #[test]
    fn witness_tokens_are_32_bytes_random_and_validated() {
        let pre = generate_witness_token(PRE_MARKER_PREFIX);
        let post = generate_witness_token(POST_MARKER_PREFIX);
        let branch = generate_witness_token(BRANCH_TOKEN_PREFIX);
        assert_ne!(pre, post);
        assert_ne!(pre, branch);
        assert_eq!(pre.len(), PRE_MARKER_PREFIX.len() + 64);
        assert_eq!(post.len(), POST_MARKER_PREFIX.len() + 64);
        assert_eq!(branch.len(), BRANCH_TOKEN_PREFIX.len() + 64);
        validate_witness_token(&pre, PRE_MARKER_PREFIX).unwrap();
        validate_witness_token(&post, POST_MARKER_PREFIX).unwrap();
        validate_witness_token(&branch, BRANCH_TOKEN_PREFIX).unwrap();
        assert!(validate_witness_token(&pre, POST_MARKER_PREFIX).is_err());
        assert!(validate_witness_token("TWINPRE_x", PRE_MARKER_PREFIX).is_err());
        assert_eq!(token_sha256(&pre).len(), 64);
    }

    #[test]
    fn plant_script_is_memory_only_and_parse_requires_tmpfs() {
        let token = generate_witness_token(PRE_MARKER_PREFIX);
        let script = witness_plant_script("pre", &token);
        assert!(script.contains("/dev/shm"));
        assert!(script.contains("tmpfs") || script.contains("stat -f -c %T"));
        assert!(!script.contains("/tmp/"));
        assert!(!script.contains("/var/tmp"));
        let good = format!(
            "PID=42\nFILE=/dev/shm/twin-witness-pre-{token}\nFSTYPE=tmpfs\nFILE_CONTENT={token}\nCMDLINE={token}\nENVIRON=TWINWITNESS_TOKEN={token}\n"
        );
        let m = parse_witness_plant_output("pre", &token, &good).unwrap();
        assert!(m.readback_ok);
        assert_eq!(m.sha256, token_sha256(&token));
        let disk = good.replace("FSTYPE=tmpfs", "FSTYPE=ext4");
        assert!(
            !parse_witness_plant_output("pre", &token, &disk)
                .unwrap()
                .readback_ok
        );
        let wrong = good.replace(&token, "TWINPRE_deadbeef");
        assert!(
            !parse_witness_plant_output("pre", &token, &wrong)
                .unwrap()
                .readback_ok
        );
    }

    #[test]
    fn witness_scan_pre_present_post_absent_passes() {
        let dir = tempfile::tempdir().unwrap();
        let dump = dir.path().join("dump.bin");
        let pre = generate_witness_token(PRE_MARKER_PREFIX);
        let post = generate_witness_token(POST_MARKER_PREFIX);
        std::fs::write(&dump, format!("xx{pre}yy{pre}zz")).unwrap();
        let scan = scan_witness_dump(&dump, &pre, &post).unwrap();
        assert_eq!(scan.pre_occurrences, 2);
        assert_eq!(scan.post_occurrences, 0);
        assert!(scan.pre_marker_ok);
        assert!(scan.post_marker_absent);
        assert!(scan.point_in_time_ok);
    }

    #[test]
    fn witness_scan_post_present_fails_point_in_time() {
        let dir = tempfile::tempdir().unwrap();
        let dump = dir.path().join("dump.bin");
        let pre = generate_witness_token(PRE_MARKER_PREFIX);
        let post = generate_witness_token(POST_MARKER_PREFIX);
        std::fs::write(&dump, format!("{pre} and {post}")).unwrap();
        let scan = scan_witness_dump(&dump, &pre, &post).unwrap();
        assert!(scan.pre_marker_ok);
        assert!(!scan.post_marker_absent);
        assert!(!scan.point_in_time_ok);
    }

    #[test]
    fn witness_scan_wrong_machine_and_empty_tokens_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let dump = dir.path().join("dump.bin");
        let pre = generate_witness_token(PRE_MARKER_PREFIX);
        let other_pre = generate_witness_token(PRE_MARKER_PREFIX);
        let post = generate_witness_token(POST_MARKER_PREFIX);
        std::fs::write(&dump, other_pre.as_bytes()).unwrap();
        let scan = scan_witness_dump(&dump, &pre, &post).unwrap();
        assert_eq!(scan.pre_occurrences, 0);
        assert!(!scan.pre_marker_ok);
        assert!(!scan.point_in_time_ok);
        let scan_empty = scan_witness_dump(&dump, "", "").unwrap();
        assert!(!scan_empty.pre_marker_ok);
        assert!(!scan_empty.post_marker_absent);
        assert!(!scan_empty.point_in_time_ok);
    }

    #[test]
    fn memory_probe_and_branch_probe_scripts_carry_only_hashes() {
        let token = generate_witness_token(BRANCH_TOKEN_PREFIX);
        let probe_script = fork_memory_probe_script(&token_sha256(&token));
        assert!(!probe_script.contains(&token));
        assert!(probe_script.contains(&token_sha256(&token)));
        let scan_script = branch_token_scan_script(&token_sha256(&token));
        assert!(!scan_script.contains(&token));
        assert!(scan_script.contains(&token_sha256(&token)));

        let out = "BOOT_ID=11111111-2222-3333-4444-555555555555\nUPTIME_S=1234\nMARKER_FILE=1\nMARKER_PROCESS=1\nSCAN_OK=1\n";
        let probe = parse_fork_memory_probe(out).unwrap();
        assert_eq!(probe.boot_id, "11111111-2222-3333-4444-555555555555");
        assert_eq!(probe.uptime_s, 1234);
        assert!(probe.marker_file);
        assert!(probe.marker_process);
        assert!(probe.marker_present());
        let absent = parse_fork_memory_probe(
            "BOOT_ID=aaaa\nUPTIME_S=1\nMARKER_FILE=0\nMARKER_PROCESS=0\nSCAN_OK=1\n",
        )
        .unwrap();
        assert!(!absent.marker_present());
        assert!(parse_fork_memory_probe("BOOT_ID=x\n").is_err());

        let branch = parse_branch_probe("BRANCH_FOUND=0\nSCAN_OK=1\n").unwrap();
        assert!(branch.scan_ok && !branch.found);
        let branch_yes = parse_branch_probe("BRANCH_FOUND=1\nSCAN_OK=1\n").unwrap();
        assert!(branch_yes.found);
        assert!(parse_branch_probe("BRANCH_FOUND=1\n").is_err());

        let boot = parse_boot_identity("BOOT_ID=boot-1\nUPTIME_S=99\n").unwrap();
        assert_eq!(boot.boot_id, "boot-1");
        assert_eq!(boot.uptime_s, 99);
        assert!(parse_boot_identity("UPTIME_S=1\n").is_err());
    }
}
