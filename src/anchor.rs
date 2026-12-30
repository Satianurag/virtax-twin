//! RFC 3161 external timestamp anchoring for signed Merkle checkpoints.
//!
//! A checkpoint is anchored by obtaining an RFC 3161 TimeStampResp over its
//! `checkpoint_hash` from a public TSA (Sectigo HTTPS primary; DigiCert HTTP and
//! FreeTSA HTTPS fallbacks) and verifying the token offline against pinned TSA
//! roots bundled in `certs/tsa/`. The verifier never trusts a root embedded in
//! the token: only pinned root certificates (checked by SHA-256 fingerprint) are
//! accepted, and `openssl ts -verify` is run with `-CAfile` set to the pinned
//! root and `-attime` set to the token's `genTime` so rotated/expired TSA
//! signer certificates do not break old evidence.

use crate::crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub const ANCHOR_KIND_RFC3161: &str = "rfc3161";

pub const SECTIGO_URL: &str = "https://timestamp.sectigo.com";
pub const DIGICERT_URL: &str = "http://timestamp.digicert.com";
pub const FREETSA_URL: &str = "https://freetsa.org/tsr";

pub struct PinnedRoot {
    pub name: &'static str,
    pub pem: &'static str,
    /// SHA-256 of the DER certificate (lowercase hex).
    pub sha256: &'static str,
}

/// Roots pinned in this repository (`certs/tsa/`). The fingerprints are
/// compiled in so swapping a root file without changing the verifier fails.
pub const PINNED_ROOTS: &[PinnedRoot] = &[
    PinnedRoot {
        name: "sectigo-usertrust-rsa",
        pem: include_str!("../certs/tsa/sectigo-usertrust-rsa.pem"),
        sha256: "e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2",
    },
    PinnedRoot {
        name: "digicert-trusted-root-g4",
        pem: include_str!("../certs/tsa/digicert-trusted-root-g4.pem"),
        sha256: "552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988",
    },
    PinnedRoot {
        name: "digicert-assured-id-root-ca",
        pem: include_str!("../certs/tsa/digicert-assured-id-root-ca.pem"),
        sha256: "3e9099b5015e8f486c00bcea9d111ee721faba355a89bcf1df69561e3dc6325c",
    },
    PinnedRoot {
        name: "freetsa-root",
        pem: include_str!("../certs/tsa/freetsa-root.pem"),
        sha256: "a6379e7cecc05faa3cbf076013d745e327bbbaa38c0b9af22469d4701d18aabc",
    },
];

pub struct TsaEndpoint {
    pub url: &'static str,
    pub root: &'static str,
}

pub const DEFAULT_TSAS: &[TsaEndpoint] = &[
    TsaEndpoint {
        url: SECTIGO_URL,
        root: "sectigo-usertrust-rsa",
    },
    TsaEndpoint {
        url: DIGICERT_URL,
        root: "digicert",
    },
    TsaEndpoint {
        url: FREETSA_URL,
        root: "freetsa-root",
    },
];

fn root_for_endpoint(url: &str) -> Option<&'static [&'static str]> {
    match url {
        "https://timestamp.sectigo.com" | "http://timestamp.sectigo.com" => {
            Some(&["sectigo-usertrust-rsa"])
        }
        "http://timestamp.digicert.com" | "https://timestamp.digicert.com" => {
            Some(&["digicert-trusted-root-g4", "digicert-assured-id-root-ca"])
        }
        "https://freetsa.org/tsr" => Some(&["freetsa-root"]),
        _ => None,
    }
}

fn pinned_fingerprints() -> Vec<&'static str> {
    PINNED_ROOTS.iter().map(|r| r.sha256).collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnchorManifest {
    pub v: u64,
    pub kind: String,
    pub checkpoint_hash: String,
    pub tsa_url: String,
    pub gen_time: String,
    pub gen_time_unix: u64,
    pub policy_oid: String,
    pub hash_alg: String,
    pub token_sha256: String,
    pub token_bytes: u64,
    pub tsa_root_sha256: String,
    pub tsa_subject: String,
    pub query_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnchorReport {
    pub kind: String,
    pub checkpoint_hash: String,
    pub gen_time: String,
    pub gen_time_unix: u64,
    pub tsa_subject: String,
    pub policy_oid: String,
    pub hash_alg: String,
    pub token_sha256: String,
    pub token_bytes: u64,
    pub tsa_root_sha256: String,
    pub manifest_checked: bool,
    /// Nonce echoed by the token TSTInfo (hex); used to reconstruct the DER
    /// TimeStampReq and bind manifest.query_sha256. Not serialized.
    #[serde(skip_serializing)]
    pub nonce_hex: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AnchorFailure {
    pub code: String,
    pub message: String,
}

fn af(code: &str, message: impl Into<String>) -> AnchorFailure {
    AnchorFailure {
        code: code.to_string(),
        message: message.into(),
    }
}

fn temp_dir(tag: &str) -> Result<PathBuf, String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("twin-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    Ok(dir)
}

fn openssl(args: &[&str]) -> Result<(i32, String, String), String> {
    let out = Command::new("openssl")
        .args(args)
        .output()
        .map_err(|e| format!("cannot run openssl {}: {e}", args.join(" ")))?;
    Ok((
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn curl_post(url: &str, body: &Path, out: &Path) -> Result<(i32, String, String), String> {
    let body_s = body.to_string_lossy().into_owned();
    let out_s = out.to_string_lossy().into_owned();
    let r = Command::new("curl")
        .args([
            "-sS",
            "-m",
            "25",
            "-H",
            "Content-Type: application/timestamp-query",
            "--data-binary",
            &format!("@{body_s}"),
            "-o",
            &out_s,
            "-w",
            "%{http_code}",
            url,
        ])
        .output()
        .map_err(|e| format!("cannot run curl for {url}: {e}"))?;
    Ok((
        r.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&r.stdout).trim().to_string(),
        String::from_utf8_lossy(&r.stderr).trim().to_string(),
    ))
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for b in input.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\n' | b'\r' | b' ' | b'\t' => continue,
            _ => return Err(format!("invalid base64 byte {b}")),
        };
        buf = (buf << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

/// Split a PEM file into `(pem_block, der_bytes)` pairs.
fn pem_certs(text: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut certs = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after = &rest[start..];
        let Some(end_rel) = after.find("-----END CERTIFICATE-----") else {
            return Err("unterminated PEM certificate".to_string());
        };
        let block = &after[..end_rel + "-----END CERTIFICATE-----".len()];
        let b64: String = block
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<Vec<_>>()
            .join("");
        let der = base64_decode(&b64)?;
        certs.push((format!("{block}\n"), der));
        rest = &after[end_rel + "-----END CERTIFICATE-----".len()..];
    }
    if certs.is_empty() {
        return Err("no PEM certificate found".to_string());
    }
    Ok(certs)
}

fn parse_pinned_override(path: &Path) -> Result<(String, Vec<(String, String)>), String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("cannot read --tsa-root {}: {e}", path.display()))?;
    let certs = pem_certs(&text)?;
    let pinned = pinned_fingerprints();
    let mut roots = Vec::new();
    for (pem, der) in certs {
        let fp = sha256_hex(&der);
        if !pinned.iter().any(|p| *p == fp) {
            return Err(format!(
                "TSA root {} has sha256 {fp}, which is not pinned (pinned: {})",
                path.display(),
                pinned.join(", ")
            ));
        }
        roots.push((pem, fp));
    }
    Ok((text, roots))
}

#[derive(Debug, Clone)]
struct ParsedToken {
    hash_alg: String,
    imprint_hex: String,
    gen_time: String,
    gen_time_unix: u64,
    policy_oid: String,
    tsa_subject: String,
    nonce_hex: Option<String>,
}

fn parse_month(m: &str) -> Option<u32> {
    Some(match m {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    })
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn parse_gen_time(value: &str) -> Option<(String, u64)> {
    let parts: Vec<&str> = value.split_whitespace().collect();
    if parts.len() != 5 || parts[4] != "GMT" {
        return None;
    }
    let month = parse_month(parts[0])?;
    let day: u32 = parts[1].parse().ok()?;
    let year: i64 = parts[3].parse().ok()?;
    let hms: Vec<&str> = parts[2].split('.').collect();
    let hms_parts: Vec<&str> = hms[0].split(':').collect();
    if hms_parts.len() != 3 {
        return None;
    }
    let hour: u32 = hms_parts[0].parse().ok()?;
    let min: u32 = hms_parts[1].parse().ok()?;
    let sec: u32 = hms_parts[2].parse().ok()?;
    if hour > 23 || min > 59 || sec > 60 || day == 0 || day > 31 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let unix = days * 86400 + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec);
    if unix < 0 {
        return None;
    }
    Some((
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z"),
        unix as u64,
    ))
}

type ParsedTsText = (String, String, String, u64, String, Option<String>);

fn parse_ts_text(text: &str) -> Result<ParsedTsText, String> {
    let mut granted = false;
    let mut hash_alg = String::new();
    let mut policy_oid = String::new();
    let mut imprint = String::new();
    let mut gen_time = String::new();
    let mut gen_time_unix = 0u64;
    let mut nonce_hex: Option<String> = None;
    let mut in_message = false;
    for line in text.lines() {
        let trimmed = line.trim_end();
        if let Some(v) = trimmed.strip_prefix("Status: ")
            && v.trim().starts_with("Granted")
        {
            granted = true;
        }
        if let Some(v) = trimmed.strip_prefix("Policy OID: ") {
            policy_oid = v.trim().to_string();
        }
        if let Some(v) = trimmed.strip_prefix("Nonce: 0x") {
            nonce_hex = Some(v.trim().to_ascii_lowercase());
        }
        if let Some(v) = trimmed.strip_prefix("Hash Algorithm: ") {
            hash_alg = v.trim().to_ascii_lowercase();
        }
        if trimmed.trim() == "Message data:" {
            in_message = true;
            continue;
        }
        if in_message {
            let t = trimmed.trim();
            if let Some((_off, rest)) = t.split_once(" - ") {
                let hex_part = rest.split("   ").next().unwrap_or(rest);
                let cleaned: String = hex_part
                    .chars()
                    .filter_map(|c| {
                        if c == '-' {
                            Some(' ')
                        } else if c.is_ascii_hexdigit() || c == ' ' {
                            Some(c)
                        } else {
                            None
                        }
                    })
                    .collect();
                for tok in cleaned.split_whitespace() {
                    if tok.len() == 2 {
                        imprint.push_str(tok);
                    }
                }
            } else if !t.is_empty() {
                in_message = false;
            }
        }
        if let Some(v) = trimmed.strip_prefix("Time stamp: ") {
            let (g, u) =
                parse_gen_time(v.trim()).ok_or_else(|| format!("cannot parse genTime {v:?}"))?;
            gen_time = g;
            gen_time_unix = u;
        }
    }
    if !granted {
        return Err("TSA response status is not Granted".to_string());
    }
    if hash_alg.is_empty() {
        return Err("TSA response has no hash algorithm".to_string());
    }
    if imprint.is_empty() {
        return Err("TSA response has no message imprint".to_string());
    }
    if gen_time.is_empty() {
        return Err("TSA response has no genTime".to_string());
    }
    Ok((
        hash_alg,
        imprint,
        gen_time,
        gen_time_unix,
        policy_oid,
        nonce_hex,
    ))
}

fn parse_tsr(tsr_path: &Path) -> Result<ParsedToken, AnchorFailure> {
    let p = tsr_path.to_string_lossy().into_owned();
    let (rc, stdout, stderr) =
        openssl(&["ts", "-reply", "-in", &p, "-text"]).map_err(|e| af("anchor_invalid", e))?;
    if rc != 0 {
        return Err(af(
            "anchor_invalid",
            format!("cannot parse RFC 3161 token: {}", stderr.trim()),
        ));
    }
    let (hash_alg, imprint_hex, gen_time, gen_time_unix, policy_oid, nonce_hex) =
        parse_ts_text(&stdout).map_err(|e| af("anchor_invalid", e))?;
    // Signer subject comes from the token's first certificate (the TSA
    // signer); TSTInfo TSA is optional (DigiCert returns "unspecified").
    let tmp = temp_dir("tsr-parse").map_err(|e| af("anchor_invalid", e))?;
    let token_path = tmp.join("token.der");
    let token_s = token_path.to_string_lossy().into_owned();
    let (rc, _o, _e) = openssl(&["ts", "-reply", "-in", &p, "-token_out", "-out", &token_s])
        .map_err(|e| af("anchor_invalid", e))?;
    let mut tsa_subject = String::new();
    if rc == 0 {
        let (rc2, out2, _e2) = openssl(&[
            "pkcs7",
            "-inform",
            "DER",
            "-in",
            &token_s,
            "-print_certs",
            "-noout",
        ])
        .map_err(|e| af("anchor_invalid", e))?;
        if rc2 == 0 {
            for line in out2.lines() {
                if let Some(s) = line.strip_prefix("subject=") {
                    tsa_subject = canonical_dn(s.trim());
                    break;
                }
            }
        }
    }
    let _ = fs::remove_dir_all(&tmp);
    Ok(ParsedToken {
        hash_alg,
        imprint_hex,
        gen_time,
        gen_time_unix,
        policy_oid,
        tsa_subject,
        nonce_hex,
    })
}

fn verify_with_cafile(
    tsr_path: &Path,
    digest: &str,
    cafile: &Path,
    attime: u64,
) -> Result<(bool, String), String> {
    let p = tsr_path.to_string_lossy().into_owned();
    let c = cafile.to_string_lossy().into_owned();
    let t = attime.to_string();
    let (_rc, _stdout, stderr) = openssl(&[
        "ts", "-verify", "-in", &p, "-digest", digest, "-CAfile", &c, "-attime", &t,
    ])?;
    let ok = _rc == 0
        && !stderr.contains("Verification: FAILED")
        && !_stdout.contains("Verification: FAILED");
    Ok((ok, stderr))
}

fn classify_verify_failure(stderr: &str) -> AnchorFailure {
    let s = stderr.to_ascii_lowercase();
    if s.contains("message imprint mismatch") {
        return af(
            "anchor_message_imprint_mismatch",
            "TSA token messageImprint does not match the checkpoint hash",
        );
    }
    if s.contains("unable to get local issuer")
        || s.contains("self-signed certificate")
        || s.contains("self signed certificate")
        || s.contains("unable to verify the first certificate")
        || s.contains("unable to get issuer")
    {
        return af(
            "anchor_chain_untrusted",
            "TSA token signer chain does not chain to a pinned TSA root",
        );
    }
    if s.contains("certificate has expired")
        || s.contains("not yet valid")
        || s.contains("certificate is not yet valid")
    {
        return af(
            "anchor_time_invalid",
            "TSA signer certificate is not valid at the token genTime",
        );
    }
    af(
        "anchor_signature_invalid",
        "TSA token signature verification failed (token modified or signed with another key)",
    )
}

/// Verify an RFC 3161 token offline against `checkpoint_hash` and pinned TSA
/// roots. When `tsa_root_override` is given, every certificate in that PEM
/// must match a pinned fingerprint (an unpinned root fails
/// `anchor_chain_untrusted`).
pub fn verify_tsr(
    tsr_path: &Path,
    checkpoint_hash: &str,
    tsa_root_override: Option<&Path>,
) -> Result<AnchorReport, AnchorFailure> {
    let bytes = fs::read(tsr_path).map_err(|e| {
        af(
            "anchor_invalid",
            format!("cannot read anchor {}: {e}", tsr_path.display()),
        )
    })?;
    let token_sha256 = sha256_hex(&bytes);
    let parsed = parse_tsr(tsr_path)?;
    if parsed.hash_alg != "sha256" || parsed.imprint_hex != checkpoint_hash.to_ascii_lowercase() {
        return Err(af(
            "anchor_message_imprint_mismatch",
            format!(
                "TSA token messageImprint {} ({}) does not match checkpoint_hash {}",
                parsed.imprint_hex, parsed.hash_alg, checkpoint_hash
            ),
        ));
    }
    let tmp = temp_dir("anchor-verify").map_err(|e| af("anchor_invalid", e))?;
    let result: Result<String, AnchorFailure> = (|| {
        let (cafile, roots): (PathBuf, Vec<(String, String)>) = match tsa_root_override {
            Some(path) => {
                let (text, roots) = parse_pinned_override(path).map_err(|e| {
                    if e.contains("not pinned") {
                        af("anchor_chain_untrusted", e)
                    } else {
                        af("anchor_invalid", e)
                    }
                })?;
                let cafile = tmp.join("override-ca.pem");
                fs::write(&cafile, &text).map_err(|e| af("anchor_invalid", e.to_string()))?;
                (cafile, roots)
            }
            None => {
                let mut all = String::new();
                for r in PINNED_ROOTS {
                    all.push_str(r.pem);
                    if !all.ends_with('\n') {
                        all.push('\n');
                    }
                }
                let cafile = tmp.join("pinned-roots.pem");
                fs::write(&cafile, &all).map_err(|e| af("anchor_invalid", e.to_string()))?;
                let roots = PINNED_ROOTS
                    .iter()
                    .map(|r| (r.pem.to_string(), r.sha256.to_string()))
                    .collect();
                (cafile, roots)
            }
        };
        let (ok, stderr) =
            verify_with_cafile(tsr_path, checkpoint_hash, &cafile, parsed.gen_time_unix)
                .map_err(|e| af("anchor_invalid", e))?;
        if !ok {
            return Err(classify_verify_failure(&stderr));
        }
        // Identify which pinned root actually validated the chain.
        let mut matched = None;
        for (i, (pem, fp)) in roots.iter().enumerate() {
            let single = tmp.join(format!("root-{i}.pem"));
            fs::write(&single, pem).map_err(|e| af("anchor_invalid", e.to_string()))?;
            let (ok_single, _) =
                verify_with_cafile(tsr_path, checkpoint_hash, &single, parsed.gen_time_unix)
                    .map_err(|e| af("anchor_invalid", e))?;
            if ok_single {
                matched = Some(fp.clone());
                break;
            }
        }
        let Some(root_fp) = matched else {
            return Err(af(
                "anchor_chain_untrusted",
                "TSA token chain did not validate against any single pinned root",
            ));
        };
        Ok(root_fp)
    })();
    let _ = fs::remove_dir_all(&tmp);
    let tsa_root_sha256 = result?;
    Ok(AnchorReport {
        kind: ANCHOR_KIND_RFC3161.to_string(),
        checkpoint_hash: checkpoint_hash.to_string(),
        gen_time: parsed.gen_time,
        gen_time_unix: parsed.gen_time_unix,
        tsa_subject: parsed.tsa_subject,
        policy_oid: parsed.policy_oid,
        hash_alg: parsed.hash_alg,
        token_sha256,
        token_bytes: bytes.len() as u64,
        tsa_root_sha256,
        manifest_checked: false,
        nonce_hex: parsed.nonce_hex,
    })
}

fn collapse_spaces(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_rdn_boundary(s: &str, from: usize) -> bool {
    let trimmed = s[from..].trim_start();
    let bytes = trimmed.as_bytes();
    let mut end = 0usize;
    let mut saw_type = false;
    while end < bytes.len() {
        let b = bytes[end];
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') {
            saw_type = true;
            end += 1;
        } else {
            break;
        }
    }
    saw_type && trimmed[end..].trim_start().starts_with('=')
}

/// Canonicalize a subject DN printed by OpenSSL (`C = GB, ST = ...` on 3.x,
/// `C=GB, ST=...` on 4.x, or legacy `/C=GB/ST=...`): trim whitespace around
/// `=` and `,`, uppercase attribute types, collapse whitespace in values.
/// Commas inside a value (e.g. `O=DigiCert, Inc.`) are preserved.
fn canonical_dn(input: &str) -> String {
    let s = input.trim();
    if s.is_empty() {
        return String::new();
    }
    let raw_parts: Vec<String> = if let Some(rest) = s.strip_prefix('/') {
        rest.split('/')
            .filter(|p| !p.trim().is_empty())
            .map(str::to_string)
            .collect()
    } else {
        let bytes = s.as_bytes();
        let mut parts = Vec::new();
        let mut start = 0usize;
        for i in 0..bytes.len() {
            if bytes[i] == b',' && is_rdn_boundary(s, i + 1) {
                parts.push(s[start..i].to_string());
                start = i + 1;
            }
        }
        parts.push(s[start..].to_string());
        parts
    };
    let mut out = Vec::new();
    for part in raw_parts {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((ty, val)) = p.split_once('=') {
            out.push(format!(
                "{}={}",
                ty.trim().to_ascii_uppercase(),
                collapse_spaces(val.trim())
            ));
        } else {
            out.push(collapse_spaces(p));
        }
    }
    out.join(", ")
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    let len = value.len();
    if len < 128 {
        out.push(len as u8);
    } else {
        let mut len_bytes = Vec::new();
        let mut l = len;
        while l > 0 {
            len_bytes.push((l & 0xff) as u8);
            l >>= 8;
        }
        len_bytes.reverse();
        out.push(0x80 | len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
    }
    out.extend_from_slice(value);
    out
}

fn der_integer_u128(value: u128) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let first = bytes
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(bytes.len() - 1);
    let mut v = bytes[first..].to_vec();
    if v[0] & 0x80 != 0 {
        v.insert(0, 0);
    }
    der_tlv(0x02, &v)
}

fn der_integer_hex(hex: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = hex.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.is_empty()
        || !cleaned.len().is_multiple_of(2)
        || !cleaned.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err(format!("nonce {hex:?} is not even-length hex"));
    }
    let mut bytes = Vec::with_capacity(cleaned.len() / 2);
    for i in (0..cleaned.len()).step_by(2) {
        let b = u8::from_str_radix(&cleaned[i..i + 2], 16)
            .map_err(|e| format!("nonce {hex:?} is not hex: {e}"))?;
        bytes.push(b);
    }
    let first = bytes
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(bytes.len() - 1);
    let mut v = bytes[first..].to_vec();
    if v[0] & 0x80 != 0 {
        v.insert(0, 0);
    }
    Ok(der_tlv(0x02, &v))
}

/// Rebuild the DER TimeStampReq that `openssl ts -query -digest <hash> -sha256
/// -cert` sent: version 1, sha256 messageImprint, nonce, certReq TRUE. The
/// token TSTInfo echoes the nonce, so the manifest's query_sha256 can be
/// recomputed from the token alone.
fn timestamp_query_der(checkpoint_hash: &str, nonce_hex: &str) -> Result<Vec<u8>, String> {
    let hash = crate::crypto::hex_decode_32(checkpoint_hash)?;
    let sha256_oid: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    let mut alg_body = der_tlv(0x06, &sha256_oid);
    alg_body.extend_from_slice(&der_tlv(0x05, &[]));
    let mut mi_body = der_tlv(0x30, &alg_body);
    mi_body.extend_from_slice(&der_tlv(0x04, &hash));
    let mut body = der_integer_u128(1);
    body.extend_from_slice(&der_tlv(0x30, &mi_body));
    body.extend_from_slice(&der_integer_hex(nonce_hex)?);
    body.extend_from_slice(&der_tlv(0x01, &[0xff]));
    Ok(der_tlv(0x30, &body))
}

fn expected_query_sha256(checkpoint_hash: &str, nonce_hex: &str) -> Result<String, String> {
    Ok(sha256_hex(&timestamp_query_der(
        checkpoint_hash,
        nonce_hex,
    )?))
}

fn endpoint_root_matches(url: &str, root_sha256: &str) -> bool {
    let Some(names) = root_for_endpoint(url) else {
        return false;
    };
    names.iter().any(|name| {
        PINNED_ROOTS
            .iter()
            .any(|r| r.name == *name && r.sha256 == root_sha256)
    })
}

/// Cross-check an anchor manifest against the values recomputed from the token.
pub fn check_manifest(
    manifest_path: &Path,
    report: &AnchorReport,
    checkpoint_hash: &str,
) -> Result<(), AnchorFailure> {
    let text = fs::read_to_string(manifest_path).map_err(|e| {
        af(
            "anchor_manifest_mismatch",
            format!(
                "cannot read anchor manifest {}: {e}",
                manifest_path.display()
            ),
        )
    })?;
    let m: AnchorManifest = serde_json::from_str(&text).map_err(|e| {
        af(
            "anchor_manifest_mismatch",
            format!("anchor manifest is not valid JSON: {e}"),
        )
    })?;
    let mut diffs: Vec<String> = Vec::new();
    if m.v != 1 {
        diffs.push(format!("v={} (expected 1)", m.v));
    }
    if m.kind != report.kind {
        diffs.push(format!("kind={:?} (token {})", m.kind, report.kind));
    }
    if m.checkpoint_hash != checkpoint_hash {
        diffs.push(format!("checkpoint_hash={}", m.checkpoint_hash));
    }
    if m.token_sha256 != report.token_sha256 {
        diffs.push(format!("token_sha256={}", m.token_sha256));
    }
    if m.token_bytes != report.token_bytes {
        diffs.push(format!("token_bytes={}", m.token_bytes));
    }
    if m.gen_time != report.gen_time {
        diffs.push(format!("gen_time={}", m.gen_time));
    }
    if m.gen_time_unix != report.gen_time_unix {
        diffs.push(format!("gen_time_unix={}", m.gen_time_unix));
    }
    if m.policy_oid != report.policy_oid {
        diffs.push(format!("policy_oid={:?}", m.policy_oid));
    }
    if canonical_dn(&m.tsa_subject) != canonical_dn(&report.tsa_subject) {
        diffs.push(format!("tsa_subject={:?}", m.tsa_subject));
    }
    if m.tsa_root_sha256 != report.tsa_root_sha256 {
        diffs.push(format!("tsa_root_sha256={}", m.tsa_root_sha256));
    }
    if m.hash_alg != report.hash_alg {
        diffs.push(format!("hash_alg={}", m.hash_alg));
    }
    if !endpoint_root_matches(&m.tsa_url, &report.tsa_root_sha256) {
        diffs.push(format!("tsa_url={:?}", m.tsa_url));
    }
    match &report.nonce_hex {
        Some(nonce_hex) => match expected_query_sha256(checkpoint_hash, nonce_hex) {
            Ok(expected) => {
                if m.query_sha256 != expected {
                    diffs.push(format!("query_sha256={}", m.query_sha256));
                }
            }
            Err(e) => diffs.push(format!("query_sha256 cannot be verified: {e}")),
        },
        None => diffs
            .push("query_sha256 cannot be verified: token TSTInfo carries no nonce".to_string()),
    }
    if !diffs.is_empty() {
        return Err(af(
            "anchor_manifest_mismatch",
            format!(
                "anchor manifest does not match the token: {}",
                diffs.join(", ")
            ),
        ));
    }
    Ok(())
}

/// Obtain an RFC 3161 timestamp over a checkpoint's `checkpoint_hash`.
/// Tries the pinned TSA endpoints (Sectigo HTTPS, DigiCert HTTP, FreeTSA
/// HTTPS) in order unless `tsa` names one endpoint; fails closed if no pinned
/// TSA answers with a token that verifies against the pinned roots.
pub fn anchor_checkpoint(
    checkpoint_path: &Path,
    tsa: Option<&str>,
    out_tsr: &Path,
    out_manifest: Option<&Path>,
    tsa_root: Option<&Path>,
) -> Result<(AnchorManifest, AnchorReport), String> {
    let cp = crate::ledger::read_checkpoint(checkpoint_path)
        .map_err(|e| format!("cannot read checkpoint {}: {e}", checkpoint_path.display()))?;
    let hash = cp.checkpoint_hash.to_ascii_lowercase();
    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "checkpoint {} has an invalid checkpoint_hash {hash:?}",
            checkpoint_path.display()
        ));
    }
    let tmp = temp_dir("anchor")?;
    let req = tmp.join("req.tsq");
    let req_s = req.to_string_lossy().into_owned();
    let (rc, _o, e) = openssl(&[
        "ts", "-query", "-digest", &hash, "-sha256", "-cert", "-out", &req_s,
    ])?;
    if rc != 0 {
        let _ = fs::remove_dir_all(&tmp);
        return Err(format!("openssl ts -query failed: {}", e.trim()));
    }
    let query_sha256 = sha256_hex(&fs::read(&req).map_err(|e| e.to_string())?);

    let explicit = tsa.filter(|u| *u != "auto");
    let candidates: Vec<String> = match explicit {
        Some(url) => vec![url.to_string()],
        None => DEFAULT_TSAS.iter().map(|t| t.url.to_string()).collect(),
    };
    let mut attempts: Vec<String> = Vec::new();
    let mut last_err = String::new();
    for url in &candidates {
        let root_hint = root_for_endpoint(url);
        if root_hint.is_none() && tsa_root.is_none() {
            attempts.push(format!(
                "{url}: unknown TSA endpoint with no pinned root (pass --tsa-root with a pinned root)"
            ));
            continue;
        }
        if let Some(path) = tsa_root
            && let Err(e) = parse_pinned_override(path)
        {
            let _ = fs::remove_dir_all(&tmp);
            return Err(format!("--tsa-root rejected: {e}"));
        }
        let resp = tmp.join("resp.tsr");
        let post = curl_post(url, &req, &resp)?;
        if post.0 != 0 || post.1 != "200" {
            attempts.push(format!(
                "{url}: HTTP {} (curl exit {}, {})",
                post.1, post.0, post.2
            ));
            continue;
        }
        let bytes = match fs::read(&resp) {
            Ok(b) if !b.is_empty() => b,
            _ => {
                attempts.push(format!("{url}: empty response"));
                continue;
            }
        };
        let report = match verify_tsr(&resp, &hash, tsa_root) {
            Ok(r) => r,
            Err(f) => {
                attempts.push(format!("{url}: [{}] {}", f.code, f.message));
                continue;
            }
        };
        if let Some(parent) = out_tsr.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(out_tsr, &bytes).map_err(|e| {
            let _ = fs::remove_dir_all(&tmp);
            format!("cannot write {}: {e}", out_tsr.display())
        })?;
        let manifest = AnchorManifest {
            v: 1,
            kind: ANCHOR_KIND_RFC3161.to_string(),
            checkpoint_hash: hash.clone(),
            tsa_url: url.clone(),
            gen_time: report.gen_time.clone(),
            gen_time_unix: report.gen_time_unix,
            policy_oid: report.policy_oid.clone(),
            hash_alg: report.hash_alg.clone(),
            token_sha256: report.token_sha256.clone(),
            token_bytes: report.token_bytes,
            tsa_root_sha256: report.tsa_root_sha256.clone(),
            tsa_subject: report.tsa_subject.clone(),
            query_sha256,
        };
        let manifest_path = out_manifest
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| out_tsr.with_extension("anchor.json"));
        if let Some(parent) = manifest_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let text = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
        fs::write(&manifest_path, format!("{text}\n"))
            .map_err(|e| format!("cannot write {}: {e}", manifest_path.display()))?;
        let _ = fs::remove_dir_all(&tmp);
        let _ = last_err;
        return Ok((manifest, report));
    }
    let _ = fs::remove_dir_all(&tmp);
    last_err = attempts.join("; ");
    Err(format!(
        "no pinned TSA produced a verifiable RFC 3161 token over checkpoint_hash {hash}: {last_err}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_dn_normalizes_spacing_and_type_case() {
        let spaced = "C = GB, ST = Greater London, O = Sectigo Limited, CN = Sectigo Public Time Stamping Signer R37";
        let compact = "C=GB, ST=Greater London, O=Sectigo Limited, CN=Sectigo Public Time Stamping Signer R37";
        let lower = "c=GB, st=Greater London, o=Sectigo Limited, cn=Sectigo Public Time Stamping Signer R37";
        assert_eq!(canonical_dn(spaced), compact);
        assert_eq!(canonical_dn(lower), compact);
        assert_eq!(
            canonical_dn(
                "/C=GB/ST=Greater London/O=Sectigo Limited/CN=Sectigo Public Time Stamping Signer R37"
            ),
            compact
        );
        assert_eq!(
            canonical_dn(
                "C=US, O=DigiCert, Inc., CN=DigiCert SHA256 RSA4096 Timestamp Responder 2026 1"
            ),
            "C=US, O=DigiCert, Inc., CN=DigiCert SHA256 RSA4096 Timestamp Responder 2026 1"
        );
        assert_ne!(
            canonical_dn(compact),
            canonical_dn("C=GB, ST=Greater London, O=Sectigo Limited, CN=Other")
        );
    }

    #[test]
    fn timestamp_query_der_matches_fixture_query_sha256() {
        let h = expected_query_sha256(
            "2f18efd6f151b05bd3692ed7ac436c2ffaf1bd9ff0401f69875f0cd498037f2a",
            "9f086287f2f96293",
        )
        .expect("query hash");
        assert_eq!(
            h,
            "11fcaa02093c7b8442b66ddd323c8126aa949ec31860056cf5ab65f829a48964"
        );
    }
}
