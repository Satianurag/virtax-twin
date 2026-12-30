//! LiME coverage manifest: parse the 32-byte LiME v1 records of an acquired
//! image, prove every emitted record lies inside `/proc/iomem` System RAM,
//! compute any System RAM ranges omitted (AVML elides all-zero 16 MiB chunks),
//! and emit `coverage.json` for the acquisition ledger entry.

use crate::crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

pub const LIME_MAGIC: u32 = 0x4c69_4d45; // "LiME" little-endian

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LimeRecord {
    pub start: u64,
    pub end: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoverageReport {
    pub v: u64,
    pub tool: String,
    pub tool_version: String,
    pub source: String,
    pub system_ram_ranges: Vec<[u64; 2]>,
    pub system_ram_bytes: u64,
    pub kcore_segments: Vec<[u64; 2]>,
    pub lime_records: Vec<LimeRecord>,
    pub record_count: usize,
    pub bytes_emitted: u64,
    pub headers_bytes: u64,
    pub omitted_ranges: Vec<[u64; 2]>,
    pub zero_chunks_elided: Vec<[u64; 2]>,
    pub omitted_nonzero: bool,
    pub dump_sha256: String,
    pub dump_size_bytes: u64,
    pub coverage: String,
    pub coverage_ok: bool,
}

fn read_u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn read_u64_le(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// Parse LiME v1 records sequentially from a dump file. Returns the records,
/// total payload bytes and header bytes. Fails on bad magic/version, non-zero
/// padding, inverted ranges, overlaps, or a file whose size does not equal
/// headers + payloads.
pub fn parse_lime_records(path: &Path) -> Result<(Vec<LimeRecord>, u64, u64), String> {
    let mut f = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let file_len = f
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?
        .len();
    let mut records: Vec<LimeRecord> = Vec::new();
    let mut offset: u64 = 0;
    let mut bytes_emitted: u64 = 0;
    let mut prev_end: Option<u64> = None;
    while offset < file_len {
        let mut hdr = [0u8; 32];
        f.seek(SeekFrom::Start(offset))
            .map_err(|e| format!("seek failed: {e}"))?;
        if let Err(e) = f.read_exact(&mut hdr) {
            return Err(format!(
                "truncated LiME header at file offset {offset} (file {file_len} B): {e}"
            ));
        }
        let magic = read_u32_le(&hdr[0..4]);
        let version = read_u32_le(&hdr[4..8]);
        if magic != LIME_MAGIC {
            return Err(format!(
                "invalid LiME magic 0x{magic:08x} at file offset {offset}"
            ));
        }
        if version != 1 {
            return Err(format!(
                "unsupported LiME record version {version} at file offset {offset}"
            ));
        }
        let start = read_u64_le(&hdr[8..16]);
        let end = read_u64_le(&hdr[16..24]);
        let padding = read_u64_le(&hdr[24..32]);
        if padding != 0 {
            return Err(format!(
                "non-zero LiME header padding {padding} at file offset {offset}"
            ));
        }
        if start > end {
            return Err(format!(
                "inverted LiME record start 0x{start:x} > end 0x{end:x}"
            ));
        }
        if let Some(pe) = prev_end
            && start <= pe
        {
            return Err(format!(
                "overlapping or unsorted LiME record 0x{start:x}-0x{end:x} after 0x{pe:x}"
            ));
        }
        let bytes = end
            .checked_sub(start)
            .and_then(|d| d.checked_add(1))
            .ok_or_else(|| "LiME record size overflow".to_string())?;
        let payload_start = offset
            .checked_add(32)
            .ok_or_else(|| "offset overflow".to_string())?;
        let next = payload_start
            .checked_add(bytes)
            .ok_or_else(|| "record extends past u64".to_string())?;
        if next > file_len {
            return Err(format!(
                "truncated LiME payload for record 0x{start:x}-0x{end:x}: needs {next} B, file is {file_len} B"
            ));
        }
        records.push(LimeRecord { start, end, bytes });
        bytes_emitted = bytes_emitted
            .checked_add(bytes)
            .ok_or_else(|| "bytes_emitted overflow".to_string())?;
        prev_end = Some(end);
        offset = next;
    }
    if records.is_empty() {
        return Err("dump contains no LiME records".to_string());
    }
    let headers_bytes = (records.len() as u64)
        .checked_mul(32)
        .ok_or_else(|| "headers overflow".to_string())?;
    if bytes_emitted + headers_bytes != file_len {
        return Err(format!(
            "dump size mismatch: payload {bytes_emitted} + headers {headers_bytes} != file size {file_len}"
        ));
    }
    Ok((records, bytes_emitted, headers_bytes))
}

fn parse_ranges(v: &Value, key: &str) -> Result<Vec<[u64; 2]>, String> {
    let arr = v
        .get(key)
        .and_then(|x| x.as_array())
        .ok_or_else(|| format!("inspect JSON has no {key} array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let pair = item
            .as_array()
            .filter(|p| p.len() == 2)
            .ok_or_else(|| format!("{key} entry is not a [start,end] pair"))?;
        let s = pair[0]
            .as_u64()
            .ok_or_else(|| format!("{key} start is not an integer"))?;
        let e = pair[1]
            .as_u64()
            .ok_or_else(|| format!("{key} end is not an integer"))?;
        if s > e {
            return Err(format!("{key} range start > end"));
        }
        out.push([s, e]);
    }
    Ok(out)
}

fn range_bytes(ranges: &[[u64; 2]]) -> Result<u64, String> {
    let mut total: u64 = 0;
    for r in ranges {
        let b = r[1]
            .checked_sub(r[0])
            .and_then(|d| d.checked_add(1))
            .ok_or_else(|| "range size overflow".to_string())?;
        total = total
            .checked_add(b)
            .ok_or_else(|| "range total overflow".to_string())?;
    }
    Ok(total)
}

/// Compute the System RAM ranges not covered by any emitted LiME record.
pub fn omitted_ranges(ram: &[[u64; 2]], records: &[LimeRecord]) -> Vec<[u64; 2]> {
    let mut omitted = Vec::new();
    for r in ram {
        let (mut cur, end) = (r[0], r[1]);
        for rec in records {
            if rec.end < cur {
                continue;
            }
            if rec.start > end {
                break;
            }
            if rec.start > cur {
                omitted.push([cur, rec.start - 1]);
            }
            if rec.end >= cur {
                if rec.end == u64::MAX {
                    cur = u64::MAX;
                    break;
                }
                cur = rec.end + 1;
            }
            if cur > end {
                break;
            }
        }
        if cur <= end {
            omitted.push([cur, end]);
        }
    }
    omitted
}

/// Build and validate the coverage report for a dump.
#[allow(clippy::too_many_arguments)]
pub fn build_coverage(
    tool: &str,
    tool_version: &str,
    inspect: &Value,
    records: &[LimeRecord],
    bytes_emitted: u64,
    headers_bytes: u64,
    dump_sha256: &str,
    dump_size_bytes: u64,
    omitted_nonzero: bool,
) -> Result<CoverageReport, String> {
    let ram = parse_ranges(inspect, "system_ram_ranges")?;
    let kcore = parse_ranges(inspect, "kcore_segments")?;
    if ram.is_empty() {
        return Err(
            "coverage failed closed: /proc/iomem reported no System RAM ranges".to_string(),
        );
    }
    for rec in records {
        let inside = ram.iter().any(|r| rec.start >= r[0] && rec.end <= r[1]);
        if !inside {
            return Err(format!(
                "coverage failed closed: LiME record 0x{:x}-0x{:x} lies outside System RAM {:?}",
                rec.start, rec.end, ram
            ));
        }
    }
    let omitted = omitted_ranges(&ram, records);
    let sys_bytes = range_bytes(&ram)?;
    let omitted_bytes = range_bytes(&omitted)?;
    if bytes_emitted + omitted_bytes != sys_bytes {
        return Err(format!(
            "coverage failed closed: emitted {bytes_emitted} + omitted {omitted_bytes} != System RAM {sys_bytes}"
        ));
    }
    if tool == "twin-memcap" && (!omitted.is_empty() || bytes_emitted != sys_bytes) {
        return Err(format!(
            "coverage failed closed: full-zero twin-memcap image omitted {} range(s) / emitted {bytes_emitted} of {sys_bytes} System RAM bytes",
            omitted.len()
        ));
    }
    if omitted_nonzero {
        return Err(
            "coverage failed closed: an omitted System RAM chunk is not all-zero".to_string(),
        );
    }
    let coverage = if omitted.is_empty() {
        "every_byte_of_system_ram_including_zero_pages".to_string()
    } else {
        "all_system_ram_nonzero_chunks".to_string()
    };
    Ok(CoverageReport {
        v: 1,
        tool: tool.to_string(),
        tool_version: tool_version.to_string(),
        source: "/proc/kcore".to_string(),
        system_ram_ranges: ram,
        system_ram_bytes: sys_bytes,
        kcore_segments: kcore,
        lime_records: records.to_vec(),
        record_count: records.len(),
        bytes_emitted,
        headers_bytes,
        omitted_ranges: omitted.clone(),
        zero_chunks_elided: omitted,
        omitted_nonzero,
        dump_sha256: dump_sha256.to_string(),
        dump_size_bytes,
        coverage,
        coverage_ok: true,
    })
}

pub fn coverage_sha256(report: &CoverageReport) -> Result<String, String> {
    let text = serde_json::to_string_pretty(report).map_err(|e| e.to_string())?;
    Ok(sha256_hex(format!("{text}\n").as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(start: u64, end: u64) -> LimeRecord {
        LimeRecord {
            start,
            end,
            bytes: end - start + 1,
        }
    }

    #[test]
    fn omitted_ranges_finds_gaps_inside_system_ram() {
        let ram = [[0x1000, 0x3fff], [0x100000, 0x10ffff]];
        let records = vec![rec(0x1000, 0x1fff), rec(0x3000, 0x3fff)];
        let omitted = omitted_ranges(&ram, &records);
        assert_eq!(omitted, vec![[0x2000, 0x2fff], [0x100000, 0x10ffff]]);
    }

    #[test]
    fn omitted_ranges_empty_when_full_zero() {
        let ram = [[0x1000, 0x3fff]];
        let records = vec![rec(0x1000, 0x3fff)];
        assert!(omitted_ranges(&ram, &records).is_empty());
    }

    #[test]
    fn build_coverage_rejects_record_outside_system_ram() {
        let inspect = serde_json::json!({
            "system_ram_ranges": [[0x1000, 0x1fff]],
            "kcore_segments": [[0x1000, 0x1fff]]
        });
        let records = vec![rec(0x1000, 0x2fff)];
        let err = build_coverage(
            "avml", "0.22.0", &inspect, &records, 0x2000, 32, "sha", 0x2020, false,
        )
        .unwrap_err();
        assert!(err.contains("outside System RAM"), "{err}");
    }

    #[test]
    fn build_coverage_accepts_elided_zero_chunk_only_when_marked_zero() {
        let inspect = serde_json::json!({
            "system_ram_ranges": [[0x1000, 0x2fff]],
            "kcore_segments": [[0x1000, 0x2fff]]
        });
        let records = vec![rec(0x1000, 0x1fff)];
        let err = build_coverage(
            "avml", "0.22.0", &inspect, &records, 0x1000, 32, "sha", 0x1020, true,
        )
        .unwrap_err();
        assert!(err.contains("not all-zero"), "{err}");
        let ok = build_coverage(
            "avml", "0.22.0", &inspect, &records, 0x1000, 32, "sha", 0x1020, false,
        )
        .unwrap();
        assert_eq!(ok.zero_chunks_elided, vec![[0x2000, 0x2fff]]);
        assert_eq!(ok.coverage, "all_system_ram_nonzero_chunks");
    }
}
