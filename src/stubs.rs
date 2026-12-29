//! CLI stage plans for the virtax side that is not wired yet (Gate F pending).
//!
//! Every function here returns a plan only: nothing is executed against boxd or
//! a virtax cluster and no ledger entry is written. The exact commands come from
//! the stock virtax 0.1.26 docs/CLI read in HOME-120; they are design targets
//! until Gate F (HOME-321) verifies them on the boxd machine.

use serde::Serialize;

/// Status string carried by every stub plan.
pub const STUB_STATUS: &str = "unimplemented: boxd/virtax side pending Gate F (HOME-321) — plan only, nothing executed, no ledger entry written";

/// A plan for one Twin stage.
#[derive(Debug, Clone, Serialize)]
pub struct StagePlan {
    pub stage: &'static str,
    pub status: &'static str,
    pub requires: Vec<String>,
    pub commands: Vec<String>,
    pub ledger_kind: &'static str,
    pub ledger_fields: Vec<&'static str>,
    pub todo_evidence: Vec<String>,
    pub warnings: Vec<String>,
}

fn sv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn plan(
    stage: &'static str,
    commands: Vec<String>,
    ledger_kind: &'static str,
    ledger_fields: Vec<&'static str>,
    todo_evidence: Vec<String>,
) -> StagePlan {
    StagePlan {
        stage,
        status: STUB_STATUS,
        requires: vec![
            "vx CLI and VIRTAX_API / VIRTAX_API_KEY pointing at a stock virtax 0.1.26 cluster"
                .to_string(),
            "boxd machine with the single-node virtax install (Gate F, HOME-321)".to_string(),
        ],
        commands,
        ledger_kind,
        ledger_fields,
        todo_evidence,
        warnings: Vec::new(),
    }
}

/// `twin capture` — capture and pin a point of a live machine.
pub fn capture_plan(machine: &str, name: &str) -> StagePlan {
    plan(
        "capture",
        vec![
            format!("vx machine capture {machine} --name {name} --json"),
            "vx point wait <POINT>".to_string(),
            "vx point pin <POINT>".to_string(),
            "vx point get <POINT> --json".to_string(),
            "vx cluster events --json   # anchor: capture/fork/egress event positions".to_string(),
        ],
        "point.captured",
        vec![
            "point_id",
            "of_machine",
            "name",
            "made",
            "ready",
            "shape",
            "disks",
            "pinned",
            "event_anchor",
            "capture_pause_ms",
            "point_ready_ms",
        ],
        sv(&[
            "capture pause / point-ready timings on boxd (N>=100, median/p95/worst, steal stated)",
            "T-F9 provenance marker check: point memory matches the captured machine (#2966 guard)",
        ]),
    )
}

/// `twin fork` — fork a twin from a point on an explicit network + egress rule.
///
/// Refuses to plan a fork unless `--egress eth0=none` is passed explicitly
/// (forks inherit the point's egress when `--egress` is omitted).
pub fn fork_plan(
    point: &str,
    name: &str,
    network: &str,
    egress: &str,
    boot_disk: Option<&str>,
    allow_non_none: bool,
) -> Result<StagePlan, String> {
    if egress != "eth0=none" && !allow_non_none {
        return Err(format!(
            "refusing to fork with egress rule {egress:?}: pass `--egress eth0=none` explicitly (a fork inherits the point's egress when the flag is omitted, and egress rules are outbound-internet only — see docs/isolation.md); use --allow-non-none only for a labelled negative-control twin"
        ));
    }
    let boot = boot_disk.unwrap_or("<BOOT_DISK_FROM_POINT>");
    let mut p = plan(
        "fork",
        vec![
            format!("vx disk copy {boot} --name {name}-boot --json"),
            "vx disk wait <COPY>".to_string(),
            format!(
                "vx machine create <COPY> --point {point} --name {name} --net eth0={network} --egress {egress} --wait --json"
            ),
            "vx machine get <TWIN>   # expect: eth0 net ... out: nothing".to_string(),
            "vx machine exec <TWIN> -- sh -c 'getent hosts example.com || echo NXDOMAIN; curl -m 3 -sS http://1.1.1.1/ || echo BLOCKED'".to_string(),
        ],
        "fork.created",
        vec![
            "twin_id", "point_id", "disk_copy_id", "network_id", "egress", "start_latency_ms",
            "isolation_checks", "event_anchor",
        ],
        sv(&[
            "fork-to-running latency on boxd (N>=100, median/p95/worst, steal stated)",
            "5 isolation checks + negative control on the same point (docs/isolation.md)",
            "T-F4: 4 forks from one point inside the RAM budget",
        ]),
    );
    if egress != "eth0=none" {
        p.warnings.push(format!(
            "NEGATIVE CONTROL ONLY: egress {egress:?} is not an isolated twin; label this fork as a control in the ledger"
        ));
    }
    if network.is_empty() {
        p.warnings.push("network is empty: create a fresh network per case (`vx network create --name twin-isolated --json`) so the twin cannot reach production peers".to_string());
    }
    Ok(p)
}

/// `twin acquire` — run AVML inside the fork, hash, and copy the dump out.
pub fn acquire_plan(fork: &str, tool: &str, out_dir: &str) -> StagePlan {
    plan(
        "acquire",
        vec![
            format!("vx machine fs write {fork} /tmp/{tool} --input ./bin/{tool} --mode 755"),
            format!(
                "vx machine exec {fork} -- /tmp/{tool} acquire --source /proc/kcore /tmp/mem.lime   # keep the exec call open (SDK keep=True; CLI caller gone => killed ~3 s)"
            ),
            format!(
                "vx machine exec {fork} -- sh -c 'sha256sum /tmp/mem.lime; cat /proc/version; grep -o la57 /proc/cpuinfo | head -1'"
            ),
            format!("vx machine fs read {fork} /tmp/mem.lime > {out_dir}/mem.lime"),
            format!("sha256sum {out_dir}/mem.lime   # must equal the in-fork hash"),
            "vx machine exec {fork} -- cat /proc/sys/kernel/random/boot_id".to_string(),
        ],
        "acquisition",
        vec![
            "tool",
            "tool_version",
            "tool_sha256",
            "fork_id",
            "source",
            "started_at",
            "ended_at",
            "size_bytes",
            "sha256_in_fork",
            "sha256_out_of_fork",
            "proc_version",
            "la57_flag",
            "provenance_marker_ok",
        ],
        sv(&[
            "T-F1a: /proc/kcore readable + AVML exits 0 inside an OCI fork; dump size and copy-out hash match",
            "T-F9: per-machine memory marker verified in the point/dump before sealing (#2966)",
            "dump stays off the pool and is never committed (encrypt at rest, docs/ledger.md, SECURITY.md)",
        ]),
    )
}

/// `twin analyze` — Volatility 3 + YARA in an isolated analyst OCI machine.
pub fn analyze_plan(dump: &str, isf: &str, rules: &str, out_dir: &str) -> StagePlan {
    plan(
        "analyze",
        vec![
            "vx machine create <ANALYST_BOOT> --name analyst --cpus 2 --memory 6G --net eth0=<ANALYST_NET> --egress eth0=none --wait -- sleep infinity --json".to_string(),
            format!("vx machine fs write <ANALYST> /evidence/mem.lime --input {dump}"),
            format!("vx machine exec <ANALYST> -- sh -c 'vol -s {isf} -f /evidence/mem.lime banners'"),
            format!("vx machine exec <ANALYST> -- sh -c 'vol -s {isf} -f /evidence/mem.lime linux.pslist > {out_dir}/pslist.txt'"),
            format!("vx machine exec <ANALYST> -- sh -c 'for p in pstree psaux bash sockstat malfind; do vol -s {isf} -f /evidence/mem.lime linux.$p > {out_dir}/$p.txt; done'"),
            format!("vx machine exec <ANALYST> -- sh -c 'yara -s {rules} /evidence/mem.lime > {out_dir}/yara.txt'"),
            format!("sha256sum {out_dir}/*   # record output hashes in the ledger"),
        ],
        "analysis",
        vec![
            "analyst_machine_id", "volatility_version", "isf_sha256", "rules_sha256", "plugins",
            "output_sha256", "wall_ms", "peak_rss_kb", "banner_match", "findings",
        ],
        sv(&[
            "T-F1b: ISF built for the 6.18.66 guest kernel (banner match), Vol3 parses the dump",
            "ground-truth match N/N runs (docs/scenario.md)",
            "YARA rule hit count and rule hash recorded",
        ]),
    )
}

/// `twin replay` — branching replay: isolated twin vs mock-C2-answering control twin.
pub fn replay_plan(
    point: &str,
    isolated_network: &str,
    control_network: &str,
    runs: u32,
) -> StagePlan {
    plan(
        "replay",
        vec![
            format!("# R1 (isolated): fork {point} on {isolated_network} with --egress eth0=none"),
            format!("# R2 (control):  fork {point} on {control_network} (mock C2 on the same network) with --egress eth0=all"),
            format!("# R1b (same-network probe): fork {point} on {control_network} with --egress eth0=none — egress none does NOT block same-network peers"),
            "vx machine exec <TWIN> -- sh -c 'conntrack -L 2>/dev/null | head; conntrack -D -p tcp --state SYN_SENT 2>/dev/null || true'".to_string(),
            format!("# wait >= 2 min after the last failed connection, then compare attempt logs of R1, R1b, R2 across {runs} runs"),
            "vx machine stop --force --wait <TWIN>; vx machine remove --disks all <TWIN>".to_string(),
        ],
        "replay",
        vec![
            "point_id", "runs", "r1_twin_ids", "r2_twin_ids", "r1b_twin_ids", "egress_rules",
            "conntrack_handled", "r1_attempts_blocked", "r2_attempts_answered", "r1b_same_network_reached",
            "attempt_log_sha256", "differential",
        ],
        sv(&[
            "P1-replay: blocked vs mock-C2-answering differential N>=20 runs",
            "conntrack inheritance handled (flush or wait 2 min) and recorded",
        ]),
    )
}

/// `twin contain` — cut the original machine's outbound internet egress.
pub fn contain_plan(machine: &str, net: &str) -> StagePlan {
    let mut p = plan(
        "contain",
        vec![
            format!("vx machine egress {machine} {net} --none"),
            format!("vx machine get {machine}   # expect: {net} ... out: nothing"),
            format!("vx machine exec {machine} -- sh -c 'curl -m 3 -sS http://1.1.1.1/ || echo BLOCKED; getent hosts example.com || echo NXDOMAIN'"),
            format!("vx machine exec {machine} -- sh -c 'curl -sS -m 3 http://127.0.0.1:8080/health || true   # original keeps running'"),
            "# lateral isolation is NOT provided by egress rules: use `vx machine unplug` or move the machine to its own network; optional inbound cut: `vx port route <PORT>` (no --to)".to_string(),
        ],
        "containment",
        vec![
            "machine_id", "net", "egress_before", "egress_after", "verified_at",
            "curl_result", "dns_result", "same_network_peer_reachable", "check_output_sha256", "event_anchor",
        ],
        sv(&[
            "P0-10: verify outbound cut, established connections dropped, original keeps running",
            "same-network peer reachability shown explicitly (egress rules are outbound-internet only)",
            "unplug / network-move test for lateral isolation",
        ]),
    );
    p.warnings.push(
        "egress rules apply to outbound internet traffic only and are per net device; they do not separate machines on the same network (docs/isolation.md)".to_string(),
    );
    p
}

/// `twin remediate` — patch a twin, prove the probe differential, leave the original untouched.
pub fn remediate_plan(point: &str, fork: &str, probe: &str) -> StagePlan {
    plan(
        "remediate",
        vec![
            format!("# F: fork {point} on the twin network with --egress eth0=none (fork id hint: {fork})"),
            "vx machine exec <F> -- sh -c '<patch script: upgrade package / remove persistence / close service>'".to_string(),
            "vx machine capture <F> --name remediated --json; vx point wait <REMED>; vx point pin <REMED>".to_string(),
            "vx disk copy <REMED_BOOT> --name proof-boot --json; vx disk wait <PROOF_BOOT>".to_string(),
            "vx machine create <PROOF_BOOT> --point <REMED> --name proof --net eth0=<TWIN_NET> --egress eth0=none --wait --json".to_string(),
            format!("vx machine exec <PROOF> -- sh -c '{probe}   # must FAIL on the patched twin'"),
            format!("vx machine exec <F_OR_PRISTINE_TWIN> -- sh -c '{probe}   # must PASS on the unpatched twin'"),
            format!("vx machine exec {fork} -- true; vx machine fs stat {fork} <patched-path>   # original untouched check"),
        ],
        "remediation",
        vec![
            "fix_fork_id", "patch_diff_sha256", "remediated_point_id", "proof_fork_id",
            "probe_output_sha256", "probe_patched_fails", "probe_unpatched_passes", "original_untouched",
        ],
        sv(&[
            "P1-remediation: probe fails on patched fork, passes on unpatched fork, N>=20 runs",
            "original untouched verified via API/events + probe",
        ]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fork_refuses_implicit_or_open_egress_without_opt_in() {
        let err = fork_plan("p", "t", "net-1", "eth0=all", None, false).unwrap_err();
        assert!(err.contains("refusing to fork"), "{err}");
        let ok = fork_plan("p", "t", "net-1", "eth0=none", None, false).unwrap();
        assert!(ok.commands.iter().any(|c| c.contains("--egress eth0=none")));
        let control = fork_plan("p", "t", "net-1", "eth0=all", None, true).unwrap();
        assert!(
            control
                .warnings
                .iter()
                .any(|w| w.contains("NEGATIVE CONTROL"))
        );
    }

    #[test]
    fn every_stub_is_marked_unimplemented() {
        let plans = [
            capture_plan("m", "n"),
            fork_plan("p", "t", "net", "eth0=none", None, false).unwrap(),
            acquire_plan("f", "avml", "out"),
            analyze_plan("d", "i", "r", "o"),
            replay_plan("p", "iso", "open", 20),
            contain_plan("m", "eth0"),
            remediate_plan("p", "f", "probe"),
        ];
        for p in plans {
            assert!(p.status.starts_with("unimplemented"));
            assert!(!p.commands.is_empty());
        }
    }
}
