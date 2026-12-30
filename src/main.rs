//! `twin` CLI: real for keys, ledger, checkpoint, proof, verify, bench, the P0
//! stages capture, fork, acquire, analyze (+ provenance marker check), the P1
//! stages replay, contain, remediate, and the one-command `twin incident` run.

use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;
use virtax_twin::anchor::anchor_checkpoint;
use virtax_twin::crypto::{KeyPair, PublicKey};
use virtax_twin::guest::GuestOptions;
use virtax_twin::incident::{self, IncidentOptions};
use virtax_twin::ledger::{
    ZERO_HASH, append_entry, entry_line, init_ledger, make_checkpoint, make_entry, parse_entries,
    write_checkpoint,
};
use virtax_twin::merkle::{inclusion_proof, merkle_root, verify_inclusion};
use virtax_twin::p1::{self, ContainOptions, RemediateOptions, ReplayOptions, YaraProofOptions};
use virtax_twin::stages::{
    self, AcquireOptions, AnalyzeOptions, CaptureOptions, ForkOptions, MarkerCheckOptions,
    PointProofOptions, Seal, StageFailure, StageResult,
};
use virtax_twin::verify::{VerifyOptions, verify_file, verify_str};

const EXIT_OK: i32 = 0;
const EXIT_VERIFY_FAILED: i32 = 1;
const EXIT_USAGE_OR_IO: i32 = 2;
const EXIT_UNANCHORED: i32 = 3;

#[derive(Parser)]
#[command(
    name = "twin",
    version,
    about = "Virtax Twin — live incident-response twins on stock virtax: capture, fork, acquire, analyze, replay, contain, remediate, ledger and offline verifier"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Generate an Ed25519 case key pair: <out>.key (0600 seed) and <out>.pub
    Keygen(KeygenArgs),
    /// Print the public key and fingerprint derived from a key file
    Pubkey(PubkeyArgs),
    /// Verify a ledger offline against a pinned public key and optional checkpoint
    Verify(VerifyArgs),
    /// Ledger operations (real): init, append, checkpoint, show, proof, verify, bench
    Ledger(LedgerArgs),
    /// Capture a point of a live machine: plant a provenance marker, capture, wait, pin, seal
    Capture(CaptureArgs),
    /// Fork a twin from a point on a fresh network with explicit --egress eth0=none
    Fork(ForkArgs),
    /// Prove a fork from a point resumed captured memory; refuse cold fallback unless --allow-cold-fallback
    PointProof(PointProofArgs),
    /// Acquire memory inside the fork (AVML), copy out, verify hashes and provenance marker
    Acquire(AcquireArgs),
    /// Analyse a dump with Volatility 3 (OCI LA57 via vol5.py, or EFI stock) + YARA
    Analyze(AnalyzeArgs),
    /// Check a dump for the target machine's provenance marker and no other machine's
    MarkerCheck(MarkerCheckArgs),
    /// Branching replay: fork R1/R2/R1b from a point and record the behavioural differential
    Replay(ReplayArgs),
    /// Contain the original machine's outbound internet egress (outbound-only, not lateral isolation)
    Contain(ContainArgs),
    /// Prove a remediation in a twin (patch, proof fork, rollback fork, original untouched)
    Remediate(RemediateArgs),
    /// One-command end-to-end incident run: capture → fork → acquire → analyze → replay → contain → remediate → verify
    Incident(IncidentArgs),
}

#[derive(Args)]
struct KeygenArgs {
    /// Output prefix; writes <out>.key and <out>.pub
    #[arg(long)]
    out: PathBuf,
}

#[derive(Args)]
struct PubkeyArgs {
    /// Key file written by `twin keygen` (contains the 64-char hex seed)
    #[arg(long)]
    key: PathBuf,
}

#[derive(Args, Clone)]
struct VerifyArgs {
    /// Ledger file (JSONL)
    #[arg(long)]
    ledger: PathBuf,
    /// Pinned Ed25519 public key: 64 lowercase hex chars, or @path to a file holding it
    #[arg(long)]
    pubkey: String,
    /// Signed Merkle checkpoint file (needed to detect tail truncation and history rewrites)
    #[arg(long)]
    checkpoint: Option<PathBuf>,
    /// Expected case id
    #[arg(long)]
    case: Option<String>,
    /// Exit 0 even when no checkpoint is supplied (chain intact, truncation undetectable)
    #[arg(long)]
    allow_unanchored: bool,
    /// RFC 3161 timestamp token (checkpoint.tsr) over checkpoint_hash (verified offline)
    #[arg(long)]
    anchor: Option<PathBuf>,
    /// Pinned TSA root PEM (must match a pinned fingerprint in certs/tsa)
    #[arg(long)]
    tsa_root: Option<PathBuf>,
    /// Anchor manifest JSON to cross-check against the token
    #[arg(long)]
    anchor_manifest: Option<PathBuf>,
    /// Fail closed unless a valid RFC 3161 anchor is supplied (exit 3 anchor_missing)
    #[arg(long)]
    require_anchor: bool,
    /// Emit the machine-readable report as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct LedgerArgs {
    #[command(subcommand)]
    cmd: LedgerCmd,
}

#[derive(Subcommand)]
enum LedgerCmd {
    /// Create a new ledger with its seq 0 `case.open` entry
    Init(LedgerInitArgs),
    /// Append one entry after re-verifying the existing chain
    Append(LedgerAppendArgs),
    /// Sign a Merkle checkpoint over the current ledger head
    Checkpoint(LedgerCheckpointArgs),
    /// List ledger entries
    Show(LedgerShowArgs),
    /// Emit a Merkle inclusion proof for one entry
    Proof(LedgerProofArgs),
    /// Same as `twin verify`
    Verify(VerifyArgs),
    /// Obtain an RFC 3161 timestamp token over a checkpoint hash (pinned TSA roots)
    Anchor(LedgerAnchorArgs),
    /// Local ledger microbenchmark (not the boxd Tier-1 evidence)
    Bench(LedgerBenchArgs),
}

#[derive(Args)]
struct LedgerInitArgs {
    #[arg(long)]
    ledger: PathBuf,
    #[arg(long)]
    case: String,
    #[arg(long)]
    key: PathBuf,
    #[arg(long, default_value = "operator")]
    actor: String,
    /// JSON payload for the case.open entry
    #[arg(long, default_value = "{}")]
    payload: String,
    /// Override timestamp (YYYY-MM-DDTHH:MM:SSZ); tests only
    #[arg(long)]
    time: Option<String>,
}

#[derive(Args)]
struct LedgerAppendArgs {
    #[arg(long)]
    ledger: PathBuf,
    #[arg(long)]
    key: PathBuf,
    #[arg(long)]
    kind: String,
    /// JSON payload
    #[arg(long)]
    payload: String,
    #[arg(long, default_value = "operator")]
    actor: String,
    #[arg(long)]
    time: Option<String>,
}

#[derive(Args)]
struct LedgerCheckpointArgs {
    #[arg(long)]
    ledger: PathBuf,
    #[arg(long)]
    key: PathBuf,
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    time: Option<String>,
    /// Also anchor the checkpoint with an RFC 3161 timestamp (`auto` = pinned TSA fallback list)
    #[arg(long)]
    anchor: Option<String>,
    /// Anchor manifest output (default: <out>.anchor.json)
    #[arg(long)]
    anchor_manifest: Option<PathBuf>,
    /// Pinned TSA root PEM for the anchor
    #[arg(long)]
    tsa_root: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct LedgerAnchorArgs {
    /// Signed checkpoint JSON whose checkpoint_hash is timestamped
    #[arg(long)]
    checkpoint: PathBuf,
    /// TSA endpoint URL (default: pinned fallback list Sectigo HTTPS, DigiCert HTTP, FreeTSA HTTPS)
    #[arg(long)]
    tsa: Option<String>,
    /// Output RFC 3161 TimeStampResp (.tsr)
    #[arg(long)]
    out: PathBuf,
    /// Output anchor manifest JSON (default: <out>.anchor.json)
    #[arg(long)]
    manifest: Option<PathBuf>,
    /// Pinned TSA root PEM (default: bundled certs/tsa pinned roots)
    #[arg(long)]
    tsa_root: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct LedgerShowArgs {
    #[arg(long)]
    ledger: PathBuf,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct LedgerProofArgs {
    #[arg(long)]
    ledger: PathBuf,
    #[arg(long)]
    seq: usize,
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Args)]
struct LedgerBenchArgs {
    #[arg(long, default_value_t = 1000)]
    entries: usize,
}

#[derive(Args)]
struct CaptureArgs {
    /// Machine id or name to capture
    #[arg(long)]
    machine: String,
    /// Point name
    #[arg(long)]
    name: String,
    /// Case ledger (must be passed together with --key to seal)
    #[arg(long)]
    ledger: Option<PathBuf>,
    /// Case signing key (never committed)
    #[arg(long)]
    key: Option<PathBuf>,
    #[arg(long, default_value = "twin-cli")]
    actor: String,
    /// Stage state file (markers/points/forks); default twin-state.json or $TWIN_STATE
    #[arg(long)]
    state: Option<PathBuf>,
    /// vx CLI path; default $TWIN_VX, $HOME/bin/vx, then vx
    #[arg(long)]
    vx: Option<String>,
    /// Explicit marker token (default: random TWINPROV_<32 hex>)
    #[arg(long)]
    marker_token: Option<String>,
    /// Skip the /var/lib/virtax/worker/held.json (#2966) guard (not recommended)
    #[arg(long)]
    skip_held_guard: bool,
    /// Guest control transport: auto (vx exec for OCI, SSH for EFI), vx, or ssh
    #[arg(long, default_value = "auto")]
    transport: String,
    /// SSH key for EFI guest control (default $TWIN_SSH_KEY or ~/.ssh/twin_efi)
    #[arg(long)]
    ssh_key: Option<PathBuf>,
    /// SSH user for EFI guest control (default twin)
    #[arg(long, default_value = "twin")]
    ssh_user: String,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct ForkArgs {
    /// Point id to fork from
    #[arg(long)]
    point: String,
    /// Fork machine name
    #[arg(long)]
    name: String,
    /// Fresh network name (created if missing) or existing net_... id
    #[arg(long)]
    network: String,
    /// Egress rule for eth0; must be `eth0=none` unless --allow-non-none (negative control)
    #[arg(long)]
    egress: String,
    /// Boot disk to copy (default: the point's boot disk)
    #[arg(long)]
    boot_disk: Option<String>,
    /// Allow an egress rule other than eth0=none (labelled negative control only)
    #[arg(long)]
    allow_non_none: bool,
    /// Proceed explicitly when the point has no valid restore proof (records cold_fallback_authorized=true)
    #[arg(long)]
    allow_cold_fallback: bool,
    /// Reuse an existing network with this name (not fresh; controls only)
    #[arg(long)]
    reuse_network: bool,
    /// Port on 127.0.0.1 inside the twin to probe for the carried-over service
    #[arg(long)]
    probe_port: Option<u16>,
    /// HTTP path for the local service probe (default /)
    #[arg(long)]
    probe_path: Option<String>,
    /// ip:port to probe from inside the twin (e.g. original machine, mock C2); repeatable
    #[arg(long)]
    check_peer: Vec<String>,
    #[arg(long)]
    ledger: Option<PathBuf>,
    #[arg(long)]
    key: Option<PathBuf>,
    #[arg(long, default_value = "twin-cli")]
    actor: String,
    #[arg(long)]
    state: Option<PathBuf>,
    #[arg(long)]
    vx: Option<String>,
    /// Guest control transport: auto (vx exec for OCI, SSH for EFI), vx, or ssh
    #[arg(long, default_value = "auto")]
    transport: String,
    /// SSH key for EFI guest control (default $TWIN_SSH_KEY or ~/.ssh/twin_efi)
    #[arg(long)]
    ssh_key: Option<PathBuf>,
    /// SSH user for EFI guest control (default twin)
    #[arg(long, default_value = "twin")]
    ssh_user: String,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct PointProofArgs {
    /// Point id to prove
    #[arg(long)]
    point: String,
    /// Fresh network name for the proof fork (must not already exist)
    #[arg(long)]
    network: String,
    /// Case directory for proof.json
    #[arg(long)]
    case: PathBuf,
    /// Case ledger (JSONL) to append the point.proof entry to
    #[arg(long)]
    ledger: PathBuf,
    /// Case signing key (never committed)
    #[arg(long)]
    key: PathBuf,
    /// Authorise a cold fallback when fork memory did not resume (default: refuse, exit 6)
    #[arg(long)]
    allow_cold_fallback: bool,
    #[arg(long, default_value = "twin-cli")]
    actor: String,
    /// Stage state file (markers/points/forks); default twin-state.json or $TWIN_STATE
    #[arg(long)]
    state: Option<PathBuf>,
    /// vx CLI path; default $TWIN_VX, $HOME/bin/vx, then vx
    #[arg(long)]
    vx: Option<String>,
    /// Guest control transport: auto (vx exec for OCI, SSH for EFI), vx, or ssh
    #[arg(long, default_value = "auto")]
    transport: String,
    /// SSH key for EFI guest control (default $TWIN_SSH_KEY or ~/.ssh/twin_efi)
    #[arg(long)]
    ssh_key: Option<PathBuf>,
    /// SSH user for EFI guest control (default twin)
    #[arg(long, default_value = "twin")]
    ssh_user: String,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct AcquireArgs {
    /// Fork id (from twin fork / state)
    #[arg(long)]
    fork: String,
    /// Acquisition tool: auto (twin-memcap full-zero when available, else AVML 0.22.0), avml, or memcap
    #[arg(long, default_value = "auto")]
    tool: String,
    /// Output directory on this host for the copied-out dump
    #[arg(long, default_value = "evidence")]
    out: PathBuf,
    /// Local AVML 0.22.0 binary to upload into the fork (default $HOME/bin/avml)
    #[arg(long)]
    avml: Option<PathBuf>,
    /// Local twin-memcap full-zero acquisition binary (default $HOME/bin/twin-memcap)
    #[arg(long)]
    memcap: Option<PathBuf>,
    /// Force the full-zero twin-memcap image (every byte of every System RAM range including zero pages)
    #[arg(long)]
    full_zero: bool,
    /// Dump path inside the fork (root disk, not /tmp tmpfs)
    #[arg(long, default_value = "/var/tmp/mem-twin.lime")]
    in_fork_path: String,
    #[arg(long)]
    ledger: Option<PathBuf>,
    #[arg(long)]
    key: Option<PathBuf>,
    #[arg(long, default_value = "twin-cli")]
    actor: String,
    #[arg(long)]
    state: Option<PathBuf>,
    #[arg(long)]
    vx: Option<String>,
    /// Guest control transport: auto (vx exec for OCI, SSH for EFI), vx, or ssh
    #[arg(long, default_value = "auto")]
    transport: String,
    /// SSH key for EFI guest control (default $TWIN_SSH_KEY or ~/.ssh/twin_efi)
    #[arg(long)]
    ssh_key: Option<PathBuf>,
    /// SSH user for EFI guest control (default twin)
    #[arg(long, default_value = "twin")]
    ssh_user: String,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct AnalyzeArgs {
    /// Dump file on this host
    #[arg(long)]
    dump: PathBuf,
    /// ISF directory or JSON file (6.18.66 for OCI/LA57; Debian dbgsym for EFI)
    #[arg(long, default_value = "/opt/isf")]
    isf: PathBuf,
    /// YARA rules file
    #[arg(long, default_value = "/opt/rules/twin_beacon.yar")]
    rules: PathBuf,
    /// Output directory for per-plugin outputs + summary.json
    #[arg(long, default_value = "analysis")]
    out: PathBuf,
    /// Analysis path: oci (LA57 + vol5.py), efi (stock Vol3), or auto
    #[arg(long, default_value = "auto")]
    path: String,
    /// Python with volatility3 for the LA57 patched runner (default $HOME/vol/bin/python)
    #[arg(long)]
    vol_python: Option<PathBuf>,
    /// vol5.py 5-level patch (default $HOME/evidence/vol5.py)
    #[arg(long)]
    vol5: Option<PathBuf>,
    /// stock Volatility 3 launcher (default $HOME/vol/bin/vol)
    #[arg(long)]
    vol_bin: Option<PathBuf>,
    /// YARA binary (default yara)
    #[arg(long)]
    yara_bin: Option<PathBuf>,
    /// YARA-X binary (default $HOME/bin/yr or yr on PATH)
    #[arg(long)]
    yara_x: Option<PathBuf>,
    /// Comma-separated plugin list (default banners,linux.pslist,linux.psaux,linux.bash,linux.sockstat,linux.malfind)
    #[arg(long)]
    plugins: Option<String>,
    /// Expected kernel banner substring (e.g. "Linux version 6.18.66")
    #[arg(long)]
    expect_banner: Option<String>,
    /// Substring expected in pslist/psaux (repeatable)
    #[arg(long)]
    expect_pslist: Vec<String>,
    /// Substring expected in linux.bash output (repeatable)
    #[arg(long)]
    expect_bash: Vec<String>,
    /// Substring expected in linux.sockstat output (repeatable)
    #[arg(long)]
    expect_sockstat: Vec<String>,
    /// malfind expectation: empty or nonempty
    #[arg(long)]
    malfind_expected: Option<String>,
    /// YARA rule name expected to match
    #[arg(long)]
    expect_yara_rule: Option<String>,
    /// YARA matched string expected in the output (repeatable)
    #[arg(long)]
    expect_yara_string: Vec<String>,
    /// Minimum pslist rows required (header-only output is always refused)
    #[arg(long)]
    min_pslist_rows: Option<u64>,
    /// Analyst machine id recorded in the ledger (default: hostname)
    #[arg(long)]
    analyst_machine_id: Option<String>,
    #[arg(long)]
    ledger: Option<PathBuf>,
    #[arg(long)]
    key: Option<PathBuf>,
    #[arg(long, default_value = "twin-cli")]
    actor: String,
    /// Stage state file (records the analysis summary for replay's static evidence)
    #[arg(long)]
    state: Option<PathBuf>,
    /// Explicit point id to bind the analysis to when sealing to a ledger
    /// (overrides state.acquisitions dump-path resolution)
    #[arg(long)]
    point: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct MarkerCheckArgs {
    /// Dump file to scan for provenance markers
    #[arg(long)]
    dump: PathBuf,
    /// Stage state file holding registered machine markers
    #[arg(long)]
    state: Option<PathBuf>,
    /// Target machine id whose marker must be present
    #[arg(long)]
    machine: Option<String>,
    /// Explicit target marker token (alternative to --machine)
    #[arg(long)]
    token: Option<String>,
    /// LAB-D2 pre-capture witness token to scan for (must be passed together with --post-token)
    #[arg(long)]
    pre_token: Option<String>,
    /// LAB-D2 post-capture witness token that must be absent (must be passed together with --pre-token)
    #[arg(long)]
    post_token: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct ReplayArgs {
    /// Point id to fork the three branches from
    #[arg(long)]
    point: String,
    /// Runs (each run forks R1, R2, R1b from the same point)
    #[arg(long, default_value_t = 1)]
    runs: u32,
    /// Prefix for the fresh isolated network created per run
    #[arg(long, default_value = "twin-iso")]
    isolated_prefix: String,
    /// Existing network containing the mock C2 (R2 and R1b fork onto it)
    #[arg(long)]
    control_network: String,
    /// Egress rule for the R2 negative-control branch
    #[arg(long, default_value = "eth0=all")]
    control_egress: String,
    /// Required opt-in for the R2 negative-control branch
    #[arg(long)]
    allow_non_none: bool,
    /// Seconds to sample attempts in each branch
    #[arg(long, default_value_t = 10)]
    window_seconds: u64,
    /// Mock C2 machine id or name (its log gives ACK counts per fork IP)
    #[arg(long)]
    c2_machine: String,
    #[arg(long, default_value_t = 4444)]
    c2_port: u16,
    #[arg(long, default_value = "/var/log/mock_c2.jsonl")]
    c2_log: String,
    #[arg(long, default_value = "/var/log/twin-beacon.log")]
    beacon_log: String,
    #[arg(long)]
    ledger: Option<PathBuf>,
    #[arg(long)]
    key: Option<PathBuf>,
    #[arg(long, default_value = "twin-cli")]
    actor: String,
    #[arg(long)]
    state: Option<PathBuf>,
    #[arg(long)]
    vx: Option<String>,
    #[arg(long, default_value = "auto")]
    transport: String,
    #[arg(long)]
    ssh_key: Option<PathBuf>,
    #[arg(long, default_value = "twin")]
    ssh_user: String,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct ContainArgs {
    /// Original machine id or name to contain
    #[arg(long)]
    machine: String,
    #[arg(long, default_value = "eth0")]
    net: String,
    /// External URL probed before/after containment (must be reachable before)
    #[arg(long, default_value = "http://1.1.1.1/")]
    external_url: String,
    /// External DNS name probed (flush-caches + getent hosts)
    #[arg(long, default_value = "example.com")]
    dns_name: String,
    /// Local service health URL inside the machine (must stay 200)
    #[arg(long, default_value = "http://127.0.0.1:8080/login.php")]
    local_health_url: String,
    /// Process expected to stay alive in the original (e.g. beacon)
    #[arg(long)]
    beacon_process: Option<String>,
    /// Same-network peer machine (mock C2) for the explicit not-lateral-isolation check
    #[arg(long)]
    c2_machine: Option<String>,
    #[arg(long, default_value_t = 4444)]
    c2_port: u16,
    #[arg(long, default_value = "/var/log/mock_c2.jsonl")]
    c2_log: String,
    /// Health URL the peer curls on the original (e.g. http://<victim-ip>:8080/login.php)
    #[arg(long)]
    peer_health_url: Option<String>,
    /// Restore egress all after verification and verify recovery
    #[arg(long)]
    restore: bool,
    /// After the egress flip, also unplug the net device (full network isolation while running)
    #[arg(long, alias = "unplug")]
    isolate: bool,
    #[arg(long)]
    ledger: Option<PathBuf>,
    #[arg(long)]
    key: Option<PathBuf>,
    #[arg(long, default_value = "twin-cli")]
    actor: String,
    #[arg(long)]
    state: Option<PathBuf>,
    #[arg(long)]
    vx: Option<String>,
    #[arg(long, default_value = "auto")]
    transport: String,
    #[arg(long)]
    ssh_key: Option<PathBuf>,
    #[arg(long, default_value = "twin")]
    ssh_user: String,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct RemediateArgs {
    /// Pre-fix point id (e.g. the incident point)
    #[arg(long)]
    point: String,
    /// Original machine id or name for untouched checks
    #[arg(long)]
    machine: Option<String>,
    /// Patch script file run inside the fix fork (default: beacon removal + drop_caches)
    #[arg(long)]
    patch_script: Option<PathBuf>,
    /// Patch description hashed into patch_diff_sha256
    #[arg(
        long,
        default_value = "remove /opt/beacon/beacon; remove /etc/cron.d/twin-beacon; stop beacon; drop_caches"
    )]
    patch_description: String,
    /// Probe script file run in the proof and unpatched twins (default: beacon/app probe)
    #[arg(long)]
    probe_script: Option<PathBuf>,
    /// Substring expected in the patched probe output (repeatable)
    #[arg(long = "patched-expect")]
    patched_expect: Vec<String>,
    /// Substring expected in the unpatched probe output (repeatable)
    #[arg(long = "unpatched-expect")]
    unpatched_expect: Vec<String>,
    /// Label recorded for a matching patched probe
    #[arg(long, default_value = "beacon_absent_app_200")]
    patched_label: String,
    /// Label recorded for a matching unpatched probe
    #[arg(long, default_value = "beacon_present_app_200")]
    unpatched_label: String,
    #[arg(long, default_value = "beacon")]
    beacon_process: String,
    #[arg(long, default_value = "/opt/beacon/beacon")]
    beacon_path: String,
    #[arg(long, default_value = "/etc/cron.d/twin-beacon")]
    cron_path: String,
    /// Host-side URL for the original's health check (e.g. http://<victim-ip>:8080/login.php)
    #[arg(long)]
    original_health_url: Option<String>,
    /// Mock C2 machine id or name (original still receiving ACKs)
    #[arg(long)]
    c2_machine: Option<String>,
    #[arg(long, default_value_t = 4444)]
    c2_port: u16,
    #[arg(long, default_value = "/var/log/mock_c2.jsonl")]
    c2_log: String,
    /// Also prove YARA clean after a reboot of the patched proof twin
    #[arg(long)]
    yara_proof: bool,
    /// Run the warm-reboot YARA diagnostic (never a pass gate)
    #[arg(long)]
    warm_reboot_diagnostic: bool,
    #[arg(long)]
    rules: Option<PathBuf>,
    #[arg(long)]
    yara_bin: Option<PathBuf>,
    /// YARA-X binary (default $HOME/bin/yr or yr on PATH)
    #[arg(long)]
    yara_x: Option<PathBuf>,
    #[arg(long)]
    vol_bin: Option<PathBuf>,
    #[arg(long)]
    isf: Option<PathBuf>,
    #[arg(long)]
    avml: Option<PathBuf>,
    #[arg(long, default_value = "evidence/remediation")]
    dumps_dir: PathBuf,
    #[arg(long)]
    keep_dumps: bool,
    #[arg(long)]
    ledger: Option<PathBuf>,
    #[arg(long)]
    key: Option<PathBuf>,
    #[arg(long, default_value = "twin-cli")]
    actor: String,
    #[arg(long)]
    state: Option<PathBuf>,
    #[arg(long)]
    vx: Option<String>,
    #[arg(long, default_value = "auto")]
    transport: String,
    #[arg(long)]
    ssh_key: Option<PathBuf>,
    #[arg(long, default_value = "twin")]
    ssh_user: String,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct IncidentArgs {
    /// Scenario profile in scenario/ground_truth.json
    #[arg(long, default_value = "dvwa-beacon")]
    scenario: String,
    /// Scenario file (profiles.<name> drives the whole run)
    #[arg(long, default_value = "scenario/ground_truth.json")]
    scenario_file: PathBuf,
    /// Case directory for ledger, checkpoint, evidence, analysis and summary
    #[arg(long)]
    case: PathBuf,
    /// Replay runs inside the incident (each forks R1/R2/R1b from the incident point)
    #[arg(long, default_value_t = 1)]
    replay_runs: u32,
    /// Replay sample window in seconds (default: scenario value, 10)
    #[arg(long)]
    window_seconds: Option<u64>,
    /// Keep memory dumps in the case directory (default: delete after hashing/analysis)
    #[arg(long)]
    keep_dump: bool,
    /// Skip the YARA-after-reboot proof in remediate
    #[arg(long)]
    no_reboot_proof: bool,
    /// Authorise a cold fallback if the point restore proof fails (default: fail closed)
    #[arg(long)]
    allow_cold_fallback: bool,
    #[arg(long)]
    avml: Option<PathBuf>,
    #[arg(long)]
    memcap: Option<PathBuf>,
    #[arg(long)]
    vol_bin: Option<PathBuf>,
    #[arg(long)]
    vol_python: Option<PathBuf>,
    #[arg(long)]
    vol5: Option<PathBuf>,
    /// ISF file or directory (default: $HOME/tf5/isf if present, else /opt/isf)
    #[arg(long)]
    isf: Option<PathBuf>,
    /// YARA rules file (default: scenario yara.rule_file)
    #[arg(long)]
    rules: Option<PathBuf>,
    #[arg(long)]
    yara_bin: Option<PathBuf>,
    /// YARA-X binary (default $HOME/bin/yr or yr on PATH)
    #[arg(long)]
    yara_x: Option<PathBuf>,
    #[arg(long, default_value = "auto")]
    transport: String,
    #[arg(long)]
    ssh_key: Option<PathBuf>,
    #[arg(long)]
    ssh_user: Option<String>,
    #[arg(long)]
    vx: Option<String>,
    #[arg(long)]
    analyst_machine_id: Option<String>,
    /// Case id (default: <scenario>-<unix seconds>)
    #[arg(long)]
    case_name: Option<String>,
    #[arg(long)]
    json: bool,
}

fn main() {
    let cli = Cli::parse();
    let code = match cli.command {
        Commands::Keygen(a) => cmd_keygen(&a),
        Commands::Pubkey(a) => cmd_pubkey(&a),
        Commands::Verify(a) => run_verify(&a),
        Commands::Ledger(a) => run_ledger(a),
        Commands::Capture(a) => run_stage(
            || {
                let seal = Seal::new(a.ledger.as_deref(), a.key.as_deref(), &a.actor)?;
                stages::capture(
                    &CaptureOptions {
                        machine: a.machine.clone(),
                        name: a.name.clone(),
                        marker_token: a.marker_token.clone(),
                        state: a.state.clone(),
                        vx_bin: a.vx.clone(),
                        skip_held_guard: a.skip_held_guard,
                        guest: GuestOptions {
                            transport: a.transport.clone(),
                            ssh_key: a.ssh_key.clone(),
                            ssh_user: a.ssh_user.clone(),
                        },
                    },
                    &seal,
                )
            },
            a.json,
        ),
        Commands::Fork(a) => run_stage(
            || {
                let seal = Seal::new(a.ledger.as_deref(), a.key.as_deref(), &a.actor)?;
                stages::fork(
                    &ForkOptions {
                        point: a.point.clone(),
                        name: a.name.clone(),
                        network: a.network.clone(),
                        egress: a.egress.clone(),
                        boot_disk: a.boot_disk.clone(),
                        allow_non_none: a.allow_non_none,
                        allow_cold_fallback: a.allow_cold_fallback,
                        reuse_network: a.reuse_network,
                        probe_port: a.probe_port,
                        probe_path: a.probe_path.clone(),
                        check_peer: a.check_peer.clone(),
                        state: a.state.clone(),
                        vx_bin: a.vx.clone(),
                        guest: GuestOptions {
                            transport: a.transport.clone(),
                            ssh_key: a.ssh_key.clone(),
                            ssh_user: a.ssh_user.clone(),
                        },
                    },
                    &seal,
                )
            },
            a.json,
        ),
        Commands::PointProof(a) => run_stage(
            || {
                let seal = Seal::new(Some(&a.ledger), Some(&a.key), &a.actor)?;
                stages::point_proof(
                    &PointProofOptions {
                        point: a.point.clone(),
                        network: a.network.clone(),
                        case_dir: a.case.clone(),
                        state: a.state.clone(),
                        vx_bin: a.vx.clone(),
                        guest: GuestOptions {
                            transport: a.transport.clone(),
                            ssh_key: a.ssh_key.clone(),
                            ssh_user: a.ssh_user.clone(),
                        },
                        allow_cold_fallback: a.allow_cold_fallback,
                    },
                    &seal,
                )
            },
            a.json,
        ),
        Commands::Acquire(a) => run_stage(
            || {
                let seal = Seal::new(a.ledger.as_deref(), a.key.as_deref(), &a.actor)?;
                stages::acquire(
                    &AcquireOptions {
                        fork: a.fork.clone(),
                        tool: a.tool.clone(),
                        out: a.out.clone(),
                        avml: a.avml.clone(),
                        memcap: a.memcap.clone(),
                        full_zero: a.full_zero,
                        in_fork_path: a.in_fork_path.clone(),
                        state: a.state.clone(),
                        vx_bin: a.vx.clone(),
                        guest: GuestOptions {
                            transport: a.transport.clone(),
                            ssh_key: a.ssh_key.clone(),
                            ssh_user: a.ssh_user.clone(),
                        },
                    },
                    &seal,
                )
            },
            a.json,
        ),
        Commands::Analyze(a) => run_stage(
            || {
                let seal = Seal::new(a.ledger.as_deref(), a.key.as_deref(), &a.actor)?;
                stages::analyze(
                    &AnalyzeOptions {
                        dump: a.dump.clone(),
                        isf: a.isf.clone(),
                        rules: a.rules.clone(),
                        out: a.out.clone(),
                        path: a.path.clone(),
                        vol_python: a.vol_python.clone(),
                        vol5: a.vol5.clone(),
                        vol_bin: a.vol_bin.clone(),
                        yara_bin: a.yara_bin.clone(),
                        yara_x_bin: a.yara_x.clone(),
                        plugins: a.plugins.clone(),
                        expect_banner: a.expect_banner.clone(),
                        expect_pslist: a.expect_pslist.clone(),
                        expect_bash: a.expect_bash.clone(),
                        expect_sockstat: a.expect_sockstat.clone(),
                        malfind_expected: a.malfind_expected.clone(),
                        expect_yara_rule: a.expect_yara_rule.clone(),
                        expect_yara_string: a.expect_yara_string.clone(),
                        min_pslist_rows: a.min_pslist_rows,
                        analyst_machine_id: a.analyst_machine_id.clone(),
                        state: a.state.clone(),
                        point: a.point.clone(),
                    },
                    &seal,
                )
            },
            a.json,
        ),
        Commands::MarkerCheck(a) => run_stage(
            || {
                stages::marker_check(&MarkerCheckOptions {
                    dump: a.dump.clone(),
                    state: a.state.clone(),
                    machine: a.machine.clone(),
                    token: a.token.clone(),
                    pre_token: a.pre_token.clone(),
                    post_token: a.post_token.clone(),
                })
            },
            a.json,
        ),
        Commands::Replay(a) => run_stage(
            || {
                let seal = Seal::new(a.ledger.as_deref(), a.key.as_deref(), &a.actor)?;
                p1::replay(
                    &ReplayOptions {
                        point: a.point.clone(),
                        runs: a.runs,
                        isolated_prefix: a.isolated_prefix.clone(),
                        control_network: a.control_network.clone(),
                        control_egress: a.control_egress.clone(),
                        allow_non_none: a.allow_non_none,
                        window_seconds: a.window_seconds,
                        c2_machine: a.c2_machine.clone(),
                        c2_port: a.c2_port,
                        c2_log: a.c2_log.clone(),
                        beacon_log: a.beacon_log.clone(),
                        probe_port: None,
                        probe_path: None,
                        state: a.state.clone(),
                        vx_bin: a.vx.clone(),
                        guest: GuestOptions {
                            transport: a.transport.clone(),
                            ssh_key: a.ssh_key.clone(),
                            ssh_user: a.ssh_user.clone(),
                        },
                    },
                    &seal,
                )
            },
            a.json,
        ),
        Commands::Contain(a) => run_stage(
            || {
                let seal = Seal::new(a.ledger.as_deref(), a.key.as_deref(), &a.actor)?;
                p1::contain(
                    &ContainOptions {
                        machine: a.machine.clone(),
                        net: a.net.clone(),
                        external_url: a.external_url.clone(),
                        dns_name: a.dns_name.clone(),
                        local_health_url: a.local_health_url.clone(),
                        beacon_process: a.beacon_process.clone(),
                        c2_machine: a.c2_machine.clone(),
                        c2_port: a.c2_port,
                        c2_log: a.c2_log.clone(),
                        peer_health_url: a.peer_health_url.clone(),
                        restore: a.restore,
                        isolate: a.isolate,
                        state: a.state.clone(),
                        vx_bin: a.vx.clone(),
                        guest: GuestOptions {
                            transport: a.transport.clone(),
                            ssh_key: a.ssh_key.clone(),
                            ssh_user: a.ssh_user.clone(),
                        },
                    },
                    &seal,
                )
            },
            a.json,
        ),
        Commands::Remediate(a) => run_stage(
            || {
                let seal = Seal::new(a.ledger.as_deref(), a.key.as_deref(), &a.actor)?;
                let default_patch = "timeout 5 systemctl stop twin-beacon-loop.service 2>/dev/null || true\npkill -9 -x beacon 2>/dev/null || true\nsleep 1\npython3 - <<'PY'\nimport os\nfor f in [\"/opt/beacon/beacon\", \"/tmp/beacon\", \"/var/log/twin-beacon.log\", \"/tmp/persistence.sh\"]:\n    try:\n        sz = os.path.getsize(f)\n        with open(f, \"r+b\") as fh:\n            fh.write(b\"\\0\" * sz)\n            fh.flush()\n            os.fsync(fh.fileno())\n    except OSError:\n        pass\nPY\nrm -f /opt/beacon/beacon /etc/cron.d/twin-beacon /tmp/beacon /tmp/persistence.sh /var/log/twin-beacon.log\nrmdir /opt/beacon 2>/dev/null || true\nrm -rf /var/log/journal/*/*.journal /var/log/journal/*/*.journal~ /run/log/journal/*/*.journal 2>/dev/null || true\nsystemctl restart systemd-journald 2>/dev/null || true\nsync\necho 3 > /proc/sys/vm/drop_caches 2>/dev/null || true\n".to_string();
                let default_probe = "b=$(pgrep -x beacon | head -1); f=no; [ -f /opt/beacon/beacon ] && f=yes; c=no; [ -f /etc/cron.d/twin-beacon ] && c=yes; app=$(curl -s -m 3 -o /dev/null -w \"%{http_code}\" http://127.0.0.1:8080/login.php 2>/dev/null || echo 000); echo \"pid=${b:-none} bin=$f cron=$c app=$app\"".to_string();
                let patch_script = match &a.patch_script {
                    Some(p) => fs::read_to_string(p).map_err(|e| StageFailure {
                        code: EXIT_USAGE_OR_IO,
                        message: format!("cannot read patch script {}: {e}", p.display()),
                    })?,
                    None => default_patch,
                };
                let probe_script = match &a.probe_script {
                    Some(p) => fs::read_to_string(p).map_err(|e| StageFailure {
                        code: EXIT_USAGE_OR_IO,
                        message: format!("cannot read probe script {}: {e}", p.display()),
                    })?,
                    None => default_probe,
                };
                let patched_expect = if a.patched_expect.is_empty() {
                    vec![
                        "pid=none".to_string(),
                        "bin=no".to_string(),
                        "cron=no".to_string(),
                        "app=200".to_string(),
                    ]
                } else {
                    a.patched_expect.clone()
                };
                let unpatched_expect = if a.unpatched_expect.is_empty() {
                    vec![
                        "bin=yes".to_string(),
                        "cron=yes".to_string(),
                        "app=200".to_string(),
                    ]
                } else {
                    a.unpatched_expect.clone()
                };
                let yara_proof = if a.yara_proof {
                    let rules = a.rules.clone().ok_or_else(|| StageFailure {
                        code: EXIT_USAGE_OR_IO,
                        message: "--yara-proof needs --rules <file>".to_string(),
                    })?;
                    Some(YaraProofOptions {
                        rules,
                        yara_bin: a.yara_bin.clone(),
                        yara_x_bin: a.yara_x.clone(),
                        vol_bin: a.vol_bin.clone(),
                        isf: a.isf.clone(),
                        avml: a.avml.clone(),
                        dumps_dir: a.dumps_dir.clone(),
                        keep_dumps: a.keep_dumps,
                        pre_fix_yara_hits: None,
                        pre_fix_yara_strings: None,
                        pre_fix_dump_sha256: None,
                        warm_reboot_diagnostic: a.warm_reboot_diagnostic,
                    })
                } else {
                    None
                };
                p1::remediate(
                    &RemediateOptions {
                        point: a.point.clone(),
                        machine: a.machine.clone(),
                        patch_script,
                        patch_description: a.patch_description.clone(),
                        probe_script,
                        patched_expect,
                        unpatched_expect,
                        patched_label: a.patched_label.clone(),
                        unpatched_label: a.unpatched_label.clone(),
                        beacon_process: a.beacon_process.clone(),
                        beacon_path: a.beacon_path.clone(),
                        cron_path: a.cron_path.clone(),
                        original_health_url: a.original_health_url.clone(),
                        c2_machine: a.c2_machine.clone(),
                        c2_port: a.c2_port,
                        c2_log: a.c2_log.clone(),
                        state: a.state.clone(),
                        vx_bin: a.vx.clone(),
                        guest: GuestOptions {
                            transport: a.transport.clone(),
                            ssh_key: a.ssh_key.clone(),
                            ssh_user: a.ssh_user.clone(),
                        },
                        yara_proof,
                    },
                    &seal,
                )
            },
            a.json,
        ),
        Commands::Incident(a) => {
            let home = std::env::var("HOME").unwrap_or_default();
            let isf = a.isf.clone().unwrap_or_else(|| {
                let p = PathBuf::from(format!("{home}/tf5/isf"));
                if p.exists() {
                    p
                } else {
                    PathBuf::from("/opt/isf")
                }
            });
            let avml = a.avml.clone().or_else(|| {
                [
                    PathBuf::from(format!("{home}/bin/avml")),
                    PathBuf::from(format!("{home}/tf5/avml")),
                    PathBuf::from("bin/avml"),
                ]
                .into_iter()
                .find(|p| p.exists())
            });
            let opts = IncidentOptions {
                scenario_name: a.scenario.clone(),
                scenario_file: a.scenario_file.clone(),
                case_dir: a.case.clone(),
                replay_runs: a.replay_runs,
                window_seconds: a.window_seconds,
                keep_dump: a.keep_dump,
                reboot_proof: !a.no_reboot_proof,
                allow_cold_fallback: a.allow_cold_fallback,
                avml,
                memcap: a.memcap.clone(),
                vol_bin: a.vol_bin.clone(),
                vol_python: a.vol_python.clone(),
                vol5: a.vol5.clone(),
                isf,
                rules: a.rules.clone(),
                yara_bin: a.yara_bin.clone(),
                yara_x_bin: a.yara_x.clone(),
                ssh_key: a.ssh_key.clone(),
                ssh_user: a.ssh_user.clone(),
                transport: a.transport.clone(),
                vx_bin: a.vx.clone(),
                analyst_machine_id: a.analyst_machine_id.clone(),
                case_name: a.case_name.clone(),
            };
            match incident::run_incident(&opts) {
                Ok(summary) => {
                    if a.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&summary).expect("summary serializes")
                        );
                    } else {
                        println!(
                            "INCIDENT case={} scenario={} pass={} entries={} verify_ok={}",
                            summary["case"].as_str().unwrap_or("-"),
                            summary["scenario"].as_str().unwrap_or("-"),
                            summary["pass"].as_bool().unwrap_or(false),
                            summary["ledger"]["entries"].as_u64().unwrap_or(0),
                            summary["ledger"]["verify"]["ok"].as_bool().unwrap_or(false),
                        );
                        println!(
                            "summary={} ledger={} checkpoint={}",
                            a.case.join("summary.md").display(),
                            a.case.join("ledger.jsonl").display(),
                            a.case.join("checkpoint.json").display(),
                        );
                    }
                    EXIT_OK
                }
                Err(e) => {
                    eprintln!("error: {}", e.message);
                    e.code
                }
            }
        }
    };
    std::process::exit(code);
}

fn run_stage<F>(f: F, as_json: bool) -> i32
where
    F: FnOnce() -> Result<StageResult, StageFailure>,
{
    match f() {
        Ok(result) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result.payload).expect("payload serializes")
                );
            } else {
                if let Some(obj) = result.payload.as_object() {
                    for (k, v) in obj {
                        match v {
                            Value::String(s) => println!("{k}: {s}"),
                            other => println!("{k}: {other}"),
                        }
                    }
                } else {
                    println!("{}", result.payload);
                }
            }
            result.exit_code
        }
        Err(e) => {
            eprintln!("error: {}", e.message);
            e.code
        }
    }
}

fn write_new_file(path: &Path, content: &str, mode: u32) -> std::io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = opts.open(path)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()
}

fn read_key(path: &Path) -> Result<KeyPair, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("cannot read key file {}: {e}", path.display()))?;
    KeyPair::from_seed_hex(&text).map_err(|e| format!("invalid key file {}: {e}", path.display()))
}

fn resolve_pubkey(value: &str) -> Result<PublicKey, String> {
    let text = if let Some(path) = value.strip_prefix('@') {
        fs::read_to_string(path).map_err(|e| format!("cannot read pubkey file {path}: {e}"))?
    } else {
        value.to_string()
    };
    PublicKey::from_hex(&text)
}

fn cmd_keygen(args: &KeygenArgs) -> i32 {
    let key = KeyPair::generate();
    let key_path = PathBuf::from(format!("{}.key", args.out.display()));
    let pub_path = PathBuf::from(format!("{}.pub", args.out.display()));
    if key_path.exists() || pub_path.exists() {
        eprintln!(
            "error: refusing to overwrite existing key files ({} / {})",
            key_path.display(),
            pub_path.display()
        );
        return EXIT_USAGE_OR_IO;
    }
    if let Some(parent) = key_path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(e) = fs::create_dir_all(parent)
    {
        eprintln!("error: cannot create {}: {e}", parent.display());
        return EXIT_USAGE_OR_IO;
    }
    if let Err(e) = write_new_file(&key_path, &format!("{}\n", key.seed_hex()), 0o600) {
        eprintln!("error: cannot write {}: {e}", key_path.display());
        return EXIT_USAGE_OR_IO;
    }
    if let Err(e) = write_new_file(&pub_path, &format!("{}\n", key.public_hex()), 0o644) {
        eprintln!("error: cannot write {}: {e}", pub_path.display());
        return EXIT_USAGE_OR_IO;
    }
    println!("key={}", key_path.display());
    println!("pub={}", pub_path.display());
    println!("pubkey={}", key.public_hex());
    println!("fingerprint={}", key.fingerprint());
    println!(
        "reminder: pin the public key out-of-band (not from the ledger folder) and never commit {}.key",
        args.out.display()
    );
    EXIT_OK
}

fn cmd_pubkey(args: &PubkeyArgs) -> i32 {
    match read_key(&args.key) {
        Ok(key) => {
            println!("pubkey={}", key.public_hex());
            println!("fingerprint={}", key.fingerprint());
            EXIT_OK
        }
        Err(e) => {
            eprintln!("error: {e}");
            EXIT_USAGE_OR_IO
        }
    }
}

fn run_verify(args: &VerifyArgs) -> i32 {
    let pubkey = match resolve_pubkey(&args.pubkey) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_USAGE_OR_IO;
        }
    };
    if args.anchor.is_some() && args.checkpoint.is_none() {
        eprintln!(
            "error: --anchor requires --checkpoint (the RFC 3161 token timestamps checkpoint_hash)"
        );
        return EXIT_USAGE_OR_IO;
    }
    let opts = VerifyOptions {
        expected_case: args.case.clone(),
        anchor: args.anchor.clone(),
        tsa_root: args.tsa_root.clone(),
        anchor_manifest: args.anchor_manifest.clone(),
        require_anchor: args.require_anchor,
    };
    let report = match verify_file(&args.ledger, &pubkey, args.checkpoint.as_deref(), &opts) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_USAGE_OR_IO;
        }
    };
    let anchored = report.anchored;
    let missing_anchor = report
        .failure
        .as_ref()
        .map(|f| f.code == "anchor_missing")
        .unwrap_or(false);
    let exit_code = if report.ok {
        if anchored || args.allow_unanchored {
            EXIT_OK
        } else {
            EXIT_UNANCHORED
        }
    } else if missing_anchor {
        EXIT_UNANCHORED
    } else {
        EXIT_VERIFY_FAILED
    };

    if args.json {
        let mut value = serde_json::to_value(&report).expect("report serializes");
        if let Some(obj) = value.as_object_mut() {
            obj.insert("exit_code".to_string(), json!(exit_code));
            obj.insert(
                "pinned_key_fingerprint".to_string(),
                json!(pubkey.fingerprint()),
            );
        }
        println!("{}", serde_json::to_string_pretty(&value).expect("json"));
    } else if report.ok && anchored {
        println!(
            "VERIFIED case={} entries={} head={} merkle_root={} checkpoint_tree_size={} key_fp={} externally_anchored={}",
            report.case.as_deref().unwrap_or("-"),
            report.entries,
            report.head_hash.as_deref().unwrap_or("-"),
            report.merkle_root.as_deref().unwrap_or("-"),
            report.checkpoint_tree_size.unwrap_or(0),
            pubkey.fingerprint(),
            report.externally_anchored
        );
        if let Some(a) = &report.anchor {
            println!(
                "anchor kind={} gen_time={} tsa_subject={:?} policy_oid={} token_sha256={} token_bytes={} tsa_root_sha256={} manifest_checked={}",
                a.kind,
                a.gen_time,
                a.tsa_subject,
                a.policy_oid,
                a.token_sha256,
                a.token_bytes,
                a.tsa_root_sha256,
                a.manifest_checked
            );
        }
        for w in &report.warnings {
            eprintln!("warning: {w}");
        }
    } else if report.ok {
        let label = if args.allow_unanchored {
            "OK (unanchored)"
        } else {
            "UNANCHORED"
        };
        println!(
            "{} case={} entries={} head={} key_fp={}",
            label,
            report.case.as_deref().unwrap_or("-"),
            report.entries,
            report.head_hash.as_deref().unwrap_or("-"),
            pubkey.fingerprint()
        );
        println!(
            "warning: no checkpoint supplied — the chain is intact, but tail truncation is not detectable; pass --checkpoint <file> (or --allow-unanchored to accept this exit code)"
        );
    } else {
        let f = report
            .failure
            .as_ref()
            .expect("failed report carries a failure");
        let mut loc = String::new();
        if let Some(line) = f.line {
            loc.push_str(&format!("line={line} "));
        }
        if let Some(seq) = f.seq {
            loc.push_str(&format!("seq={seq} "));
        }
        eprintln!("FAIL {loc}code={}: {}", f.code, f.message);
        eprintln!(
            "ledger={} key_fp={}",
            args.ledger.display(),
            pubkey.fingerprint()
        );
    }
    exit_code
}

fn run_ledger(args: LedgerArgs) -> i32 {
    match args.cmd {
        LedgerCmd::Init(a) => cmd_ledger_init(&a),
        LedgerCmd::Append(a) => cmd_ledger_append(&a),
        LedgerCmd::Checkpoint(a) => cmd_ledger_checkpoint(&a),
        LedgerCmd::Show(a) => cmd_ledger_show(&a),
        LedgerCmd::Proof(a) => cmd_ledger_proof(&a),
        LedgerCmd::Verify(a) => run_verify(&a),
        LedgerCmd::Anchor(a) => cmd_ledger_anchor(&a),
        LedgerCmd::Bench(a) => cmd_ledger_bench(&a),
    }
}

fn parse_payload(text: &str) -> Result<Value, String> {
    let value: Value =
        serde_json::from_str(text).map_err(|e| format!("payload is not valid JSON: {e}"))?;
    virtax_twin::canonical::tcj(&value)
        .map_err(|e| format!("payload is not Twin Canonical JSON-compatible: {e}"))?;
    Ok(value)
}

fn cmd_ledger_init(args: &LedgerInitArgs) -> i32 {
    let key = match read_key(&args.key) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_USAGE_OR_IO;
        }
    };
    let payload = match parse_payload(&args.payload) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_USAGE_OR_IO;
        }
    };
    match init_ledger(
        &args.ledger,
        &args.case,
        &key,
        &args.actor,
        payload,
        args.time.as_deref(),
    ) {
        Ok(entry) => {
            println!(
                "APPENDED seq={} kind={} entry_hash={} payload_hash={} key_fp={}",
                entry.seq,
                entry.kind,
                entry.entry_hash,
                entry.payload_hash,
                key.fingerprint()
            );
            EXIT_OK
        }
        Err(e) => {
            eprintln!("error: {e}");
            EXIT_USAGE_OR_IO
        }
    }
}

fn cmd_ledger_append(args: &LedgerAppendArgs) -> i32 {
    let key = match read_key(&args.key) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_USAGE_OR_IO;
        }
    };
    let payload = match parse_payload(&args.payload) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_USAGE_OR_IO;
        }
    };
    match append_entry(
        &args.ledger,
        &key,
        &args.kind,
        &args.actor,
        payload,
        args.time.as_deref(),
    ) {
        Ok(entry) => {
            println!(
                "APPENDED seq={} kind={} entry_hash={} payload_hash={}",
                entry.seq, entry.kind, entry.entry_hash, entry.payload_hash
            );
            EXIT_OK
        }
        Err(e) => {
            eprintln!("error: {e}");
            EXIT_USAGE_OR_IO
        }
    }
}

fn cmd_ledger_checkpoint(args: &LedgerCheckpointArgs) -> i32 {
    let key = match read_key(&args.key) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_USAGE_OR_IO;
        }
    };
    let pubkey = match PublicKey::from_hex(&key.public_hex()) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_USAGE_OR_IO;
        }
    };
    let text = match fs::read_to_string(&args.ledger) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: cannot read ledger {}: {e}", args.ledger.display());
            return EXIT_USAGE_OR_IO;
        }
    };
    let report = verify_str(&text, &pubkey, None, &VerifyOptions::default());
    if !report.ok {
        let f = report.failure.expect("failed report carries a failure");
        eprintln!(
            "FAIL code={}: {} — refusing to checkpoint an invalid ledger",
            f.code, f.message
        );
        return EXIT_VERIFY_FAILED;
    }
    let entries = match parse_entries(&text) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_USAGE_OR_IO;
        }
    };
    let cp = match make_checkpoint(&key, &entries, args.time.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_USAGE_OR_IO;
        }
    };
    if let Err(e) = write_checkpoint(&args.out, &cp) {
        eprintln!("error: cannot write checkpoint {}: {e}", args.out.display());
        return EXIT_USAGE_OR_IO;
    }
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&cp).expect("checkpoint serializes")
        );
    } else {
        println!(
            "CHECKPOINT case={} tree_size={} head_seq={} root={} head={} key_fp={} out={}",
            cp.case,
            cp.tree_size,
            cp.head_seq,
            cp.root,
            cp.head_hash,
            key.fingerprint(),
            args.out.display()
        );
    }
    if let Some(tsa) = &args.anchor {
        let tsr = args.out.with_extension("tsr");
        let manifest = args.anchor_manifest.clone().or_else(|| {
            let p = args.out.with_extension("anchor.json");
            if p == tsr { None } else { Some(p) }
        });
        match anchor_checkpoint(
            &args.out,
            Some(tsa.as_str()),
            &tsr,
            manifest.as_deref(),
            args.tsa_root.as_deref(),
        ) {
            Ok((m, _report)) => {
                println!(
                    "ANCHOR kind={} tsa_url={} gen_time={} tsa_subject={:?} token_sha256={} token_bytes={} tsa_root_sha256={} out={} manifest={}",
                    m.kind,
                    m.tsa_url,
                    m.gen_time,
                    m.tsa_subject,
                    m.token_sha256,
                    m.token_bytes,
                    m.tsa_root_sha256,
                    tsr.display(),
                    manifest
                        .as_deref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "-".to_string())
                );
            }
            Err(e) => {
                eprintln!("error: anchoring failed (fail closed): {e}");
                return EXIT_VERIFY_FAILED;
            }
        }
    }
    EXIT_OK
}

fn cmd_ledger_anchor(args: &LedgerAnchorArgs) -> i32 {
    match anchor_checkpoint(
        &args.checkpoint,
        args.tsa.as_deref(),
        &args.out,
        args.manifest.as_deref(),
        args.tsa_root.as_deref(),
    ) {
        Ok((manifest, report)) => {
            if args.json {
                let value = json!({
                    "manifest": manifest,
                    "anchor": report,
                    "out": args.out.to_string_lossy(),
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&value).expect("anchor result serializes")
                );
            } else {
                println!(
                    "ANCHOR kind={} tsa_url={} gen_time={} tsa_subject={:?} policy_oid={} token_sha256={} token_bytes={} tsa_root_sha256={} out={}",
                    manifest.kind,
                    manifest.tsa_url,
                    manifest.gen_time,
                    manifest.tsa_subject,
                    manifest.policy_oid,
                    manifest.token_sha256,
                    manifest.token_bytes,
                    manifest.tsa_root_sha256,
                    args.out.display()
                );
            }
            EXIT_OK
        }
        Err(e) => {
            eprintln!("error: anchoring failed (fail closed): {e}");
            EXIT_VERIFY_FAILED
        }
    }
}

fn cmd_ledger_show(args: &LedgerShowArgs) -> i32 {
    let text = match fs::read_to_string(&args.ledger) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: cannot read ledger {}: {e}", args.ledger.display());
            return EXIT_USAGE_OR_IO;
        }
    };
    let entries = match parse_entries(&text) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_USAGE_OR_IO;
        }
    };
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&entries).expect("entries serialize")
        );
    } else {
        for e in &entries {
            println!(
                "seq={:<3} time={} kind={:<20} actor={:<10} payload={}… entry={}…",
                e.seq,
                e.time,
                e.kind,
                e.actor,
                &e.payload_hash[..12.min(e.payload_hash.len())],
                &e.entry_hash[..12.min(e.entry_hash.len())]
            );
        }
    }
    EXIT_OK
}

fn cmd_ledger_proof(args: &LedgerProofArgs) -> i32 {
    let text = match fs::read_to_string(&args.ledger) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: cannot read ledger {}: {e}", args.ledger.display());
            return EXIT_USAGE_OR_IO;
        }
    };
    let entries = match parse_entries(&text) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_USAGE_OR_IO;
        }
    };
    let mut hashes = Vec::with_capacity(entries.len());
    for e in &entries {
        match virtax_twin::crypto::hex_decode_32(&e.entry_hash) {
            Ok(h) => hashes.push(h),
            Err(err) => {
                eprintln!(
                    "error: entry seq {} has an invalid entry_hash: {err}",
                    e.seq
                );
                return EXIT_USAGE_OR_IO;
            }
        }
    }
    let proof = match inclusion_proof(&hashes, args.seq) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_USAGE_OR_IO;
        }
    };
    let root = merkle_root(&hashes);
    if !verify_inclusion(&hashes[args.seq], args.seq, hashes.len(), &proof, &root) {
        eprintln!("error: internal inclusion proof self-check failed");
        return EXIT_VERIFY_FAILED;
    }
    let proof_json = json!({
        "v": 1,
        "case": entries[0].case,
        "seq": args.seq,
        "tree_size": hashes.len(),
        "leaf": entries[args.seq].entry_hash,
        "root": hex::encode(root),
        "path": proof.iter().map(hex::encode).collect::<Vec<_>>(),
    });
    let text_out = format!(
        "{}\n",
        serde_json::to_string_pretty(&proof_json).expect("proof serializes")
    );
    if let Some(out) = &args.out {
        if let Some(parent) = out.parent()
            && !parent.as_os_str().is_empty()
            && let Err(e) = fs::create_dir_all(parent)
        {
            eprintln!("error: cannot create {}: {e}", parent.display());
            return EXIT_USAGE_OR_IO;
        }
        if let Err(e) = fs::write(out, &text_out) {
            eprintln!("error: cannot write {}: {e}", out.display());
            return EXIT_USAGE_OR_IO;
        }
        println!(
            "PROOF seq={} tree_size={} root={} path_len={} out={}",
            args.seq,
            hashes.len(),
            proof_json["root"].as_str().unwrap_or("-"),
            proof.len(),
            out.display()
        );
    } else {
        print!("{text_out}");
    }
    EXIT_OK
}

fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

fn cmd_ledger_bench(args: &LedgerBenchArgs) -> i32 {
    let entries = args.entries;
    if entries == 0 || entries > 200_000 {
        eprintln!("error: --entries must be in 1..=200000");
        return EXIT_USAGE_OR_IO;
    }
    let key = KeyPair::generate();
    let dir = std::env::temp_dir().join(format!("twin-bench-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    if let Err(e) = fs::create_dir_all(&dir) {
        eprintln!("error: cannot create {}: {e}", dir.display());
        return EXIT_USAGE_OR_IO;
    }
    let path = dir.join("ledger.jsonl");
    let mut file = match OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: cannot open {}: {e}", path.display());
            return EXIT_USAGE_OR_IO;
        }
    };
    let mut prev = ZERO_HASH.to_string();
    let mut per_entry_ms: Vec<f64> = Vec::with_capacity(entries);
    let start_all = Instant::now();
    for i in 0..entries {
        let t0 = Instant::now();
        let entry = match make_entry(
            &key,
            "bench-case",
            i as u64,
            &prev,
            "2026-12-30T00:00:00Z",
            "bench.entry",
            "bench",
            json!({"i": i as u64, "note": "local microbenchmark"}),
        ) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("error: {e}");
                return EXIT_USAGE_OR_IO;
            }
        };
        let line = match entry_line(&entry) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("error: {e}");
                return EXIT_USAGE_OR_IO;
            }
        };
        if let Err(e) = file.write_all(line.as_bytes()) {
            eprintln!("error: {e}");
            return EXIT_USAGE_OR_IO;
        }
        per_entry_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        prev = entry.entry_hash;
    }
    let _ = file.sync_all();
    let append_total_ms = start_all.elapsed().as_secs_f64() * 1000.0;
    drop(file);
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_USAGE_OR_IO;
        }
    };
    let pubkey = match PublicKey::from_hex(&key.public_hex()) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_USAGE_OR_IO;
        }
    };
    let t1 = Instant::now();
    let report = verify_str(&text, &pubkey, None, &VerifyOptions::default());
    let verify_total_ms = t1.elapsed().as_secs_f64() * 1000.0;
    let _ = fs::remove_dir_all(&dir);
    per_entry_ms.sort_by(|a, b| a.partial_cmp(b).expect("finite timings"));
    let median = per_entry_ms[entries / 2];
    let p95_idx = (((entries as f64) * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(entries - 1);
    let p95 = per_entry_ms[p95_idx];
    let max = *per_entry_ms.last().expect("non-empty");
    let summary = json!({
        "scope": "local-microbench:not-tier1-evidence",
        "note": "in-process make_entry (canonical JSON + SHA-256 + Ed25519 sign + file write) and full offline verify on this machine; NOT the boxd capture/fork/acquisition evidence (docs/evidence-program.md, TODO(evidence))",
        "entries": entries,
        "append_ms_total": round3(append_total_ms),
        "append_ms_median": round3(median),
        "append_ms_p95": round3(p95),
        "append_ms_max": round3(max),
        "verify_ms_total": round3(verify_total_ms),
        "verify_ms_per_entry": round3(verify_total_ms / entries as f64),
        "verify_ok": report.ok,
        "host": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        },
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&summary).expect("summary serializes")
    );
    if report.ok {
        EXIT_OK
    } else {
        EXIT_VERIFY_FAILED
    }
}
