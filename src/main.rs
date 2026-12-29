//! `twin` CLI: real for keys, ledger, checkpoint, proof, verify, bench and the
//! P0 stages capture, fork, acquire, analyze (+ provenance marker check);
//! explicit plans (stubs) for the P1 stages replay, contain, remediate.

use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;
use virtax_twin::crypto::{KeyPair, PublicKey};
use virtax_twin::ledger::{
    ZERO_HASH, append_entry, entry_line, init_ledger, make_checkpoint, make_entry, parse_entries,
    write_checkpoint,
};
use virtax_twin::merkle::{inclusion_proof, merkle_root, verify_inclusion};
use virtax_twin::stages::{
    self, AcquireOptions, AnalyzeOptions, CaptureOptions, ForkOptions, MarkerCheckOptions, Seal,
    StageFailure, StageResult,
};
use virtax_twin::stubs;
use virtax_twin::verify::{VerifyOptions, verify_file, verify_str};

const EXIT_OK: i32 = 0;
const EXIT_VERIFY_FAILED: i32 = 1;
const EXIT_USAGE_OR_IO: i32 = 2;
const EXIT_UNANCHORED: i32 = 3;
const EXIT_STUB: i32 = 4;

#[derive(Parser)]
#[command(
    name = "twin",
    version,
    about = "Virtax Twin — evidence ledger, offline verifier, and CLI scaffold for live incident-response twins on stock virtax"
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
    /// Acquire memory inside the fork (AVML), copy out, verify hashes and provenance marker
    Acquire(AcquireArgs),
    /// Analyse a dump with Volatility 3 (OCI LA57 via vol5.py, or EFI stock) + YARA
    Analyze(AnalyzeArgs),
    /// Check a dump for the target machine's provenance marker and no other machine's
    MarkerCheck(MarkerCheckArgs),
    /// [STUB] Branching replay: isolated twin vs mock-C2-answering control twin
    Replay(ReplayArgs),
    /// [STUB] Contain the original machine's outbound internet egress
    Contain(ContainArgs),
    /// [STUB] Prove a remediation in a twin; original untouched
    Remediate(RemediateArgs),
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
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct AcquireArgs {
    /// Fork id (from twin fork / state)
    #[arg(long)]
    fork: String,
    /// Acquisition tool (P0: avml)
    #[arg(long, default_value = "avml")]
    tool: String,
    /// Output directory on this host for the copied-out dump
    #[arg(long, default_value = "evidence")]
    out: PathBuf,
    /// Local AVML v0.21.0 binary to upload into the fork (default $HOME/bin/avml)
    #[arg(long)]
    avml: Option<PathBuf>,
    /// Dump path inside the fork (root disk, not /tmp tmpfs)
    #[arg(long, default_value = "/mem-twin.lime")]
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
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct ReplayArgs {
    #[arg(long)]
    point: String,
    #[arg(long, default_value = "twin-isolated")]
    isolated_network: String,
    #[arg(long, default_value = "replay-open")]
    control_network: String,
    #[arg(long, default_value_t = 20)]
    runs: u32,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct ContainArgs {
    #[arg(long)]
    machine: String,
    #[arg(long, default_value = "eth0")]
    net: String,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct RemediateArgs {
    #[arg(long)]
    point: String,
    #[arg(long)]
    fork: String,
    #[arg(long, default_value = "curl -fsS -m 3 http://127.0.0.1:8080/health")]
    probe: String,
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
                        reuse_network: a.reuse_network,
                        probe_port: a.probe_port,
                        probe_path: a.probe_path.clone(),
                        check_peer: a.check_peer.clone(),
                        state: a.state.clone(),
                        vx_bin: a.vx.clone(),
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
                        in_fork_path: a.in_fork_path.clone(),
                        state: a.state.clone(),
                        vx_bin: a.vx.clone(),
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
                })
            },
            a.json,
        ),
        Commands::Replay(a) => print_plan(
            stubs::replay_plan(&a.point, &a.isolated_network, &a.control_network, a.runs),
            a.json,
        ),
        Commands::Contain(a) => print_plan(stubs::contain_plan(&a.machine, &a.net), a.json),
        Commands::Remediate(a) => {
            print_plan(stubs::remediate_plan(&a.point, &a.fork, &a.probe), a.json)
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

fn print_plan(plan: stubs::StagePlan, as_json: bool) -> i32 {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&plan).expect("plan serializes")
        );
    } else {
        println!("stage: {}", plan.stage);
        println!("status: {}", plan.status);
        println!("requires:");
        for r in &plan.requires {
            println!("  - {r}");
        }
        println!("planned commands (not executed):");
        for (i, c) in plan.commands.iter().enumerate() {
            println!("  {:>2}. {c}", i + 1);
        }
        println!("ledger entry kind: {}", plan.ledger_kind);
        println!("ledger fields: {}", plan.ledger_fields.join(", "));
        println!("TODO(evidence):");
        for t in &plan.todo_evidence {
            println!("  - {t}");
        }
        for w in &plan.warnings {
            println!("warning: {w}");
        }
    }
    EXIT_STUB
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
    let opts = VerifyOptions {
        expected_case: args.case.clone(),
    };
    let report = match verify_file(&args.ledger, &pubkey, args.checkpoint.as_deref(), &opts) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_USAGE_OR_IO;
        }
    };
    let anchored = report.anchored;
    let exit_code = if report.ok {
        if anchored || args.allow_unanchored {
            EXIT_OK
        } else {
            EXIT_UNANCHORED
        }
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
            "VERIFIED case={} entries={} head={} merkle_root={} checkpoint_tree_size={} key_fp={}",
            report.case.as_deref().unwrap_or("-"),
            report.entries,
            report.head_hash.as_deref().unwrap_or("-"),
            report.merkle_root.as_deref().unwrap_or("-"),
            report.checkpoint_tree_size.unwrap_or(0),
            pubkey.fingerprint()
        );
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
    EXIT_OK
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
