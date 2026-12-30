//! LAB-C1 / LAB-D2 device-only integration tests with a fake `vx` CLI.
//!
//! The fake `vx` is a shell script that answers the exact command shapes the
//! stages issue (`point get`, `network list/create/remove`, `disk
//! copy/wait/remove`, `machine create/get/list/exec/stop/wait/remove`, `port
//! list`, `machine fs write/read`) and can be steered with `FAKE_VX_*` env
//! vars to simulate resumed memory, a cold boot, a wrong marker, an existing
//! network, a public port, or a leaked branch token.

use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;
use virtax_twin::marker::{
    POST_MARKER_PREFIX, PRE_MARKER_PREFIX, generate_witness_token, sha256_file, token_sha256,
};

const BIN: &str = env!("CARGO_BIN_EXE_twin");
const POINT_TOKEN: &str = "TWINPROV_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BOOT_ID: &str = "11111111-2222-3333-4444-555555555555";

const FAKE_VX: &str = r#"#!/usr/bin/env bash
# Fake vx CLI for Virtax Twin device-only tests.
printf '%s\n' "$*" >> "${FAKE_VX_LOG:-/dev/null}"
if [ "$1" = "point" ] && [ "$2" = "get" ]; then
  echo '{"id":"'"$3"'","of":"mch_victim","disks":[{"name":"boot","disk":"dsk_boot"},{"name":"seed","disk":"dsk_seed"}],"shape":{"kind":"oci","cpus":2,"memory":2147483648},"ready":true,"made":"2026-12-30T00:00:00Z","pinned":{"on":["worker-0"]}}'
  exit 0
fi
if [ "$1" = "network" ] && [ "$2" = "list" ]; then
  if [ "${FAKE_VX_HAS_EXISTING_NET:-0}" = "1" ]; then
    echo '{"networks":[{"id":"net_existing","name":"existing"}]}'
  else
    echo '{"networks":[]}'
  fi
  exit 0
fi
if [ "$1" = "network" ] && [ "$2" = "create" ]; then
  name=""
  prev=""
  for a in "$@"; do
    if [ "$prev" = "--name" ]; then name="$a"; fi
    prev="$a"
  done
  echo '{"id":"net_created","name":"'"$name"'"}'
  exit 0
fi
if [ "$1" = "network" ] && [ "$2" = "remove" ]; then exit 0; fi
if [ "$1" = "disk" ] && [ "$2" = "copy" ]; then
  echo '{"id":"dsk_copy_'"$3"'"}'
  exit 0
fi
if [ "$1" = "disk" ] && { [ "$2" = "wait" ] || [ "$2" = "remove" ]; }; then exit 0; fi
if [ "$1" = "machine" ] && [ "$2" = "create" ]; then
  echo '{"id":"mch_fork_1"}'
  exit 0
fi
if [ "$1" = "machine" ] && [ "$2" = "get" ]; then
  id="$3"
  phase="${FAKE_VX_PHASE:-running}"
  eg="${FAKE_VX_EGRESS_ALL:-false}"
  addr="10.64.0.3"
  [ "$id" = "mch_fork_1" ] && addr="10.64.0.4"
  echo '{"id":"'"$id"'","phase":"'"$phase"'","on":"worker-0","shape":{"kind":"oci","cpus":2,"memory":2147483648,"devices":[{"kind":"net","name":"eth0","address":"'"$addr"'","egress":'"$eg"'}]}}'
  exit 0
fi
if [ "$1" = "machine" ] && [ "$2" = "list" ]; then
  case "$*" in
    *"--network"*) echo '{"machines":[{"id":"mch_fork_1"}]}' ;;
    *"--phase running"*) echo '{"machines":[{"id":"mch_fork_1"},{"id":"mch_victim"}]}' ;;
    *) echo '{"machines":[{"id":"mch_victim"},{"id":"mch_fork_1"}]}' ;;
  esac
  exit 0
fi
if [ "$1" = "port" ] && [ "$2" = "list" ]; then
  if [ "${FAKE_VX_HAS_PORT:-0}" = "1" ]; then
    echo '{"ports":[{"id":"port_1"}]}'
  else
    echo '{"ports":[]}'
  fi
  exit 0
fi
if [ "$1" = "machine" ] && [ "$2" = "fs" ] && [ "$3" = "write" ]; then exit 0; fi
if [ "$1" = "machine" ] && [ "$2" = "fs" ] && [ "$3" = "read" ]; then
  out=""
  prev=""
  for a in "$@"; do
    if [ "$prev" = "--output" ]; then out="$a"; fi
    prev="$a"
  done
  if [ -n "$out" ] && [ -n "${FAKE_VX_DUMP_SRC:-}" ]; then cp "$FAKE_VX_DUMP_SRC" "$out"; fi
  exit 0
fi
if [ "$1" = "machine" ] && [ "$2" = "exec" ]; then
  id="$3"
  shift 4
  if [ "$1" = "true" ]; then exit 0; fi
  if [ "$1" != "bash" ] || [ "$2" != "-c" ]; then exit 0; fi
  script="$3"
  case "$script" in
    *"MARKER_FILE="*"SCAN_OK=1"*)
      echo "BOOT_ID=${FAKE_VX_BOOT_ID:-boot-point-1}"
      echo "UPTIME_S=${FAKE_VX_UPTIME_S:-500}"
      echo "MARKER_FILE=${FAKE_VX_MARKER_FILE:-1}"
      echo "MARKER_PROCESS=${FAKE_VX_MARKER_PROCESS:-1}"
      echo "SCAN_OK=1"
      exit 0 ;;
    *"BRANCH_FOUND="*)
      if [ "$id" = "mch_fork_1" ]; then found="${FAKE_VX_FORK_BRANCH_FOUND:-1}"; else found="${FAKE_VX_ORIGINAL_BRANCH_FOUND:-0}"; fi
      echo "BRANCH_FOUND=$found"
      echo "SCAN_OK=1"
      exit 0 ;;
    *"twin-witness-"*"nohup"*)
      tok=$(printf '%s\n' "$script" | sed -n "s/^TOKEN='\([^']*\)'.*/\1/p" | head -1)
      kind=witness
      case "$script" in
        *"twin-witness-pre-"*) kind=pre ;;
        *"twin-witness-post-"*) kind=post ;;
        *"twin-witness-branch-"*) kind=branch ;;
      esac
      echo "PID=4242"
      echo "FILE=/dev/shm/twin-witness-$kind-$tok"
      echo "FSTYPE=tmpfs"
      echo "FILE_CONTENT=$tok"
      echo "CMDLINE=$tok"
      echo "ENVIRON=TWINWITNESS_TOKEN=$tok"
      exit 0 ;;
    *"BOOT_ID="*"UPTIME_S="*)
      echo "BOOT_ID=${FAKE_VX_BOOT_ID:-boot-point-1}"
      echo "UPTIME_S=${FAKE_VX_UPTIME_S:-500}"
      exit 0 ;;
    *"dns_example_com"*)
      printf 'dns_example_com=FAIL\ntcp_1.1.1.1:80=FAIL\ntcp_1.1.1.1:443=FAIL\ngateway=\ngateway_ping=FAIL\ngateway_tcp_22=FAIL\ngateway_tcp_80=FAIL\ngateway_tcp_443=FAIL\nlocal_service=SKIPPED\n'
      exit 0 ;;
    *"PROC_VERSION="*)
      echo "HASH=${FAKE_VX_DUMP_SHA:-}"
      echo "SIZE=${FAKE_VX_DUMP_SIZE:-0}"
      echo "PROC_VERSION=Linux version 6.18.66-test"
      echo "LA57_LINES=1"
      exit 0 ;;
    *"twin-memcap inspect"*)
      end=$(( ${FAKE_VX_DUMP_SIZE:-64} - 32 - 1 ))
      echo '{"system_ram_ranges":[[0,'"$end"']],"kcore_segments":[[0,'"$end"']]}'
      exit 0 ;;
    *"/tmp/avml --version"*)
      echo "AVML 0.22.0"
      exit 0 ;;
    *"sha256sum /tmp/avml"*)
      echo "${FAKE_VX_AVML_SHA:-}  /tmp/avml"
      exit 0 ;;
    *"sha256sum /tmp/twin-memcap"*)
      echo "${FAKE_VX_AVML_SHA:-}  /tmp/twin-memcap"
      exit 0 ;;
    *"acquire --source"*|*"twin-memcap acquire"*)
      exit 0 ;;
    *)
      exit 0 ;;
  esac
fi
if [ "$1" = "machine" ] && { [ "$2" = "stop" ] || [ "$2" = "wait" ] || [ "$2" = "remove" ]; }; then exit 0; fi
if [ "$1" = "cluster" ] && [ "$2" = "version" ]; then echo "virtax 0.1.26"; exit 0; fi
if [ "$1" = "cluster" ] && [ "$2" = "events" ]; then exit 0; fi
exit 0
"#;

fn run_with_env(args: &[String], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("run twin")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

struct Harness {
    dir: TempDir,
    vx: PathBuf,
    log: PathBuf,
    case_dir: PathBuf,
    ledger: PathBuf,
    key: PathBuf,
    pubkey: PathBuf,
    state: PathBuf,
}

impl Harness {
    fn new() -> Harness {
        let dir = tempfile::tempdir().expect("tempdir");
        let vx = dir.path().join("vx");
        fs::write(&vx, FAKE_VX).expect("write fake vx");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&vx, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let log = dir.path().join("vx.log");
        let case_dir = dir.path().join("case");
        fs::create_dir_all(&case_dir).unwrap();
        let prefix = case_dir.join("case");
        let key_out = run_with_env(
            &[
                "keygen".into(),
                "--out".into(),
                prefix.display().to_string(),
            ],
            &[],
        );
        assert_eq!(code(&key_out), 0, "stderr={}", stderr(&key_out));
        let key = PathBuf::from(format!("{}.key", prefix.display()));
        let pubkey = PathBuf::from(format!("{}.pub", prefix.display()));
        let ledger = case_dir.join("ledger.jsonl");
        let init = run_with_env(
            &[
                "ledger".into(),
                "init".into(),
                "--ledger".into(),
                ledger.display().to_string(),
                "--case".into(),
                "case-rel".into(),
                "--key".into(),
                key.display().to_string(),
                "--payload".into(),
                "{}".into(),
                "--time".into(),
                "2026-12-30T00:00:00Z".into(),
            ],
            &[],
        );
        assert_eq!(code(&init), 0, "stderr={}", stderr(&init));
        let state = case_dir.join("state.json");
        Harness {
            dir,
            vx,
            log,
            case_dir,
            ledger,
            key,
            pubkey,
            state,
        }
    }

    fn write_state(
        &self,
        boot_id: &str,
        uptime_s: u64,
        pre_token: &str,
        post_token: &str,
        with_fork: bool,
    ) {
        let mut forks = serde_json::Map::new();
        if with_fork {
            forks.insert(
                "mch_fork_1".into(),
                json!({
                    "fork_id": "mch_fork_1",
                    "point_id": "pnt_1",
                    "of_machine": "mch_victim",
                    "name": "acq-1",
                    "network_id": "net_1",
                    "network_name": "iso-1",
                    "egress": "eth0=none",
                    "boot_disk_id": "dsk_boot",
                    "start_latency_ms": 12,
                    "isolation_checks": {},
                    "event_anchor": {},
                    "created_at": "2026-12-30T00:00:02Z",
                    "address": "10.64.0.4",
                    "worker": "worker-0",
                    "allow_non_none": false,
                    "network_fresh": true,
                    "network_members": 1
                }),
            );
        }
        let state = json!({
            "markers": {
                "mch_victim": {
                    "machine": "mch_victim",
                    "token": POINT_TOKEN,
                    "planted_at": "2026-12-30T00:00:00Z",
                    "pid": 1,
                    "file": format!("/dev/shm/twin-provenance-{POINT_TOKEN}"),
                    "readback_ok": true
                }
            },
            "points": {
                "pnt_1": {
                    "point_id": "pnt_1",
                    "of_machine": "mch_victim",
                    "name": "incident-1",
                    "marker_token": POINT_TOKEN,
                    "made": "2026-12-30T00:00:00Z",
                    "ready": true,
                    "disks": ["dsk_boot", "dsk_seed"],
                    "shape": {"kind": "oci", "cpus": 2, "memory": 2147483648u64},
                    "pinned": {"on": ["worker-0"]},
                    "captured_at": "2026-12-30T00:00:01Z",
                    "capture_pause_ms": 5,
                    "point_ready_ms": 40,
                    "event_anchor": {},
                    "pre_marker_token": pre_token,
                    "post_marker_token": post_token,
                    "pre_marker_sha256": token_sha256(pre_token),
                    "post_marker_sha256": token_sha256(post_token),
                    "post_marker_written_at": "2026-12-30T00:00:01Z",
                    "boot_id": boot_id,
                    "uptime_s": uptime_s
                }
            },
            "forks": forks,
            "acquisitions": {},
            "analyses": {},
            "proofs": {}
        });
        fs::write(&self.state, format!("{}\n", state)).unwrap();
    }

    fn envs<'a>(&'a self, extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
        let mut v = vec![("FAKE_VX_LOG", self.log.to_str().unwrap())];
        v.extend_from_slice(extra);
        v
    }

    fn point_proof(&self, network: &str, allow_cold: bool, extra: &[(&str, &str)]) -> Output {
        let mut args = vec![
            "point-proof".to_string(),
            "--point".into(),
            "pnt_1".into(),
            "--network".into(),
            network.into(),
            "--case".into(),
            self.case_dir.display().to_string(),
            "--ledger".into(),
            self.ledger.display().to_string(),
            "--key".into(),
            self.key.display().to_string(),
            "--state".into(),
            self.state.display().to_string(),
            "--vx".into(),
            self.vx.display().to_string(),
            "--transport".into(),
            "vx".into(),
            "--json".into(),
        ];
        if allow_cold {
            args.push("--allow-cold-fallback".into());
        }
        run_with_env(&args, &self.envs(extra))
    }

    fn ledger_entries(&self) -> Vec<Value> {
        let show = run_with_env(
            &[
                "ledger".into(),
                "show".into(),
                "--ledger".into(),
                self.ledger.display().to_string(),
                "--json".into(),
            ],
            &[],
        );
        assert_eq!(code(&show), 0, "stderr={}", stderr(&show));
        serde_json::from_str::<Value>(&stdout(&show))
            .unwrap()
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    fn append_proof(&self, payload: &str) {
        let out = run_with_env(
            &[
                "ledger".into(),
                "append".into(),
                "--ledger".into(),
                self.ledger.display().to_string(),
                "--key".into(),
                self.key.display().to_string(),
                "--kind".into(),
                "point.proof".into(),
                "--payload".into(),
                payload.into(),
                "--time".into(),
                "2026-12-30T00:00:05Z".into(),
            ],
            &[],
        );
        assert_eq!(code(&out), 0, "stderr={}", stderr(&out));
    }
}

fn make_lime_dump(path: &Path, payload: &[u8]) {
    assert!(payload.len() >= 2);
    let mut buf = Vec::new();
    buf.extend_from_slice(&0x4c69_4d45u32.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&((payload.len() as u64) - 1).to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(payload);
    fs::write(path, buf).unwrap();
}

#[test]
fn point_proof_resumed_writes_proof_json_and_ledger() {
    let h = Harness::new();
    let pre = generate_witness_token(PRE_MARKER_PREFIX);
    let post = generate_witness_token(POST_MARKER_PREFIX);
    h.write_state(BOOT_ID, 100, &pre, &post, false);

    let out = h.point_proof(
        "net-proof-fresh",
        false,
        &[
            ("FAKE_VX_BOOT_ID", BOOT_ID),
            ("FAKE_VX_UPTIME_S", "500"),
            ("FAKE_VX_MARKER_FILE", "1"),
            ("FAKE_VX_MARKER_PROCESS", "1"),
        ],
    );
    assert_eq!(
        code(&out),
        0,
        "stderr={} stdout={}",
        stderr(&out),
        stdout(&out)
    );
    let p: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(p["memory_resumed"], Value::Bool(true));
    assert_eq!(p["cold_fallback"], Value::Bool(false));
    assert_eq!(p["cold_fallback_authorized"], Value::Bool(false));
    assert_eq!(p["marker_present"], Value::Bool(true));
    assert_eq!(p["marker_file"], Value::Bool(true));
    assert_eq!(p["marker_process"], Value::Bool(true));
    assert_eq!(p["marker_sha256"], token_sha256(POINT_TOKEN));
    assert_eq!(p["boot_id"], BOOT_ID);
    assert_eq!(p["boot_id_matches"], Value::Bool(true));
    assert_eq!(p["uptime_ok"], Value::Bool(true));
    assert_eq!(p["network_fresh"], Value::Bool(true));
    assert_eq!(p["network_members"], 1);
    assert_eq!(p["public_port_count"], 0);
    assert_eq!(p["egress"], "eth0=none");
    assert_eq!(p["proof_fork_id"], "mch_fork_1");
    assert_eq!(p["proof_fork_removed"], Value::Bool(true));
    assert_eq!(p["disk_copies_removed"], Value::Bool(true));
    assert_eq!(p["network_removed"], Value::Bool(true));
    assert!(p["fork_ms"].as_u64().is_some());
    assert!(p["ms"].as_u64().is_some());
    assert_eq!(p["failure_reason"], "");

    let proof_json: Value =
        serde_json::from_str(&fs::read_to_string(h.case_dir.join("proof.json")).unwrap()).unwrap();
    assert_eq!(proof_json["memory_resumed"], Value::Bool(true));
    assert_eq!(proof_json["ledger"]["kind"], "point.proof");

    let entries = h.ledger_entries();
    let last = entries.last().unwrap();
    assert_eq!(last["kind"], "point.proof");
    assert_eq!(last["payload"]["memory_resumed"], Value::Bool(true));
    assert_eq!(last["payload"]["marker_sha256"], token_sha256(POINT_TOKEN));
    assert!(entries.iter().all(|e| e["kind"] != "acquisition"));

    let verify = run_with_env(
        &[
            "verify".into(),
            "--ledger".into(),
            h.ledger.display().to_string(),
            "--pubkey".into(),
            format!("@{}", h.pubkey.display()),
            "--allow-unanchored".into(),
        ],
        &[],
    );
    assert_eq!(code(&verify), 0, "stderr={}", stderr(&verify));

    let log = fs::read_to_string(&h.log).unwrap();
    assert!(log.contains("machine create"), "{log}");
    assert!(log.contains("--point pnt_1"), "{log}");
    assert!(log.contains("--egress eth0=none"), "{log}");
    assert!(log.contains("machine remove mch_fork_1"), "{log}");
    assert!(log.contains("disk remove dsk_copy_dsk_boot"), "{log}");
    assert!(log.contains("network remove net_created"), "{log}");
    assert!(!log.contains("acquire"), "no AVML in point-proof: {log}");

    let state: Value = serde_json::from_str(&fs::read_to_string(&h.state).unwrap()).unwrap();
    assert_eq!(
        state["proofs"]["pnt_1"]["memory_resumed"],
        Value::Bool(true)
    );
}

#[test]
fn point_proof_cold_fallback_refused_without_flag_then_authorized() {
    let h = Harness::new();
    let pre = generate_witness_token(PRE_MARKER_PREFIX);
    let post = generate_witness_token(POST_MARKER_PREFIX);
    h.write_state("boot-capture-1", 100, &pre, &post, true);

    let cold_env = [
        ("FAKE_VX_BOOT_ID", "boot-cold-9"),
        ("FAKE_VX_UPTIME_S", "2"),
        ("FAKE_VX_MARKER_FILE", "0"),
        ("FAKE_VX_MARKER_PROCESS", "0"),
    ];
    let refused = h.point_proof("net-proof-cold", false, &cold_env);
    assert_eq!(
        code(&refused),
        6,
        "stdout={} stderr={}",
        stdout(&refused),
        stderr(&refused)
    );
    let p: Value = serde_json::from_str(&stdout(&refused)).unwrap();
    assert_eq!(p["memory_resumed"], Value::Bool(false));
    assert_eq!(p["cold_fallback"], Value::Bool(true));
    assert_eq!(p["cold_fallback_authorized"], Value::Bool(false));
    assert_eq!(p["failure_reason"], "boot_id_changed");
    assert_eq!(p["proof_fork_removed"], Value::Bool(true));
    let entries = h.ledger_entries();
    assert_eq!(entries.last().unwrap()["kind"], "point.proof");
    assert_eq!(
        entries.last().unwrap()["payload"]["cold_fallback_authorized"],
        Value::Bool(false)
    );
    assert!(entries.iter().all(|e| e["kind"] != "acquisition"));

    // Sealing an acquisition is refused and writes no acquisition entry.
    let out_dir = h.dir.path().join("out-refused");
    let acq = run_with_env(
        &[
            "acquire".into(),
            "--fork".into(),
            "mch_fork_1".into(),
            "--tool".into(),
            "avml".into(),
            "--out".into(),
            out_dir.display().to_string(),
            "--state".into(),
            h.state.display().to_string(),
            "--ledger".into(),
            h.ledger.display().to_string(),
            "--key".into(),
            h.key.display().to_string(),
            "--vx".into(),
            h.vx.display().to_string(),
            "--transport".into(),
            "vx".into(),
            "--json".into(),
        ],
        &h.envs(&[]),
    );
    assert_eq!(code(&acq), 6, "stderr={}", stderr(&acq));
    assert!(stderr(&acq).contains("point.proof"), "{}", stderr(&acq));
    let entries = h.ledger_entries();
    assert!(entries.iter().all(|e| e["kind"] != "acquisition"));

    // With --allow-cold-fallback the entry records the explicit authorization.
    let allowed = h.point_proof("net-proof-cold-2", true, &cold_env);
    assert_eq!(code(&allowed), 0, "stderr={}", stderr(&allowed));
    let p2: Value = serde_json::from_str(&stdout(&allowed)).unwrap();
    assert_eq!(p2["memory_resumed"], Value::Bool(false));
    assert_eq!(p2["cold_fallback"], Value::Bool(true));
    assert_eq!(p2["cold_fallback_authorized"], Value::Bool(true));
    let entries = h.ledger_entries();
    let last = entries.last().unwrap();
    assert_eq!(last["kind"], "point.proof");
    assert_eq!(last["payload"]["memory_resumed"], Value::Bool(false));
    assert_eq!(
        last["payload"]["cold_fallback_authorized"],
        Value::Bool(true)
    );
    assert!(entries.iter().all(|e| e["kind"] != "acquisition"));

    // The authorized proof unlocks fork without repeating the flag.
    let fork = run_with_env(
        &[
            "fork".into(),
            "--point".into(),
            "pnt_1".into(),
            "--name".into(),
            "acq-1".into(),
            "--network".into(),
            "net-fork-authorized".into(),
            "--egress".into(),
            "eth0=none".into(),
            "--state".into(),
            h.state.display().to_string(),
            "--ledger".into(),
            h.ledger.display().to_string(),
            "--key".into(),
            h.key.display().to_string(),
            "--vx".into(),
            h.vx.display().to_string(),
            "--transport".into(),
            "vx".into(),
            "--json".into(),
        ],
        &h.envs(&[]),
    );
    assert_eq!(
        code(&fork),
        0,
        "stderr={} stdout={}",
        stderr(&fork),
        stdout(&fork)
    );
    let f: Value = serde_json::from_str(&stdout(&fork)).unwrap();
    assert_eq!(f["point_proof_ok"], Value::Bool(true));
    assert_eq!(f["point_proof_memory_resumed"], Value::Bool(false));
    assert_eq!(f["cold_fallback_authorized"], Value::Bool(true));
    assert_eq!(f["branch_token_unique"], Value::Bool(true));
    assert_eq!(f["branch_token_found_in_fork"], Value::Bool(true));
    assert_eq!(f["branch_token_found_in_original"], Value::Bool(false));
    assert_eq!(f["original_checked"], Value::Bool(true));
    assert_eq!(f["siblings_checked"], 0);
}

#[test]
fn point_proof_wrong_marker_fails_even_with_flag() {
    let h = Harness::new();
    let pre = generate_witness_token(PRE_MARKER_PREFIX);
    let post = generate_witness_token(POST_MARKER_PREFIX);
    h.write_state(BOOT_ID, 100, &pre, &post, false);
    let env = [
        ("FAKE_VX_BOOT_ID", BOOT_ID),
        ("FAKE_VX_UPTIME_S", "600"),
        ("FAKE_VX_MARKER_FILE", "0"),
        ("FAKE_VX_MARKER_PROCESS", "0"),
    ];
    for allow in [false, true] {
        let out = h.point_proof("net-proof-wrong-marker", allow, &env);
        assert_eq!(
            code(&out),
            6,
            "allow={allow} stdout={} stderr={}",
            stdout(&out),
            stderr(&out)
        );
        let p: Value = serde_json::from_str(&stdout(&out)).unwrap();
        assert_eq!(p["memory_resumed"], Value::Bool(false));
        assert_eq!(p["cold_fallback"], Value::Bool(false));
        assert_eq!(p["cold_fallback_authorized"], Value::Bool(false));
        assert_eq!(p["failure_reason"], "marker_mismatch");
        let entries = h.ledger_entries();
        assert_eq!(entries.last().unwrap()["kind"], "point.proof");
        assert_eq!(
            entries.last().unwrap()["payload"]["memory_resumed"],
            Value::Bool(false)
        );
        assert!(entries.iter().all(|e| e["kind"] != "acquisition"));
    }
}

#[test]
fn point_proof_requires_fresh_network_and_tears_down_on_public_port() {
    let h = Harness::new();
    let pre = generate_witness_token(PRE_MARKER_PREFIX);
    let post = generate_witness_token(POST_MARKER_PREFIX);
    h.write_state(BOOT_ID, 100, &pre, &post, false);

    let existing = h.point_proof(
        "net_existing",
        false,
        &[
            ("FAKE_VX_HAS_EXISTING_NET", "1"),
            ("FAKE_VX_BOOT_ID", BOOT_ID),
            ("FAKE_VX_UPTIME_S", "500"),
        ],
    );
    assert_eq!(code(&existing), 2, "stderr={}", stderr(&existing));
    assert!(
        stderr(&existing).contains("freshly created network"),
        "{}",
        stderr(&existing)
    );
    let log = fs::read_to_string(&h.log).unwrap();
    assert!(!log.contains("machine create"), "{log}");

    let port = h.point_proof(
        "net-proof-port",
        false,
        &[
            ("FAKE_VX_HAS_PORT", "1"),
            ("FAKE_VX_BOOT_ID", BOOT_ID),
            ("FAKE_VX_UPTIME_S", "500"),
        ],
    );
    assert_eq!(code(&port), 6, "stderr={}", stderr(&port));
    assert!(stderr(&port).contains("public port"), "{}", stderr(&port));
    let log = fs::read_to_string(&h.log).unwrap();
    assert!(log.contains("machine create"), "{log}");
    assert!(log.contains("machine remove mch_fork_1"), "{log}");
    assert!(log.contains("disk remove dsk_copy_dsk_boot"), "{log}");
    assert!(log.contains("network remove net_created"), "{log}");
    assert!(
        h.ledger_entries()
            .iter()
            .all(|e| e["kind"] != "point.proof")
    );
}

#[test]
fn point_proof_ledger_payload_schema() {
    let h = Harness::new();
    let pre = generate_witness_token(PRE_MARKER_PREFIX);
    let post = generate_witness_token(POST_MARKER_PREFIX);
    h.write_state(BOOT_ID, 100, &pre, &post, false);
    let out = h.point_proof(
        "net-proof-schema",
        false,
        &[
            ("FAKE_VX_BOOT_ID", BOOT_ID),
            ("FAKE_VX_UPTIME_S", "500"),
            ("FAKE_VX_MARKER_FILE", "1"),
            ("FAKE_VX_MARKER_PROCESS", "1"),
        ],
    );
    assert_eq!(code(&out), 0, "stderr={}", stderr(&out));
    let entries = h.ledger_entries();
    let entry = entries.last().unwrap();
    assert_eq!(entry["kind"], "point.proof");
    let payload = entry["payload"].as_object().unwrap();
    for key in [
        "point_id",
        "of_machine",
        "proof_fork_id",
        "memory_resumed",
        "marker_present",
        "marker_sha256",
        "marker_file",
        "marker_process",
        "boot_id",
        "point_boot_id",
        "boot_id_matches",
        "uptime_s",
        "point_uptime_s",
        "uptime_ok",
        "cold_fallback",
        "cold_fallback_authorized",
        "failure_reason",
        "fork_ms",
        "disk_copy_ms",
        "guest_ready_ms",
        "proof_ms",
        "ms",
        "network_id",
        "network_name",
        "network_fresh",
        "network_members",
        "public_port_count",
        "egress",
        "disk_copy_ids",
        "proof_fork_removed",
        "disk_copies_removed",
        "network_removed",
        "guest_transport",
        "proven_at",
    ] {
        assert!(payload.contains_key(key), "missing point.proof field {key}");
    }
    assert_eq!(payload["point_id"], "pnt_1");
    assert_eq!(payload["memory_resumed"], Value::Bool(true));
    let sha = payload["marker_sha256"].as_str().unwrap();
    assert_eq!(sha.len(), 64);
    assert_eq!(sha, token_sha256(POINT_TOKEN));
    assert_eq!(payload["cold_fallback_authorized"], Value::Bool(false));
    assert!(payload["fork_ms"].is_u64());
    assert!(payload["ms"].is_u64());
    // The payload is canonical-JSON compatible and its hash matches the sealed entry.
    let computed =
        virtax_twin::ledger::compute_payload_hash(&entry["payload"]).expect("TCJ payload");
    assert_eq!(entry["payload_hash"], computed);
}

#[test]
fn fork_refuses_without_proof_and_flag_allows_with_branch_token_checks() {
    let h = Harness::new();
    let pre = generate_witness_token(PRE_MARKER_PREFIX);
    let post = generate_witness_token(POST_MARKER_PREFIX);
    h.write_state(BOOT_ID, 100, &pre, &post, false);

    let base_args = |allow_cold: bool| {
        let mut args = vec![
            "fork".to_string(),
            "--point".into(),
            "pnt_1".into(),
            "--name".into(),
            "acq-1".into(),
            "--network".into(),
            "net-fork-iso".into(),
            "--egress".into(),
            "eth0=none".into(),
            "--state".into(),
            h.state.display().to_string(),
            "--ledger".into(),
            h.ledger.display().to_string(),
            "--key".into(),
            h.key.display().to_string(),
            "--vx".into(),
            h.vx.display().to_string(),
            "--transport".into(),
            "vx".into(),
            "--json".into(),
        ];
        if allow_cold {
            args.push("--allow-cold-fallback".into());
        }
        args
    };

    let refused = run_with_env(&base_args(false), &h.envs(&[]));
    assert_eq!(code(&refused), 6, "stderr={}", stderr(&refused));
    assert!(
        stderr(&refused).contains("point.proof"),
        "{}",
        stderr(&refused)
    );
    let log = fs::read_to_string(&h.log).unwrap();
    assert!(!log.contains("network create"), "{log}");
    assert!(!log.contains("machine create"), "{log}");

    let allowed = run_with_env(&base_args(true), &h.envs(&[]));
    assert_eq!(
        code(&allowed),
        0,
        "stderr={} stdout={}",
        stderr(&allowed),
        stdout(&allowed)
    );
    let f: Value = serde_json::from_str(&stdout(&allowed)).unwrap();
    assert_eq!(f["point_proof_checked"], Value::Bool(true));
    assert_eq!(f["point_proof_ok"], Value::Bool(false));
    assert_eq!(f["cold_fallback_authorized"], Value::Bool(true));
    assert_eq!(f["branch_token_unique"], Value::Bool(true));
    assert_eq!(f["branch_token_found_in_fork"], Value::Bool(true));
    assert_eq!(f["branch_token_found_in_original"], Value::Bool(false));
    assert_eq!(f["siblings_checked"], 0);
    let entries = h.ledger_entries();
    let last = entries.last().unwrap();
    assert_eq!(last["kind"], "fork.created");
    assert_eq!(
        last["payload"]["cold_fallback_authorized"],
        Value::Bool(true)
    );
    assert_eq!(last["payload"]["branch_token_unique"], Value::Bool(true));
    let parsed =
        virtax_twin::ledger::parse_entries(&fs::read_to_string(&h.ledger).unwrap()).unwrap();
    assert!(virtax_twin::stages::ledger_proof_allows(
        &parsed,
        Some("pnt_1")
    ));
}

#[test]
fn fork_refuses_when_branch_token_leaks_to_original() {
    let h = Harness::new();
    let pre = generate_witness_token(PRE_MARKER_PREFIX);
    let post = generate_witness_token(POST_MARKER_PREFIX);
    h.write_state(BOOT_ID, 100, &pre, &post, false);
    let out = run_with_env(
        &[
            "fork".into(),
            "--point".into(),
            "pnt_1".into(),
            "--name".into(),
            "acq-leak".into(),
            "--network".into(),
            "net-fork-leak".into(),
            "--egress".into(),
            "eth0=none".into(),
            "--allow-cold-fallback".into(),
            "--state".into(),
            h.state.display().to_string(),
            "--ledger".into(),
            h.ledger.display().to_string(),
            "--key".into(),
            h.key.display().to_string(),
            "--vx".into(),
            h.vx.display().to_string(),
            "--transport".into(),
            "vx".into(),
            "--json".into(),
        ],
        &h.envs(&[("FAKE_VX_ORIGINAL_BRANCH_FOUND", "1")]),
    );
    assert_eq!(
        code(&out),
        6,
        "stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("leaked to original"),
        "{}",
        stderr(&out)
    );
    let log = fs::read_to_string(&h.log).unwrap();
    assert!(log.contains("machine remove mch_fork_1"), "{log}");
    assert!(log.contains("network remove net_created"), "{log}");
    assert!(
        h.ledger_entries()
            .iter()
            .all(|e| e["kind"] != "fork.created")
    );
}

#[test]
fn acquire_witness_markers_pass_and_refuse_post_marker() {
    let pre = generate_witness_token(PRE_MARKER_PREFIX);
    let post = generate_witness_token(POST_MARKER_PREFIX);
    let other_pre = generate_witness_token(PRE_MARKER_PREFIX);

    let run_acquire = |tag: &str, payload: &[u8]| -> (Harness, Output, PathBuf) {
        let h = Harness::new();
        h.write_state(BOOT_ID, 100, &pre, &post, true);
        h.append_proof(
            &format!(
                "{{\"point_id\":\"pnt_1\",\"memory_resumed\":true,\"cold_fallback_authorized\":false,\"marker_sha256\":\"{}\"}}",
                token_sha256(POINT_TOKEN)
            ),
        );
        let dump = h.dir.path().join(format!("dump-{tag}.lime"));
        make_lime_dump(&dump, payload);
        let (dump_sha, dump_size) = sha256_file(&dump).unwrap();
        let avml = h.dir.path().join("avml");
        fs::write(&avml, b"#!/bin/sh\necho fake avml\n").unwrap();
        let (avml_sha, _) = sha256_file(&avml).unwrap();
        let out_dir = h.dir.path().join(format!("out-{tag}"));
        let args = vec![
            "acquire".to_string(),
            "--fork".into(),
            "mch_fork_1".into(),
            "--tool".into(),
            "avml".into(),
            "--out".into(),
            out_dir.display().to_string(),
            "--avml".into(),
            avml.display().to_string(),
            "--state".into(),
            h.state.display().to_string(),
            "--ledger".into(),
            h.ledger.display().to_string(),
            "--key".into(),
            h.key.display().to_string(),
            "--vx".into(),
            h.vx.display().to_string(),
            "--transport".into(),
            "vx".into(),
            "--json".into(),
        ];
        let dump_size_s = dump_size.to_string();
        let envs = h.envs(&[
            ("FAKE_VX_DUMP_SRC", dump.to_str().unwrap()),
            ("FAKE_VX_DUMP_SHA", &dump_sha),
            ("FAKE_VX_DUMP_SIZE", &dump_size_s),
            ("FAKE_VX_AVML_SHA", &avml_sha),
        ]);
        let out = run_with_env(&args, &envs);
        (h, out, out_dir)
    };

    let mut payload_ok = vec![b'A'; 4096];
    let mut pos = 0;
    for token in [POINT_TOKEN, pre.as_str()] {
        payload_ok[pos..pos + token.len()].copy_from_slice(token.as_bytes());
        pos += token.len() + 8;
    }
    let (h_ok, out_ok, out_dir) = run_acquire("ok", &payload_ok);
    assert_eq!(
        code(&out_ok),
        0,
        "stderr={} stdout={}",
        stderr(&out_ok),
        stdout(&out_ok)
    );
    let p: Value = serde_json::from_str(&stdout(&out_ok)).unwrap();
    assert_eq!(p["provenance_marker_ok"], Value::Bool(true));
    assert_eq!(p["pre_marker_ok"], Value::Bool(true));
    assert_eq!(p["post_marker_absent"], Value::Bool(true));
    assert_eq!(p["point_in_time_ok"], Value::Bool(true));
    assert_eq!(p["pre_marker_occurrences"], 1);
    assert_eq!(p["post_marker_occurrences"], 0);
    assert_eq!(p["pre_marker_sha256"], token_sha256(&pre));
    assert_eq!(p["post_marker_sha256"], token_sha256(&post));
    assert!(out_dir.join("mem.lime").exists());
    let entries = h_ok.ledger_entries();
    let last = entries.last().unwrap();
    assert_eq!(last["kind"], "acquisition");
    assert_eq!(last["payload"]["pre_marker_ok"], Value::Bool(true));
    assert_eq!(last["payload"]["post_marker_absent"], Value::Bool(true));
    assert_eq!(last["payload"]["point_in_time_ok"], Value::Bool(true));
    let state: Value = serde_json::from_str(&fs::read_to_string(&h_ok.state).unwrap()).unwrap();
    assert_eq!(
        state["acquisitions"]["mch_fork_1"]["point_in_time_ok"],
        Value::Bool(true)
    );

    let mut payload_post = vec![b'B'; 4096];
    let mut pos = 0;
    for token in [POINT_TOKEN, pre.as_str(), post.as_str()] {
        payload_post[pos..pos + token.len()].copy_from_slice(token.as_bytes());
        pos += token.len() + 8;
    }
    let (h_post, out_post, _) = run_acquire("post", &payload_post);
    assert_eq!(
        code(&out_post),
        5,
        "stdout={} stderr={}",
        stdout(&out_post),
        stderr(&out_post)
    );
    let pp: Value = serde_json::from_str(&stdout(&out_post)).unwrap();
    assert_eq!(pp["pre_marker_ok"], Value::Bool(true));
    assert_eq!(pp["post_marker_absent"], Value::Bool(false));
    assert_eq!(pp["point_in_time_ok"], Value::Bool(false));
    assert!(
        pp["refused_reason"]
            .as_str()
            .unwrap_or("")
            .contains("post_marker_present"),
        "{}",
        pp["refused_reason"]
    );
    let entries = h_post.ledger_entries();
    assert_eq!(entries.last().unwrap()["kind"], "provenance.refused");
    assert!(entries.iter().all(|e| e["kind"] != "acquisition"));
    let state: Value = serde_json::from_str(&fs::read_to_string(&h_post.state).unwrap()).unwrap();
    assert!(state["acquisitions"].as_object().unwrap().is_empty());

    let mut payload_wrong = vec![b'C'; 4096];
    let mut pos = 0;
    for token in [POINT_TOKEN, other_pre.as_str()] {
        payload_wrong[pos..pos + token.len()].copy_from_slice(token.as_bytes());
        pos += token.len() + 8;
    }
    let (h_wrong, out_wrong, _) = run_acquire("wrong", &payload_wrong);
    assert_eq!(
        code(&out_wrong),
        5,
        "stdout={} stderr={}",
        stdout(&out_wrong),
        stderr(&out_wrong)
    );
    let pw: Value = serde_json::from_str(&stdout(&out_wrong)).unwrap();
    assert_eq!(pw["pre_marker_ok"], Value::Bool(false));
    assert_eq!(pw["point_in_time_ok"], Value::Bool(false));
    assert!(
        pw["refused_reason"]
            .as_str()
            .unwrap_or("")
            .contains("pre_marker_absent"),
        "{}",
        pw["refused_reason"]
    );
    assert!(
        h_wrong
            .ledger_entries()
            .iter()
            .all(|e| e["kind"] != "acquisition")
    );
}

#[test]
fn marker_check_witness_negative_controls() {
    let h = Harness::new();
    let pre = generate_witness_token(PRE_MARKER_PREFIX);
    let post = generate_witness_token(POST_MARKER_PREFIX);
    let other_pre = generate_witness_token(PRE_MARKER_PREFIX);
    h.write_state(BOOT_ID, 100, &pre, &post, false);

    let make = |name: &str, content: String| -> PathBuf {
        let p = h.dir.path().join(name);
        fs::write(&p, content).unwrap();
        p
    };
    let good = make("good.bin", format!("xx{POINT_TOKEN}yy{pre}zz"));
    let check = |dump: &Path, pre_tok: &str, post_tok: &str| -> Output {
        run_with_env(
            &[
                "marker-check".into(),
                "--dump".into(),
                dump.display().to_string(),
                "--state".into(),
                h.state.display().to_string(),
                "--machine".into(),
                "mch_victim".into(),
                "--pre-token".into(),
                pre_tok.into(),
                "--post-token".into(),
                post_tok.into(),
                "--json".into(),
            ],
            &[],
        )
    };
    let ok = check(&good, &pre, &post);
    assert_eq!(code(&ok), 0, "stderr={}", stderr(&ok));
    let p: Value = serde_json::from_str(&stdout(&ok)).unwrap();
    assert_eq!(p["pre_marker_ok"], Value::Bool(true));
    assert_eq!(p["post_marker_absent"], Value::Bool(true));
    assert_eq!(p["point_in_time_ok"], Value::Bool(true));

    let post_present = make("post.bin", format!("{POINT_TOKEN} {pre} {post}"));
    let out = check(&post_present, &pre, &post);
    assert_eq!(code(&out), 5, "stderr={}", stderr(&out));
    let p: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(p["post_marker_absent"], Value::Bool(false));
    assert_eq!(p["point_in_time_ok"], Value::Bool(false));

    let mut mutated = format!("{POINT_TOKEN} {pre} {post}");
    let idx = mutated.find(&pre).unwrap();
    let mut bytes = mutated.into_bytes();
    bytes[idx + PRE_MARKER_PREFIX.len()] = if bytes[idx + PRE_MARKER_PREFIX.len()] == b'0' {
        b'1'
    } else {
        b'0'
    };
    mutated = String::from_utf8(bytes).unwrap();
    let mutated_path = make("mutated.bin", mutated);
    let out = check(&mutated_path, &pre, &post);
    assert_eq!(code(&out), 5, "stderr={}", stderr(&out));
    let p: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(p["pre_marker_ok"], Value::Bool(false));
    assert_eq!(p["point_in_time_ok"], Value::Bool(false));

    let wrong_machine = make("wrong.bin", format!("{POINT_TOKEN} {other_pre}"));
    let out = check(&wrong_machine, &pre, &post);
    assert_eq!(code(&out), 5, "stderr={}", stderr(&out));
    let p: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(p["pre_marker_ok"], Value::Bool(false));
    assert_eq!(p["point_in_time_ok"], Value::Bool(false));
}
