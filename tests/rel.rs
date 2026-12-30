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
if [ "$1" = "point" ] && { [ "$2" = "wait" ] || [ "$2" = "pin" ]; }; then exit 0; fi
if [ "$1" = "machine" ] && [ "$2" = "capture" ]; then
  echo '{"id":"pnt_cap_1"}'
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
  if [ -n "${FAKE_VX_TAMPER_LEDGER_ON_CREATE:-}" ] && [ -f "$FAKE_VX_TAMPER_LEDGER_ON_CREATE" ]; then
    sed 's/"memory_resumed":true/"memory_resumed":false/' "$FAKE_VX_TAMPER_LEDGER_ON_CREATE" > "$FAKE_VX_TAMPER_LEDGER_ON_CREATE.tmp" && mv "$FAKE_VX_TAMPER_LEDGER_ON_CREATE.tmp" "$FAKE_VX_TAMPER_LEDGER_ON_CREATE"
  fi
  echo '{"id":"'"${FAKE_VX_FORK_ID:-mch_fork_1}"'"}'
  exit 0
fi
if [ "$1" = "machine" ] && [ "$2" = "get" ]; then
  id="$3"
  phase="${FAKE_VX_PHASE:-running}"
  eg="${FAKE_VX_EGRESS_ALL:-false}"
  case "$eg" in 1|true) eg=true ;; *) eg=false ;; esac
  addr="10.64.0.3"
  [ "$id" = "mch_fork_1" ] && addr="10.64.0.4"
  if [ "${FAKE_VX_NO_DEVICES:-0}" = "1" ]; then
    echo '{"id":"'"$id"'","phase":"'"$phase"'","on":"worker-0","shape":{"kind":"oci","cpus":2,"memory":2147483648}}'
    exit 0
  fi
  if [ "${FAKE_VX_MISSING_EGRESS:-0}" = "1" ]; then
    echo '{"id":"'"$id"'","phase":"'"$phase"'","on":"worker-0","shape":{"kind":"oci","cpus":2,"memory":2147483648,"devices":[{"kind":"net","name":"eth0","address":"'"$addr"'"}]}}'
    exit 0
  fi
  if [ "${FAKE_VX_EXTRA_NET:-0}" = "1" ]; then
    echo '{"id":"'"$id"'","phase":"'"$phase"'","on":"worker-0","shape":{"kind":"oci","cpus":2,"memory":2147483648,"devices":[{"kind":"net","name":"eth0","address":"'"$addr"'","egress":'"$eg"'},{"kind":"net","name":"eth1","address":"10.99.0.9","egress":false}]}}'
    exit 0
  fi
  echo '{"id":"'"$id"'","phase":"'"$phase"'","on":"worker-0","shape":{"kind":"oci","cpus":2,"memory":2147483648,"devices":[{"kind":"net","name":"eth0","address":"'"$addr"'","egress":'"$eg"'}]}}'
  exit 0
fi
if [ "$1" = "machine" ] && [ "$2" = "list" ]; then
  case "$*" in
    *"--network"*)
      if [ "${FAKE_VX_NET_MEMBERS:-1}" = "2" ]; then
        echo '{"machines":[{"id":"mch_fork_1"},{"id":"mch_extra"}]}'
      else
        echo '{"machines":[{"id":"mch_fork_1"}]}'
      fi ;;
    *"--phase running"*)
      if [ "${FAKE_VX_FAIL_LIST_PHASE:-0}" = "1" ]; then
        echo "fake vx: machine list --phase running failed" >&2
        exit 1
      fi
      if [ "${FAKE_VX_SIBLING_RUNNING:-0}" = "1" ]; then
        echo '{"machines":[{"id":"mch_fork_1"},{"id":"mch_victim"},{"id":"mch_sib"}]}'
      else
        echo '{"machines":[{"id":"mch_fork_1"},{"id":"mch_victim"}]}'
      fi ;;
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
      if [ "${FAKE_VX_PROBE_FAIL:-0}" = "1" ]; then
        echo "fake vx: probe failed" >&2
        exit 1
      fi
      echo "BOOT_ID=${FAKE_VX_BOOT_ID:-boot-point-1}"
      echo "UPTIME_S=${FAKE_VX_UPTIME_S:-500}"
      echo "MARKER_FILE=${FAKE_VX_MARKER_FILE:-1}"
      echo "MARKER_PROCESS=${FAKE_VX_MARKER_PROCESS:-1}"
      echo "SCAN_OK=1"
      exit 0 ;;
    *"BRANCH_FOUND="*)
      if [ "$id" = "mch_fork_1" ]; then
        found="${FAKE_VX_FORK_BRANCH_FOUND:-1}"
      elif [ "$id" = "mch_sib" ]; then
        found="${FAKE_VX_SIBLING_BRANCH_FOUND:-0}"
      else
        found="${FAKE_VX_ORIGINAL_BRANCH_FOUND:-0}"
      fi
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
      echo "FSTYPE=${FAKE_VX_WITNESS_FSTYPE:-tmpfs}"
      echo "FILE_CONTENT=$tok"
      echo "CMDLINE=$tok"
      echo "ENVIRON=TWINWITNESS_TOKEN=$tok"
      exit 0 ;;
    *"twin-provenance-"*"nohup"*)
      tok=$(printf '%s\n' "$script" | sed -n "s/^TOKEN='\([^']*\)'.*/\1/p" | head -1)
      echo "PID=4241"
      echo "FILE=/dev/shm/twin-provenance-$tok"
      echo "FSTYPE=${FAKE_VX_PROV_FSTYPE:-tmpfs}"
      echo "FILE_CONTENT=$tok"
      echo "CMDLINE=$tok"
      echo "ENVIRON=TWINPROV_TOKEN=$tok"
      exit 0 ;;
    *"BOOT_ID="*"UPTIME_S="*)
      echo "BOOT_ID=${FAKE_VX_BOOT_ID:-boot-point-1}"
      echo "UPTIME_S=${FAKE_VX_UPTIME_S:-500}"
      exit 0 ;;
    *"dns_example_com"*)
      if [ "${FAKE_VX_EGRESS_PROBE_OK:-0}" = "1" ]; then
        printf 'dns_example_com=OK 93.184.216.34\ntcp_1.1.1.1:80=OK\ntcp_1.1.1.1:443=OK\ngateway=\ngateway_ping=FAIL\ngateway_tcp_22=FAIL\ngateway_tcp_80=FAIL\ngateway_tcp_443=FAIL\nlocal_service=SKIPPED\n'
      else
        printf 'dns_example_com=FAIL\ntcp_1.1.1.1:80=FAIL\ntcp_1.1.1.1:443=FAIL\ngateway=\ngateway_ping=FAIL\ngateway_tcp_22=FAIL\ngateway_tcp_80=FAIL\ngateway_tcp_443=FAIL\nlocal_service=SKIPPED\n'
      fi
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
      echo "${FAKE_VX_MEMCAP_SHA:-${FAKE_VX_AVML_SHA:-}}  /tmp/twin-memcap"
      exit 0 ;;
    *"acquire --source"*|*"twin-memcap acquire"*)
      exit 0 ;;
    *)
      exit 0 ;;
  esac
fi
if [ "$1" = "machine" ] && [ "$2" = "remove" ] && [ "${FAKE_VX_FAIL_REMOVE:-0}" = "1" ]; then
  echo "fake vx: machine remove failed" >&2
  exit 1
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

fn run_in_dir_with_env(dir: &Path, args: &[String], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(dir);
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

    fn update_state(&self, f: impl FnOnce(&mut Value)) {
        let mut state: Value =
            serde_json::from_str(&fs::read_to_string(&self.state).unwrap()).unwrap();
        f(&mut state);
        fs::write(&self.state, format!("{}\n", state)).unwrap();
    }

    fn add_sibling_fork(&self) {
        self.update_state(|state| {
            state["forks"]["mch_sib"] = json!({
                "fork_id": "mch_sib",
                "point_id": "pnt_1",
                "of_machine": "mch_victim",
                "name": "sib-1",
                "network_id": "net_sib",
                "network_name": "iso-sib",
                "egress": "eth0=none",
                "boot_disk_id": "dsk_boot",
                "start_latency_ms": 12,
                "isolation_checks": {},
                "event_anchor": {},
                "created_at": "2026-12-30T00:00:02Z",
                "address": "10.64.0.5",
                "worker": "worker-0",
                "allow_non_none": false,
                "network_fresh": true,
                "network_members": 1
            });
        });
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

    fn append_kind(&self, kind: &str, payload: &Value, time: &str) {
        let out = run_with_env(
            &[
                "ledger".into(),
                "append".into(),
                "--ledger".into(),
                self.ledger.display().to_string(),
                "--key".into(),
                self.key.display().to_string(),
                "--kind".into(),
                kind.into(),
                "--payload".into(),
                serde_json::to_string(payload).unwrap(),
                "--time".into(),
                time.into(),
            ],
            &[],
        );
        assert_eq!(code(&out), 0, "stderr={}", stderr(&out));
    }

    fn append_captured(&self, point_id: &str, token: &str, boot_id: &str, uptime_s: u64) {
        let payload = json!({
            "point_id": point_id,
            "of_machine": "mch_victim",
            "marker_token": token,
            "marker_sha256": token_sha256(token),
            "boot_id": boot_id,
            "uptime_s": uptime_s,
        });
        self.append_kind("point.captured", &payload, "2026-12-30T00:00:01Z");
    }

    fn append_point_captured(&self) {
        self.append_captured("pnt_1", POINT_TOKEN, BOOT_ID, 100);
    }

    fn append_valid_proof(
        &self,
        point_id: &str,
        token: &str,
        boot_id: &str,
        resumed: bool,
        authorized: bool,
    ) {
        let payload = json!({
            "point_id": point_id,
            "of_machine": "mch_victim",
            "proof_fork_id": "mch_proof_1",
            "marker_sha256": token_sha256(token),
            "point_boot_id": boot_id,
            "memory_resumed": resumed,
            "cold_fallback": authorized,
            "cold_fallback_authorized": authorized,
            "proof_fork_removed": true,
            "disk_copies_removed": true,
            "network_removed": true,
            "failure_reason": if resumed { "" } else if authorized { "boot_id_changed" } else { "proof_failed" },
        });
        self.append_kind("point.proof", &payload, "2026-12-30T00:00:05Z");
    }

    fn fork(&self, network: &str, allow_cold: bool, extra: &[(&str, &str)]) -> Output {
        let mut args = vec![
            "fork".to_string(),
            "--point".into(),
            "pnt_1".into(),
            "--name".into(),
            "acq-1".into(),
            "--network".into(),
            network.into(),
            "--egress".into(),
            "eth0=none".into(),
            "--state".into(),
            self.state.display().to_string(),
            "--ledger".into(),
            self.ledger.display().to_string(),
            "--key".into(),
            self.key.display().to_string(),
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

    fn acquire_args(&self, out_dir: &Path, avml: Option<&Path>) -> Vec<String> {
        let mut args = vec![
            "acquire".to_string(),
            "--fork".into(),
            "mch_fork_1".into(),
            "--tool".into(),
            "avml".into(),
            "--out".into(),
            out_dir.display().to_string(),
            "--state".into(),
            self.state.display().to_string(),
            "--ledger".into(),
            self.ledger.display().to_string(),
            "--key".into(),
            self.key.display().to_string(),
            "--vx".into(),
            self.vx.display().to_string(),
            "--transport".into(),
            "vx".into(),
            "--json".into(),
        ];
        if let Some(avml) = avml {
            args.push("--avml".into());
            args.push(avml.display().to_string());
        }
        args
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
    h.append_point_captured();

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
    h.append_captured("pnt_1", POINT_TOKEN, "boot-capture-1", 100);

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
    let fork = h.fork("net-fork-authorized", false, &[]);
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
    h.append_point_captured();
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
    h.append_point_captured();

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
    h.append_point_captured();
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
        "proof_skipped",
        "proof_ok",
        "teardown_ok",
        "egress_probe_ok",
        "isolation_checks",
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
    h.append_point_captured();

    let refused = h.fork("net-fork-iso", false, &[]);
    assert_eq!(code(&refused), 6, "stderr={}", stderr(&refused));
    assert!(
        stderr(&refused).contains("point.proof"),
        "{}",
        stderr(&refused)
    );
    let log = fs::read_to_string(&h.log).unwrap();
    assert!(!log.contains("network create"), "{log}");
    assert!(!log.contains("machine create"), "{log}");

    let allowed = h.fork("net-fork-iso", true, &[]);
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
    let proof_entry = &entries[entries.len() - 2];
    assert_eq!(proof_entry["kind"], "point.proof");
    assert_eq!(proof_entry["payload"]["memory_resumed"], Value::Bool(false));
    assert_eq!(
        proof_entry["payload"]["cold_fallback_authorized"],
        Value::Bool(true)
    );
    assert_eq!(
        proof_entry["payload"]["failure_reason"],
        "proof_skipped_by_flag"
    );
    assert_eq!(proof_entry["payload"]["proof_skipped"], Value::Bool(true));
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
    h.append_point_captured();
    let out = h.fork(
        "net-fork-leak",
        true,
        &[("FAKE_VX_ORIGINAL_BRANCH_FOUND", "1")],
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
        h.append_point_captured();
        h.append_valid_proof("pnt_1", POINT_TOKEN, BOOT_ID, true, false);
        let dump = h.dir.path().join(format!("dump-{tag}.lime"));
        make_lime_dump(&dump, payload);
        let (dump_sha, dump_size) = sha256_file(&dump).unwrap();
        let avml = h.dir.path().join("avml");
        fs::write(&avml, b"#!/bin/sh\necho fake avml\n").unwrap();
        let (avml_sha, _) = sha256_file(&avml).unwrap();
        let memcap = h.dir.path().join("twin-memcap");
        fs::write(&memcap, b"#!/bin/sh\necho fake memcap\n").unwrap();
        let (memcap_sha, _) = sha256_file(&memcap).unwrap();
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
            "--memcap".into(),
            memcap.display().to_string(),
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
            ("FAKE_VX_MEMCAP_SHA", &memcap_sha),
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

#[test]
fn point_proof_teardown_failure_is_non_authorizing() {
    let h = Harness::new();
    let pre = generate_witness_token(PRE_MARKER_PREFIX);
    let post = generate_witness_token(POST_MARKER_PREFIX);
    h.write_state(BOOT_ID, 100, &pre, &post, true);
    h.append_point_captured();

    let out = h.point_proof(
        "net-proof-teardown",
        false,
        &[
            ("FAKE_VX_BOOT_ID", BOOT_ID),
            ("FAKE_VX_UPTIME_S", "500"),
            ("FAKE_VX_MARKER_FILE", "1"),
            ("FAKE_VX_MARKER_PROCESS", "1"),
            ("FAKE_VX_FAIL_REMOVE", "1"),
        ],
    );
    assert_eq!(
        code(&out),
        6,
        "stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    let p: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(p["memory_resumed"], Value::Bool(false));
    assert_eq!(p["cold_fallback_authorized"], Value::Bool(false));
    assert_eq!(p["proof_fork_removed"], Value::Bool(false));
    assert_eq!(p["disk_copies_removed"], Value::Bool(true));
    assert_eq!(p["network_removed"], Value::Bool(true));
    assert_eq!(p["teardown_ok"], Value::Bool(false));
    assert_eq!(p["proof_ok"], Value::Bool(false));
    assert_eq!(p["failure_reason"], "teardown_failed");

    let entries = h.ledger_entries();
    let last = entries.last().unwrap();
    assert_eq!(last["kind"], "point.proof");
    assert_eq!(last["payload"]["memory_resumed"], Value::Bool(false));
    assert_eq!(
        last["payload"]["cold_fallback_authorized"],
        Value::Bool(false)
    );
    assert_eq!(last["payload"]["proof_fork_removed"], Value::Bool(false));
    assert_eq!(last["payload"]["teardown_ok"], Value::Bool(false));
    assert_eq!(last["payload"]["proof_ok"], Value::Bool(false));
    let parsed =
        virtax_twin::ledger::parse_entries(&fs::read_to_string(&h.ledger).unwrap()).unwrap();
    assert!(!virtax_twin::stages::ledger_proof_allows(
        &parsed,
        Some("pnt_1")
    ));

    let state: Value = serde_json::from_str(&fs::read_to_string(&h.state).unwrap()).unwrap();
    assert_eq!(
        state["proofs"]["pnt_1"]["memory_resumed"],
        Value::Bool(false)
    );
    assert_eq!(state["proofs"]["pnt_1"]["teardown_ok"], Value::Bool(false));
    assert_eq!(state["proofs"]["pnt_1"]["proof_ok"], Value::Bool(false));

    // Subsequent standalone fork must be refused before creating resources.
    fs::write(&h.log, "").unwrap();
    let fork = h.fork("net-fork-after-teardown", false, &[]);
    assert_eq!(code(&fork), 6, "stderr={}", stderr(&fork));
    assert!(stderr(&fork).contains("point.proof"), "{}", stderr(&fork));
    let log = fs::read_to_string(&h.log).unwrap();
    assert!(!log.contains("network create"), "{log}");
    assert!(!log.contains("machine create"), "{log}");

    // Subsequent acquire must be refused by the early ledger gate.
    let out_dir = h.dir.path().join("out-after-teardown");
    let acq = run_with_env(&h.acquire_args(&out_dir, None), &h.envs(&[]));
    assert_eq!(code(&acq), 6, "stderr={}", stderr(&acq));
    assert!(stderr(&acq).contains("point.proof"), "{}", stderr(&acq));
}

#[test]
fn point_proof_requires_ledger_capture_binding_and_verified_ledger() {
    let pre = generate_witness_token(PRE_MARKER_PREFIX);
    let post = generate_witness_token(POST_MARKER_PREFIX);

    // No point.captured entry in the ledger.
    let h = Harness::new();
    h.write_state(BOOT_ID, 100, &pre, &post, false);
    let out = h.point_proof(
        "net-proof-no-capture",
        false,
        &[("FAKE_VX_BOOT_ID", BOOT_ID), ("FAKE_VX_UPTIME_S", "500")],
    );
    assert_eq!(code(&out), 6, "stderr={}", stderr(&out));
    assert!(
        stderr(&out).contains("no point.captured entry"),
        "{}",
        stderr(&out)
    );
    let log = fs::read_to_string(&h.log).unwrap();
    assert!(!log.contains("network create"), "{log}");

    // Marker token mismatch between state and point.captured.
    let h = Harness::new();
    h.write_state(BOOT_ID, 100, &pre, &post, false);
    let other_token = "TWINPROV_cccccccccccccccccccccccccccccccc";
    h.append_captured("pnt_1", other_token, BOOT_ID, 100);
    let out = h.point_proof(
        "net-proof-marker-mismatch",
        false,
        &[("FAKE_VX_BOOT_ID", BOOT_ID), ("FAKE_VX_UPTIME_S", "500")],
    );
    assert_eq!(code(&out), 6, "stderr={}", stderr(&out));
    assert!(stderr(&out).contains("marker hash"), "{}", stderr(&out));
    assert!(
        !fs::read_to_string(&h.log)
            .unwrap()
            .contains("network create")
    );

    // boot_id mismatch between state and point.captured.
    let h = Harness::new();
    h.write_state(BOOT_ID, 100, &pre, &post, false);
    h.append_captured("pnt_1", POINT_TOKEN, "boot-other", 100);
    let out = h.point_proof(
        "net-proof-boot-mismatch",
        false,
        &[("FAKE_VX_BOOT_ID", BOOT_ID), ("FAKE_VX_UPTIME_S", "500")],
    );
    assert_eq!(code(&out), 6, "stderr={}", stderr(&out));
    assert!(stderr(&out).contains("boot_id"), "{}", stderr(&out));
    assert!(
        !fs::read_to_string(&h.log)
            .unwrap()
            .contains("network create")
    );

    // uptime mismatch between state and point.captured.
    let h = Harness::new();
    h.write_state(BOOT_ID, 100, &pre, &post, false);
    h.append_captured("pnt_1", POINT_TOKEN, BOOT_ID, 99);
    let out = h.point_proof(
        "net-proof-uptime-mismatch",
        false,
        &[("FAKE_VX_BOOT_ID", BOOT_ID), ("FAKE_VX_UPTIME_S", "500")],
    );
    assert_eq!(code(&out), 6, "stderr={}", stderr(&out));
    assert!(stderr(&out).contains("uptime"), "{}", stderr(&out));
    assert!(
        !fs::read_to_string(&h.log)
            .unwrap()
            .contains("network create")
    );

    // A ledger that fails verification is refused before any proof resource.
    let h = Harness::new();
    h.write_state(BOOT_ID, 100, &pre, &post, false);
    h.append_point_captured();
    let text = fs::read_to_string(&h.ledger).unwrap();
    let tampered_capture = text.replacen(
        &format!("\"marker_sha256\":\"{}\"", token_sha256(POINT_TOKEN)),
        &format!("\"marker_sha256\":\"{}\"", "00".repeat(32)),
        1,
    );
    assert_ne!(text, tampered_capture);
    fs::write(&h.ledger, tampered_capture).unwrap();
    let out = h.point_proof(
        "net-proof-tampered-ledger",
        false,
        &[("FAKE_VX_BOOT_ID", BOOT_ID), ("FAKE_VX_UPTIME_S", "500")],
    );
    assert_eq!(code(&out), 6, "stderr={}", stderr(&out));
    assert!(
        stderr(&out).contains("fails verification"),
        "{}",
        stderr(&out)
    );
    assert!(
        !fs::read_to_string(&h.log)
            .unwrap()
            .contains("network create")
    );

    // Tampered ledger proof entry must be refused before any fork resource.
    let h = Harness::new();
    h.write_state(BOOT_ID, 100, &pre, &post, false);
    h.append_point_captured();
    h.append_valid_proof("pnt_1", POINT_TOKEN, BOOT_ID, true, false);
    let text = fs::read_to_string(&h.ledger).unwrap();
    let tampered = text.replacen("\"memory_resumed\":true", "\"memory_resumed\":false", 1);
    assert_ne!(text, tampered);
    fs::write(&h.ledger, tampered).unwrap();
    fs::write(&h.log, "").unwrap();
    let fork = h.fork("net-fork-tampered-ledger", false, &[]);
    assert_eq!(code(&fork), 6, "stderr={}", stderr(&fork));
    assert!(
        stderr(&fork).contains("fails verification"),
        "{}",
        stderr(&fork)
    );
    let log = fs::read_to_string(&h.log).unwrap();
    assert!(!log.contains("network create"), "{log}");
    assert!(!log.contains("machine create"), "{log}");

    // Ledger tampered between the fork gate and fork.created sealing: the
    // append fails and the created fork/disk/network are torn down.
    let h = Harness::new();
    h.write_state(BOOT_ID, 100, &pre, &post, false);
    h.append_point_captured();
    h.append_valid_proof("pnt_1", POINT_TOKEN, BOOT_ID, true, false);
    fs::write(&h.log, "").unwrap();
    let ledger_path = h.ledger.to_str().unwrap().to_string();
    let fork = h.fork(
        "net-fork-tamper-on-create",
        false,
        &[("FAKE_VX_TAMPER_LEDGER_ON_CREATE", ledger_path.as_str())],
    );
    assert_eq!(code(&fork), 2, "stderr={}", stderr(&fork));
    assert!(
        stderr(&fork).contains("ledger append failed"),
        "{}",
        stderr(&fork)
    );
    let log = fs::read_to_string(&h.log).unwrap();
    assert!(log.contains("machine create"), "{log}");
    assert!(log.contains("machine remove mch_fork_1"), "{log}");
    assert!(log.contains("disk remove dsk_copy_dsk_boot"), "{log}");
    assert!(log.contains("network remove net_created"), "{log}");
    let raw = fs::read_to_string(&h.ledger).unwrap();
    assert!(!raw.contains("\"kind\":\"fork.created\""), "{raw}");
}

#[test]
fn point_proof_isolation_failures_tear_down_and_do_not_seal() {
    let cases: &[(&str, &str, i32, &str)] = &[
        ("FAKE_VX_NO_DEVICES", "1", 6, "shape.devices"),
        ("FAKE_VX_MISSING_EGRESS", "1", 6, "explicit boolean egress"),
        ("FAKE_VX_EXTRA_NET", "1", 6, "exactly one net device"),
        (
            "FAKE_VX_FORK_ID",
            "mch_victim",
            6,
            "equals the original machine id",
        ),
        ("FAKE_VX_EGRESS_ALL", "1", 6, "reports eth0 egress all"),
        ("FAKE_VX_EGRESS_PROBE_OK", "1", 6, "reports internet egress"),
        ("FAKE_VX_NET_MEMBERS", "2", 6, "expected only proof fork"),
        ("FAKE_VX_PROBE_FAIL", "1", 2, "fork memory probe failed"),
    ];
    for (key, val, want_code, want_msg) in cases {
        let h = Harness::new();
        let pre = generate_witness_token(PRE_MARKER_PREFIX);
        let post = generate_witness_token(POST_MARKER_PREFIX);
        h.write_state(BOOT_ID, 100, &pre, &post, false);
        h.append_point_captured();
        let out = h.point_proof(
            "net-proof-iso",
            false,
            &[
                ("FAKE_VX_BOOT_ID", BOOT_ID),
                ("FAKE_VX_UPTIME_S", "500"),
                ("FAKE_VX_MARKER_FILE", "1"),
                ("FAKE_VX_MARKER_PROCESS", "1"),
                (key, val),
            ],
        );
        assert_eq!(
            code(&out),
            *want_code,
            "{key}: stdout={} stderr={}",
            stdout(&out),
            stderr(&out)
        );
        assert!(
            stderr(&out).contains(want_msg),
            "{key}: expected {want_msg:?} in {}",
            stderr(&out)
        );
        let log = fs::read_to_string(&h.log).unwrap();
        assert!(log.contains("machine remove"), "{key}: {log}");
        assert!(
            log.contains("disk remove dsk_copy_dsk_boot"),
            "{key}: {log}"
        );
        assert!(log.contains("network remove net_created"), "{key}: {log}");
        assert!(
            h.ledger_entries()
                .iter()
                .all(|e| e["kind"] != "point.proof"),
            "{key}: must not seal point.proof"
        );
    }
}

#[test]
fn fork_refuses_sibling_leak_and_machine_list_failure() {
    let pre = generate_witness_token(PRE_MARKER_PREFIX);
    let post = generate_witness_token(POST_MARKER_PREFIX);
    let setup = || {
        let h = Harness::new();
        h.write_state(BOOT_ID, 100, &pre, &post, false);
        h.append_point_captured();
        h.append_valid_proof("pnt_1", POINT_TOKEN, BOOT_ID, true, false);
        h.add_sibling_fork();
        h
    };

    let h = setup();
    let fail_list = h.fork(
        "net-fork-sibling-list-fail",
        false,
        &[
            ("FAKE_VX_SIBLING_RUNNING", "1"),
            ("FAKE_VX_FAIL_LIST_PHASE", "1"),
        ],
    );
    assert_eq!(code(&fail_list), 6, "stderr={}", stderr(&fail_list));
    assert!(
        stderr(&fail_list).contains("cannot discover running siblings"),
        "{}",
        stderr(&fail_list)
    );
    let log = fs::read_to_string(&h.log).unwrap();
    assert!(log.contains("machine remove mch_fork_1"), "{log}");
    assert!(log.contains("network remove net_created"), "{log}");
    assert!(
        h.ledger_entries()
            .iter()
            .all(|e| e["kind"] != "fork.created")
    );

    let h = setup();
    let leak = h.fork(
        "net-fork-sibling-leak",
        false,
        &[
            ("FAKE_VX_SIBLING_RUNNING", "1"),
            ("FAKE_VX_SIBLING_BRANCH_FOUND", "1"),
        ],
    );
    assert_eq!(code(&leak), 6, "stderr={}", stderr(&leak));
    assert!(
        stderr(&leak).contains("leaked to sibling"),
        "{}",
        stderr(&leak)
    );
    let log = fs::read_to_string(&h.log).unwrap();
    assert!(log.contains("machine remove mch_fork_1"), "{log}");
    assert!(log.contains("network remove net_created"), "{log}");
    assert!(
        h.ledger_entries()
            .iter()
            .all(|e| e["kind"] != "fork.created")
    );

    let h = setup();
    let ok = h.fork(
        "net-fork-sibling-clean",
        false,
        &[("FAKE_VX_SIBLING_RUNNING", "1")],
    );
    assert_eq!(
        code(&ok),
        0,
        "stdout={} stderr={}",
        stdout(&ok),
        stderr(&ok)
    );
    let f: Value = serde_json::from_str(&stdout(&ok)).unwrap();
    assert_eq!(f["siblings_checked"], 1);
    assert_eq!(f["sibling_discovery_ok"], Value::Bool(true));
    assert_eq!(f["siblings_with_token"].as_array().unwrap().len(), 0);
    assert_eq!(f["branch_token_unique"], Value::Bool(true));
}

#[test]
fn fork_requires_point_capture_for_cold_fallback_authorization() {
    let h = Harness::new();
    let pre = generate_witness_token(PRE_MARKER_PREFIX);
    let post = generate_witness_token(POST_MARKER_PREFIX);
    h.write_state(BOOT_ID, 100, &pre, &post, false);
    let out = h.fork("net-fork-no-capture", true, &[]);
    assert_eq!(code(&out), 6, "stderr={}", stderr(&out));
    assert!(
        stderr(&out).contains("no point.captured entry"),
        "{}",
        stderr(&out)
    );
    let log = fs::read_to_string(&h.log).unwrap();
    assert!(!log.contains("network create"), "{log}");
    assert!(!log.contains("machine create"), "{log}");
}

#[test]
fn fork_and_acquire_refuse_wrong_point_proof() {
    let h = Harness::new();
    let pre = generate_witness_token(PRE_MARKER_PREFIX);
    let post = generate_witness_token(POST_MARKER_PREFIX);
    h.write_state(BOOT_ID, 100, &pre, &post, true);
    let other_token = "TWINPROV_dddddddddddddddddddddddddddddddd";
    h.append_captured("pnt_other", other_token, "boot-other", 100);
    h.append_valid_proof("pnt_other", other_token, "boot-other", true, false);

    fs::write(&h.log, "").unwrap();
    let fork = h.fork("net-fork-wrong-point", false, &[]);
    assert_eq!(code(&fork), 6, "stderr={}", stderr(&fork));
    assert!(stderr(&fork).contains("pnt_1"), "{}", stderr(&fork));
    let log = fs::read_to_string(&h.log).unwrap();
    assert!(!log.contains("network create"), "{log}");
    assert!(!log.contains("machine create"), "{log}");

    fs::write(&h.log, "").unwrap();
    let out_dir = h.dir.path().join("out-wrong-point");
    let acq = run_with_env(&h.acquire_args(&out_dir, None), &h.envs(&[]));
    assert_eq!(code(&acq), 6, "stderr={}", stderr(&acq));
    assert!(stderr(&acq).contains("pnt_1"), "{}", stderr(&acq));
    let log = fs::read_to_string(&h.log).unwrap();
    assert!(
        log.is_empty(),
        "acquire gate must refuse before vx calls: {log}"
    );
}

#[test]
fn legacy_state_points_must_be_recaptured() {
    let h = Harness::new();
    h.write_state("", 0, "", "", true);
    let out = h.point_proof(
        "net-proof-legacy",
        true,
        &[("FAKE_VX_BOOT_ID", BOOT_ID), ("FAKE_VX_UPTIME_S", "500")],
    );
    assert_eq!(code(&out), 6, "stderr={}", stderr(&out));
    assert!(stderr(&out).contains("re-capture"), "{}", stderr(&out));
    let log = fs::read_to_string(&h.log).unwrap();
    assert!(!log.contains("network create"), "{log}");

    let out_dir = h.dir.path().join("out-legacy");
    let acq = run_with_env(&h.acquire_args(&out_dir, None), &h.envs(&[]));
    assert_eq!(code(&acq), 6, "stderr={}", stderr(&acq));
    assert!(stderr(&acq).contains("re-capture"), "{}", stderr(&acq));
    assert!(
        h.ledger_entries()
            .iter()
            .all(|e| e["kind"] != "acquisition")
    );
}

#[test]
fn analyze_gate_binds_dump_path_and_point() {
    let h = Harness::new();
    let pre = generate_witness_token(PRE_MARKER_PREFIX);
    let post = generate_witness_token(POST_MARKER_PREFIX);
    h.write_state(BOOT_ID, 100, &pre, &post, false);
    let dump = h.dir.path().join("dump.lime");
    make_lime_dump(&dump, b"Twin analyze gate fixture payload");
    let (dump_sha, dump_size) = sha256_file(&dump).unwrap();
    let rules = h.dir.path().join("rules.yar");
    fs::write(&rules, "rule Twin_Test { condition: true }\n").unwrap();
    let isf = h.dir.path().join("isf.json");
    fs::write(&isf, "{}\n").unwrap();
    h.update_state(|state| {
        state["acquisitions"]["mch_fork_1"] = json!({
            "fork_id": "mch_fork_1",
            "point_id": "pnt_1",
            "dump_path": dump.display().to_string(),
            "sha256": dump_sha,
            "size_bytes": dump_size,
            "marker_occurrences": 1,
            "provenance_marker_ok": true,
            "acquired_at": "2026-12-30T00:00:03Z",
            "pre_marker_ok": true,
            "post_marker_absent": true,
            "point_in_time_ok": true
        });
    });
    let other_token = "TWINPROV_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    h.append_captured("pnt_other", other_token, "boot-other", 100);
    h.append_valid_proof("pnt_other", other_token, "boot-other", true, false);

    let out_dir = h.dir.path().join("analysis");
    let yara_x = h.dir.path().join("no-such-yr");
    let analyze_args = |dump_arg: &str, state: bool, point: Option<&str>| -> Vec<String> {
        let mut args = vec![
            "analyze".to_string(),
            "--dump".into(),
            dump_arg.into(),
            "--isf".into(),
            isf.display().to_string(),
            "--rules".into(),
            rules.display().to_string(),
            "--out".into(),
            out_dir.display().to_string(),
            "--yara-x".into(),
            yara_x.display().to_string(),
            "--ledger".into(),
            h.ledger.display().to_string(),
            "--key".into(),
            h.key.display().to_string(),
            "--json".into(),
        ];
        if state {
            args.push("--state".into());
            args.push(h.state.display().to_string());
        }
        if let Some(point) = point {
            args.push("--point".into());
            args.push(point.into());
        }
        args
    };

    // Absolute dump path + state -> resolves pnt_1 -> proof for pnt_other refused.
    let abs = analyze_args(&dump.display().to_string(), true, None);
    let out = run_with_env(&abs, &[]);
    assert_eq!(code(&out), 6, "stderr={}", stderr(&out));
    assert!(
        stderr(&out).contains("refusing to seal analysis for point pnt_1"),
        "{}",
        stderr(&out)
    );

    // Relative dump path + same state -> canonicalised and still refused.
    let rel = analyze_args("dump.lime", true, None);
    let out = run_in_dir_with_env(h.dir.path(), &rel, &[]);
    assert_eq!(code(&out), 6, "stderr={}", stderr(&out));
    assert!(
        stderr(&out).contains("refusing to seal analysis for point pnt_1"),
        "{}",
        stderr(&out)
    );

    // No state and no --point -> usage refusal before any analysis runs.
    let no_state = analyze_args(&dump.display().to_string(), false, None);
    let out = run_with_env(&no_state, &[]);
    assert_eq!(code(&out), 2, "stderr={}", stderr(&out));
    assert!(
        stderr(&out).contains("requires --state"),
        "{}",
        stderr(&out)
    );

    // Explicit --point pnt_1 overrides the state mapping and is refused.
    let wrong_point = analyze_args(&dump.display().to_string(), true, Some("pnt_1"));
    let out = run_with_env(&wrong_point, &[]);
    assert_eq!(code(&out), 6, "stderr={}", stderr(&out));
    assert!(
        stderr(&out).contains("refusing to seal analysis for point pnt_1"),
        "{}",
        stderr(&out)
    );

    // Explicit --point with a matching proof passes the gate (then fails on the
    // intentionally missing YARA-X binary, proving the gate was not the failure).
    let other_point = analyze_args(&dump.display().to_string(), true, Some("pnt_other"));
    let out = run_with_env(&other_point, &[]);
    assert_eq!(code(&out), 2, "stderr={}", stderr(&out));
    assert!(
        stderr(&out).contains("YARA-X binary not found"),
        "{}",
        stderr(&out)
    );

    // Add the matching pnt_1 proof: relative path + state now passes the gate.
    h.append_captured("pnt_1", POINT_TOKEN, BOOT_ID, 100);
    h.append_valid_proof("pnt_1", POINT_TOKEN, BOOT_ID, true, false);
    let out = run_in_dir_with_env(h.dir.path(), &rel, &[]);
    assert_eq!(code(&out), 2, "stderr={}", stderr(&out));
    assert!(
        stderr(&out).contains("YARA-X binary not found"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn marker_check_requires_both_witness_tokens() {
    let h = Harness::new();
    let pre = generate_witness_token(PRE_MARKER_PREFIX);
    let post = generate_witness_token(POST_MARKER_PREFIX);
    h.write_state(BOOT_ID, 100, &pre, &post, false);
    let dump = h.dir.path().join("good.bin");
    fs::write(&dump, format!("xx{POINT_TOKEN}yy{pre}zz")).unwrap();
    for (flag, token) in [("--pre-token", &pre), ("--post-token", &post)] {
        let out = run_with_env(
            &[
                "marker-check".into(),
                "--dump".into(),
                dump.display().to_string(),
                "--state".into(),
                h.state.display().to_string(),
                "--machine".into(),
                "mch_victim".into(),
                flag.into(),
                token.clone(),
                "--json".into(),
            ],
            &[],
        );
        assert_eq!(code(&out), 2, "{flag} stderr={}", stderr(&out));
        assert!(
            stderr(&out).contains("must be passed together"),
            "{flag} stderr={}",
            stderr(&out)
        );
    }
}

#[test]
fn capture_plants_witness_markers_in_order_and_requires_tmpfs() {
    let h = Harness::new();
    let capture = |h: &Harness, extra: &[(&str, &str)]| -> Output {
        run_with_env(
            &[
                "capture".into(),
                "--machine".into(),
                "mch_victim".into(),
                "--name".into(),
                "cap-1".into(),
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
                "--skip-held-guard".into(),
                "--json".into(),
            ],
            &h.envs(extra),
        )
    };
    let out = capture(
        &h,
        &[("FAKE_VX_BOOT_ID", BOOT_ID), ("FAKE_VX_UPTIME_S", "100")],
    );
    assert_eq!(
        code(&out),
        0,
        "stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    let p: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(p["point_id"], "pnt_cap_1");
    assert_eq!(p["boot_id"], BOOT_ID);
    assert_eq!(p["uptime_s"], 100);
    assert_eq!(p["marker_fstype"], "tmpfs");
    assert_eq!(p["marker_readback_ok"], Value::Bool(true));
    assert_eq!(p["pre_marker_planted"], Value::Bool(true));
    assert_eq!(p["post_marker_planted"], Value::Bool(true));
    assert_eq!(p["marker_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(
        p["marker_sha256"],
        token_sha256(p["marker_token"].as_str().unwrap())
    );
    assert_eq!(p["pre_marker_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(p["post_marker_sha256"].as_str().unwrap().len(), 64);
    assert_ne!(p["pre_marker_sha256"], p["marker_sha256"]);
    assert_ne!(p["post_marker_sha256"], p["marker_sha256"]);
    let entries = h.ledger_entries();
    let last = entries.last().unwrap();
    assert_eq!(last["kind"], "point.captured");
    assert_eq!(last["payload"]["marker_sha256"], p["marker_sha256"]);
    assert_eq!(last["payload"]["boot_id"], BOOT_ID);
    assert_eq!(last["payload"]["pre_marker_sha256"], p["pre_marker_sha256"]);
    assert_eq!(
        last["payload"]["post_marker_sha256"],
        p["post_marker_sha256"]
    );

    let log = fs::read_to_string(&h.log).unwrap();
    let idx = |needle: &str| -> usize {
        log.find(needle)
            .unwrap_or_else(|| panic!("missing {needle:?} in log:\n{log}"))
    };
    let prov = idx("twin-provenance-");
    let boot = idx("BOOT_ID=");
    let pre_idx = idx("twin-witness-pre-");
    let capture_idx = idx("machine capture ");
    let wait_idx = idx("point wait ");
    let post_idx = idx("twin-witness-post-");
    let pin_idx = idx("point pin ");
    assert!(
        prov < boot
            && boot < pre_idx
            && pre_idx < capture_idx
            && capture_idx < wait_idx
            && wait_idx < post_idx
            && post_idx < pin_idx,
        "unexpected capture order prov={prov} boot={boot} pre={pre_idx} capture={capture_idx} wait={wait_idx} post={post_idx} pin={pin_idx}\n{log}"
    );

    // Disk-backed provenance marker directory must fail capture closed.
    let h2 = Harness::new();
    let out = capture(
        &h2,
        &[
            ("FAKE_VX_BOOT_ID", BOOT_ID),
            ("FAKE_VX_UPTIME_S", "100"),
            ("FAKE_VX_PROV_FSTYPE", "ext4"),
        ],
    );
    assert_eq!(code(&out), 6, "stderr={}", stderr(&out));
    assert!(
        stderr(&out).contains("marker read-back failed"),
        "{}",
        stderr(&out)
    );
    let log = fs::read_to_string(&h2.log).unwrap();
    assert!(!log.contains("machine capture"), "{log}");
    assert!(
        !h2.state.exists(),
        "state must not record a point on failed capture"
    );
}
