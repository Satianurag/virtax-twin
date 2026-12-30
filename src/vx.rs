//! Thin wrapper around the stock `vx` CLI (virtax 0.1.26).
//!
//! Every P0 stage drives the cluster through these helpers: `vx machine
//! capture|create|exec|fs`, `vx point wait|pin|get`, `vx disk copy|wait`,
//! `vx network create|list` and the `vx cluster events --json` stream used as
//! the ledger event anchor. Credentials stay in the inherited environment
//! (`VIRTAX_API`, `VIRTAX_API_KEY`); nothing here prints or stores them.

use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Result of one `vx` invocation.
#[derive(Debug, Clone)]
pub struct RunResult {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
    pub wall_ms: u64,
}

/// Locate the `vx` binary: explicit flag, `TWIN_VX`, `$HOME/bin/vx`, then `vx`.
pub fn default_vx_bin(explicit: Option<&str>) -> String {
    if let Some(b) = explicit {
        return b.to_string();
    }
    if let Ok(b) = std::env::var("TWIN_VX")
        && !b.is_empty()
    {
        return b;
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = format!("{home}/bin/vx");
        if std::path::Path::new(&p).exists() {
            return p;
        }
    }
    "vx".to_string()
}

#[derive(Debug, Clone)]
pub struct Vx {
    pub bin: String,
}

fn tail(s: &str, n: usize) -> String {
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

impl Vx {
    pub fn new(explicit: Option<&str>) -> Self {
        Self {
            bin: default_vx_bin(explicit),
        }
    }

    /// Run a `vx` command, capturing stdout/stderr and wall time.
    pub fn run(&self, args: &[&str]) -> Result<RunResult, String> {
        let t0 = Instant::now();
        let out = Command::new(&self.bin)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("cannot run {} {}: {e}", self.bin, args.join(" ")))?;
        let wall_ms = t0.elapsed().as_millis() as u64;
        Ok(RunResult {
            status: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            wall_ms,
        })
    }

    pub fn run_ok(&self, args: &[&str]) -> Result<RunResult, String> {
        let r = self.run(args)?;
        if r.status != 0 {
            return Err(format!(
                "`{} {}` failed (exit {}): {}",
                self.bin,
                args.join(" "),
                r.status,
                tail(&r.stderr, 600)
            ));
        }
        Ok(r)
    }

    /// Run a `vx ... --json` command and parse its stdout as JSON.
    pub fn json(&self, args: &[&str]) -> Result<(Value, u64), String> {
        let r = self.run_ok(args)?;
        let v: Value = serde_json::from_str(r.stdout.trim()).map_err(|e| {
            format!(
                "`{} {}` did not return JSON ({e}): {}",
                self.bin,
                args.join(" "),
                tail(&r.stdout, 300)
            )
        })?;
        Ok((v, r.wall_ms))
    }

    pub fn machine_get(&self, machine: &str) -> Result<Value, String> {
        self.json(&["machine", "get", machine, "--json"])
            .map(|(v, _)| v)
    }

    /// Resolve a machine by id or name into its JSON description.
    pub fn resolve_machine(&self, input: &str) -> Result<Value, String> {
        if let Ok((v, _)) = self.json(&["machine", "get", input, "--json"])
            && v.get("id").and_then(|i| i.as_str()).is_some()
        {
            return Ok(v);
        }
        let (list, _) = self.json(&["machine", "list", "--json", "--name", input])?;
        let arr = list
            .get("machines")
            .and_then(|m| m.as_array())
            .cloned()
            .unwrap_or_default();
        match arr.len() {
            0 => Err(format!("no such machine: {input}")),
            1 => {
                let id = arr[0]["id"].as_str().unwrap_or("").to_string();
                self.machine_get(&id)
            }
            _ => Err(format!(
                "machine name {input:?} matches {} machines; pass the id",
                arr.len()
            )),
        }
    }

    /// Machine ids that currently have a net device on `network` (id or name).
    pub fn network_members(&self, network: &str) -> Result<Vec<String>, String> {
        let (list, _) = self.json(&["machine", "list", "--network", network, "--json"])?;
        let arr = list
            .get("machines")
            .and_then(|m| m.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(arr
            .iter()
            .filter_map(|m| m.get("id").and_then(|i| i.as_str()).map(str::to_string))
            .collect())
    }

    /// Public ports routed to a machine (must be empty for every twin fork).
    pub fn machine_public_ports(&self, machine: &str) -> Result<Vec<Value>, String> {
        let (list, _) = self.json(&["port", "list", "--machine", machine, "--json"])?;
        Ok(list
            .get("ports")
            .and_then(|p| p.as_array())
            .cloned()
            .unwrap_or_default())
    }

    /// Run a command inside a running machine, returning its raw result.
    pub fn exec(&self, machine: &str, words: &[&str]) -> Result<RunResult, String> {
        let mut args = vec!["machine", "exec", machine, "--"];
        args.extend_from_slice(words);
        self.run(&args)
    }

    pub fn exec_ok(&self, machine: &str, words: &[&str]) -> Result<String, String> {
        let r = self.exec(machine, words)?;
        if r.status != 0 {
            return Err(format!(
                "exec `{}` in {machine} failed (exit {}): {}",
                words.join(" "),
                r.status,
                tail(&r.stderr, 600)
            ));
        }
        Ok(r.stdout)
    }

    pub fn exec_bash(&self, machine: &str, script: &str) -> Result<String, String> {
        self.exec_ok(machine, &["bash", "-c", script])
    }

    pub fn fs_write(
        &self,
        machine: &str,
        path: &str,
        input: &std::path::Path,
        mode: &str,
    ) -> Result<RunResult, String> {
        let input_s = input.to_string_lossy().into_owned();
        self.run_ok(&[
            "machine", "fs", "write", machine, path, "--input", &input_s, "--mode", mode,
        ])
    }

    pub fn fs_read(
        &self,
        machine: &str,
        path: &str,
        output: &std::path::Path,
    ) -> Result<RunResult, String> {
        let out_s = output.to_string_lossy().into_owned();
        self.run_ok(&["machine", "fs", "read", machine, path, "--output", &out_s])
    }

    /// Start `vx cluster events --json` in the background; the ledger anchor
    /// records the event positions observed while a stage runs.
    pub fn watch_events(&self) -> Result<EventsWatcher, String> {
        let mut child = Command::new(&self.bin)
            .args(["cluster", "events", "--json"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot start {} cluster events: {e}", self.bin))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "vx cluster events: no stdout".to_string())?;
        let events: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        let handle = std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(v) = serde_json::from_str::<Value>(trimmed)
                    && let Ok(mut guard) = sink.lock()
                {
                    guard.push(v);
                }
            }
        });
        Ok(EventsWatcher {
            child,
            events,
            handle: Some(handle),
        })
    }
}

/// Background `vx cluster events --json` reader.
pub struct EventsWatcher {
    child: Child,
    events: Arc<Mutex<Vec<Value>>>,
    handle: Option<JoinHandle<()>>,
}

impl EventsWatcher {
    /// Stop the stream and return the anchor object for the ledger payload.
    pub fn finish(mut self) -> Value {
        std::thread::sleep(Duration::from_millis(250));
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let evs = self.events.lock().map(|g| g.clone()).unwrap_or_default();
        let first_at = evs
            .first()
            .and_then(|e| e.get("at"))
            .and_then(|v| v.as_i64());
        let last_at = evs
            .last()
            .and_then(|e| e.get("at"))
            .and_then(|v| v.as_i64());
        let last_what = evs
            .last()
            .and_then(|e| e.get("what"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        serde_json::json!({
            "source": "vx cluster events --json",
            "events_seen": evs.len() as u64,
            "first_at": first_at,
            "last_at": last_at,
            "last_what": last_what,
        })
    }
}

/// Parse `key=value` lines printed by our guest helper scripts.
pub fn parse_kv_lines(text: &str) -> std::collections::BTreeMap<String, String> {
    let mut map = std::collections::BTreeMap::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            if !key.is_empty()
                && key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
            {
                map.insert(key.to_string(), v.trim().to_string());
            }
        }
    }
    map
}
