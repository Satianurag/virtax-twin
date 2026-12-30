//! Guest control transport for Twin stages.
//!
//! OCI machines expose the stock virtax guest channel (`vx machine exec` /
//! `vx machine fs`). EFI machines have no guest channel in virtax 0.1.26
//! ("nothing of virtax runs inside an efi machine"), so the same stage
//! scripts are run through direct host→guest SSH on the machine's lab
//! address (the documented EFI control path; see docs/architecture.md §7).
//!
//! Scripts run as root in both transports: `vx machine exec` is root in OCI
//! guests and the SSH transport uses `sudo bash -s` (passwordless sudo for
//! the scenario's `twin` user). Nothing here prints credentials; the SSH key
//! path is read from disk and never copied into payloads.

use crate::vx::{RunResult, Vx};
use serde_json::Value;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct GuestOptions {
    /// `auto` (default), `vx`, or `ssh`
    pub transport: String,
    /// SSH private key for EFI guests; default $TWIN_SSH_KEY, then ~/.ssh/twin_efi
    pub ssh_key: Option<PathBuf>,
    /// SSH user for EFI guests (default `twin`)
    pub ssh_user: String,
}

impl Default for GuestOptions {
    fn default() -> Self {
        GuestOptions {
            transport: "auto".to_string(),
            ssh_key: None,
            ssh_user: "twin".to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Vx,
    Ssh,
}

impl Transport {
    pub fn as_str(&self) -> &'static str {
        match self {
            Transport::Vx => "vx-exec",
            Transport::Ssh => "ssh",
        }
    }
}

pub struct Guest {
    pub vx: Vx,
    pub machine_id: String,
    pub ip: String,
    pub transport: Transport,
    ssh_key: PathBuf,
    ssh_user: String,
}

pub fn sh_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

pub fn machine_ip(machine: &Value) -> String {
    if let Some(devs) = machine
        .get("shape")
        .and_then(|s| s.get("devices"))
        .and_then(|d| d.as_array())
    {
        let mut fallback = String::new();
        for d in devs {
            if d.get("kind").and_then(|k| k.as_str()) == Some("net") {
                let addr = d
                    .get("address")
                    .and_then(|a| a.as_str())
                    .unwrap_or("")
                    .to_string();
                if d.get("name").and_then(|n| n.as_str()) == Some("eth0") {
                    return addr;
                }
                if fallback.is_empty() {
                    fallback = addr;
                }
            }
        }
        return fallback;
    }
    String::new()
}

fn resolve_ssh_key(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        if p.exists() {
            return Ok(p.to_path_buf());
        }
        return Err(format!("ssh key not found: {}", p.display()));
    }
    if let Ok(p) = std::env::var("TWIN_SSH_KEY")
        && !p.is_empty()
    {
        let path = PathBuf::from(&p);
        if path.exists() {
            return Ok(path);
        }
        return Err(format!("TWIN_SSH_KEY points at a missing file: {p}"));
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let default = PathBuf::from(format!("{home}/.ssh/twin_efi"));
    if default.exists() {
        return Ok(default);
    }
    Err("no SSH key for EFI guest control: pass --ssh-key, set TWIN_SSH_KEY, or place ~/.ssh/twin_efi".to_string())
}

impl Guest {
    /// Pick the transport (`auto`: try `vx machine exec true`, fall back to SSH)
    /// and capture the machine's lab address.
    pub fn connect(
        vx: &Vx,
        machine_id: &str,
        machine_json: &Value,
        opts: &GuestOptions,
    ) -> Result<Guest, String> {
        let ip = machine_ip(machine_json);
        let transport = match opts.transport.as_str() {
            "vx" => Transport::Vx,
            "ssh" => Transport::Ssh,
            "auto" => match vx.exec(machine_id, &["true"]) {
                Ok(r) if r.status == 0 => Transport::Vx,
                _ => Transport::Ssh,
            },
            other => {
                return Err(format!(
                    "guest transport must be auto, vx or ssh; got {other:?}"
                ));
            }
        };
        let ssh_key = match transport {
            Transport::Vx => PathBuf::new(),
            Transport::Ssh => resolve_ssh_key(opts.ssh_key.as_deref())?,
        };
        if transport == Transport::Ssh && ip.is_empty() {
            return Err(format!(
                "machine {machine_id} has no network address for SSH guest control"
            ));
        }
        Ok(Guest {
            vx: vx.clone(),
            machine_id: machine_id.to_string(),
            ip,
            transport,
            ssh_key,
            ssh_user: opts.ssh_user.clone(),
        })
    }

    fn ssh_base(&self) -> Command {
        let mut cmd = Command::new("ssh");
        cmd.arg("-i")
            .arg(&self.ssh_key)
            .args([
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "ConnectTimeout=6",
                "-o",
                "LogLevel=ERROR",
                "-o",
                "BatchMode=yes",
                "-o",
                "ServerAliveInterval=5",
                "-o",
                "ServerAliveCountMax=12",
            ])
            .arg(format!("{}@{}", self.ssh_user, self.ip));
        cmd
    }

    /// Run a shell script as root inside the guest; stdout/stderr captured.
    pub fn exec(&self, script: &str) -> Result<RunResult, String> {
        match self.transport {
            Transport::Vx => self.vx.exec(&self.machine_id, &["bash", "-c", script]),
            Transport::Ssh => {
                let t0 = Instant::now();
                let mut cmd = self.ssh_base();
                cmd.arg("sudo bash -s")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                let mut child = cmd.spawn().map_err(|e| {
                    format!("cannot start ssh to {}@{}: {e}", self.ssh_user, self.ip)
                })?;
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(script.as_bytes());
                    let _ = stdin.flush();
                }
                let out = child
                    .wait_with_output()
                    .map_err(|e| format!("ssh to {} failed: {e}", self.ip))?;
                Ok(RunResult {
                    status: out.status.code().unwrap_or(-1),
                    stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                    wall_ms: t0.elapsed().as_millis() as u64,
                })
            }
        }
    }

    pub fn exec_ok(&self, script: &str) -> Result<String, String> {
        let r = self.exec(script)?;
        if r.status != 0 {
            let tail: String = r
                .stderr
                .trim()
                .chars()
                .rev()
                .take(500)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            return Err(format!("guest exec failed (exit {}): {tail}", r.status));
        }
        Ok(r.stdout)
    }

    /// Wait until the guest answers a trivial exec (SSH ready / vx exec ready).
    pub fn wait_ready(&self, timeout: Duration) -> Result<u64, String> {
        let t0 = Instant::now();
        loop {
            if let Ok(r) = self.exec("true")
                && r.status == 0
            {
                return Ok(t0.elapsed().as_millis() as u64);
            }
            if t0.elapsed() >= timeout {
                return Err(format!(
                    "guest {} ({}) did not answer within {} s via {}",
                    self.machine_id,
                    self.ip,
                    timeout.as_secs(),
                    self.transport.as_str()
                ));
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    /// Copy a local file into the guest (root-owned, mode e.g. 755).
    pub fn put_file(&self, local: &Path, remote: &str, mode: &str) -> Result<RunResult, String> {
        match self.transport {
            Transport::Vx => self.vx.fs_write(&self.machine_id, remote, local, mode),
            Transport::Ssh => {
                let t0 = Instant::now();
                let script = format!(
                    "sudo rm -f {} && sudo tee {} >/dev/null && sudo chmod {} {}",
                    sh_quote(remote),
                    sh_quote(remote),
                    mode,
                    sh_quote(remote)
                );
                let file = File::open(local)
                    .map_err(|e| format!("cannot open {}: {e}", local.display()))?;
                let mut cmd = self.ssh_base();
                cmd.arg(script)
                    .stdin(Stdio::from(file))
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped());
                let out = cmd
                    .output()
                    .map_err(|e| format!("ssh put_file to {} failed: {e}", self.ip))?;
                if !out.status.success() {
                    return Err(format!(
                        "ssh put_file failed (exit {}): {}",
                        out.status.code().unwrap_or(-1),
                        String::from_utf8_lossy(&out.stderr).trim()
                    ));
                }
                Ok(RunResult {
                    status: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                    wall_ms: t0.elapsed().as_millis() as u64,
                })
            }
        }
    }

    /// Copy a guest file out to a local path (stdout streamed straight to disk
    /// over SSH, or `vx machine fs read` on OCI).
    pub fn get_file(&self, remote: &str, local: &Path) -> Result<RunResult, String> {
        match self.transport {
            Transport::Vx => self.vx.fs_read(&self.machine_id, remote, local),
            Transport::Ssh => {
                let t0 = Instant::now();
                let file = File::create(local)
                    .map_err(|e| format!("cannot create {}: {e}", local.display()))?;
                let mut cmd = self.ssh_base();
                cmd.arg(format!("sudo cat {}", sh_quote(remote)))
                    .stdin(Stdio::null())
                    .stdout(Stdio::from(file))
                    .stderr(Stdio::piped());
                let out = cmd
                    .output()
                    .map_err(|e| format!("ssh get_file from {} failed: {e}", self.ip))?;
                if !out.status.success() {
                    return Err(format!(
                        "ssh get_file failed (exit {}): {}",
                        out.status.code().unwrap_or(-1),
                        String::from_utf8_lossy(&out.stderr).trim()
                    ));
                }
                Ok(RunResult {
                    status: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                    wall_ms: t0.elapsed().as_millis() as u64,
                })
            }
        }
    }
}

/// Run a host-side command (e.g. `sudo -n conntrack -F`, `curl`) and capture
/// stdout/stderr/exit code.
pub fn run_host(program: &str, args: &[&str]) -> Result<RunResult, String> {
    let t0 = Instant::now();
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {program} {}: {e}", args.join(" ")))?;
    Ok(RunResult {
        status: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        wall_ms: t0.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn quotes_shell_words() {
        assert_eq!(sh_quote("plain"), "'plain'");
        assert_eq!(sh_quote("it's"), "'it'\\''s'");
    }

    #[test]
    fn extracts_eth0_address_from_machine_shape() {
        let m = json!({
            "shape": {"devices": [
                {"kind": "disk", "name": "boot"},
                {"kind": "net", "name": "ens3", "address": "10.64.0.2"},
                {"kind": "net", "name": "eth0", "address": "10.64.0.3"}
            ]}
        });
        assert_eq!(machine_ip(&m), "10.64.0.3");
        assert_eq!(machine_ip(&json!({})), "");
    }
}
