# Provisioning timeline — fresh virtax v0.1.27 lab on twin-a

Generated from `results/boxd/v127/logs/v127-lab*.log` (UTC timestamps).
Command (attempt 6, successful): `./scripts/v127-lab.sh --machine twin-a.boxd --host-ip 10.45.223.14 --outside eth0 --wipe --apply --vol5 <vol5.py> --run-incident`.

## v127-lab-attempt1-failed.log

| # | Phase | Started (UTC) | Duration | Notes |
|---:|---|---|---:|---|
| 1 | Phase 1 — wipe old virtax state on twin-a.boxd | 2026-12-30T09:15:09Z | - | set -euo pipefail; sudo systemctl disable --now virtax-control virtax-worker virtax-storage virtax-ingress virtax-console virtax-single-node 2>/dev/null // true |

## v127-lab-attempt2-nf_conntrack.log

| # | Phase | Started (UTC) | Duration | Notes |
|---:|---|---|---:|---|
| 1 | Phase 1 — wipe old virtax state on twin-a.boxd | 2026-12-30T09:16:32Z | 8s | set -euo pipefail; sudo systemctl disable --now virtax-control virtax-worker virtax-storage virtax-ingress virtax-console virtax-single-node 2>/dev/null // true |
| 2 | Phase 2 — host prerequisites (kernel >= 6.17, KVM, headers, conntrack, DOCKER-USER rules) | 2026-12-30T09:16:40Z | - | set -euo pipefail; echo "== host: $(hostname) $(lsb_release -ds 2>/dev/null // head -1 /etc/os-release) kernel $(uname -r)" |

## v127-lab-attempt3-versionfile.log

| # | Phase | Started (UTC) | Duration | Notes |
|---:|---|---|---:|---|
| 1 | Phase 1 — wipe old virtax state on twin-a.boxd | 2026-12-30T09:59:27Z | 7s | set -euo pipefail; sudo systemctl disable --now virtax-control virtax-worker virtax-storage virtax-ingress virtax-console virtax-single-node 2>/dev/null // true |
| 2 | Phase 2 — host prerequisites (kernel >= 6.17, KVM, headers, conntrack, DOCKER-USER rules) | 2026-12-30T09:59:34Z | 3s | set -euo pipefail; echo "== host: $(hostname) $(lsb_release -ds 2>/dev/null // head -1 /etc/os-release) kernel $(uname -r)" |
| 3 | Phase 2b — host address and outside interface | 2026-12-30T09:59:37Z | 2s | [v127-lab 2026-12-30T09:59:39Z] resolved HOST_IP=10.45.223.14 OUTSIDE=eth0 (from: 1.1.1.1 via 10.45.0.1 dev eth0 src 10.45.223.14 uid 1000 ) |
| 4 | Phase 3 — virtax-install 0.1.27 (pinned download + sha256) | 2026-12-30T09:59:39Z | 13s | # pinned virtax-install-darwin-arm64 sha256: 71133a6de5db19d456b679b6639c0dfaf9c0e300dcefe9221bd3989546cf6f2f; Installing virtax-install 0.1.27 (darwin-arm64)... |
| 5 | Phase 4 — cluster.toml (v0.1.27) and virtax-install up | 2026-12-30T09:59:52Z | 61s | Wrote starter cluster config to cluster.toml; Edit it with your host, then run: |
| 6 | Phase 5 — API key to host (0600, via stdin), vx 0.1.27, cluster verification | 2026-12-30T10:00:53Z | - | 600 /home/boxd/.virtax-api-key; HOST_IP=10.45.223.14 |

## v127-lab-attempt4-stale-local-state.log

| # | Phase | Started (UTC) | Duration | Notes |
|---:|---|---|---:|---|
| 1 | Phase 1 — wipe old virtax state on twin-a.boxd | 2026-12-30T10:02:39Z | 12s | set -euo pipefail; sudo systemctl disable --now virtax-control virtax-worker virtax-storage virtax-ingress virtax-console virtax-single-node 2>/dev/null // true |
| 2 | Phase 2 — host prerequisites (kernel >= 6.17, KVM, headers, conntrack, DOCKER-USER rules) | 2026-12-30T10:02:51Z | 4s | set -euo pipefail; echo "== host: $(hostname) $(lsb_release -ds 2>/dev/null // head -1 /etc/os-release) kernel $(uname -r)" |
| 3 | Phase 2b — host address and outside interface | 2026-12-30T10:02:55Z | 2s | [v127-lab 2026-12-30T10:02:57Z] resolved HOST_IP=10.45.223.14 OUTSIDE=eth0 (from: 1.1.1.1 via 10.45.0.1 dev eth0 src 10.45.223.14 uid 1000 ) |
| 4 | Phase 3 — virtax-install 0.1.27 (pinned download + sha256) | 2026-12-30T10:02:57Z | 0s | # pinned virtax-install-darwin-arm64 sha256: 71133a6de5db19d456b679b6639c0dfaf9c0e300dcefe9221bd3989546cf6f2f; # virtax-install already present with the pinned sha256; skipping download |
| 5 | Phase 4 — cluster.toml (v0.1.27) and virtax-install up | 2026-12-30T10:02:57Z | - | # cluster.toml already exists in /Users/Apple/virtax-one-v127; patching idempotently; # patch cluster.toml (idempotent, python3): |

## v127-lab-attempt5-scenario-stdin.log

| # | Phase | Started (UTC) | Duration | Notes |
|---:|---|---|---:|---|
| 1 | Phase 1 — wipe old virtax state on twin-a.boxd | 2026-12-30T10:03:54Z | 7s | set -euo pipefail; sudo systemctl disable --now virtax-control virtax-worker virtax-storage virtax-ingress virtax-console virtax-single-node 2>/dev/null // true |
| 2 | Phase 2 — host prerequisites (kernel >= 6.17, KVM, headers, conntrack, DOCKER-USER rules) | 2026-12-30T10:04:01Z | 3s | set -euo pipefail; echo "== host: $(hostname) $(lsb_release -ds 2>/dev/null // head -1 /etc/os-release) kernel $(uname -r)" |
| 3 | Phase 2b — host address and outside interface | 2026-12-30T10:04:04Z | 2s | [v127-lab 2026-12-30T10:04:06Z] resolved HOST_IP=10.45.223.14 OUTSIDE=eth0 (from: 1.1.1.1 via 10.45.0.1 dev eth0 src 10.45.223.14 uid 1000 ) |
| 4 | Phase 3 — virtax-install 0.1.27 (pinned download + sha256) | 2026-12-30T10:04:06Z | 1s | # pinned virtax-install-darwin-arm64 sha256: 71133a6de5db19d456b679b6639c0dfaf9c0e300dcefe9221bd3989546cf6f2f; # virtax-install already present with the pinned sha256; skipping download |
| 5 | Phase 4 — cluster.toml (v0.1.27) and virtax-install up | 2026-12-30T10:04:07Z | 59s | # cluster.toml already exists in /Users/Apple/virtax-one-v127; patching idempotently; # patch cluster.toml (idempotent, python3): |
| 6 | Phase 5 — API key to host (0600, via stdin), vx 0.1.27, cluster verification | 2026-12-30T10:05:06Z | 9s | 600 /home/boxd/.virtax-api-key; HOST_IP=10.45.223.14 |
| 7 | Phase 6 — archive repository to host, rustup, cargo build --release | 2026-12-30T10:05:15Z | 39s | # repo /Users/Apple/.capy/work/wt-v127lab HEAD 4bfe8fae05630b04c9d980cab1169dd0ad43ee26; REPO_HEAD=4bfe8fae05630b04c9d980cab1169dd0ad43ee26 |
| 8 | Phase 7 — analysis tools (setup-efi-tools.sh + AVML 0.22.0, YARA 4.6.0, YARA-X 1.25.0, twin-memcap 1.0.0) | 2026-12-30T10:05:54Z | 101s | REPO_HEAD=4bfe8fae05630b04c9d980cab1169dd0ad43ee26; AVML_VERSION=0.22.0 |
| 9 | Phase 7b — vol5.py (OCI LA57 analysis only; the EFI incident does not need it) | 2026-12-30T10:07:35Z | 4s | # vol5.py: /Users/Apple/Desktop/virtax-twin/evidence/gate-f/vol5.py sha256=09051f9f629772855484624afadfdbe6325ef80c494c45768159a90ce3da73b6; # matches recorded 09051f9f629772855484624afadfdbe6325ef80c494c45768159a90ce3da73b6 |
| 10 | Phase 8a — EFI image, seed, scenario inputs, local HTTP server | 2026-12-30T10:07:39Z | 25s | AVML_VERSION=0.22.0; set -euo pipefail |
| 11 | Phase 8b — expose host :18080 with a boxd raw proxy (laptop) | 2026-12-30T10:08:04Z | 2s | {"dns":"twin-a.boxd.sh","protocol":"tcp","public_port":41198,"vm_name":"twin-a","vm_port":18080}; HTTP/1.0 200 OK |
| 12 | Phase 8c — efi-scenario-up.sh and p1-setup-scenario.sh | 2026-12-30T10:08:06Z | 199s | HOST_IP=10.45.223.14; IMAGE_BASE_URL=http://twin-a.boxd.sh:41198 |
| 13 | Phase 8d — stop the HTTP server and remove the boxd raw proxy | 2026-12-30T10:11:25Z | 3s | █ removed forward on port 18080 for twin-a |
| 14 | Phase 9 — one anchored incident (twin incident --scenario dvwa-beacon --replay-runs 1; cold-boot proof on) | 2026-12-30T10:11:28Z | - | HOST_IP=10.45.223.14; set -euo pipefail |

## v127-lab.log

| # | Phase | Started (UTC) | Duration | Notes |
|---:|---|---|---:|---|
| 1 | Phase 1 — wipe old virtax state on twin-a.boxd | 2026-12-30T10:12:30Z | 14s | set -euo pipefail; sudo systemctl disable --now virtax-control virtax-worker virtax-storage virtax-ingress virtax-console virtax-single-node 2>/dev/null // true |
| 2 | Phase 2 — host prerequisites (kernel >= 6.17, KVM, headers, conntrack, DOCKER-USER rules) | 2026-12-30T10:12:44Z | 3s | set -euo pipefail; echo "== host: $(hostname) $(lsb_release -ds 2>/dev/null // head -1 /etc/os-release) kernel $(uname -r)" |
| 3 | Phase 2b — host address and outside interface | 2026-12-30T10:12:47Z | 2s | [v127-lab 2026-12-30T10:12:49Z] resolved HOST_IP=10.45.223.14 OUTSIDE=eth0 (from: 1.1.1.1 via 10.45.0.1 dev eth0 src 10.45.223.14 uid 1000 ) |
| 4 | Phase 3 — virtax-install 0.1.27 (pinned download + sha256) | 2026-12-30T10:12:49Z | 3s | # pinned virtax-install-darwin-arm64 sha256: 71133a6de5db19d456b679b6639c0dfaf9c0e300dcefe9221bd3989546cf6f2f; # virtax-install already present with the pinned sha256; skipping download |
| 5 | Phase 4 — cluster.toml (v0.1.27) and virtax-install up | 2026-12-30T10:12:52Z | 59s | # cluster.toml already exists in /Users/Apple/virtax-one-v127; patching idempotently; # patch cluster.toml (idempotent, python3): |
| 6 | Phase 5 — API key to host (0600, via stdin), vx 0.1.27, cluster verification | 2026-12-30T10:13:51Z | 10s | 600 /home/boxd/.virtax-api-key; HOST_IP=10.45.223.14 |
| 7 | Phase 6 — archive repository to host, rustup, cargo build --release | 2026-12-30T10:14:01Z | 40s | # repo /Users/Apple/.capy/work/wt-v127lab HEAD 6aeb9d5c873c4af64d07b296b954372b76a94ec4; REPO_HEAD=6aeb9d5c873c4af64d07b296b954372b76a94ec4 |
| 8 | Phase 7 — analysis tools (setup-efi-tools.sh + AVML 0.22.0, YARA 4.6.0, YARA-X 1.25.0, twin-memcap 1.0.0) | 2026-12-30T10:14:41Z | 98s | REPO_HEAD=6aeb9d5c873c4af64d07b296b954372b76a94ec4; AVML_VERSION=0.22.0 |
| 9 | Phase 7b — vol5.py (OCI LA57 analysis only; the EFI incident does not need it) | 2026-12-30T10:16:19Z | 4s | # vol5.py: /Users/Apple/Desktop/virtax-twin/evidence/gate-f/vol5.py sha256=09051f9f629772855484624afadfdbe6325ef80c494c45768159a90ce3da73b6; # matches recorded 09051f9f629772855484624afadfdbe6325ef80c494c45768159a90ce3da73b6 |
| 10 | Phase 8a — EFI image, seed, scenario inputs, local HTTP server | 2026-12-30T10:16:23Z | 19s | AVML_VERSION=0.22.0; set -euo pipefail |
| 11 | Phase 8b — expose host :18080 with a boxd raw proxy (laptop) | 2026-12-30T10:16:42Z | 2s | {"dns":"twin-a.boxd.sh","protocol":"tcp","public_port":54579,"vm_name":"twin-a","vm_port":18080}; HTTP/1.0 200 OK |
| 12 | Phase 8c — efi-scenario-up.sh and p1-setup-scenario.sh | 2026-12-30T10:16:44Z | 303s | HOST_IP=10.45.223.14; IMAGE_BASE_URL=http://twin-a.boxd.sh:54579 |
| 13 | Phase 8d — stop the HTTP server and remove the boxd raw proxy | 2026-12-30T10:21:47Z | 3s | █ removed forward on port 18080 for twin-a |
| 14 | Phase 9 — one anchored incident (twin incident --scenario dvwa-beacon --replay-runs 1; cold-boot proof on) | 2026-12-30T10:21:50Z | 312s | HOST_IP=10.45.223.14; set -euo pipefail |
| 15 | Phase 10 — final verification (versions, hashes, services, leader log) | 2026-12-30T10:27:02Z | 3s | HOST_IP=10.45.223.14; VERSION=0.1.27 |
| 16 | Done | 2026-12-30T10:27:05Z | - | v0.1.27 lab provisioned on twin-a.boxd. Preflight: ~/v127-preflight/, scenario: ~/p1/state.env, results staging: ~/v127/; Next: follow docs/hardening-verification.md (items P0..I) on this fresh lab. |

Total wall time reported by script: **875s**

## Host deviations during provisioning (recorded in `environment.txt`)

- boxd VM kernel is `6.18.0-boxd7` (a boxd reboot upgraded it from boxd6). boxd6 had `# CONFIG_NF_CT_NETLINK is not set` and blocked the v0.1.27 install; boxd7 has `CONFIG_NF_CT_NETLINK=y` builtin (preflight accepts builtin or module).
- After the boxd reboot, `ssh.socket` was unmasked/enabled (`ssh.service` requires it) and `systemd-networkd` was enabled with static `/etc/systemd/network/10-eth0.network` (10.45.223.14/16, gw 10.45.0.1) to restore host reachability.
- `kvm_amd` was added to `/etc/modules-load.d/kvm.conf`.
- Attempt 1 failed because an orphan `virtax-vmm` held the old `virtax_host` module (fixed in scripts/v127-lab.sh: wipe kills orphan vmm and removes `/run/virtax` + `~/virtax-twin-src`).
- Attempt 2 failed because boxd6 lacked `nf_conntrack_netlink` (fixed by boxd7; script now accepts builtin or module).
- Attempt 3 failed parsing the 0.1.27 node version files (multiline `0.1.27` + sha256 manifest; fixed to compare line 1).
- Attempt 4 failed because the local `~/virtax-one-v127/.virtax-state` held the old cluster operator key (fixed: `--wipe` removes local `.virtax-state` so `up` mints a fresh key).
- Attempt 5 failed at phase 9 because `efi-scenario-up.sh`'s inner `ssh` calls consumed the rest of the `bash -s` script from stdin, so `p1-setup-scenario.sh` never ran (fixed: redirect stdin of both helpers to `/dev/null` in scripts/v127-lab.sh). Attempt 5 log kept.

