#!/usr/bin/env bash
# scripts/v127-lab.sh — provision a fresh virtax v0.1.27 isolated lab on a boxd machine.
#
# Dry-run by default: prints every command, makes no ssh or network call, and changes
# nothing. Pass --apply to execute. The host must be clean; pass --wipe to wipe old
# virtax state and lab directories first (required for a fresh v0.1.27 lab).
#
# Full recipe and rationale: docs/v0.1.27-lab.md. Verification checklist to run on the
# finished lab: docs/hardening-verification.md. Never prints secrets: the API key is
# copied to the host via stdin with umask 077. Nothing is pushed or committed.
set -euo pipefail

# ---------------------------------------------------------------------------
# Pinned values (v0.1.27, release 2026-12-30T01:11:28Z)
# ---------------------------------------------------------------------------
VERSION_PINNED="0.1.27"
RELEASE_COMMIT_PREFIX="8b14ca6"
CLUSTER_BUILD="c4473dc9b62ba4b2"
RULES_EXPECTED="15"
HOST_MODULE_SOURCE="3e0e4824860261181ae1f0ac42622632d3787df7dc1b79e33959c40934783ec7"
MANIFEST_SHA="888a26a306494d219105eb9e7c6469098f666bdeb050ae4ed48c004d23a263ed"
SHA256SUMS_SHA="fb4ce89289288e3e00716a6a765e964d38b2868724fa990170ef9a9a20b11e4c"
INSTALL_SHA_DARWIN_ARM64="71133a6de5db19d456b679b6639c0dfaf9c0e300dcefe9221bd3989546cf6f2f"
INSTALL_SHA_LINUX_X86_64="8effa1890d49fe3a1490805761eccfdb0b20040fc9b2c67538a7976b8d211bdd"
INSTALL_SHA_LINUX_AARCH64="9c015de681dd0b80ff262bee30dec314dfa13db3aca1e496a3a1642defee1095"
AVML_VERSION="0.22.0"
AVML_TARBALL_SHA="8566ffc3459dc4f504d9c50859d8f8ae459dc970a4a1333d93f28cd24937a584"
AVML_BIN_SHA="8da126983e6c31508b3cd09d180799eacfa61f4933f3c0bc44d57570e264ecc4"
YARA_VERSION="4.6.0"
YARA_TARBALL_SHA="61ab80084e3f83e1b73a95057058e2ae1db5f87f291e32654e191d410297f0e5"
YARA_BIN_SHA="ddb0887c8c5904b59d31f2d0ac4e3b758d4b54d3903527427b6cf64d2ecfa704"
YARA_X_VERSION="1.25.0"
YARA_X_TARBALL_SHA="d41f47bf8f22fd68c70ca4d72c1d26276a81b247b23afb48acc19944ac2a3cd8"
YARA_X_BIN_SHA="5f50312c9f838956eff6c394fdcc6b684c9f4c50718e8086baccbb79871644f3"
MEMCAP_VERSION="1.0.0"
MEMCAP_SRC_SHA="4fe66355d8295250745e96cdb2ec019c277ff0b6fe4b40186f8be06e10398c10"
MEMCAP_BIN_SHA="1507377d85f362a92abaf0942c07bc4ad43813c1a2bdaf2eeed8f0746923f74f"
VOL5_SHA="09051f9f629772855484624afadfdbe6325ef80c494c45768159a90ce3da73b6"
MOCK_C2_SHA="1c2260bb8020e2895b9262b3a28682a375b01eb9c82100018c8a88e235d53443"
RULES_SHA="76aa63d9cffaaf09781155c37142808b3a10006d69b3d828850dcaef36f8e8d0"
DVWA_SHA_PREFIX="83a79f2e"

# ---------------------------------------------------------------------------
# Defaults and options
# ---------------------------------------------------------------------------
MACHINE="twin-a.boxd"
HOST_IP=""
OUTSIDE=""
WORK_DIR="$HOME/virtax-one-v127"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$VERSION_PINNED"
POOL_SIZE="48GiB"
BOXD_NAME=""
VOL5=""
BOXD_CLI=""
WIPE=0
APPLY=0
SKIP_TOOLS=0
SKIP_SCENARIO=0
RUN_INCIDENT=0
PROXY_ADDED=0
REACHED=0

usage() {
  cat <<'EOF'
scripts/v127-lab.sh — provision a fresh virtax v0.1.27 isolated lab on a boxd machine

Dry-run by default: prints every command, makes no ssh or network call and changes
nothing. Pass --apply to execute. The host must be clean (or pass --wipe).

Phases (see docs/v0.1.27-lab.md):
  1  wipe old virtax state (only with --wipe) or verify the host is clean and refuse if dirty
  2  host prerequisites: kernel >= 6.17, /dev/kvm, nf_conntrack_netlink, headers, jq,
     conntrack, idempotent DOCKER-USER rules for 10.64.0.0/10
  3  virtax-install 0.1.27 (pinned sha256, SHA256SUMS, manifest.json)
  4  init --example single-node, patch cluster.toml (version 0.1.27, ssh, at, blocks,
     addresses, outside, pool size), up --dry-run, up (with exact ingress-0 timeout handling)
  5  API key to host 0600 via stdin (never printed), vx 0.1.27, cluster verification
     (versions, build c4473dc9b62ba4b2, rules 15, module source, leader borrowed-point count 0)
  6  git archive repo to host, rustup, cargo build --release, hardening CLI check
  7  analysis tools: setup-efi-tools.sh, AVML 0.22.0, YARA 4.6.0, YARA-X 1.25.0,
     twin-memcap 1.0.0, vol5.py (pinned versions and sha256)
  8  EFI image + seed + scenario inputs, HTTP server + boxd raw proxy, efi-scenario-up.sh,
     p1-setup-scenario.sh, stop server and remove proxy
  9  optional: twin incident --scenario dvwa-beacon --replay-runs 1, verify --require-anchor,
     openssl ts -verify, verify_reference.py, copy case evidence without case.key/dumps
 10  final verification (versions, hashes, services, leader log); fails non-zero on mismatch

Options:
  --machine <ssh-alias>   ssh alias of the boxd host (default: twin-a.boxd)
  --host-ip <ip>          host card address for cluster.toml and VIRTAX_API
                          (default: detected on the host with `ip -4 route get 1.1.1.1`)
  --outside <iface>       worker outside interface (default: detected; boxd: eth0)
  --work-dir <dir>        local dir for virtax-install, cluster.toml, .virtax-state
                          (default: ~/virtax-one-v127)
  --repo-dir <dir>        local twin repository to archive to the host (HEAD only)
                          (default: this script's repository)
  --version <ver>         virtax release; only 0.1.27 is supported and pinned (default: 0.1.27)
  --pool-size <size>      worker local pool size (default: 48GiB)
  --boxd-name <name>      boxd VM name for the raw proxy (default: <machine> without .boxd)
  --vol5 <path>           vol5.py to copy to ~/evidence/vol5.py
                          (default: <repo>/evidence/gate-f/vol5.py, then <repo>/scripts/vol5.py)
  --wipe                  wipe old virtax state and lab dirs on the host first
  --skip-tools            skip phase 7 (analysis tools)
  --skip-scenario         skip phase 8 (EFI image/seed/scenario)
  --run-incident          run phase 9 (requires tools and scenario; not with --skip-*)
  --apply                 execute (default: dry-run, no ssh/network calls)
  -h, --help              show this help

Environment: BOXD_CLI (boxd CLI path, default ~/.local/bin/boxd then boxd on PATH).
Never prints secrets: the API key is copied via stdin with umask 077.
EOF
}

log() { printf '[v127-lab %s] %s\n' "$(date -u +%FT%TZ)" "$*"; }
die() { printf 'v127-lab: %s\n' "$*" >&2; exit 1; }
PHASE_START_EPOCH=0
SCRIPT_START_EPOCH=0
section() {
  local now
  now="$(date +%s)"
  if [ "$PHASE_START_EPOCH" -ne 0 ]; then
    printf '\n# previous phase took %ss\n' "$((now - PHASE_START_EPOCH))"
  fi
  PHASE_START_EPOCH="$now"
  printf '\n=== %s [%s] ===\n' "$*" "$(date -u +%FT%TZ)"
}

expand_path() {
  case "$1" in
    "~") printf '%s' "$HOME" ;;
    "~/"*) printf '%s' "$HOME/${1#\~/}" ;;
    *) printf '%s' "$1" ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

shell_quote() {
  local s="$1"
  case "$s" in
    *[!A-Za-z0-9._/:@=+-]*|"")
      printf "'%s'" "$(printf '%s' "$s" | sed "s/'/'\\\\''/g")"
      ;;
    *) printf '%s' "$s" ;;
  esac
}

# Print a local command and run it only with --apply.
local_run() {
  local cmd="$1"
  printf '$ %s\n' "$cmd"
  if [ "$APPLY" = 1 ]; then
    bash -c "$cmd"
  fi
}

# Print a script as `ssh <machine> bash -s <<'EOF' ... EOF` and run it over ssh only with
# --apply. Extra arguments are KEY=VALUE pairs prepended as quoted assignments.
remote_run() {
  local title="$1"
  shift
  local body prelude pair
  body="$(cat)"
  prelude=""
  for pair in "$@"; do
    prelude+="${pair%%=*}=$(shell_quote "${pair#*=}")"$'\n'
  done
  printf '\n--- %s ---\n' "$title"
  printf '$ ssh %s bash -s <<\x27EOF\x27\n' "$MACHINE"
  [ -n "$prelude" ] && printf '%s' "$prelude"
  printf '%s\n' "$body"
  printf 'EOF\n'
  if [ "$APPLY" = 1 ]; then
    ssh -o BatchMode=yes -o ConnectTimeout=20 "$MACHINE" bash -s <<<"${prelude}${body}"
  fi
}

check_sha256() {
  local file="$1" expected="$2" label="$3" got
  if [ "$APPLY" = 0 ]; then
    printf '# verify %s sha256 == %s (%s)\n' "$label" "$expected" "$file"
    return 0
  fi
  got="$(sha256_file "$file")"
  [ "$got" = "$expected" ] || die "$label sha256 mismatch for $file: expected $expected, got $got"
  printf 'sha256 %s OK (%s)\n' "$label" "$got"
}

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --machine) MACHINE="${2:?--machine needs a value}"; shift 2 ;;
      --host-ip) HOST_IP="${2:?--host-ip needs a value}"; shift 2 ;;
      --outside) OUTSIDE="${2:?--outside needs a value}"; shift 2 ;;
      --work-dir) WORK_DIR="${2:?--work-dir needs a value}"; shift 2 ;;
      --repo-dir) REPO_DIR="${2:?--repo-dir needs a value}"; shift 2 ;;
      --version) VERSION="${2:?--version needs a value}"; shift 2 ;;
      --pool-size) POOL_SIZE="${2:?--pool-size needs a value}"; shift 2 ;;
      --boxd-name) BOXD_NAME="${2:?--boxd-name needs a value}"; shift 2 ;;
      --vol5) VOL5="${2:?--vol5 needs a value}"; shift 2 ;;
      --wipe) WIPE=1; shift ;;
      --apply) APPLY=1; shift ;;
      --skip-tools) SKIP_TOOLS=1; shift ;;
      --skip-scenario) SKIP_SCENARIO=1; shift ;;
      --run-incident) RUN_INCIDENT=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) usage >&2; die "unknown option: $1" ;;
    esac
  done
}

validate_args() {
  [ "$VERSION" = "$VERSION_PINNED" ] || die "only the pinned v0.1.27 release is supported by this script (got $VERSION)"
  WORK_DIR="$(expand_path "$WORK_DIR")"
  REPO_DIR="$(expand_path "$REPO_DIR")"
  [ -n "$VOL5" ] && VOL5="$(expand_path "$VOL5")"
  [ -d "$REPO_DIR" ] || die "repo dir not found: $REPO_DIR"
  BOXD_NAME="${BOXD_NAME:-${MACHINE%.boxd}}"
  if [ -z "$BOXD_CLI" ]; then
    if [ -x "$HOME/.local/bin/boxd" ]; then
      BOXD_CLI="$HOME/.local/bin/boxd"
    elif command -v boxd >/dev/null 2>&1; then
      BOXD_CLI="$(command -v boxd)"
    else
      BOXD_CLI="$HOME/.local/bin/boxd"
    fi
  fi
  if [ "$RUN_INCIDENT" = 1 ] && { [ "$SKIP_TOOLS" = 1 ] || [ "$SKIP_SCENARIO" = 1 ]; }; then
    die "--run-incident needs the analysis tools and the staged scenario; do not combine it with --skip-tools or --skip-scenario"
  fi
  if [ "$SKIP_TOOLS" = 1 ] && [ "$SKIP_SCENARIO" = 0 ]; then
    die "--skip-tools leaves no AVML $AVML_VERSION binary in ~/bin for build-efi-image.sh; combine it with --skip-scenario or drop --skip-tools"
  fi
  if [ "$APPLY" = 0 ]; then
    [ -n "$HOST_IP" ] || HOST_IP="<HOST_IP>"
    [ -n "$OUTSIDE" ] || OUTSIDE="<OUTSIDE_IF>"
  fi
}

cleanup_on_exit() {
  local rc=$?
  if [ "$APPLY" = 1 ]; then
    if [ "$REACHED" = 1 ]; then
      ssh -o BatchMode=yes -o ConnectTimeout=10 "$MACHINE" \
        'if [ -f /tmp/p1-http.pid ]; then kill "$(cat /tmp/p1-http.pid)" 2>/dev/null || true; rm -f /tmp/p1-http.pid; fi' \
        >/dev/null 2>&1 || true
    fi
    if [ "$PROXY_ADDED" = 1 ]; then
      "$BOXD_CLI" machine proxy remove --vm "$BOXD_NAME" 18080 >/dev/null 2>&1 || true
    fi
  fi
  exit "$rc"
}

# ---------------------------------------------------------------------------
# Phase 1 — wipe (only with --wipe) or verify the host is clean
# ---------------------------------------------------------------------------
phase_wipe_or_clean() {
  if [ "$WIPE" = 1 ]; then
    section "Phase 1 — wipe old virtax state on $MACHINE"
    remote_run "wipe $MACHINE (keeps boxd VM, ssh, ~/.ssh/twin_efi, kernel and headers)" <<'EOF'
set -euo pipefail
sudo systemctl disable --now virtax-control virtax-worker virtax-storage virtax-ingress virtax-console virtax-single-node 2>/dev/null || true
# Stopping the units can leave orphan virtax-vmm processes holding virtax_host (seen on 0.1.26 -> 0.1.27 wipe);
# kill them before unloading so the module refcount drops to 0.
sudo pkill -9 -f '/usr/local/bin/virtax-vmm' 2>/dev/null || true
sleep 1
sudo rmmod virtax_host 2>/dev/null || true
sudo apt-get purge -y virtax-host-dkms 2>/dev/null || true
sudo rm -f /etc/systemd/system/virtax-*.service
sudo rm -rf /etc/systemd/system/virtax-*.service.d /etc/systemd/system/multi-user.target.wants/virtax-*
sudo systemctl daemon-reload
sudo ip netns del vx-ingress 2>/dev/null || true
sudo rm -rf /etc/virtax /var/lib/virtax /usr/local/bin/virtax-* /usr/src/virtax-host-* /var/log/virtax* /run/virtax 2>/dev/null || true
rm -rf "$HOME/virtax-twin" "$HOME/virtax-twin-src" "$HOME/p1" "$HOME/cases" "$HOME/hard" "$HOME/bin" "$HOME/tf5" \
  "$HOME/evidence" "$HOME/vol" "$HOME/.cargo" "$HOME/.rustup" "$HOME/.local/bin/vx" \
  "$HOME/.virtax-api-key" "$HOME/virtax-one"* "$HOME/v127" "$HOME/v127-preflight" 2>/dev/null || true
docker image prune -af 2>/dev/null || true
rm -rf /tmp/virtax* /tmp/twin* /tmp/mem*.lime /tmp/p1-* /tmp/avml* /tmp/yara* /tmp/v127-* 2>/dev/null || true
echo "wipe commands done"
EOF
    if [ "$APPLY" = 1 ]; then
      # The local installer state holds the old cluster's operator API key; a fresh control node
      # refuses it. Remove it so 'up' mints a new key for the fresh cluster.
      printf '
$ rm -rf %s/.virtax-state   # fresh operator API key for the fresh cluster
' "$(shell_quote "$WORK_DIR")"
      rm -rf "$WORK_DIR/.virtax-state"
    fi
  else
    section "Phase 1 — verify $MACHINE is clean (no --wipe given; refuses if dirty)"
  fi
  remote_run "verify $MACHINE is clean for a fresh v0.1.27 lab" <<'EOF'
set -uo pipefail
dirty=0
note() { echo "dirty: $*"; dirty=1; }
if systemctl list-unit-files 'virtax-*' --no-legend 2>/dev/null | grep -q .; then note "virtax systemd unit files present"; fi
if lsmod 2>/dev/null | grep -q '^virtax_host'; then note "virtax_host module loaded"; fi
if [ -e /etc/virtax ] || [ -e /var/lib/virtax ]; then note "/etc/virtax or /var/lib/virtax exists"; fi
if dpkg-query -W -f='${Status}' virtax-host-dkms 2>/dev/null | grep -q 'install ok installed'; then note "virtax-host-dkms package installed"; fi
if command -v vx >/dev/null 2>&1 || [ -x "$HOME/.local/bin/vx" ]; then note "vx installed"; fi
if [ -e "$HOME/.virtax-api-key" ]; then note "$HOME/.virtax-api-key exists"; fi
for d in "$HOME/virtax-twin" "$HOME/p1" "$HOME/cases" "$HOME/bin" "$HOME/tf5" "$HOME/evidence" "$HOME/vol" "$HOME/hard" "$HOME/v127" "$HOME/v127-preflight"; do
  if [ -e "$d" ]; then note "$d exists"; fi
done
if [ "$dirty" -ne 0 ]; then
  echo "host is not clean for a fresh lab: re-run with --wipe (or wipe it by hand per docs/v0.1.27-lab.md 3.2)" >&2
  exit 1
fi
echo "host is clean for a fresh v0.1.27 lab"
EOF
  if [ "$APPLY" = 1 ]; then
    REACHED=1
  fi
}

# ---------------------------------------------------------------------------
# Phase 2 — host prerequisites
# ---------------------------------------------------------------------------
phase_prereqs() {
  section "Phase 2 — host prerequisites (kernel >= 6.17, KVM, headers, conntrack, DOCKER-USER rules)"
  remote_run "host prerequisites" <<'EOF'
set -euo pipefail
echo "== host: $(hostname) $(lsb_release -ds 2>/dev/null || head -1 /etc/os-release) kernel $(uname -r)"
ls -l /dev/kvm
free -h | head -2
df -h / | tail -1
sudo -n true && echo "sudo-ok"

krel="$(uname -r)"
kver="${krel%%-*}"
IFS=. read -r kmaj kmin _ <<<"$kver"
if [ "$kmaj" -lt 6 ] || { [ "$kmaj" -eq 6 ] && [ "$kmin" -lt 17 ]; }; then
  echo "kernel $krel is older than 6.17 (virtax 0.1.27 needs >= 6.17); see docs/v0.1.27-lab.md section 6" >&2
  exit 1
fi
echo "kernel-ok $krel"

sudo apt-get update -qq
if [ ! -d "/lib/modules/$krel/build" ]; then
  echo "headers missing for $krel; installing linux-headers-$krel"
  sudo apt-get install -y -qq "linux-headers-$krel"
fi
[ -d "/lib/modules/$krel/build" ] || { echo "kernel headers still missing at /lib/modules/$krel/build" >&2; exit 1; }
echo "headers-ok"

# 0.1.27 needs nf_conntrack_netlink, either built in (boxd 6.18.0-boxd7+ has CONFIG_NF_CT_NETLINK=y)
# or as an installed module; check after headers so /lib/modules/$krel and the .config exist.
if modinfo nf_conntrack_netlink >/dev/null 2>&1; then
  echo "nf_conntrack_netlink-ok"
elif grep -qE '^CONFIG_NF_CT_NETLINK=(y|m)' "/usr/src/linux-headers-$krel/.config" 2>/dev/null || grep -q 'nf_conntrack_netlink' "/lib/modules/$krel/modules.builtin" 2>/dev/null; then
  echo "nf_conntrack_netlink-ok (builtin)"
else
  echo "nf_conntrack_netlink-missing (virtax-install up will refuse; see docs/v0.1.27-lab.md section 6)" >&2
  exit 1
fi

command -v jq >/dev/null 2>&1 || sudo apt-get install -y -qq jq
command -v conntrack >/dev/null 2>&1 || sudo apt-get install -y -qq conntrack || true

# Docker sets FORWARD to DROP; allow the cluster's machine addresses on the host (idempotent).
sudo iptables -C DOCKER-USER -s 10.64.0.0/10 -j ACCEPT 2>/dev/null || sudo iptables -I DOCKER-USER -s 10.64.0.0/10 -j ACCEPT
sudo iptables -C DOCKER-USER -d 10.64.0.0/10 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || sudo iptables -I DOCKER-USER -d 10.64.0.0/10 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
sudo iptables -S DOCKER-USER

ip -4 -o addr show scope global
ip route get 1.1.1.1
EOF
}

# ---------------------------------------------------------------------------
# Phase 2b — resolve host address and outside interface (detected on the host)
# ---------------------------------------------------------------------------
resolve_host_addrs() {
  section "Phase 2b — host address and outside interface"
  if [ "$APPLY" = 0 ]; then
    printf '$ ssh %s "ip -4 route get 1.1.1.1"   # -> HOST_IP=<src>, OUTSIDE=<dev> when omitted\n' "$MACHINE"
    printf '# using HOST_IP=%s OUTSIDE=%s\n' "$HOST_IP" "$OUTSIDE"
    return 0
  fi
  local route src dev
  route="$(ssh -o BatchMode=yes -o ConnectTimeout=15 "$MACHINE" 'ip -4 route get 1.1.1.1' | head -1)"
  src="$(printf '%s\n' "$route" | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)"
  dev="$(printf '%s\n' "$route" | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)"
  if [ -z "$HOST_IP" ]; then
    [ -n "$src" ] || die "could not detect host ip from 'ip -4 route get 1.1.1.1' (got: $route); pass --host-ip"
    HOST_IP="$src"
  fi
  if [ -z "$OUTSIDE" ]; then
    [ -n "$dev" ] || die "could not detect outside interface from 'ip -4 route get 1.1.1.1' (got: $route); pass --outside"
    OUTSIDE="$dev"
  fi
  log "resolved HOST_IP=$HOST_IP OUTSIDE=$OUTSIDE (from: $route)"
}

# ---------------------------------------------------------------------------
# Phase 3 — virtax-install 0.1.27 pinned download + sha256
# ---------------------------------------------------------------------------
phase_installer() {
  section "Phase 3 — virtax-install $VERSION (pinned download + sha256)"
  local installer_platform expected have
  case "$(uname -s | tr '[:upper:]' '[:lower:]'):$(uname -m)" in
    darwin:arm64) installer_platform="darwin-arm64"; expected="$INSTALL_SHA_DARWIN_ARM64" ;;
    linux:x86_64) installer_platform="linux-x86_64"; expected="$INSTALL_SHA_LINUX_X86_64" ;;
    linux:aarch64) installer_platform="linux-aarch64"; expected="$INSTALL_SHA_LINUX_AARCH64" ;;
    *) die "unsupported platform for virtax-install: $(uname -s)/$(uname -m) (supported: darwin-arm64, linux-x86_64, linux-aarch64)" ;;
  esac
  printf '# pinned virtax-install-%s sha256: %s\n' "$installer_platform" "$expected"
  local_run "mkdir -p $(shell_quote "$WORK_DIR")"
  have=""
  if [ "$APPLY" = 1 ] && [ -f "$WORK_DIR/virtax-install" ]; then
    have="$(sha256_file "$WORK_DIR/virtax-install")"
  fi
  if [ "$have" = "$expected" ]; then
    printf '# virtax-install already present with the pinned sha256; skipping download\n'
  else
    local_run "cd $(shell_quote "$WORK_DIR") && VIRTAX_VERSION=$VERSION sh -c 'curl -fsSL https://storage.googleapis.com/virtax-releases/install-virtax-install.sh | sh'"
  fi
  local_run "cd $(shell_quote "$WORK_DIR") && curl -fsSL --retry 3 -o SHA256SUMS https://storage.googleapis.com/virtax-releases/releases/$VERSION/SHA256SUMS && curl -fsSL --retry 3 -o manifest.json https://storage.googleapis.com/virtax-releases/releases/$VERSION/manifest.json"
  check_sha256 "$WORK_DIR/virtax-install" "$expected" "virtax-install"
  check_sha256 "$WORK_DIR/SHA256SUMS" "$SHA256SUMS_SHA" "SHA256SUMS"
  check_sha256 "$WORK_DIR/manifest.json" "$MANIFEST_SHA" "manifest.json"
  if [ "$APPLY" = 1 ]; then
    local sums_entry
    sums_entry="$(awk -v f="virtax-install-$installer_platform" '$2 == f || $2 == ("*" f) { print $1; exit }' "$WORK_DIR/SHA256SUMS")"
    [ -n "$sums_entry" ] || die "virtax-install-$installer_platform not listed in $WORK_DIR/SHA256SUMS"
    [ "$sums_entry" = "$expected" ] || die "SHA256SUMS lists virtax-install-$installer_platform as $sums_entry, pinned $expected"
    printf 'SHA256SUMS lists virtax-install-%s = %s (matches pin)\n' "$installer_platform" "$sums_entry"
  else
    printf '$ awk \x27$2 == "virtax-install-%s" { print $1; exit }\x27 %s/SHA256SUMS   # must equal %s\n' "$installer_platform" "$WORK_DIR" "$expected"
  fi
}

# ---------------------------------------------------------------------------
# Phase 4 — cluster.toml and virtax-install up
# ---------------------------------------------------------------------------
patch_cluster_toml() {
  printf '\n# patch cluster.toml (idempotent, python3):\n'
  printf '#   [release] version = "%s"\n' "$VERSION"
  printf '#   [cluster] ssh = "%s", at = "%s"\n' "$MACHINE" "$HOST_IP"
  printf '#   [[cluster.ranges]] blocks = ["%s/32"] (both ranges)\n' "$HOST_IP"
  printf '#   [[ingress]] addresses = ["%s"]\n' "$HOST_IP"
  printf '#   [cluster.worker] outside = "%s"\n' "$OUTSIDE"
  printf '#   [worker.storage.pools.local] size = "%s"\n' "$POOL_SIZE"
  if [ "$APPLY" = 0 ]; then
    printf '# (dry-run: cluster.toml is not written; pass --apply to write)\n'
    return 0
  fi
  command -v python3 >/dev/null 2>&1 || die "python3 is required locally to patch cluster.toml"
  python3 - "$WORK_DIR/cluster.toml" "$VERSION" "$MACHINE" "$HOST_IP" "$OUTSIDE" "$POOL_SIZE" <<'PY'
import re
import sys

path, version, ssh, at, outside, pool = sys.argv[1:7]
lines = open(path).read().splitlines()
out = []
section = None
seen = {"version": 0, "ssh": 0, "at": 0, "blocks": 0, "addresses": 0, "outside": 0, "size": 0}
for line in lines:
    s = line.strip()
    if s.startswith("["):
        section = s.split("#")[0].strip()
        out.append(line)
        continue
    m = re.match(r"^(\s*)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(.*)$", line)
    if not m:
        out.append(line)
        continue
    indent, key, eq, _rest = m.groups()
    if section == "[release]" and key == "version":
        line = f'{indent}{key}{eq}"{version}"'
        seen["version"] += 1
    elif section == "[cluster]" and key == "ssh":
        line = f'{indent}{key}{eq}"{ssh}"'
        seen["ssh"] += 1
    elif section == "[cluster]" and key == "at":
        line = f'{indent}{key}{eq}"{at}"'
        seen["at"] += 1
    elif section == "[[cluster.ranges]]" and key == "blocks":
        line = f'{indent}{key}{eq}["{at}/32"]'
        seen["blocks"] += 1
    elif section == "[[ingress]]" and key == "addresses":
        line = f'{indent}{key}{eq}["{at}"]'
        seen["addresses"] += 1
    elif section == "[cluster.worker]" and key == "outside":
        line = f'{indent}{key}{eq}"{outside}"'
        seen["outside"] += 1
    elif section == "[worker.storage.pools.local]" and key == "size":
        line = f'{indent}{key}{eq}"{pool}"'
        seen["size"] += 1
    out.append(line)

want = {"version": 1, "ssh": 1, "at": 1, "blocks": 2, "addresses": 1, "outside": 1, "size": 1}
missing = {k: v for k, v in want.items() if seen[k] != v}
if missing:
    sys.exit(f"cluster.toml patch failed: expected counts {want}, saw {seen}; mismatched keys: {sorted(missing)}")
with open(path, "w") as f:
    f.write("\n".join(out) + "\n")
print(f"patched {path}: " + ", ".join(f"{k}={seen[k]}" for k in want))
PY
  if grep -q '^version *= *"latest"' "$WORK_DIR/cluster.toml"; then
    die "cluster.toml still says version = \"latest\""
  fi
  grep -nE '^(version|ssh|at|blocks|addresses|outside|size) *=' "$WORK_DIR/cluster.toml"
}

phase_cluster() {
  section "Phase 4 — cluster.toml (v$VERSION) and virtax-install up"
  if [ "$APPLY" = 0 ]; then
    printf '$ cd %s\n' "$WORK_DIR"
    printf '$ [ -f cluster.toml ] || ./virtax-install init --example single-node\n'
  elif [ ! -f "$WORK_DIR/cluster.toml" ]; then
    printf '$ cd %s && ./virtax-install init --example single-node\n' "$WORK_DIR"
    (cd "$WORK_DIR" && ./virtax-install init --example single-node)
  else
    printf '# cluster.toml already exists in %s; patching idempotently\n' "$WORK_DIR"
  fi
  patch_cluster_toml
  local_run "cd $(shell_quote "$WORK_DIR") && ./virtax-install up cluster.toml --dry-run"
  printf '\n$ cd %s && ./virtax-install up cluster.toml\n' "$WORK_DIR"
  printf '# known boxd rough edge (0.1.26 validation, not listed fixed in 0.1.27): up may exit 1 after ~120 s with\n'
  printf '#   ingress \x27ingress-0\x27 did not listen on <ip>:7402 within 120 s ...\n'
  printf '# Continue ONLY when the output ends with that exact ingress-0 timeout AND control+worker+storage are active;\n'
  printf '# any other non-zero exit is a real failure.\n'
  if [ "$APPLY" = 1 ]; then
    local log="$WORK_DIR/up.log" rc tail_nonempty
    set +e
    (cd "$WORK_DIR" && ./virtax-install up cluster.toml 2>&1) | tee "$log"
    rc=${PIPESTATUS[0]}
    set -e
    if [ "$rc" -ne 0 ]; then
      tail_nonempty="$(grep -v '^[[:space:]]*$' "$log" | tail -n 6)"
      if printf '%s\n' "$tail_nonempty" | grep -q "ingress 'ingress-0' did not listen on .*:7402 within 120 s" \
        && ! printf '%s\n' "$tail_nonempty" | grep -E '^Error:' | grep -vq "ingress 'ingress-0' did not listen on"; then
        printf '\nvirtax-install up exited %s with the known boxd ingress-0 timeout at the end of its output; verifying control+worker+storage are active\n' "$rc"
        ssh -o BatchMode=yes "$MACHINE" 'systemctl is-active virtax-control virtax-worker virtax-storage'
      else
        die "virtax-install up failed (exit $rc) without the exact ingress-0 timeout at the end of its output; see $log"
      fi
    fi
  fi
}

# ---------------------------------------------------------------------------
# Phase 5 — API key to host (stdin, 0600), vx 0.1.27, cluster verification
# ---------------------------------------------------------------------------
phase_key_vx_verify() {
  section "Phase 5 — API key to host (0600, via stdin), vx $VERSION, cluster verification"
  local api_key="$WORK_DIR/.virtax-state/api-key" mode
  if [ "$APPLY" = 1 ]; then
    [ -f "$api_key" ] || die "API key not found at $api_key (did 'virtax-install up' finish?)"
    [ -s "$api_key" ] || die "API key file $api_key is empty"
  fi
  printf '$ ssh %s \x27umask 077 && cat > ~/.virtax-api-key\x27 < %s   # secret via stdin, never printed\n' "$MACHINE" "$api_key"
  if [ "$APPLY" = 1 ]; then
    ssh -o BatchMode=yes "$MACHINE" 'umask 077 && cat > ~/.virtax-api-key' < "$api_key"
    ssh -o BatchMode=yes "$MACHINE" 'stat -c "%a %n" ~/.virtax-api-key'
    mode="$(ssh -o BatchMode=yes "$MACHINE" 'stat -c "%a" ~/.virtax-api-key')"
    [ "$mode" = "600" ] || die "remote ~/.virtax-api-key mode is $mode (expected 600)"
  fi

  remote_run "install vx $VERSION and verify the cluster" \
    HOST_IP="$HOST_IP" VERSION="$VERSION" CLUSTER_BUILD="$CLUSTER_BUILD" \
    RULES_EXPECTED="$RULES_EXPECTED" HOST_MODULE_SOURCE="$HOST_MODULE_SOURCE" \
    RELEASE_COMMIT_PREFIX="$RELEASE_COMMIT_PREFIX" <<'EOF'
set -euo pipefail
export PATH="$HOME/.local/bin:$HOME/bin:$PATH"
if ! vx version --json 2>/dev/null | jq -e --arg v "$VERSION" --arg c "$RELEASE_COMMIT_PREFIX" '.release == $v and (.commit | startswith($c))' >/dev/null 2>&1; then
  VIRTAX_VERSION="$VERSION" sh -c 'curl -fsSL https://storage.googleapis.com/virtax-releases/install-vx.sh | sh'
fi
vx version
vx version --json
mkdir -p "$HOME/v127-preflight"
vx version --json > "$HOME/v127-preflight/vx-version.json"

export VIRTAX_API="$HOST_IP"
export VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
for role in control worker ingress; do
  # v0.1.27 writes the version on line 1 and a sha256 manifest of installed files after it
  v="$(head -n 1 "/var/lib/virtax/installed-server-version-$role")"
  echo "installed-server-version-$role=$v"
  [ "$v" = "$VERSION" ] || { echo "unexpected $role version: $v (expected $VERSION)" >&2; exit 1; }
done

modsrc="$(modinfo -F virtax_source virtax_host)"
echo "modinfo virtax_source=$modsrc"
[ "$modsrc" = "$HOST_MODULE_SOURCE" ] || { echo "host module source mismatch: $modsrc (expected $HOST_MODULE_SOURCE)" >&2; exit 1; }
echo "modinfo version=$(modinfo -F version virtax_host)"

for svc in virtax-control virtax-worker virtax-storage virtax-ingress; do
  systemctl is-active "$svc" || { echo "$svc is not active" >&2; exit 1; }
done
systemctl is-active virtax-console || true

build=""; rules=""
for _ in $(seq 1 60); do
  cv="$(vx cluster version --json 2>/dev/null || true)"
  build="$(printf '%s' "$cv" | jq -r '.build // empty' 2>/dev/null || true)"
  rules="$(printf '%s' "$cv" | jq -r '.rules // empty' 2>/dev/null || true)"
  if [ "$build" = "$CLUSTER_BUILD" ] && [ "$rules" = "$RULES_EXPECTED" ]; then break; fi
  sleep 2
done
echo "cluster build=$build rules=$rules"
[ "$build" = "$CLUSTER_BUILD" ] || { echo "cluster build mismatch: $build (expected $CLUSTER_BUILD)" >&2; exit 1; }
[ "$rules" = "$RULES_EXPECTED" ] || { echo "cluster rules mismatch: $rules (expected $RULES_EXPECTED)" >&2; exit 1; }
vx cluster version --json | tee "$HOME/v127-preflight/cluster-version.json"
vx cluster version
vx node list

borrowed="$(sudo journalctl -u virtax-control --no-pager 2>/dev/null | grep -cE 'holds memory of another machine|may hold memory of another machine' || true)"
echo "leader borrowed-point warnings=$borrowed"
[ "$borrowed" = "0" ] || { echo "leader named borrowed points on a fresh cluster ($borrowed warnings); remove the named points per docs/v0.1.27-lab.md 1.2 and re-check" >&2; exit 1; }

{
  echo "checked_at=$(date -u +%FT%TZ)"
  echo "host=$(hostname)"
  echo "kernel=$(uname -r)"
  echo "modsrc=$modsrc"
  echo "build=$build rules=$rules borrowed_warnings=$borrowed"
} > "$HOME/v127-preflight/01-cluster.txt"
EOF
}

# ---------------------------------------------------------------------------
# Phase 6 — repository archive to host, rustup, cargo build, hardening CLI check
# ---------------------------------------------------------------------------
phase_repo_build() {
  section "Phase 6 — archive repository to host, rustup, cargo build --release"
  local head dirty
  head="$(git -C "$REPO_DIR" rev-parse HEAD 2>/dev/null || printf '<REPO_HEAD>')"
  printf '# repo %s HEAD %s\n' "$REPO_DIR" "$head"
  if [ "$APPLY" = 1 ]; then
    [ "$head" != "<REPO_HEAD>" ] || die "cannot read git HEAD in $REPO_DIR"
    dirty="$(git -C "$REPO_DIR" status --porcelain --untracked-files=no)"
    [ -z "$dirty" ] || die "repo $REPO_DIR has uncommitted tracked changes; commit them so the host builds the exact commit (git status --short shows them)"
  fi
  printf '$ git -C %s archive --format=tar HEAD | ssh %s \x27rm -rf ~/virtax-twin.src && mkdir -p ~/virtax-twin.src && tar -x -C ~/virtax-twin.src\x27\n' "$(shell_quote "$REPO_DIR")" "$MACHINE"
  printf '$ ssh %s \x27rm -rf ~/virtax-twin && mv ~/virtax-twin.src ~/virtax-twin\x27\n' "$MACHINE"
  if [ "$APPLY" = 1 ]; then
    git -C "$REPO_DIR" archive --format=tar HEAD | ssh -o BatchMode=yes "$MACHINE" 'rm -rf ~/virtax-twin.src && mkdir -p ~/virtax-twin.src && tar -x -C ~/virtax-twin.src'
    ssh -o BatchMode=yes "$MACHINE" 'rm -rf ~/virtax-twin && mv ~/virtax-twin.src ~/virtax-twin'
  fi
  remote_run "rustup + cargo build --release + hardening CLI check" REPO_HEAD="$head" <<'EOF'
set -euo pipefail
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$HOME/bin:$PATH"
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
fi
# shellcheck disable=SC1091
. "$HOME/.cargo/env"
cd "$HOME/virtax-twin"
cargo build --release
mkdir -p "$HOME/v127-preflight"
printf 'repo_head=%s\n' "$REPO_HEAD" > "$HOME/v127-preflight/repo-head.txt"
{
  echo "=== twin --help"
  ./target/release/twin --help
  for sub in ledger verify contain acquire remediate incident fork capture analyze marker-check replay; do
    echo
    echo "=== twin $sub --help"
    ./target/release/twin "$sub" --help 2>&1 || true
  done
} > "$HOME/v127-preflight/cli.txt" 2>&1
./target/release/twin ledger anchor --help >/dev/null 2>&1 || { echo "twin ledger anchor missing: the hardening commit is not in the archive (repo HEAD $REPO_HEAD)" >&2; exit 1; }
for pat in --isolate --require-anchor --yara-x --memcap; do
  grep -q -- "$pat" "$HOME/v127-preflight/cli.txt" || { echo "twin help lacks hardening flag $pat: the hardening commit is not in the archive (repo HEAD $REPO_HEAD)" >&2; exit 1; }
done
sha256sum ./target/release/twin | tee "$HOME/v127-preflight/twin-binary.txt"
echo "twin built from $REPO_HEAD; CLI help saved to ~/v127-preflight/cli.txt"
EOF
}

# ---------------------------------------------------------------------------
# Phase 7 — analysis tools (pinned versions and hashes)
# ---------------------------------------------------------------------------
phase_tools() {
  section "Phase 7 — analysis tools (setup-efi-tools.sh + AVML $AVML_VERSION, YARA $YARA_VERSION, YARA-X $YARA_X_VERSION, twin-memcap $MEMCAP_VERSION)"
  remote_run "install pinned analysis tools" \
    REPO_HEAD="$(git -C "$REPO_DIR" rev-parse HEAD 2>/dev/null || printf '<REPO_HEAD>')" \
    AVML_VERSION="$AVML_VERSION" AVML_TARBALL_SHA="$AVML_TARBALL_SHA" AVML_BIN_SHA="$AVML_BIN_SHA" \
    YARA_VERSION="$YARA_VERSION" YARA_TARBALL_SHA="$YARA_TARBALL_SHA" YARA_BIN_SHA="$YARA_BIN_SHA" \
    YARA_X_VERSION="$YARA_X_VERSION" YARA_X_TARBALL_SHA="$YARA_X_TARBALL_SHA" YARA_X_BIN_SHA="$YARA_X_BIN_SHA" \
    MEMCAP_VERSION="$MEMCAP_VERSION" MEMCAP_SRC_SHA="$MEMCAP_SRC_SHA" MEMCAP_BIN_SHA="$MEMCAP_BIN_SHA" <<'EOF'
set -euo pipefail
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$HOME/bin:$PATH"
mkdir -p "$HOME/bin" "$HOME/v127-preflight"
cd "$HOME/virtax-twin"

# Base toolchain: dwarf2json 0.9.0, Volatility 3 2.28.2, Debian 6.12.122 dbgsym ISF,
# apt yara 4.5.0 (replaced below) and AVML 0.21.0 (replaced below).
scripts/setup-efi-tools.sh

# AVML 0.22.0 built from source (v0.22.0 publishes no Linux binary asset).
if [ ! -x "$HOME/bin/avml" ] || ! "$HOME/bin/avml" --version 2>/dev/null | grep -q "$AVML_VERSION"; then
  sudo apt-get install -y -qq musl-dev musl-tools musl
  rustup target add x86_64-unknown-linux-musl
  curl -fsSL --retry 3 -o /tmp/avml-0.22.0.tar.gz https://github.com/microsoft/avml/archive/refs/tags/v0.22.0.tar.gz
  echo "$AVML_TARBALL_SHA  /tmp/avml-0.22.0.tar.gz" | sha256sum -c -
  rm -rf /tmp/avml-0.22.0
  tar -xzf /tmp/avml-0.22.0.tar.gz -C /tmp
  (cd /tmp/avml-0.22.0 && cargo build --release --target x86_64-unknown-linux-musl)
  install -m 755 /tmp/avml-0.22.0/target/x86_64-unknown-linux-musl/release/avml "$HOME/bin/avml"
fi
avml_ver="$("$HOME/bin/avml" --version | head -1)"
avml_sha="$(sha256sum "$HOME/bin/avml" | awk '{print $1}')"
echo "avml: $avml_ver sha256=$avml_sha"
printf '%s' "$avml_ver" | grep -q "$AVML_VERSION" || { echo "AVML is not $AVML_VERSION: $avml_ver" >&2; exit 1; }
if [ "$avml_sha" != "$AVML_BIN_SHA" ]; then
  echo "NOTE: AVML binary sha256 $avml_sha differs from the HOME-332 host build $AVML_BIN_SHA (rustc toolchain); record the measured hash in the ledger/preflight and use it in claims"
fi

# YARA 4.6.0 built from source (v4.6.0 publishes only Windows binaries).
if [ ! -x "$HOME/bin/yara" ] || ! "$HOME/bin/yara" --version 2>/dev/null | grep -q "^$YARA_VERSION"; then
  sudo apt-get install -y -qq autoconf automake libtool make gcc pkg-config libjansson-dev libssl-dev bison
  curl -fsSL --retry 3 -o /tmp/yara-4.6.0.tar.gz https://github.com/VirusTotal/yara/archive/refs/tags/v4.6.0.tar.gz
  echo "$YARA_TARBALL_SHA  /tmp/yara-4.6.0.tar.gz" | sha256sum -c -
  rm -rf /tmp/yara-4.6.0
  tar -xzf /tmp/yara-4.6.0.tar.gz -C /tmp
  (cd /tmp/yara-4.6.0 && ./bootstrap.sh && ./configure --disable-cuckoo --disable-magic && make -j"$(nproc)")
  install -m 755 /tmp/yara-4.6.0/yara "$HOME/bin/yara"
fi
yara_ver="$("$HOME/bin/yara" --version | head -1)"
yara_sha="$(sha256sum "$HOME/bin/yara" | awk '{print $1}')"
echo "yara: $yara_ver sha256=$yara_sha"
[ "$yara_ver" = "$YARA_VERSION" ] || { echo "YARA is not $YARA_VERSION: $yara_ver" >&2; exit 1; }
if [ "$yara_sha" != "$YARA_BIN_SHA" ]; then
  echo "NOTE: YARA binary sha256 $yara_sha differs from the HOME-332 host build $YARA_BIN_SHA (compiler/flags); record the measured hash in the ledger/preflight and use it in claims"
fi

# YARA-X 1.25.0 official release binary (pinned sha256, must match).
if [ ! -x "$HOME/bin/yr" ] || ! "$HOME/bin/yr" --version 2>/dev/null | grep -q "$YARA_X_VERSION"; then
  curl -fsSL --retry 3 -o /tmp/yara-x-1.25.0.tar.gz https://github.com/VirusTotal/yara-x/releases/download/v1.25.0/yara-x-v1.25.0-x86_64-unknown-linux-gnu.tar.gz
  echo "$YARA_X_TARBALL_SHA  /tmp/yara-x-1.25.0.tar.gz" | sha256sum -c -
  rm -rf /tmp/yara-x-1.25.0 && mkdir -p /tmp/yara-x-1.25.0
  tar -xzf /tmp/yara-x-1.25.0.tar.gz -C /tmp/yara-x-1.25.0
  install -m 755 /tmp/yara-x-1.25.0/yr "$HOME/bin/yr"
fi
yr_ver="$("$HOME/bin/yr" --version | head -1)"
yr_sha="$(sha256sum "$HOME/bin/yr" | awk '{print $1}')"
echo "yr: $yr_ver sha256=$yr_sha"
printf '%s' "$yr_ver" | grep -q "$YARA_X_VERSION" || { echo "YARA-X is not $YARA_X_VERSION: $yr_ver" >&2; exit 1; }
[ "$yr_sha" = "$YARA_X_BIN_SHA" ] || { echo "YARA-X binary sha256 mismatch: expected $YARA_X_BIN_SHA, got $yr_sha" >&2; exit 1; }

# twin-memcap 1.0.0 built from the archived repository.
[ -x "$HOME/virtax-twin/tools/twin-memcap/build.sh" ] || { echo "tools/twin-memcap/build.sh missing from the archived repo (repo HEAD $REPO_HEAD); twin-memcap $MEMCAP_VERSION is required" >&2; exit 1; }
memcap_src="$(sha256sum "$HOME/virtax-twin/tools/twin-memcap/twin_memcap.c" | awk '{print $1}')"
memcap_sha="$(sha256sum "$HOME/bin/twin-memcap" 2>/dev/null | awk '{print $1}' || true)"
if [ ! -x "$HOME/bin/twin-memcap" ] || [ "$memcap_sha" != "$MEMCAP_BIN_SHA" ]; then
  (cd "$HOME/virtax-twin/tools/twin-memcap" && ./build.sh "$HOME/bin/twin-memcap")
fi
memcap_ver="$("$HOME/bin/twin-memcap" --version)"
memcap_sha="$(sha256sum "$HOME/bin/twin-memcap" | awk '{print $1}')"
echo "twin-memcap: $memcap_ver sha256=$memcap_sha (source sha256=$memcap_src)"
printf '%s' "$memcap_ver" | grep -q "$MEMCAP_VERSION" || { echo "twin-memcap is not $MEMCAP_VERSION: $memcap_ver" >&2; exit 1; }
if [ "$memcap_src" = "$MEMCAP_SRC_SHA" ]; then
  [ "$memcap_sha" = "$MEMCAP_BIN_SHA" ] || { echo "twin-memcap sha256 mismatch for the pinned source: expected $MEMCAP_BIN_SHA, got $memcap_sha" >&2; exit 1; }
else
  echo "NOTE: twin_memcap.c sha256 $memcap_src differs from the WIP pin $MEMCAP_SRC_SHA (HOME-332 changed it before landing); recording measured binary sha $memcap_sha and leaving the pin to update"
fi

{
  echo "== tools $(date -u +%FT%TZ) repo_head=$REPO_HEAD"
  echo "avml: $avml_ver sha256=$avml_sha"
  echo "yara: $yara_ver sha256=$yara_sha"
  echo "yr: $yr_ver sha256=$yr_sha"
  echo "twin-memcap: $memcap_ver sha256=$memcap_sha source=$memcap_src"
  "$HOME/bin/dwarf2json" --version; sha256sum "$HOME/bin/dwarf2json"
  "$HOME/tf5/venv/bin/pip" show volatility3 | grep -E '^(Name|Version):'
  sha256sum "$HOME/tf5/isf/6.12.122+deb13-cloud-amd64.json"
} | tee "$HOME/v127-preflight/02-tools.txt"
EOF
}

phase_vol5() {
  section "Phase 7b — vol5.py (OCI LA57 analysis only; the EFI incident does not need it)"
  local src="$VOL5" sha cand
  if [ -z "$src" ]; then
    for cand in "$REPO_DIR/evidence/gate-f/vol5.py" "$REPO_DIR/scripts/vol5.py"; do
      if [ -f "$cand" ]; then
        src="$cand"
        break
      fi
    done
  fi
  if [ -z "$src" ] || [ ! -f "$src" ]; then
    printf '# vol5.py not found (looked at %s/evidence/gate-f/vol5.py and %s/scripts/vol5.py; pass --vol5 <path>)\n' "$REPO_DIR" "$REPO_DIR"
    printf '# OCI `twin analyze --path oci` needs it; the EFI incident and cold-boot proof use stock Vol3 and do not.\n'
    return 0
  fi
  sha="$(sha256_file "$src")"
  printf '# vol5.py: %s sha256=%s\n' "$src" "$sha"
  if [ "$sha" = "$VOL5_SHA" ]; then
    printf '# matches recorded %s\n' "$VOL5_SHA"
  else
    printf '# NOTE: differs from the recorded %s (HOME-332 may have updated it); record the measured hash\n' "$VOL5_SHA"
  fi
  printf '$ ssh %s \x27mkdir -p ~/evidence && cat > ~/evidence/vol5.py\x27 < %s\n' "$MACHINE" "$src"
  if [ "$APPLY" = 1 ]; then
    ssh -o BatchMode=yes "$MACHINE" 'mkdir -p ~/evidence && cat > ~/evidence/vol5.py' < "$src"
    ssh -o BatchMode=yes "$MACHINE" 'sha256sum ~/evidence/vol5.py'
  fi
}

# ---------------------------------------------------------------------------
# Phase 8 — EFI image, seed, scenario staging and bring-up
# ---------------------------------------------------------------------------
phase_scenario() {
  section "Phase 8a — EFI image, seed, scenario inputs, local HTTP server"
  remote_run "stage EFI image, seed and scenario inputs" AVML_VERSION="$AVML_VERSION" <<'EOF'
set -euo pipefail
export PATH="$HOME/.local/bin:$HOME/bin:$PATH"
cd "$HOME/virtax-twin"
mkdir -p "$HOME/p1/www" "$HOME/p1/bin" "$HOME/p1/scenario/mock_c2" "$HOME/p1/scenario/persistence" "$HOME/p1/out/logs" "$HOME/v127-preflight"

if [ ! -f "$HOME/p1/www/debian-13-efi.raw" ]; then
  if [ ! -f "$HOME/p1/www/debian-13-genericcloud-amd64.raw" ]; then
    echo "downloading Debian 13 genericcloud raw image"
    curl -fsSL --retry 3 -o "$HOME/p1/www/debian-13-genericcloud-amd64.raw" https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.raw
  fi
  curl -fsSL https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS | grep 'debian-13-genericcloud-amd64.raw' | (cd "$HOME/p1/www" && sha512sum -c -)
  echo "baking EFI image with AVML $AVML_VERSION"
  sudo scripts/build-efi-image.sh "$HOME/p1/www/debian-13-genericcloud-amd64.raw" "$HOME/bin/avml" scripts/efi-collector.sh
  mv "$HOME/p1/www/debian-13-genericcloud-amd64.raw" "$HOME/p1/www/debian-13-efi.raw"
fi

if [ ! -f "$HOME/.ssh/twin_efi" ]; then
  ssh-keygen -t ed25519 -f "$HOME/.ssh/twin_efi" -N '' -C twin-efi
fi
if [ ! -f "$HOME/.ssh/twin_efi.pub" ]; then
  ssh-keygen -y -f "$HOME/.ssh/twin_efi" > "$HOME/.ssh/twin_efi.pub"
fi
if [ ! -f "$HOME/p1/www/seed.iso" ]; then
  scripts/build-efi-seed.sh "$HOME/.ssh/twin_efi.pub" "$HOME/p1/www/seed.iso"
fi

cp scenario/mock_c2/mock_c2.py "$HOME/p1/scenario/mock_c2/"
cp scenario/persistence/persistence.sh "$HOME/p1/scenario/persistence/"
if [ ! -x "$HOME/p1/bin/beacon" ]; then
  make -C scenario/beacon
  cp scenario/beacon/beacon "$HOME/p1/bin/beacon"
fi
if [ ! -f "$HOME/p1/dvwa-2.5.tar.gz" ]; then
  curl -fsSL --retry 3 -o "$HOME/p1/dvwa-2.5.tar.gz" https://github.com/digininja/DVWA/archive/refs/tags/2.5.tar.gz
fi

mock_sha=$(sha256sum "$HOME/p1/scenario/mock_c2/mock_c2.py" | awk '{print $1}')
[ "$mock_sha" = "1c2260bb8020e2895b9262b3a28682a375b01eb9c82100018c8a88e235d53443" ] || { echo "mock_c2.py sha256 mismatch: $mock_sha" >&2; exit 1; }
rules_sha=$(sha256sum scenario/rules/twin_beacon.yar | awk '{print $1}')
[ "$rules_sha" = "76aa63d9cffaaf09781155c37142808b3a10006d69b3d828850dcaef36f8e8d0" ] || { echo "twin_beacon.yar sha256 mismatch: $rules_sha" >&2; exit 1; }
dvwa_sha=$(sha256sum "$HOME/p1/dvwa-2.5.tar.gz" | awk '{print $1}')
case "$dvwa_sha" in
  83a79f2e*) echo "dvwa-2.5.tar.gz sha256 $dvwa_sha (matches recorded 83a79f2e...)" ;;
  *) echo "NOTE: dvwa-2.5.tar.gz sha256 $dvwa_sha differs from the recorded 83a79f2e...; record the measured hash" ;;
esac

{
  echo "== scenario inputs $(date -u +%FT%TZ)"
  sha256sum "$HOME/p1/www/debian-13-efi.raw" "$HOME/p1/www/seed.iso" "$HOME/p1/bin/beacon" "$HOME/p1/dvwa-2.5.tar.gz" "$HOME/p1/scenario/mock_c2/mock_c2.py" "$HOME/p1/scenario/persistence/persistence.sh" scenario/rules/twin_beacon.yar
  echo "avml_in_image=$("$HOME/bin/avml" --version)"
} | tee "$HOME/v127-preflight/03-scenario.txt"

cd "$HOME/p1/www"
if [ -f /tmp/p1-http.pid ] && kill -0 "$(cat /tmp/p1-http.pid)" 2>/dev/null; then
  echo "http server already running (pid $(cat /tmp/p1-http.pid))"
else
  nohup python3 -m http.server 18080 --bind 0.0.0.0 >/tmp/p1-http.log 2>&1 &
  echo $! > /tmp/p1-http.pid
fi
sleep 1
curl -fsSI http://127.0.0.1:18080/seed.iso | head -1
echo "http server on :18080 pid $(cat /tmp/p1-http.pid)"
EOF

  section "Phase 8b — expose host :18080 with a boxd raw proxy (laptop)"
  printf '$ %s machine proxy add --vm %s --port 18080 --raw --json\n' "$BOXD_CLI" "$BOXD_NAME"
  local image_base_url="http://<PROXY_DNS>:<PUBLIC_PORT>" proxy_json dns port head1
  if [ "$APPLY" = 1 ]; then
    [ -x "$BOXD_CLI" ] || die "boxd CLI not found at $BOXD_CLI (set BOXD_CLI or put boxd on PATH)"
    command -v jq >/dev/null 2>&1 || die "jq is required locally to parse the boxd proxy output"
    proxy_json="$("$BOXD_CLI" machine proxy add --vm "$BOXD_NAME" --port 18080 --raw --json)"
    printf '%s\n' "$proxy_json"
    dns="$(printf '%s' "$proxy_json" | jq -r '.dns // empty')"
    port="$(printf '%s' "$proxy_json" | jq -r '.public_port // empty')"
    [ -n "$dns" ] && [ -n "$port" ] || die "could not parse dns/public_port from boxd proxy add output"
    image_base_url="http://$dns:$port"
    PROXY_ADDED=1
    printf '$ curl -sI %s/seed.iso | head -1\n' "$image_base_url"
    head1="$(curl -sI --max-time 15 "$image_base_url/seed.iso" | head -1)"
    printf '%s\n' "$head1"
    printf '%s' "$head1" | grep -q ' 200' || die "boxd proxy URL did not return HTTP 200 for seed.iso (got: $head1)"
  fi
  printf '# IMAGE_BASE_URL=%s\n' "$image_base_url"

  section "Phase 8c — efi-scenario-up.sh and p1-setup-scenario.sh"
  remote_run "create EFI scenario machines and install the benign scenario" \
    HOST_IP="$HOST_IP" IMAGE_BASE_URL="$image_base_url" <<'EOF'
set -euo pipefail
export PATH="$HOME/.local/bin:$HOME/bin:$PATH"
export VIRTAX_API="$HOST_IP"
export VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
cd "$HOME/virtax-twin"
curl -fsSI "$IMAGE_BASE_URL/seed.iso" | head -1
# Redirect stdin: both scripts call ssh without -n, which would otherwise consume the rest of this bash -s script.
IMAGE_BASE_URL="$IMAGE_BASE_URL" scripts/efi-scenario-up.sh < /dev/null
scripts/p1-setup-scenario.sh < /dev/null
# shellcheck disable=SC1091
. "$HOME/p1/state.env"
code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://$VIP:8080/login.php")"
echo "victim_http=$code (p1-victim=$V VIP=$VIP p1-c2=$C2 C2IP=$C2IP net=$NET_OPEN)"
[ "$code" = "200" ] || { echo "victim HTTP is not 200 (got $code)" >&2; exit 1; }
EOF

  section "Phase 8d — stop the HTTP server and remove the boxd raw proxy"
  printf '$ ssh %s \x27kill "$(cat /tmp/p1-http.pid)" 2>/dev/null || true; rm -f /tmp/p1-http.pid\x27\n' "$MACHINE"
  printf '$ %s machine proxy remove --vm %s 18080\n' "$BOXD_CLI" "$BOXD_NAME"
  if [ "$APPLY" = 1 ]; then
    ssh -o BatchMode=yes "$MACHINE" 'kill "$(cat /tmp/p1-http.pid)" 2>/dev/null || true; rm -f /tmp/p1-http.pid'
    "$BOXD_CLI" machine proxy remove --vm "$BOXD_NAME" 18080
    PROXY_ADDED=0
  fi
}

# ---------------------------------------------------------------------------
# Phase 9 — optional anchored incident
# ---------------------------------------------------------------------------
phase_incident() {
  section "Phase 9 — one anchored incident (twin incident --scenario dvwa-beacon --replay-runs 1; cold-boot proof on)"
  remote_run "run twin incident and verify offline" HOST_IP="$HOST_IP" <<'EOF'
set -euo pipefail
export PATH="$HOME/.local/bin:$HOME/bin:$PATH"
export VIRTAX_API="$HOST_IP"
export VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
cd "$HOME/virtax-twin"
mkdir -p "$HOME/cases" "$HOME/v127/incident"
case_dir="$HOME/cases/v127-inc-1"
rm -rf "$case_dir"
set +e
./target/release/twin incident --scenario dvwa-beacon --case "$case_dir" --replay-runs 1 > "$HOME/v127/incident/inc-1.log" 2>&1
rc=$?
set -e
echo "twin incident exit=$rc"
tail -n 30 "$HOME/v127/incident/inc-1.log" || true
[ "$rc" -eq 0 ] || { echo "twin incident failed (exit $rc); see $HOME/v127/incident/inc-1.log" >&2; exit "$rc"; }
cd "$case_dir"
cat summary.md
jq -e '.pass == true and .ledger.verify.ok == true and .ledger.verify.externally_anchored == true' summary.json >/dev/null || { echo "incident summary did not pass/verify externally anchored" >&2; exit 1; }
~/virtax-twin/target/release/twin verify --ledger ledger.jsonl --pubkey @case.pub \
  --checkpoint checkpoint.json --anchor checkpoint.tsr --anchor-manifest checkpoint.anchor.json \
  --require-anchor --json > verify-anchored.json || { echo "twin verify --require-anchor failed; see verify-anchored.json" >&2; cat verify-anchored.json >&2; exit 1; }
echo "twin verify --require-anchor OK"
python3 ~/virtax-twin/scripts/verify_reference.py --ledger ledger.jsonl --pubkey @case.pub \
  --checkpoint checkpoint.json --json > verify-reference.json || { echo "verify_reference.py failed; see verify-reference.json" >&2; cat verify-reference.json >&2; exit 1; }
echo "verify_reference.py OK"
CH="$(python3 -c 'import json;print(json.load(open("checkpoint.json"))["checkpoint_hash"])')"
GT="$(python3 -c 'import json;print(int(json.load(open("checkpoint.anchor.json"))["gen_time_unix"]))')"
ok=0
for root in ~/virtax-twin/certs/tsa/*.pem; do
  if openssl ts -verify -in checkpoint.tsr -digest "$CH" -CAfile "$root" -attime "$GT" >/tmp/v127-ts-verify.txt 2>&1; then
    echo "openssl ts -verify OK with $(basename "$root")"
    ok=1
    break
  fi
done
if [ "$ok" -ne 1 ]; then cat /tmp/v127-ts-verify.txt >&2; echo "openssl ts -verify failed with every pinned TSA root" >&2; exit 1; fi
rm -rf "$HOME/v127/incident/v127-inc-1"
mkdir -p "$HOME/v127/incident/v127-inc-1"
tar -C "$HOME/cases" --exclude='case.key' --exclude='*.lime' --exclude='*.lime.gz' -cf - v127-inc-1 | tar -C "$HOME/v127/incident" -xf -
cp "$HOME/v127/incident/inc-1.log" "$HOME/v127/incident/v127-inc-1/incident.log"
ls -la "$HOME/v127/incident/v127-inc-1"
echo "incident anchored and copied to ~/v127/incident/v127-inc-1 (no case.key, no dumps)"
EOF
}

# ---------------------------------------------------------------------------
# Phase 10 — final verification (fails non-zero on any mismatch)
# ---------------------------------------------------------------------------
phase_final_verify() {
  section "Phase 10 — final verification (versions, hashes, services, leader log)"
  local tools=1 scenario=1 incident=0
  if [ "$SKIP_TOOLS" = 1 ]; then tools=0; fi
  if [ "$SKIP_SCENARIO" = 1 ]; then scenario=0; fi
  if [ "$RUN_INCIDENT" = 1 ]; then incident=1; fi
  remote_run "final verification (fails non-zero on any mismatch)" \
    HOST_IP="$HOST_IP" VERSION="$VERSION" CLUSTER_BUILD="$CLUSTER_BUILD" RULES_EXPECTED="$RULES_EXPECTED" \
    HOST_MODULE_SOURCE="$HOST_MODULE_SOURCE" RELEASE_COMMIT_PREFIX="$RELEASE_COMMIT_PREFIX" \
    TOOLS="$tools" SCENARIO="$scenario" INCIDENT="$incident" \
    AVML_VERSION="$AVML_VERSION" YARA_VERSION="$YARA_VERSION" YARA_X_VERSION="$YARA_X_VERSION" \
    MEMCAP_VERSION="$MEMCAP_VERSION" YARA_X_BIN_SHA="$YARA_X_BIN_SHA" <<'EOF'
set -euo pipefail
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$HOME/bin:$PATH"
export VIRTAX_API="$HOST_IP"
export VIRTAX_API_KEY="$(cat "$HOME/.virtax-api-key")"
fail=0
check() { if [ "$1" = 1 ]; then echo "ok: $2"; else echo "FAIL: $2"; fail=1; fi; }

for role in control worker ingress; do
  v="$(head -n 1 "/var/lib/virtax/installed-server-version-$role" 2>/dev/null || true)"
  if [ "$v" = "$VERSION" ]; then check 1 "installed-server-version-$role=$v"; else check 0 "installed-server-version-$role=$v (want $VERSION)"; fi
done

vx version --json > /tmp/v127-vx.json
if jq -e --arg v "$VERSION" --arg c "$RELEASE_COMMIT_PREFIX" '.release == $v and (.commit | startswith($c))' /tmp/v127-vx.json >/dev/null; then check 1 "vx version $VERSION from $RELEASE_COMMIT_PREFIX..."; else check 0 "vx version ($(cat /tmp/v127-vx.json))"; fi

cv="$(vx cluster version --json)"
build="$(printf '%s' "$cv" | jq -r '.build // empty')"
rules="$(printf '%s' "$cv" | jq -r '.rules // empty')"
diffn="$(printf '%s' "$cv" | jq -r '(.differing // []) | length')"
if [ "$build" = "$CLUSTER_BUILD" ]; then check 1 "cluster build=$build"; else check 0 "cluster build=$build (want $CLUSTER_BUILD)"; fi
if [ "$rules" = "$RULES_EXPECTED" ]; then check 1 "cluster rules=$rules"; else check 0 "cluster rules=$rules (want $RULES_EXPECTED)"; fi
if [ "$diffn" = "0" ]; then check 1 "cluster differing nodes=0"; else check 0 "cluster differing nodes=$diffn (want 0)"; fi

modsrc="$(modinfo -F virtax_source virtax_host 2>/dev/null || true)"
if [ "$modsrc" = "$HOST_MODULE_SOURCE" ]; then check 1 "host module source=$modsrc"; else check 0 "host module source=$modsrc (want $HOST_MODULE_SOURCE)"; fi

for svc in virtax-control virtax-worker virtax-storage virtax-ingress; do
  if systemctl is-active --quiet "$svc"; then check 1 "$svc active"; else check 0 "$svc active"; fi
done

borrowed="$(sudo journalctl -u virtax-control --no-pager 2>/dev/null | grep -cE 'holds memory of another machine|may hold memory of another machine' || true)"
if [ "$borrowed" = "0" ]; then check 1 "leader borrowed-point warnings=0"; else check 0 "leader borrowed-point warnings=$borrowed (want 0)"; fi

if [ "$TOOLS" = 1 ]; then
  av="$("$HOME/bin/avml" --version 2>/dev/null | head -1 || true)"
  if printf '%s' "$av" | grep -q "$AVML_VERSION"; then check 1 "avml $av"; else check 0 "avml $av (want $AVML_VERSION)"; fi
  ya="$("$HOME/bin/yara" --version 2>/dev/null | head -1 || true)"
  if [ "$ya" = "$YARA_VERSION" ]; then check 1 "yara $ya"; else check 0 "yara $ya (want $YARA_VERSION)"; fi
  yr="$("$HOME/bin/yr" --version 2>/dev/null | head -1 || true)"
  yrs="$(sha256sum "$HOME/bin/yr" | awk '{print $1}')"
  if printf '%s' "$yr" | grep -q "$YARA_X_VERSION"; then check 1 "yr $yr"; else check 0 "yr $yr (want $YARA_X_VERSION)"; fi
  if [ "$yrs" = "$YARA_X_BIN_SHA" ]; then check 1 "yr binary sha256=$yrs"; else check 0 "yr binary sha256=$yrs (want $YARA_X_BIN_SHA)"; fi
  mc="$("$HOME/bin/twin-memcap" --version 2>/dev/null | head -1 || true)"
  if printf '%s' "$mc" | grep -q "$MEMCAP_VERSION"; then check 1 "twin-memcap $mc"; else check 0 "twin-memcap $mc (want $MEMCAP_VERSION)"; fi
  volv="$("$HOME/tf5/venv/bin/pip" show volatility3 2>/dev/null | awk '/^Version:/{print $2}' || true)"
  if [ "$volv" = "2.28.2" ]; then check 1 "volatility3 $volv"; else check 0 "volatility3 $volv (want 2.28.2)"; fi
  if [ -f "$HOME/tf5/isf/6.12.122+deb13-cloud-amd64.json" ]; then check 1 "EFI ISF present"; else check 0 "EFI ISF present"; fi
  if [ -f "$HOME/evidence/vol5.py" ]; then
    echo "info: vol5.py sha256=$(sha256sum "$HOME/evidence/vol5.py" | awk '{print $1}') (recorded 09051f9f...)"
  fi
fi

if [ "$SCENARIO" = 1 ]; then
  if [ -f "$HOME/p1/state.env" ]; then check 1 "scenario state.env present"; else check 0 "scenario state.env present"; fi
  if [ -f "$HOME/p1/state.env" ]; then
    # shellcheck disable=SC1091
    . "$HOME/p1/state.env"
    st="$(vx machine get "$V" --json 2>/dev/null | jq -r '.phase // .machine.phase // empty' || true)"
    echo "info: p1-victim id=$V ip=$VIP phase=$st; p1-c2 id=$C2 ip=$C2IP"
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://$VIP:8080/login.php" || true)"
    if [ "$code" = "200" ]; then check 1 "victim HTTP 200"; else check 0 "victim HTTP 200 (got $code)"; fi
    c2id="$(vx machine get "$C2" --json 2>/dev/null | jq -r '.id // empty' || true)"
    if [ -n "$c2id" ]; then check 1 "mock C2 machine present ($c2id)"; else check 0 "mock C2 machine present"; fi
  fi
fi

if [ "$INCIDENT" = 1 ]; then
  if [ -f "$HOME/cases/v127-inc-1/summary.json" ]; then check 1 "incident summary.json present"; else check 0 "incident summary.json present"; fi
  if jq -e '.pass == true and .ledger.verify.ok == true and .ledger.verify.externally_anchored == true' "$HOME/cases/v127-inc-1/summary.json" >/dev/null 2>&1; then
    check 1 "incident pass + verify externally anchored"
  else
    check 0 "incident pass + verify externally anchored"
  fi
  if [ -s "$HOME/cases/v127-inc-1/checkpoint.tsr" ] && [ -s "$HOME/cases/v127-inc-1/checkpoint.anchor.json" ]; then
    check 1 "checkpoint.tsr and checkpoint.anchor.json present"
  else
    check 0 "checkpoint.tsr and checkpoint.anchor.json present"
  fi
fi

if [ "$fail" -ne 0 ]; then
  echo "final verification FAILED" >&2
  exit 1
fi
echo "final verification OK"
EOF
}

main() {
  parse_args "$@"
  validate_args
  SCRIPT_START_EPOCH="$(date +%s)"
  printf 'v127-lab: %s\n' "$([ "$APPLY" = 1 ] && echo 'APPLY (commands run)' || echo 'DRY-RUN (no ssh/network; pass --apply to run)')"
  printf '  machine=%s version=%s pool=%s boxd=%s\n' "$MACHINE" "$VERSION" "$POOL_SIZE" "$BOXD_NAME"
  printf '  work_dir=%s repo_dir=%s\n' "$WORK_DIR" "$REPO_DIR"
  printf '  steps: wipe=%s tools=%s scenario=%s incident=%s\n' \
    "$([ "$WIPE" = 1 ] && echo yes || echo no)" \
    "$([ "$SKIP_TOOLS" = 1 ] && echo skip || echo run)" \
    "$([ "$SKIP_SCENARIO" = 1 ] && echo skip || echo run)" \
    "$([ "$RUN_INCIDENT" = 1 ] && echo run || echo skip)"
  if [ "$APPLY" = 1 ]; then
    trap cleanup_on_exit EXIT
  fi
  phase_wipe_or_clean
  phase_prereqs
  resolve_host_addrs
  phase_installer
  phase_cluster
  phase_key_vx_verify
  phase_repo_build
  if [ "$SKIP_TOOLS" = 0 ]; then
    phase_tools
    phase_vol5
  else
    section "Phase 7 — skipped (--skip-tools)"
  fi
  if [ "$SKIP_SCENARIO" = 0 ]; then
    phase_scenario
  else
    section "Phase 8 — skipped (--skip-scenario)"
  fi
  if [ "$RUN_INCIDENT" = 1 ]; then
    phase_incident
  else
    section "Phase 9 — skipped (pass --run-incident to run twin incident and verify it anchored)"
  fi
  phase_final_verify
  section "Done"
  local total
  total=$(( $(date +%s) - SCRIPT_START_EPOCH ))
  printf 'total time: %ss\n' "$total"
  if [ "$APPLY" = 1 ]; then
    printf 'v0.1.27 lab provisioned on %s. Preflight: ~/v127-preflight/, scenario: ~/p1/state.env, results staging: ~/v127/\n' "$MACHINE"
    printf 'Next: follow docs/hardening-verification.md (items P0..I) on this fresh lab.\n'
  else
    printf 'Dry-run complete: nothing was executed. Re-run with --apply (and --wipe for a fresh lab).\n'
  fi
}

main "$@"
