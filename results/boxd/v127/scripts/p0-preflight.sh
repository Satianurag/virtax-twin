#!/usr/bin/env bash
# P0 preflight record for the fresh v0.1.27 lab (run on twin-a).
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "$DIR/common.sh"
P="$HOME/v127-preflight"
mkdir -p "$P"

{
  date -u +%Y-%m-%dT%H:%M:%SZ
  echo "== host"
  hostname
  uname -a
  lsb_release -ds 2>/dev/null || head -2 /etc/os-release
  ls -l /dev/kvm
  free -h
  df -h /
  echo "== virtax"
  vx version
  vx version --json
  vx cluster version
  vx cluster version --json
  vx node list
  for role in control worker ingress; do
    echo "-- installed-server-version-$role"
    cat "/var/lib/virtax/installed-server-version-$role"
  done
  modinfo -F virtax_source virtax_host
  modinfo -F version virtax_host
  systemctl is-active virtax-control virtax-worker virtax-storage virtax-ingress virtax-console
  echo "== leader borrowed-point warnings"
  sudo journalctl -u virtax-control --no-pager | grep -E 'holds memory of another machine|may hold memory of another machine' || echo "NO_BORROWED_POINT_WARNINGS"
  sudo journalctl -u virtax-control --no-pager | grep -cE 'holds memory of another machine|may hold memory of another machine' || true
  echo "== vx objects before any trial"
  vx machine list --json
  vx point list --json
  vx network list --json
  vx disk list --json
  vx port list --json
  echo "== tools"
  ~/bin/avml --version
  sha256sum ~/bin/avml
  ~/bin/yara --version
  sha256sum ~/bin/yara
  ~/bin/yr --version
  sha256sum ~/bin/yr
  ~/bin/twin-memcap --version
  sha256sum ~/bin/twin-memcap
  ~/tf5/venv/bin/pip show volatility3 | grep -E '^(Name|Version):'
  ~/tf5/venv/bin/python -c 'import volatility3; print(getattr(volatility3, "__version__", "n/a"))' 2>/dev/null || true
  sha256sum ~/evidence/vol5.py ~/tf5/isf/6.12.122+deb13-cloud-amd64.json 2>/dev/null || true
  sha256sum ~/virtax-twin/target/release/twin ~/virtax-twin/scenario/rules/twin_beacon.yar
  sha256sum ~/p1/www/debian-13-efi.raw ~/p1/www/seed.iso ~/p1/bin/beacon ~/p1/dvwa-2.5.tar.gz ~/p1/scenario/mock_c2/mock_c2.py ~/p1/scenario/persistence/persistence.sh 2>/dev/null || true
  sha256sum ~/virtax-twin/certs/tsa/*.pem
  echo "== twin --help"
  "$TWIN" --help
  echo "== twin verify --help"
  "$TWIN" verify --help
  echo "== twin ledger anchor --help"
  "$TWIN" ledger anchor --help
} 2>&1 | tee "$P/preflight.txt"

{
  echo "checked_at=$(date -u +%FT%TZ)"
  echo "leader_unit=virtax-control"
  echo "borrowed_warning_count=$(sudo journalctl -u virtax-control --no-pager | grep -cE 'holds memory of another machine|may hold memory of another machine' || true)"
  echo "journal_lines=$(sudo journalctl -u virtax-control --no-pager | wc -l)"
  echo "grep_matches:"
  sudo journalctl -u virtax-control --no-pager | grep -E 'holds memory of another machine|may hold memory of another machine' || echo "NO_BORROWED_POINT_WARNINGS"
  echo "journal_tail:"
  sudo journalctl -u virtax-control --no-pager | tail -20
} > "$P/leader-log-check.txt" 2>&1

{
  echo "host=$(hostname)"
  echo "kernel=$(uname -r)"
  echo "os=$(lsb_release -ds 2>/dev/null | tr -d '"')"
  echo "kvm=$(ls -l /dev/kvm)"
  echo "cpu=$(lscpu | awk -F: '/Model name/{gsub(/^ +/,"",$2); print $2; exit}')"
  echo "cpus=$(nproc)"
  echo "mem_total_kb=$(awk '/MemTotal/{print $2}' /proc/meminfo)"
  echo "disk_root=$(df -B1 / | awk 'NR==2{print $2" bytes total, "$4" bytes avail"}')"
  echo "virtax_version=$(vx version)"
  echo "cluster_version_json=$(vx cluster version --json)"
  echo "node_version_control=$(head -n1 /var/lib/virtax/installed-server-version-control)"
  echo "node_version_worker=$(head -n1 /var/lib/virtax/installed-server-version-worker)"
  echo "node_version_ingress=$(head -n1 /var/lib/virtax/installed-server-version-ingress)"
  echo "host_module_source=$(modinfo -F virtax_source virtax_host)"
  echo "host_module_version=$(modinfo -F version virtax_host)"
  echo "host_module_vermagic=$(modinfo -F vermagic virtax_host)"
  echo "boxd_kernel_note=boxd 6.18.0-boxd7 (CONFIG_NF_CT_NETLINK=y builtin); boxd6 lacked it"
  echo "services=$(systemctl is-active virtax-control virtax-worker virtax-storage virtax-ingress virtax-console | paste -sd, -)"
  echo "tsa_root_sha256=$(sha256sum ~/virtax-twin/certs/tsa/*.pem | paste -sd';' -)"
} > "$P/environment.txt" 2>&1

{
  echo "checked_at=$(date -u +%FT%TZ)"
  source "$HOME/p1/state.env"
  echo "V=$V VIP=$VIP C2=$C2 C2IP=$C2IP NET_OPEN=$NET_OPEN"
  echo "victim_phase=$("$VX" machine get "$V" --json | jq -r '.phase')"
  echo "victim_http=$(curl -s -m 5 -o /dev/null -w '%{http_code}' "http://$VIP:8080/login.php")"
  echo "victim_beacon_pid=$("${SSH[@]}" twin@"$VIP" 'pgrep -x beacon | head -1' 2>/dev/null | tr -d '\r\n')"
  echo "victim_kernel=$("${SSH[@]}" twin@"$VIP" 'uname -r' 2>/dev/null | tr -d '\r\n')"
  echo "victim_cmdline=$("${SSH[@]}" twin@"$VIP" 'cat /proc/cmdline' 2>/dev/null | tr -d '\r\n')"
  echo "c2_listen=$("${SSH[@]}" twin@"$C2IP" 'ss -ltn | grep 4444' 2>/dev/null | tr -d '\r\n')"
  echo "c2_sha=$("${SSH[@]}" twin@"$C2IP" 'sha256sum /opt/p1/mock_c2.py' 2>/dev/null | awk '{print $1}')"
  echo "victim_beacon_sha=$("${SSH[@]}" twin@"$VIP" 'sha256sum /opt/beacon/beacon /etc/cron.d/twin-beacon' 2>/dev/null | tr -d '\r' | paste -sd';' -)"
} > "$P/scenario-check.txt" 2>&1

ss -lntup > "$P/host-services.txt" 2>&1 || true

vx version --json > "$P/vx-version.json" 2>&1 || true
vx cluster version --json > "$P/cluster-version.json" 2>&1 || true

{
  echo "== toolchain $(date -u +%FT%TZ)"
  echo "virtax_version=$(vx version | head -1)"
  echo "vx_version=$(vx version | head -1)"
  echo "vx_version_json=$(vx version --json | jq -c .)"
  echo "cluster_version_json=$(vx cluster version --json | jq -c .)"
  for role in control worker ingress; do
    echo "node_version_$role=$(head -n1 "/var/lib/virtax/installed-server-version-$role")"
  done
  echo "host_module_source=$(modinfo -F virtax_source virtax_host)"
  echo "host_module_version=$(modinfo -F version virtax_host)"
  echo "avml_version=$(~/bin/avml --version | head -1)"
  echo "avml_sha256=$(sha256sum ~/bin/avml | awk '{print $1}')"
  echo "yara_version=$(~/bin/yara --version | head -1)"
  echo "yara_sha256=$(sha256sum ~/bin/yara | awk '{print $1}')"
  echo "yr_version=$(~/bin/yr --version | head -1)"
  echo "yr_sha256=$(sha256sum ~/bin/yr | awk '{print $1}')"
  echo "memcap_version=$(~/bin/twin-memcap --version | head -1)"
  echo "memcap_sha256=$(sha256sum ~/bin/twin-memcap | awk '{print $1}')"
  echo "memcap_source_sha256=$(sha256sum ~/virtax-twin/tools/twin-memcap/twin_memcap.c | awk '{print $1}')"
  echo "volatility3=$(~/tf5/venv/bin/pip show volatility3 | awk '/^Version:/{print $2}')"
  echo "vol5_sha256=$(sha256sum ~/evidence/vol5.py | awk '{print $1}')"
  echo "efi_isf_sha256=$(sha256sum ~/tf5/isf/6.12.122+deb13-cloud-amd64.json | awk '{print $1}')"
  echo "rules_sha256=$(sha256sum ~/virtax-twin/scenario/rules/twin_beacon.yar | awk '{print $1}')"
  echo "twin_sha256=$(sha256sum ~/virtax-twin/target/release/twin | awk '{print $1}')"
  echo "dwarf2json=$(~/bin/dwarf2json --version | head -1)"
  echo "tsa_roots:"
  sha256sum ~/virtax-twin/certs/tsa/*.pem
  echo "scenario_inputs:"
  sha256sum ~/p1/www/debian-13-efi.raw ~/p1/www/seed.iso ~/p1/bin/beacon ~/p1/dvwa-2.5.tar.gz ~/p1/scenario/mock_c2/mock_c2.py ~/p1/scenario/persistence/persistence.sh
} > "$P/toolchain.txt" 2>&1

{
  echo "== scenario inputs $(date -u +%FT%TZ)"
  sha256sum ~/p1/www/debian-13-efi.raw ~/p1/www/seed.iso ~/p1/bin/beacon ~/p1/dvwa-2.5.tar.gz ~/p1/scenario/mock_c2/mock_c2.py ~/p1/scenario/persistence/persistence.sh ~/virtax-twin/scenario/rules/twin_beacon.yar
} > "$P/scenario-hashes.txt" 2>&1

echo "p0-preflight done"
