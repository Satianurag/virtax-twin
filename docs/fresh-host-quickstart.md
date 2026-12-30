# Fresh-host quickstart — from a clean boxd machine to a verified incident

This is the from-zero path for a stranger with a clean boxd machine (Ubuntu 24.04,
kernel `6.18.0-boxd7` or newer — virtax 0.1.27 needs `nf_conntrack_netlink`, which `6.18.0-boxd6`
lacks — 16 vCPU / 32 GiB, ~98 GiB disk, nested KVM) and this
repository. It installs stock virtax 0.1.27 single-node, the EFI Debian 13
scenario, the analysis tools, and runs one `twin incident` to a verified
anchored incident ledger (9 entries with `point.proof`). No prior state on the host is assumed beyond SSH access.

Secrets: `.virtax-state/` (cluster keys + operator API key), `~/.virtax-api-key`,
`~/.ssh/twin_efi` (and its `.pub` is public), and `<case>/case.key` must never be
committed or copied into `results/`.

## 0. Host prerequisites

From your laptop (`twin-a.boxd` is an `~/.ssh/config` alias for the boxd
machine; passwordless `sudo` works):

```bash
ssh twin-a.boxd 'lsb_release -ds; uname -r; ls -l /dev/kvm; free -h; df -h /; sudo -n true && echo sudo-ok'
ssh twin-a.boxd 'ip -4 -o addr show scope global; ip route get 1.1.1.1'
ssh twin-a.boxd 'modinfo nf_conntrack_netlink >/dev/null 2>&1 || grep -q nf_conntrack_netlink /lib/modules/$(uname -r)/modules.builtin && echo nf_conntrack_netlink-ok'
```

The host kernel must provide `nf_conntrack_netlink`: virtax 0.1.27's `up` preflight refuses a
worker without it. `6.18.0-boxd7` and newer have `CONFIG_NF_CT_NETLINK=y` builtin; `6.18.0-boxd6`
does not, and `up` refuses before changing the host. If the machine still runs boxd6, reboot it to
boxd7 first and restore `ssh.socket`, `systemd-networkd`/static `eth0` and `kvm_amd` as noted in
[docs/v0.1.27-lab.md](v0.1.27-lab.md) §8.

The host needs `linux-headers-$(uname -r)` for DKMS to build the virtax host
module. On a boxd image the `boxd-guest-kernel` apt source is already configured:

```bash
ssh twin-a.boxd 'sudo apt-get update && sudo apt-get install -y linux-headers-$(uname -r)'
```

With Docker present, the host `FORWARD` policy is `DROP`; let the lab range
`10.64.0.0/10` out and back (the installer warns about this if missing):

```bash
ssh twin-a.boxd 'sudo iptables -I DOCKER-USER -s 10.64.0.0/10 -j ACCEPT; \
  sudo iptables -I DOCKER-USER -d 10.64.0.0/10 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT'
# optional, survives a host reboot:
ssh twin-a.boxd 'sudo apt-get install -y iptables-persistent && sudo netfilter-persistent save'
```

## 1. Install virtax 0.1.27 single-node

On your laptop (the machine that reaches the host over SSH). Virtax 0.1.27 is
pinned; `virtax-install init --example single-node` writes `version = "latest"`,
so set it to `0.1.27`:

```bash
mkdir -p ~/virtax-one && cd ~/virtax-one
VIRTAX_VERSION=0.1.27 sh -c 'curl -fsSL https://storage.googleapis.com/virtax-releases/install-virtax-install.sh | sh'
./virtax-install init --example single-node
```

Edit the five values in `cluster.toml` (use the host's `eth0` address, e.g.
`10.45.223.14`, and your SSH alias; `outside` is `eth0` on boxd):

| Key | Value |
|---|---|
| `[release] version` | `"0.1.27"` |
| `[cluster] ssh` | `"twin-a.boxd"` |
| `[cluster] at` | `"10.45.223.14"` |
| `blocks` of both `[[cluster.ranges]]` | `["10.45.223.14/32"]` |
| `[[ingress]] addresses` | `["10.45.223.14"]` |
| `[cluster.worker] outside` | `"eth0"` (the `dev` from `ip route get 1.1.1.1`) |

Or, with `HOST=twin-a.boxd` and `IP=10.45.223.14`:

```bash
HOST=twin-a.boxd IP=10.45.223.14
sed -i.bak \
  -e 's/^version = "latest"/version = "0.1.27"/' \
  -e "s|^ssh = \"ubuntu@192.0.2.10\"|ssh = \"$HOST\"|" \
  -e "s|^at = \"192.0.2.10\"|at = \"$IP\"|" \
  -e "s|192.0.2.10/32|$IP/32|g" \
  -e "s|addresses = \[\"192.0.2.10\"\]|addresses = [\"$IP\"]|" \
  cluster.toml
./virtax-install up cluster.toml --dry-run
./virtax-install up cluster.toml
```

`init` writes a 64 GiB pool file (`[worker.storage.pools.local] size = "64GiB"`);
the worker also keeps 20 GiB free beside it, so a host with less than ~84 GiB
free should set `size = "48GiB"` (the 2026-12-29 Gate F install used 48 GiB).

Historical rough edge (0.1.26 on `6.18.0-boxd6` only): `up` could exit 1 after ~120 s
with `ingress 'ingress-0' did not listen on 10.255.255.250:7402 within 120 s`
(`setting the network namespace "vx-ingress" failed: Invalid argument`) even
though `virtax-control`, `virtax-worker`, `virtax-storage` and `virtax-ingress`
were active. On 0.1.27 with `6.18.0-boxd7` the 2026-12-30 fresh-lab runs completed with `up`
succeeding and ingress healthy. If you still see that exact ingress-0 timeout and nothing else
non-zero, confirm control + worker in step 2 before continuing; never treat any other non-zero
exit as ignorable.

Copy the operator API key to the host (0600, never commit it):

```bash
ssh twin-a.boxd 'umask 077 && cat > ~/.virtax-api-key' < ~/virtax-one/.virtax-state/api-key
```

## 2. Install vx and the repository on the host

`vx` installs to `~/.local/bin`; non-login SSH shells do not include it in
`PATH`, so export it (and set the API variables) in every shell that runs `vx`,
`efi-scenario-up.sh` or `twin incident`:

```bash
ssh twin-a.boxd 'VIRTAX_VERSION=0.1.27 sh -c "curl -fsSL https://storage.googleapis.com/virtax-releases/install-vx.sh | sh"'
ssh twin-a.boxd 'bash -c "export PATH=\$HOME/.local/bin:\$PATH; export VIRTAX_API=10.45.223.14; export VIRTAX_API_KEY=\$(cat ~/.virtax-api-key); vx node list"'
# expect: ctl-0 control + worker-0 worker serving/included/alive

# copy the repo (or git clone it) to the host:
git archive HEAD | ssh twin-a.boxd 'mkdir -p ~/virtax-twin && tar -x -C ~/virtax-twin'
ssh twin-a.boxd 'curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal'
ssh twin-a.boxd 'bash -c "source \$HOME/.cargo/env && cd \$HOME/virtax-twin && cargo build --release"'
```

## 3. Analysis tools and the Debian 6.12.122 ISF

`scripts/setup-efi-tools.sh` installs the base toolchain: `yara` (apt), AVML 0.21.0 (`~/bin/avml`),
dwarf2json 0.9.0 (`~/bin/dwarf2json`), Volatility 3 2.28.2 (`~/tf5/venv`), and builds the Debian
dbgsym ISF `~/tf5/isf/6.12.122+deb13-cloud-amd64.json` from
`linux-image-6.12.122+deb13-cloud-amd64-dbg_6.12.122-1_amd64.deb` (all pinned by sha256 in the
script).

```bash
ssh twin-a.boxd 'cd ~/virtax-twin && scripts/setup-efi-tools.sh'
```

**Hardening tools (required for the current full-zero acquisition, dual YARA scan and cold-boot
proof):** the `twin` binary resolves `~/bin/twin-memcap`, `~/bin/yara`, `~/bin/yr` and
`~/bin/avml` by default (exact provenance and pinned TSA roots are in [NOTICE](../NOTICE)).
`scripts/v127-lab.sh` phase 7 installs/upgrades all four after `setup-efi-tools.sh`; the commands
are in [docs/v0.1.27-lab.md](v0.1.27-lab.md) §3.7 and in `scripts/v127-lab.sh`. Pin the source
tarballs and record the measured binary hash per host:

| Tool | Version | Source / build | Binary sha256 |
|---|---|---|---|
| `twin-memcap` | 1.0.0 | `cd tools/twin-memcap && ./build.sh ~/bin/twin-memcap` | `1507377d85f362a92abaf0942c07bc4ad43813c1a2bdaf2eeed8f0746923f74f` (929,160 B static) |
| YARA | 4.6.0 | source tarball `61ab8008…`, `./bootstrap.sh && ./configure --disable-cuckoo --disable-magic && make` | `ddb0887c8c5904b59d31f2d0ac4e3b758d4b54d3903527427b6cf64d2ecfa704` |
| YARA-X (`yr`) | 1.25.0 | official `yara-x-v1.25.0-x86_64-unknown-linux-gnu.tar.gz` (`d41f47bf…`) | `5f50312c9f838956eff6c394fdcc6b684c9f4c50718e8086baccbb79871644f3` |
| AVML | 0.22.0 | source tarball sha256 `8566ffc3459dc4f504d9c50859d8f8ae459dc970a4a1333d93f28cd24937a584`, `cargo build --release --target x86_64-unknown-linux-musl` | build-dependent (rustc toolchain): `8da12698…` on the host build, `6a8d375b…` on twin-a, `13637086…` on twin-b — measure and record |

The 0.1.26 quickstart validation was recorded on 2026-12-30 with the earlier toolchain
(AVML 0.21.0 / YARA 4.5.0); its numbers are preserved as historical in
[docs/quickstart-validation.md](quickstart-validation.md), and the 0.1.27 runs use the versions
above.

## 4. EFI Debian image, cloud-init seed, and scenario inputs

On the host:

```bash
ssh twin-a.boxd 'bash -s' <<'EOF'
set -euo pipefail
export PATH="$HOME/bin:$PATH"
cd ~/virtax-twin
mkdir -p ~/p1/www ~/p1/bin ~/p1/scenario/mock_c2 ~/p1/scenario/persistence ~/p1/out/logs

# Debian 13 genericcloud raw image (3,221,225,472 B) + SHA512 check
curl -fsSL -o ~/p1/www/debian-13-genericcloud-amd64.raw \
  https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.raw
curl -fsSL https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS \
  | grep 'debian-13-genericcloud-amd64.raw' | (cd ~/p1/www && sha512sum -c -)

# bake no5lvl, AVML, twin-collector and 10-all-ether.network into the image
sudo scripts/build-efi-image.sh ~/p1/www/debian-13-genericcloud-amd64.raw \
  ~/bin/avml scripts/efi-collector.sh
mv ~/p1/www/debian-13-genericcloud-amd64.raw ~/p1/www/debian-13-efi.raw
sha256sum ~/p1/www/debian-13-efi.raw   # build-dependent — record the measured hash (b874a1a2... on the fresh 2026-12-30 build; depends on the baked AVML binary/collector and Debian snapshot)

# guest SSH key + NoCloud seed (user twin, passwordless sudo)
[ -f ~/.ssh/twin_efi ] || ssh-keygen -t ed25519 -f ~/.ssh/twin_efi -N '' -C twin-efi
[ -f ~/.ssh/twin_efi.pub ] || ssh-keygen -y -f ~/.ssh/twin_efi > ~/.ssh/twin_efi.pub
scripts/build-efi-seed.sh ~/.ssh/twin_efi.pub ~/p1/www/seed.iso

# scenario inputs p1-setup-scenario.sh expects under ~/p1
cp scenario/mock_c2/mock_c2.py ~/p1/scenario/mock_c2/
cp scenario/persistence/persistence.sh ~/p1/scenario/persistence/
make -C scenario/beacon
cp scenario/beacon/beacon ~/p1/bin/beacon
curl -fsSL -o ~/p1/dvwa-2.5.tar.gz https://github.com/digininja/DVWA/archive/refs/tags/2.5.tar.gz
sha256sum ~/p1/dvwa-2.5.tar.gz ~/p1/bin/beacon ~/p1/scenario/mock_c2/mock_c2.py
EOF
```

The DVWA tarball sha256 is `83a79f2e…` and `mock_c2.py` is `1c2260bb…`
(`scenario/ground_truth.json`). The beacon build is `gcc -static -O2`; its
sha256 is recorded in the incident preflight (`preflight.victim.scenario_beacon_sha_match`).

## 5. Serve image + seed on a public URL

`vx disk from-url` only dials public addresses, so expose the host's HTTP server
through a boxd raw TCP proxy:

```bash
ssh twin-a.boxd 'cd ~/p1/www && (nohup python3 -m http.server 18080 --bind 0.0.0.0 >/tmp/p1-http.log 2>&1 & echo $! > /tmp/p1-http.pid)'
~/.local/bin/boxd machine proxy add --vm twin-a --port 18080 --raw --json
# note dns and public_port from the output, e.g. {"dns":"twin-a.boxd.sh","public_port":53123,...}
export IMAGE_BASE_URL=http://twin-a.boxd.sh:53123
curl -sI "$IMAGE_BASE_URL/seed.iso" | head -1   # HTTP/1.0 200 OK
```

## 6. Bring up and set up the scenario

```bash
ssh twin-a.boxd 'bash -s' <<EOF
set -euo pipefail
export PATH="\$HOME/.local/bin:\$HOME/bin:\$PATH"
export VIRTAX_API=10.45.223.14
export VIRTAX_API_KEY="\$(cat ~/.virtax-api-key)"
cd ~/virtax-twin
IMAGE_BASE_URL=$IMAGE_BASE_URL scripts/efi-scenario-up.sh < /dev/null
scripts/p1-setup-scenario.sh < /dev/null
EOF
```

`< /dev/null` keeps each helper from consuming the rest of the `bash -s` script on stdin (both
scripts also pass `-n` to their own non-heredoc `ssh` calls).

`efi-scenario-up.sh` creates network `p1-open`, `p1-c2` (`10.64.0.2`, egress
none) and `p1-victim` (`10.64.0.3`, egress all) from the image + seed, and
writes `~/p1/state.env`. `p1-setup-scenario.sh` installs DVWA 2.5 + Apache/PHP/
MariaDB on the victim, the benign beacon, the cron fixture, bash-history ground
truth and the mock C2 listener.

Stop the HTTP server and remove the raw proxy after the base disks exist:

```bash
ssh twin-a.boxd 'kill "$(cat /tmp/p1-http.pid)" 2>/dev/null || true; rm -f /tmp/p1-http.pid'
~/.local/bin/boxd machine proxy remove --vm twin-a 18080
```

## 7. Run the one-command incident and verify offline

```bash
ssh twin-a.boxd 'bash -s' <<'EOF'
set -euo pipefail
export PATH="$HOME/.local/bin:$HOME/bin:$PATH"
export VIRTAX_API=10.45.223.14
export VIRTAX_API_KEY="$(cat ~/.virtax-api-key)"
cd ~/virtax-twin
mkdir -p ~/cases
./target/release/twin incident --scenario dvwa-beacon --case ~/cases/inc-1 --replay-runs 1
cd ~/cases/inc-1
cat summary.md
~/virtax-twin/target/release/twin verify --ledger ledger.jsonl \
  --pubkey "$(cat case.pub)" --checkpoint checkpoint.json \
  --anchor checkpoint.tsr --anchor-manifest checkpoint.anchor.json --require-anchor
EOF
```

`twin incident` writes `checkpoint.tsr` and `checkpoint.anchor.json` next to the checkpoint and
seals 9 entries (including `point.proof`). The verify above must exit 0 with
`externally_anchored: true` and `manifest_checked: true`. Without
`--anchor`/`--anchor-manifest`/`--require-anchor`, `twin verify` exits 0 but reports
`externally_anchored: false` (`external_anchor_absent`): the checkpoint is signed, not externally
timestamped. The 2026-12-30 twin-b fresh-lab run exercised the doc-literal command (no anchor
flags) and recorded the anchored verify above separately (rc 0).

Optional standalone analyzer check on a kept dump: add `--keep-dump` to the
incident command, then run
`scripts/efi-analyze.sh <dump> ~/tf5/isf scenario/rules/twin_beacon.yar <outdir>`
and delete the dump afterwards.

## 8. Cleanup

```bash
ssh twin-a.boxd 'bash -s' <<'EOF'
export PATH="$HOME/.local/bin:$HOME/bin:$PATH"
export VIRTAX_API=10.45.223.14
export VIRTAX_API_KEY="$(cat ~/.virtax-api-key)"
for m in $(vx machine list --json | jq -r '.machines[].id'); do
  vx machine stop "$m" --wait
  vx machine remove "$m"
done
for p in $(vx point list --json | jq -r '.points[].id'); do vx point remove "$p"; done
for n in $(vx network list --json | jq -r '.networks[].id'); do vx network remove "$n"; done
for d in $(vx disk list --json | jq -r '.disks[].id'); do vx disk remove "$d"; done
rm -rf ~/cases/inc-1 ~/p1/efi-analyze-out ~/p1/www/*.raw ~/p1/www/seed.iso ~/p1/dvwa-2.5.tar.gz
EOF
```

`case.key` (0600) and memory dumps stay on the host only; never copy them into
the repository. Delete the case directory if you do not need to re-verify it.

Measured timings and remaining gaps for the 2026-12-30 fresh-host runs are in
[docs/quickstart-validation.md](quickstart-validation.md): `twin-a` (virtax 0.1.26, wiped host to
verified 8-entry incident 21m59s; [results/boxd/quickstart.log](../results/boxd/quickstart.log))
and `twin-b` (virtax 0.1.27 on boxd7: full-lab provisioning 894 s including a 338 s 9-entry
anchored incident, doc-literal quickstart incident 334 s, cleanup to 0 vx objects;
[results/boxd/final-audit/](../results/boxd/final-audit/)).
