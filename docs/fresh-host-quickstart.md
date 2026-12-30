# Fresh-host quickstart — from a clean boxd machine to a verified incident

This is the from-zero path for a stranger with a clean boxd machine (Ubuntu 24.04,
kernel `6.18.0-boxd6`, 16 vCPU / 32 GiB, ~98 GiB disk, nested KVM) and this
repository. It installs stock virtax 0.1.26 single-node, the EFI Debian 13
scenario, the analysis tools, and runs one `twin incident` to a verified
verified incident ledger (9 entries with `point.proof` on the current pipeline; the 2026-12-30 quickstart run was the historical 8-entry ledger). No prior state on the host is assumed beyond SSH access.

Secrets: `.virtax-state/` (cluster keys + operator API key), `~/.virtax-api-key`,
`~/.ssh/twin_efi` (and its `.pub` is public), and `<case>/case.key` must never be
committed or copied into `results/`.

## 0. Host prerequisites

From your laptop (`twin-a.boxd` is an `~/.ssh/config` alias for the boxd
machine; passwordless `sudo` works):

```bash
ssh twin-a.boxd 'lsb_release -ds; uname -r; ls -l /dev/kvm; free -h; df -h /; sudo -n true && echo sudo-ok'
ssh twin-a.boxd 'ip -4 -o addr show scope global; ip route get 1.1.1.1'
```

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

## 1. Install virtax 0.1.26 single-node

On your laptop (the machine that reaches the host over SSH). Virtax 0.1.26 is
pinned; `virtax-install init --example single-node` writes `version = "latest"`,
so set it to `0.1.26`:

```bash
mkdir -p ~/virtax-one && cd ~/virtax-one
VIRTAX_VERSION=0.1.26 sh -c 'curl -fsSL https://storage.googleapis.com/virtax-releases/install-virtax-install.sh | sh'
./virtax-install init --example single-node
```

Edit the five values in `cluster.toml` (use the host's `eth0` address, e.g.
`10.45.223.14`, and your SSH alias; `outside` is `eth0` on boxd):

| Key | Value |
|---|---|
| `[release] version` | `"0.1.26"` |
| `[cluster] ssh` | `"twin-a.boxd"` |
| `[cluster] at` | `"10.45.223.14"` |
| `blocks` of both `[[cluster.ranges]]` | `["10.45.223.14/32"]` |
| `[[ingress]] addresses` | `["10.45.223.14"]` |
| `[cluster.worker] outside` | `"eth0"` (the `dev` from `ip route get 1.1.1.1`) |

Or, with `HOST=twin-a.boxd` and `IP=10.45.223.14`:

```bash
HOST=twin-a.boxd IP=10.45.223.14
sed -i.bak \
  -e 's/^version = "latest"/version = "0.1.26"/' \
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

Known rough edge on boxd's `6.18.0-boxd6` image: `up` can exit 1 after ~120 s
with `ingress 'ingress-0' did not listen on 10.255.255.250:7402 within 120 s`
(`setting the network namespace "vx-ingress" failed: Invalid argument`) even
though `virtax-control`, `virtax-worker`, `virtax-storage` and `virtax-ingress`
are active. The incident path does not use ingress; if and only if the output
ends with that exact ingress-0 timeout, continue (do not treat any other
non-zero exit as ignorable) and confirm control + worker in step 2 below.

Copy the operator API key to the host (0600, never commit it):

```bash
ssh twin-a.boxd 'umask 077 && cat > ~/.virtax-api-key' < ~/virtax-one/.virtax-state/api-key
```

## 2. Install vx and the repository on the host

`vx` installs to `~/.local/bin`; non-login SSH shells do not include it in
`PATH`, so export it (and set the API variables) in every shell that runs `vx`,
`efi-scenario-up.sh` or `twin incident`:

```bash
ssh twin-a.boxd 'VIRTAX_VERSION=0.1.26 sh -c "curl -fsSL https://storage.googleapis.com/virtax-releases/install-vx.sh | sh"'
ssh twin-a.boxd 'bash -c "export PATH=\$HOME/.local/bin:\$PATH; export VIRTAX_API=10.45.223.14; export VIRTAX_API_KEY=\$(cat ~/.virtax-api-key); vx node list"'
# expect: ctl-0 control + worker-0 worker serving/included/alive

# copy the repo (or git clone it) to the host:
git archive HEAD | ssh twin-a.boxd 'mkdir -p ~/virtax-twin && tar -x -C ~/virtax-twin'
ssh twin-a.boxd 'curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal'
ssh twin-a.boxd 'bash -c "source \$HOME/.cargo/env && cd \$HOME/virtax-twin && cargo build --release"'
```

## 3. Analysis tools and the Debian 6.12.122 ISF

`scripts/setup-efi-tools.sh` installs `yara` (apt), AVML 0.21.0 (`~/bin/avml`),
dwarf2json 0.9.0 (`~/bin/dwarf2json`), Volatility 3 2.28.2 (`~/tf5/venv`), and
builds the Debian dbgsym ISF `~/tf5/isf/6.12.122+deb13-cloud-amd64.json` from
`linux-image-6.12.122+deb13-cloud-amd64-dbg_6.12.122-1_amd64.deb` (all pinned
by sha256 in the script). These are the default paths `twin incident` resolves.

```bash
ssh twin-a.boxd 'cd ~/virtax-twin && scripts/setup-efi-tools.sh'
```

**Hardening tools (2026-12-30, required for the current full-zero acquisition, dual YARA scan and
cold-boot proof):** `tools/twin-memcap/build.sh` builds `twin-memcap` 1.0.0 (`~/bin/twin-memcap`,
sha256 `1507377d85f362a92abaf0942c07bc4ad43813c1a2bdaf2eeed8f0746923f74f`, 929,160 B static); install
AVML 0.22.0 (`~/bin/avml`, sha256 `8da126983e6c31508b3cd09d180799eacfa61f4933f3c0bc44d57570e264ecc4`),
YARA 4.6.0 (`~/bin/yara`, sha256 `ddb0887c8c5904b59d31f2d0ac4e3b758d4b54d3903527427b6cf64d2ecfa704`) and
YARA-X 1.25.0 (`~/bin/yr`, sha256 `5f50312c9f838956eff6c394fdcc6b684c9f4c50718e8086baccbb79871644f3`);
the `twin` binary resolves `~/bin/yara`, `~/bin/yr`, `~/bin/avml` and `~/bin/twin-memcap` by default
(exact provenance and pinned TSA roots are in [NOTICE](../NOTICE)). The quickstart validation below
was recorded on 2026-12-30 with the earlier toolchain (AVML 0.21.0 / YARA 4.5.0); its numbers are
preserved as historical and the hardening runs use the versions above.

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
sha256sum ~/p1/www/debian-13-efi.raw   # 7da0709b... for the 2026-12-29 image

# guest SSH key + NoCloud seed (user twin, passwordless sudo)
[ -f ~/.ssh/twin_efi ] || ssh-keygen -t ed25519 -f ~/.ssh/twin_efi -N '' -C twin-efi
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
IMAGE_BASE_URL=$IMAGE_BASE_URL scripts/efi-scenario-up.sh
scripts/p1-setup-scenario.sh
EOF
```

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
  --pubkey "$(cat case.pub)" --checkpoint checkpoint.json
EOF
```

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

Measured timings and remaining gaps for the 2026-12-30 fresh-host run on
`twin-a` are in [docs/quickstart-validation.md](quickstart-validation.md) and
[results/boxd/quickstart.log](../results/boxd/quickstart.log).
