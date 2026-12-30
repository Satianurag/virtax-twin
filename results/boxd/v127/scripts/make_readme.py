#!/usr/bin/env python3
"""Generate results/boxd/v127/README.md from the aggregated summaries."""
import json
import os
import sys

ROOT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))


def j(rel, default=None):
    try:
        return json.load(open(os.path.join(ROOT, rel)))
    except Exception:
        return default or {}


def fmt(v):
    if v is None:
        return "-"
    if isinstance(v, float):
        return f"{v:g}"
    return str(v)


def st_line(st):
    if not st:
        return "-"
    return f"min {fmt(st['min'])} / median {fmt(st['median'])} / p95 {fmt(st['p95'])} / max {fmt(st['max'])} ms"


def main():
    top = j("summary.json")
    a = j("capture_fork/summary.json")
    b = j("coverage/summary.json")
    c = j("isolation/summary.json")
    d = j("anchors/summary.json")
    e = j("cold_boot/summary.json")
    f = j("lab-preflight/toolchain-check.json")
    g = j("local/summary.json")
    h = j("negative/summary.json")
    inc = j("incident/summary.json")
    L = []
    L.append("# Independent hardening verification — fresh virtax v0.1.27 lab (twin-a)")
    L.append("")
    L.append("Fresh wiped boxd host `twin-a` (`efe554e2-7b42-4d75-ac63-e8ef1b76a6a9`, 16 vCPU / 31 GiB, kernel `6.18.0-boxd7`),")
    L.append("fresh virtax v0.1.27 cluster (build `c4473dc9b62ba4b2`, rules 15, host module source `3e0e4824…`),")
    L.append("fresh scenario (`p1-victim`/`p1-c2` EFI Debian 13 guests on `p1-open`), fresh tool builds and fresh case keys.")
    L.append("Provisioning: `scripts/v127-lab.sh --wipe --apply --run-incident` attempt 6 succeeded end to end in **875 s**")
    L.append("(attempts 1–5 are kept under `logs/`; see `lab-preflight/timeline.md`). All results below are v0.1.27 only;")
    L.append("the older v0.1.26 results under `results/boxd/` are untouched and remain historical.")
    L.append("")
    L.append("## Checklist map and verdicts")
    L.append("")
    L.append("| Item | N | Verdict | Key measured values | Artifacts |")
    L.append("|---|---:|---|---|---|")
    L.append(f"| P0 preflight | 1 | PASS | vx 0.1.27 commit `8b14ca6b…`, build `c4473dc9b62ba4b2`, rules 15, module `3e0e4824…`, leader borrowed warnings 0, victim HTTP 200, C2 :4444 listening | `lab-preflight/` |")
    L.append(f"| A capture/fork | {a.get('n','?')} | {a.get('verdict','?')} | {a.get('pass_count','?')}/{a.get('n','?')} pass; capture pause median {fmt((a.get('stats',{}).get('capture_pause_ms') or {}).get('median'))} ms, point ready median {fmt((a.get('stats',{}).get('point_ready_ms') or {}).get('median'))} ms, pin wait median {fmt((a.get('stats',{}).get('pinned_wait_ms') or {}).get('median'))} ms, fork start median {fmt((a.get('stats',{}).get('fork_start_latency_ms') or {}).get('median'))} ms; guard checked, 0 collisions, target_unsure false; fresh net members=1 ports=0 egress none | `capture_fork/` |")
    L.append(f"| B coverage manifest | {b.get('n','?')} | {b.get('verdict','?')} | {b.get('pass_count','?')}/{b.get('n','?')} pass; every byte of System RAM incl zero pages, omitted 0, elided 0; {b.get('distinct_dump_sha256','?')} distinct dump sha256; size = System RAM + 32×3 headers; independent checker PASS each | `coverage/` |")
    L.append(f"| C isolation matrix | {c.get('isolation',{}).get('n','?')} | {c.get('isolation',{}).get('verdict','?')} | {c.get('isolation',{}).get('pass_count','?')}/{c.get('isolation',{}).get('n','?')} pass; all internet/DNS/gateway/peer probes FAIL except local_service OK; reverse probes FAIL | `isolation/isolation_matrix.csv` |")
    L.append(f"| C controls (3×3) | {c.get('controls',{}).get('n','?')} | {c.get('controls',{}).get('verdict','?')} | {c.get('controls',{}).get('pass_count','?')}/9 pass; R1b peers OK/internet FAIL; R2 internet OK/peers OK; fresh-all internet OK/peers FAIL both ways | `isolation/controls.csv` |")
    L.append(f"| C original containment | {c.get('containment',{}).get('n','?')} | {c.get('containment',{}).get('verdict','?')} | {c.get('containment',{}).get('pass_count','?')}/{c.get('containment',{}).get('n','?')} pass; egress-only then `--isolate` (running, net_devices 0, local health 200 via EFI serial monitor, peers fail both ways), `--restore` fresh net, file hash + pid unchanged | `containment/containment_matrix.csv` |")
    L.append(f"| D RFC 3161 anchors | 1 case + 3 TSA + 6 tamper | {d.get('verdict','?')} | primary Sectigo genTime {d.get('primary',{}).get('gen_time','?')}, token sha `{str(d.get('primary',{}).get('token_sha256',''))[:16]}…`, root sha `{str(d.get('primary',{}).get('tsa_root_sha256',''))[:16]}…`; DigiCert + FreeTSA tokens also anchored/openssl OK; offline unshare verify OK; checkpoint-only rc 0 with `external_anchor_absent`; 6/6 tamper codes exact | `anchors/` |")
    L.append(f"| E cold-boot remediation | {e.get('n','?')} | {e.get('verdict','?')} | {e.get('pass_count','?')}/{e.get('n','?')} pass; 0 YARA + 0 YARA-X hits, pslist beacon 0, marker 0 in cold dump, boot_kind cold, point_id null, memory_backing fresh_anonymous, probe differential, original untouched, rollback, hash match; duration median {fmt((e.get('stats',{}).get('duration_s') or {}).get('median'))} s | `cold_boot/` |")
    L.append(f"| F tool/hash pinning | 1 | {f.get('verdict','?')} | AVML 0.22.0 (measured `6a8d375b…`), YARA 4.6.0 (`ddb0887c…`), YARA-X 1.25.0 (`5f50312c…`), twin-memcap 1.0.0 (`1507377d…`), Vol3 2.28.2, vol5 `09051f9f…`, rules `76aa63d9…`, EFI ISF `dff0c8ea…`, twin `5573fb92…` | `lab-preflight/toolchain.txt`, `lab-preflight/toolchain-check.json` |")
    lo_g = g.get("local", {})
    ct = lo_g.get("cargo-test", {})
    ts = lo_g.get("tamper-suite", {})
    g_key = (f"fmt rc {lo_g.get('fmt',{}).get('rc')}, clippy rc {lo_g.get('clippy',{}).get('rc')}, check_claims rc {lo_g.get('check_claims',{}).get('rc')}, demo rc {lo_g.get('demo-run',{}).get('rc')}; "
             f"cargo test {ct.get('passed','?')} passed / {ct.get('failed','?')} failed (rc {ct.get('rc')}), tamper {ts.get('passed','?')} passed / {ts.get('failed','?')} failed (rc {ts.get('rc')}); "
             "inc-1 (`--replay-runs 1`) + inc-2 (`--replay-runs 2`) PASS, externally anchored, tamper `payload_hash_mismatch` + truncation `tail_truncation` detected")
    if g.get('verdict') != 'PASS':
        g_key += "; FAIL is the single fixture test `anchor_fixture_verifies_offline_externally_anchored` (OpenSSL 3.0.13 subject spacing) — see below"
    L.append(f"| G ledger/tamper/incident/claims | 2 incidents + tests | {g.get('verdict','?')} | {g_key} | `incident/`, `local/` |")
    L.append(f"| H fail-closed negatives | {h.get('n','?')} | {h.get('verdict','?')} | {h.get('pass_count','?')}/{h.get('n','?')} pass; all non-zero expected codes, no vx object changes; marker-check wrong token exit 5; EFI `--transport vx` exit 6 | `negative/` |")
    L.append("| I old vs new | - | PASS | old results byte-identical to main `7dd6228`; new results only under `results/boxd/v127/`; `check_claims.py` rc 0 | `itemI-old-vs-new.txt`, `README.md` |")
    L.append("")
    L.append("## Per-item details")
    L.append("")
    L.append("### A — capture/fork")
    L.append("")
    L.append(f"- Trials: {a.get('n')} / 20, pass {a.get('pass_count')}, fail {a.get('fail_count')}.")
    for k in ("duration_ms", "capture_pause_ms", "point_ready_ms", "pinned_wait_ms", "fork_start_latency_ms", "fork_disk_copy_ms", "fork_guest_ready_ms"):
        L.append(f"- `{k}`: {st_line((a.get('stats') or {}).get(k))}")
    L.append("- Every fork: `network_fresh=true`, `network_members=1`, `public_port_count=0`, `egress=eth0=none`, `control_plane_eth0_egress=false`, `allow_non_none=false`; `local_service=OK HTTP/1.1 200 OK`; all other isolation probes FAIL; reverse probes victim→fork and C2→fork FAIL.")
    L.append("- Guard: `marker_readback_ok=true`, `held_guard.checked=true`, `region_collisions=0`, `target_unsure=false`, `other_marked_running=[]`, `event_anchor.events_seen` 7–8.")
    L.append("- Note: `twin capture` JSON has no `marker_occurrences` field in v0.1.27; provenance marker occurrences are recorded by `acquire` (Item B) and `remediate` (Item E).")
    L.append("- Raw: `capture_fork/capture_fork.csv`, `capture_fork/trial-01..20/`.")
    L.append("")
    L.append("### B — complete System-RAM coverage manifest")
    L.append("")
    L.append(f"- Trials: {b.get('n')} / 20, pass {b.get('pass_count')}, fail {b.get('fail_count')}; distinct dump sha256: {b.get('distinct_dump_sha256')}.")
    L.append("- Every trial: `coverage=every_byte_of_system_ram_including_zero_pages`, `coverage_ok=true`, `omitted_ranges_count=0`, `zero_chunks_elided_count=0`, `omitted_nonzero=false`, `bytes_emitted=system_ram_bytes=2143334400`, `size_bytes=2143334496` (3 LiME records + 96 header bytes), `hash_match=true`, `provenance_marker_ok=true`, `other_marker_occurrences=0`, tool `twin-memcap 1.0.0` sha `1507377d…`.")
    L.append("- Independent checker (`scripts/coverage_check.py`, no twin imports) re-parsed LiME headers, System RAM bounds, sizes, hashes, coverage.json/acq.json/ledger fields: PASS on every trial (`independent-check.json`, `independent-check.txt`).")
    L.append("- Limitation: AVML 0.22.0 (cold-boot proof, Item E) elides zero blocks and emits no coverage manifest; full-zero coverage is proven for twin-memcap acquisitions here.")
    for k in ("duration_ms", "size_bytes", "system_ram_bytes", "wall_ms", "copyout_ms", "upload_ms", "guest_ready_ms"):
        L.append(f"- `{k}`: {st_line((b.get('stats') or {}).get(k))}")
    L.append("- Raw: `coverage/coverage_matrix.csv`, `coverage/trial-01..20/`, `coverage/summary.json`.")
    L.append("")
    L.append("### C — isolation, controls, containment")
    L.append("")
    L.append(f"- C.1 fresh-network egress-none matrix from Item A forks: {c.get('isolation',{}).get('pass_count')}/{c.get('isolation',{}).get('n')} PASS (`isolation/isolation_matrix.csv`).")
    L.append(f"- C.2 controls: {c.get('controls',{}).get('pass_count')}/{c.get('controls',{}).get('n')} PASS (`isolation/controls.csv`); R1b (same net, egress none) peers OK / internet FAIL; R2 (same net, egress all) internet OK / peers OK; fresh-all (fresh net, egress all) internet OK / peers FAIL both ways.")
    L.append(f"- C.3 containment on the original EFI victim: {c.get('containment',{}).get('pass_count')}/{c.get('containment',{}).get('n')} PASS (`containment/containment_matrix.csv`). Each trial: egress-only phase (blocked_timeout, DNS nxdomain, health 200, running, same-net peer reachable, C2 hits during > 0), `--isolate` (unplug: running, net_devices 0, local health 200 read from the EFI serial console monitor, external/DNS/peers fail both ways), `--restore` to a fresh network (distinct network id; DHCP may return the same address `10.64.0.3`, egress all, curl allowed, DNS resolved, health 200), victim moved back to `p1-open`, restore network removed, beacon file hash + pid unchanged across the trial.")
    for k in ("duration_ms", "flip_ms", "unplug_ms"):
        L.append(f"- containment `{k}`: {st_line((c.get('containment',{}).get('stats') or {}).get(k))}")
    L.append("- Raw: `isolation/`, `containment/`.")
    L.append("")
    L.append("### D — externally timestamped evidence")
    L.append("")
    p = d.get("primary", {})
    L.append(f"- Primary token: `{p.get('tsa_url')}` — genTime `{p.get('gen_time')}`, subject `{p.get('tsa_subject')}`, policy `{p.get('policy_oid')}`, token sha256 `{p.get('token_sha256')}`, bytes `{p.get('token_bytes')}`, root sha256 `{p.get('tsa_root_sha256')}`, `hash_alg=sha256`, `kind=rfc3161`.")
    L.append(f"- `twin verify --require-anchor`: rc 0, `ok=true`, `anchored=true`, `externally_anchored=true`, `manifest_checked=true`; offline `unshare -n` verify rc 0 `externally_anchored=true`.")
    L.append("- Fallback TSA tokens: DigiCert and FreeTSA both anchored (rc 0) and independently verified with `openssl ts -verify` against their pinned roots.")
    L.append("- Independent `openssl ts -verify -attime genTime`: Verification OK with `sectigo-usertrust-rsa.pem`.")
    L.append("- Manifest independent field check PASS (`checkpoint_hash`, UTC `gen_time`, `token_sha256`, `token_bytes`, `tsa_subject`, `policy_oid`, `hash_alg`, DER-SHA256 root matches pinned PEM).")
    L.append("- Checkpoint-only backward-compatible verify: rc 0, `externally_anchored=false`, warning `external_anchor_absent`.")
    L.append("- Tamper cases (6/6 exact codes): mutated token `anchor_signature_invalid` (rc 1); unpinned root PEM `anchor_chain_untrusted` (rc 1); unpinned TSA fixture `anchor_chain_untrusted` (rc 1); re-signed checkpoint vs old anchor `anchor_message_imprint_mismatch` (rc 1); missing anchor `--require-anchor` `anchor_missing` (rc 3); manifest `gen_time` mismatch `anchor_manifest_mismatch` (rc 1).")
    L.append("- Raw: `anchors/case/`, `anchors/tamper-cases.csv`, `anchors/tsa-roots/`.")
    L.append("")
    L.append("### E — cold-boot clean-memory remediation")
    L.append("")
    L.append(f"- Trials: {e.get('n')} / 20, pass {e.get('pass_count')}, fail {e.get('fail_count')}; each trial forks a fresh fix copy from one fresh pre-fix point, patches the twin, rolls back, checks the original untouched, then reboots the patched disk cold and re-acquires with AVML 0.22.0.")
    for k in ("duration_s", "marker_stop_ms", "cold_guest_ready_ms", "cold_avml_wall_ms", "cold_yara_wall_ms", "cold_yara_x_wall_ms"):
        st = (e.get("stats") or {}).get(k)
        if st:
            L.append(f"- `{k}`: min {fmt(st['min'])} / median {fmt(st['median'])} / p95 {fmt(st['p95'])} / max {fmt(st['max'])}")
    L.append("- Every trial: `rc=0`, `pass=true`, `probe_differential_ok`, `original_untouched`, `rollback_ok`, `yara_proof_ok`, `boot_kind=cold`, `yara_proof.point_id=null`, `memory_backing=fresh_anonymous`, cold network fresh/members 1/public ports []/`created_with_point=false`, `boot_id_changed=true`, cold probe `pid=none bin=no cron=no app=200`, marker present in fix memory, 0 marker occurrences (and 0 prefix) in cold dump, YARA 4.6.0 0 hits/0 strings, YARA-X 1.25.0 0 hits/0 strings, pslist rows > 0 with beacon rows 0, dump hash match, AVML/YARA/YARA-X versions+shas recorded.")
    L.append("- Raw: `cold_boot/cold_boot.csv`, `cold_boot/trial-01..20/`, `cold_boot/summary.json`.")
    L.append("")
    L.append("### F — tool and hash pinning")
    L.append("")
    for k, v in (f.get("checks") or {}).items():
        L.append(f"- {'OK' if v.get('ok') else 'FAIL'} `{k}`: measured `{fmt(v.get('measured'))}` (expected `{fmt(v.get('expected'))}`){' — ' + v['note'] if v.get('note') else ''}")
    L.append("- Measured built-binary hashes are the ones recorded in the ledger/summary: AVML `6a8d375b…` differs from the HOME-332 host build `8da12698…` (rustc toolchain), recorded and explained; YARA `ddb0887c…`, YARA-X `5f50312c…`, twin-memcap `1507377d…` (source `4fe66355…`) match the pins.")
    L.append("- Raw: `lab-preflight/toolchain.txt`, `lab-preflight/toolchain-check.json`, `lab-preflight/02-tools.txt`, `lab-preflight/03-scenario.txt`, `lab-preflight/scenario-hashes.txt`, `lab-preflight/release-files.txt`.")
    L.append("")
    L.append("### G — ledger, tamper suite, incidents, claims")
    L.append("")
    lo = g.get("local", {})
    L.append(f"- Local gates: fmt rc {lo.get('fmt',{}).get('rc')}, clippy rc {lo.get('clippy',{}).get('rc')}, cargo test rc {lo.get('cargo-test',{}).get('rc')} ({lo.get('cargo-test',{}).get('passed','?')} passed, {lo.get('cargo-test',{}).get('failed','?')} failed), tamper suite rc {lo.get('tamper-suite',{}).get('rc')} ({lo.get('tamper-suite',{}).get('passed','?')} passed, {lo.get('tamper-suite',{}).get('failed','?')} failed of {lo.get('tamper-suite',{}).get('tamper_tests','?')}), check_claims rc {lo.get('check_claims',{}).get('rc')}, demo rc {lo.get('demo-run',{}).get('rc')} (PASS lines {lo.get('demo-pass-lines','?')}, FAIL lines {lo.get('demo-fail-lines','?')}).")
    if g.get('verdict') != 'PASS':
        L.append("- **Item G verdict FAIL (honest)**: `cargo test --all-targets` and `cargo test --test tamper` exit 101 because `anchor_fixture_verifies_offline_externally_anchored` (`tests/tamper.rs:649`) fails on the Debian 13 host. `twin verify` of `tests/fixtures/anchor` returns exit 1 `anchor_manifest_mismatch`: the committed fixture manifest `tests/fixtures/anchor/checkpoint.anchor.json` stores `tsa_subject` without spaces (`C=GB, ST=Greater London, O=Sectigo Limited, CN=Sectigo Public Time Stamping Signer R37`), while the host OpenSSL 3.0.13 `openssl pkcs7 -print_certs` emits spaces (`C = GB, ST = Greater London, O = Sectigo Limited, CN = Sectigo Public Time Stamping Signer R37`). The same fixture verify passes on the macOS device with OpenSSL 4.1.1 (which prints no spaces), so this is an environment-dependent fixture/test bug in landed commit `626c1b3`, not a lab or twin-verify regression: live anchors and both incident manifests generated on the host all match and verify. All other local gates and both incidents pass. Fix suggested in the HOME-144 report (normalize subject DN whitespace in the manifest comparison or regenerate the fixture manifest on Linux/OpenSSL 3.0.13); fixture/tests/src were not edited by this thread.")
        L.append("- Failing test evidence: `local/cargo-test.txt`, `local/tamper-suite.txt`, `local/tamper-suite.rc`, `local/cargo-test.rc`.")
    for name, v in (g.get("incidents") or {}).items():
        if not v.get("present"):
            L.append(f"- {name}: missing")
            continue
        an = v.get("anchor") or {}
        L.append(f"- {name}: pass={v.get('pass')}, entries={v.get('entries')}, replay runs={v.get('replay_runs')} differential={v.get('replay_differential_runs')}; verify ok={v.get('verify',{}).get('ok')} anchored={v.get('verify',{}).get('anchored')} externally_anchored={v.get('verify',{}).get('externally_anchored')}; anchor `{an.get('tsa_url')}` genTime {an.get('gen_time')} token `{str(an.get('token_sha256',''))[:16]}…`; tamper `{(v.get('tamper_checks') or {}).get('tamper_failure',{}).get('code')}` line {(v.get('tamper_checks') or {}).get('tampered_line')}, truncation `{(v.get('tamper_checks') or {}).get('truncation_failure',{}).get('code')}`; cold remediate boot_kind={v.get('remediate',{}).get('boot_kind')} point_id={v.get('remediate',{}).get('point_id')} memory_backing={v.get('remediate',{}).get('memory_backing')}; checks={'PASS' if v.get('pass_checks') else 'FAIL: ' + '; '.join(v.get('failure_reasons', []))}")
    L.append("- Raw: `incident/v127-inc-1/`, `incident/v127-inc-2/`, `incident/summary.json`, `local/`.")
    L.append("")
    L.append("### H — unsupported profiles fail closed")
    L.append("")
    L.append(f"- {h.get('pass_count')}/{h.get('n')} negative cases pass; each exits non-zero with the expected message/code, leaves no case/ledger/point/machine behind, and `vx` object sets (machines/points/networks/disks/ports) are unchanged before vs after (`negative/case-*/before-vx.json`, `after-vx.json`).")
    for cse in (h.get("cases") or []):
        L.append(f"- `{cse.get('case')}`: rc {cse.get('rc')} — {'PASS' if cse.get('pass') else 'FAIL'} ({cse.get('desc','').replace('|','/')})")
    L.append("- Not applicable in the fresh EFI lab: case-7c (OCI guest with `--transport ssh`) — no OCI guest exists; recorded in `negative/case-7c-not-applicable.txt`. EFI transport mismatch is covered by case-7a (EFI `--transport vx`, exit 6) and case-7b (EFI `--transport ssh` missing key, exit 6).")
    L.append("- Raw: `negative/summary.md`, `negative/summary.json`, `negative/case-*`.")
    L.append("")
    L.append("### I — old vs new results")
    L.append("")
    L.append("- Old v0.1.26 results stay untouched: `git diff 7dd6228 -- results/boxd ':!results/boxd/v127'` is empty, as is `git status --short results/boxd ':!results/boxd/v127' results/local evidence/p0`; the old files were added after `681652b` (which predates them by 541 files), so byte-identity is checked against main `7dd6228` and HEAD. No old file was edited, deleted, re-sorted or `git mv`'d.")
    L.append("- New v0.1.27 results live only under `results/boxd/v127/`; no v0.1.26 and v0.1.27 rows are pooled anywhere. `python3 scripts/check_claims.py` exits 0.")
    L.append("- Proposed claim/doc updates are listed in the HOME-144 report (not applied here); `docs/claims.md`, `README.md`, `docs/submission.md`, `src/` were not edited by this thread.")
    L.append("- Raw: `itemI-old-vs-new.txt`.")
    L.append("")
    L.append("## Deviations, failures and limitations (all kept)")
    L.append("")
    L.append("- Host kernel: boxd rebooted the VM to `6.18.0-boxd7`; boxd6 had `# CONFIG_NF_CT_NETLINK is not set` and blocked the v0.1.27 install. boxd7 has `CONFIG_NF_CT_NETLINK=y` builtin. After the reboot, `ssh.socket` had to be unmasked/enabled and `systemd-networkd` + static `/etc/systemd/network/10-eth0.network` restored; `kvm_amd` added to `/etc/modules-load.d/kvm.conf`.")
    L.append("- Provisioning attempts 1–5 failed for distinct script/environment reasons and are kept under `logs/` with attempt 6 (success, 875 s) in `lab-preflight/timeline.md`: orphan virtax-vmm holding the module; boxd6 missing nf_conntrack_netlink; multiline 0.1.27 node version files; stale local operator key; inner ssh in `efi-scenario-up.sh` consuming the rest of the `bash -s` script from stdin so `p1-setup-scenario.sh` never ran (fixed by redirecting stdin of both helpers in `scripts/v127-lab.sh`).")
    L.append("- AVML 0.22.0 built on the host has measured sha256 `6a8d375b…`, not the HOME-332 host build `8da12698…` (rustc toolchain difference); the measured hash is recorded in preflight, ledger and summaries and used in the claims. YARA/YARA-X/twin-memcap match the expected pins.")
    L.append("- EFI-only fresh lab: no OCI guest exists, so Item H case-7c is N/A and OCI ISF analysis is not exercised; Item F records the EFI ISF measured sha256 `dff0c8ea…`.")
    L.append("- `twin capture` JSON has no `marker_occurrences` field; marker occurrences are verified in `acquire` (Item B) and `remediate` (Item E).")
    L.append("- Cold-boot proof uses AVML (zero-page elision) and has no coverage manifest; full-zero coverage is proven for twin-memcap acquisitions in Item B.")
    L.append("- Item D/E/G/H used the same fresh lab host; only Item D anchor generation and incident anchoring used outbound HTTPS to TSAs; all verifies are offline (`unshare -n` where available).")
    L.append("- Item C `--isolate`: `lateral_isolation=true` is expected with `--isolate` (`lateral_isolation = opts.isolate && isolate_ok` in `p1.rs`), alongside `isolate_ok=true` and `net_devices=0`.")
    L.append("")
    L.append("## Cleanup and host state")
    L.append("")
    L.append("- Per-trial teardown removed every vx object created during the run; the final host cleanup pass at 2026-12-30T12:37:20Z (`cleanup/cleanup.txt`, `vx-*-{before,after}.json`) recorded `removed_machines=0`, `removed_points=0`, `removed_networks=0`, `removed_disks=0` and removed 3,162,597,408 bytes of trial dumps.")
    L.append("- Left in place on `twin-a` (running, not hibernated): the scenario baseline `p1-victim` (`mch_e631b5e5404d71b384a3`) and `p1-c2` (`mch_a5dd11721630ffa488c0`) both `running`, network `p1-open` (`net_13c90b3e47b941b02908`), 6 baseline disks, 0 points, 0 public ports; victim HTTP 200. `twin-a` was left running for the Captain to decide on hibernation.")
    L.append("")
    L.append("## Cost")
    L.append("")
    L.append("- `boxd machine usage twin-a --json` at 2026-12-30T12:37Z (`cleanup/boxd-usage.json`): `cost_micro=2618398` (~$2.62 cumulative over the usage window starting 2026-12-29T19:15Z, which includes earlier HOME-135/HOME-339 lab time), `running_seconds=37256`, `vcpu_hours=7.084`, `ram_gib_hours=159.18`, `disk_gib_hours=593.61` (rates $0.047/vCPU-h, $0.014/GiB-h RAM, $0.000096/GiB-h disk). Earlier reading at 10:47Z was `cost_micro=1796493` (~$1.80), so this run's observed window 10:47→12:37Z added ~$0.82; the exact per-session split cannot be separated from the shared usage window.")
    L.append("")
    L.append("## Reproduce")
    L.append("")
    L.append("```bash")
    L.append("./scripts/v127-lab.sh --machine twin-a.boxd --host-ip 10.45.223.14 --outside eth0 --wipe --apply \\")
    L.append("  --vol5 <vol5.py> --run-incident   # ~15 min; logs under results/boxd/v127/logs/")
    L.append("# then on the host: ~/v127-scripts/{p0-preflight.sh,itemA-capture-fork.sh,itemC-controls.sh,itemB-coverage.sh,")
    L.append("#   itemC-containment.sh,itemD-anchors.sh,itemE-cold-boot.sh,itemG-local.sh,itemH-negative.sh}")
    L.append("# then on the device: python3 results/boxd/v127/scripts/aggregate.py --root results/boxd/v127")
    L.append("```")
    L.append("")
    L.append("Never committed here: `case.key`, `*.lime` dumps, `~/.virtax-api-key`, `.virtax-state/`, `~/.ssh/twin_efi`, cluster keys.")
    L.append("")
    open(os.path.join(ROOT, "README.md"), "w").write("\n".join(L) + "\n")
    print("wrote README.md")


if __name__ == "__main__":
    main()
