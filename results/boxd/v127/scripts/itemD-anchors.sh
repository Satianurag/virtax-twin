#!/usr/bin/env bash
# Item D — RFC 3161 anchors: live anchor (3 TSAs), offline verify with pinned roots,
# independent openssl ts -verify, manifest check, tamper cases 1-5 (+ fixture attacker token).
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "$DIR/common.sh"
BASE="$HOME/v127/anchors"
CASE="$BASE/case"
mkdir -p "$BASE" "$CASE"
log() { echo "[$(date -u +%FT%TZ)] $*" >> "$BASE/run.log"; }
cd "$CASE" || exit 1
TAMP="$CASE/tamper"
mkdir -p "$TAMP"
log "anchor case init"
"$TWIN" keygen --out case >/dev/null 2>&1
"$TWIN" ledger init --ledger ledger.jsonl --case v127-anchor-case --key case.key --actor twin-cli \
  --payload '{"scenario":"v127-anchors","trial":1}' >/dev/null 2>&1
"$TWIN" ledger append --ledger ledger.jsonl --key case.key --kind note \
  --payload '{"note":"v127 anchor test entry"}' --actor twin-cli >/dev/null 2>&1
"$TWIN" ledger checkpoint --ledger ledger.jsonl --key case.key --out checkpoint.json --json \
  > checkpoint.out 2> checkpoint.err
echo $? > checkpoint.rc

# Anchor with the default pinned fallback list (primary) and each fallback TSA explicitly.
"$TWIN" ledger anchor --checkpoint checkpoint.json --out checkpoint.tsr \
  --manifest checkpoint.anchor.json --json > anchor.json 2> anchor.err
echo $? > anchor.rc
"$TWIN" ledger anchor --checkpoint checkpoint.json --out checkpoint-digicert.tsr \
  --tsa http://timestamp.digicert.com --manifest checkpoint-digicert.anchor.json --json \
  > anchor-digicert.json 2> anchor-digicert.err
echo $? > anchor-digicert.rc
"$TWIN" ledger anchor --checkpoint checkpoint.json --out checkpoint-freetsa.tsr \
  --tsa https://freetsa.org/tsr --manifest checkpoint-freetsa.anchor.json --json \
  > anchor-freetsa.json 2> anchor-freetsa.err
echo $? > anchor-freetsa.rc
log "anchors done primary_rc=$(cat anchor.rc) digicert_rc=$(cat anchor-digicert.rc) freetsa_rc=$(cat anchor-freetsa.rc)"

# Offline verify with pinned key + pinned TSA roots (network namespace isolation if allowed).
"$TWIN" verify --ledger ledger.jsonl --pubkey @case.pub --checkpoint checkpoint.json \
  --anchor checkpoint.tsr --anchor-manifest checkpoint.anchor.json --require-anchor --json \
  > verify-anchored.json 2> verify-anchored.err
echo $? > verify-anchored.rc
if sudo unshare -n true 2>/dev/null; then
  sudo unshare -n -- "$TWIN" verify --ledger "$CASE/ledger.jsonl" --pubkey "@$CASE/case.pub" \
    --checkpoint "$CASE/checkpoint.json" --anchor "$CASE/checkpoint.tsr" \
    --anchor-manifest "$CASE/checkpoint.anchor.json" --require-anchor --json \
    > verify-anchored-offline.json 2> verify-anchored-offline.err
  echo $? > verify-anchored-offline.rc
  echo "unshare_available=true" > verify-anchored-offline.note
else
  echo "unshare_available=false" > verify-anchored-offline.note
fi

# Checkpoint-only backward-compatible verify.
"$TWIN" verify --ledger ledger.jsonl --pubkey @case.pub --checkpoint checkpoint.json --json \
  > verify-checkpoint-only.json 2> verify-checkpoint-only.err
echo $? > verify-checkpoint-only.rc

# Independent openssl ts -verify against each pinned root at genTime.
CH=$(python3 -c 'import json;print(json.load(open("checkpoint.json"))["checkpoint_hash"])')
openssl ts -reply -in checkpoint.tsr -text > openssl-ts-text.txt 2>&1
GT=$(python3 -c 'import json;print(int(json.load(open("checkpoint.anchor.json"))["gen_time_unix"]))' 2>/dev/null || date +%s)
ok=0
for root in "$HOME"/virtax-twin/certs/tsa/*.pem; do
  out="openssl-verify-$(basename "$root").txt"
  if openssl ts -verify -in checkpoint.tsr -digest "$CH" -CAfile "$root" -attime "$GT" > "$out" 2>&1; then
    cp "$out" openssl-verify.txt
    echo "matching_root=$(basename "$root")" >> openssl-verify.txt
    echo "rc=0" >> openssl-verify.txt
    ok=1
  fi
done
if [ "$ok" -ne 1 ]; then
  echo "no pinned root verified checkpoint.tsr" > openssl-verify.txt
  echo "rc=1" >> openssl-verify.txt
fi
# fallback tokens' independent openssl check too
for tag in digicert freetsa; do
  if [ -s "checkpoint-$tag.tsr" ]; then
    CHT=$(python3 -c 'import json;print(json.load(open("checkpoint.json"))["checkpoint_hash"])')
    GTT=$(python3 -c "import json;print(int(json.load(open('checkpoint-$tag.anchor.json'))['gen_time_unix']))" 2>/dev/null || date +%s)
    for root in "$HOME"/virtax-twin/certs/tsa/*.pem; do
      if openssl ts -verify -in "checkpoint-$tag.tsr" -digest "$CHT" -CAfile "$root" -attime "$GTT" > "openssl-verify-$tag-$(basename "$root").txt" 2>&1; then
        cp "openssl-verify-$tag-$(basename "$root").txt" "openssl-verify-$tag.txt"
        echo "matching_root=$(basename "$root")" >> "openssl-verify-$tag.txt"
        echo "rc=0" >> "openssl-verify-$tag.txt"
      fi
    done
  fi
done

# Independent manifest field check (python; no twin code).
python3 - "$CASE" > manifest-check.txt 2>&1 <<'PY'
import hashlib, json, os, re, subprocess, sys
case = sys.argv[1]
cp = json.load(open(os.path.join(case, "checkpoint.json")))
m = json.load(open(os.path.join(case, "checkpoint.anchor.json")))
tsr = os.path.join(case, "checkpoint.tsr")
h = hashlib.sha256(open(tsr, "rb").read()).hexdigest()
size = os.path.getsize(tsr)
checks = {
    "checkpoint_hash_matches": m.get("checkpoint_hash") == cp.get("checkpoint_hash"),
    "gen_time_utc": bool(re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", str(m.get("gen_time", "")))),
    "token_sha256_matches": m.get("token_sha256") == h,
    "token_bytes_matches": int(m.get("token_bytes", -1)) == size,
    "tsa_subject_present": bool(m.get("tsa_subject")),
    "policy_oid_present": bool(m.get("policy_oid")),
    "hash_alg_sha256": m.get("hash_alg") == "sha256",
    "tsa_root_sha256_present": bool(re.match(r"^[0-9a-f]{64}$", str(m.get("tsa_root_sha256", "")))),
    "kind_rfc3161": m.get("kind") == "rfc3161",
}
# DER SHA-256 of each pinned root; match manifest tsa_root_sha256.
root_match = None
tsa_dir = os.path.expanduser("~/virtax-twin/certs/tsa")
for name in sorted(os.listdir(tsa_dir)):
    if not name.endswith(".pem"):
        continue
    pem = os.path.join(tsa_dir, name)
    der = subprocess.check_output(["openssl", "x509", "-in", pem, "-outform", "DER"])
    fp = hashlib.sha256(der).hexdigest()
    if fp == m.get("tsa_root_sha256"):
        root_match = name
checks["tsa_root_matches_pinned_pem"] = root_match is not None
print(json.dumps({"checks": checks, "ok": all(checks.values()), "matching_pinned_root": root_match,
                  "token_sha256": h, "token_bytes": size}, indent=1))
print("manifest-check:", "PASS" if all(checks.values()) else "FAIL", root_match)
sys.exit(0 if all(checks.values()) else 1)
PY
echo $? > manifest-check.rc

# Tamper case 1: mutated token (flip one bit inside the signature, len-40 as in the unit test).
python3 - "$CASE" <<'PY'
import sys, os
case = sys.argv[1]
b = bytearray(open(os.path.join(case, "checkpoint.tsr"), "rb").read())
idx = len(b) - 40
b[idx] ^= 0x01
open(os.path.join(case, "tamper", "mutated.tsr"), "wb").write(b)
print(f"mutated byte index {idx} of {len(b)}")
PY
"$TWIN" verify --ledger ledger.jsonl --pubkey @case.pub --checkpoint checkpoint.json \
  --anchor tamper/mutated.tsr --require-anchor --json \
  > tamper/mutated.json 2> tamper/mutated.err
echo $? > tamper/mutated.rc

# Tamper case 2a: unpinned self-signed root PEM.
openssl req -x509 -newkey rsa:2048 -nodes -keyout tamper/unpinned.key -out tamper/unpinned.pem \
  -days 1 -subj "/CN=v127-unpinned-test" >/dev/null 2>&1
"$TWIN" verify --ledger ledger.jsonl --pubkey @case.pub --checkpoint checkpoint.json \
  --anchor checkpoint.tsr --tsa-root tamper/unpinned.pem --require-anchor --json \
  > tamper/unpinned-root.json 2> tamper/unpinned-root.err
echo $? > tamper/unpinned-root.rc

# Tamper case 2b: fixture token signed by an unpinned TSA over the fixture checkpoint hash.
"$TWIN" verify --ledger "$HOME/virtax-twin/tests/fixtures/anchor/ledger.jsonl" \
  --pubkey "@$HOME/virtax-twin/tests/fixtures/anchor/case.pub" \
  --checkpoint "$HOME/virtax-twin/tests/fixtures/anchor/checkpoint.json" \
  --anchor "$HOME/virtax-twin/tests/fixtures/anchor/attacker.tsr" --require-anchor --json \
  > tamper/unpinned-tsa.json 2> tamper/unpinned-tsa.err
echo $? > tamper/unpinned-tsa.rc

# Tamper case 3: re-signed checkpoint vs old anchor.
"$TWIN" ledger checkpoint --ledger ledger.jsonl --key case.key --out checkpoint-new.json \
  --time 2027-01-01T00:00:00Z --json > checkpoint-new.out 2> checkpoint-new.err
echo $? > checkpoint-new.rc
"$TWIN" verify --ledger ledger.jsonl --pubkey @case.pub --checkpoint checkpoint-new.json \
  --anchor checkpoint.tsr --require-anchor --json > tamper/resigned.json 2> tamper/resigned.err
echo $? > tamper/resigned.rc

# Tamper case 4: missing anchor with --require-anchor.
"$TWIN" verify --ledger ledger.jsonl --pubkey @case.pub --checkpoint checkpoint.json \
  --require-anchor --json > tamper/missing-anchor.json 2> tamper/missing-anchor.err
echo $? > tamper/missing-anchor.rc

# Tamper case 5: manifest mismatch (change gen_time).
python3 - "$CASE" <<'PY'
import json, os, sys
case = sys.argv[1]
p = os.path.join(case, "checkpoint.anchor.json")
d = json.load(open(p))
d["gen_time"] = "2020-01-01T00:00:00Z"
json.dump(d, open(os.path.join(case, "tamper", "bad.anchor.json"), "w"), indent=1)
PY
"$TWIN" verify --ledger ledger.jsonl --pubkey @case.pub --checkpoint checkpoint.json \
  --anchor checkpoint.tsr --anchor-manifest tamper/bad.anchor.json --require-anchor --json \
  > tamper/bad-manifest.json 2> tamper/bad-manifest.err
echo $? > tamper/bad-manifest.rc

# Summarize tamper cases.
python3 - "$CASE" > tamper-cases.log 2>&1 <<'PY'
import json, os, sys
case = sys.argv[1]
cases = [
    ("mutated_token", "tamper/mutated.rc", "tamper/mutated.json", "tamper/mutated.err", "anchor_signature_invalid"),
    ("unpinned_root_pem", "tamper/unpinned-root.rc", "tamper/unpinned-root.json", "tamper/unpinned-root.err", "anchor_chain_untrusted"),
    ("unpinned_tsa_fixture", "tamper/unpinned-tsa.rc", "tamper/unpinned-tsa.json", "tamper/unpinned-tsa.err", "anchor_chain_untrusted"),
    ("resigned_checkpoint_old_anchor", "tamper/resigned.rc", "tamper/resigned.json", "tamper/resigned.err", "anchor_message_imprint_mismatch"),
    ("missing_anchor_require_anchor", "tamper/missing-anchor.rc", "tamper/missing-anchor.json", "tamper/missing-anchor.err", "anchor_missing"),
    ("manifest_mismatch", "tamper/bad-manifest.rc", "tamper/bad-manifest.json", "tamper/bad-manifest.err", "anchor_manifest_mismatch"),
]
for name, rcfile, jf, ef, want in cases:
    rc = open(os.path.join(case, rcfile)).read().strip()
    try:
        j = json.load(open(os.path.join(case, jf)))
        code = (j.get("failure") or {}).get("code")
        ext = j.get("externally_anchored")
    except Exception as e:
        code = f"parse-error:{e}"
        ext = None
    err = open(os.path.join(case, ef)).read().strip()
    print(f"CASE {name}: rc={rc} code={code} externally_anchored={ext} expected_code={want} match={code == want} stderr={err[:300]!r}")
PY
log "item D done"
echo "itemD done"
