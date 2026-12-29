#!/usr/bin/env bash
# Clean-shell repro of the Virtax Twin evidence ledger + tamper suite.
# Real and runnable today; does not touch boxd or a virtax cluster.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${TWIN_BIN:-$ROOT/target/release/twin}"
if [ ! -x "$BIN" ]; then
  BIN="$ROOT/target/debug/twin"
fi
if [ ! -x "$BIN" ]; then
  echo "building twin ..."
  cargo build --manifest-path "$ROOT/Cargo.toml" --release >/dev/null
  BIN="$ROOT/target/release/twin"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/twin-demo.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
check() {
  local name="$1"; shift
  if "$@"; then
    PASS=$((PASS + 1))
    echo "PASS  $name"
  else
    FAIL=$((FAIL + 1))
    echo "FAIL  $name"
  fi
}

expect_exit() {
  local want="$1"; shift
  local got=0
  "$@" >"$WORK/last.out" 2>"$WORK/last.err" || got=$?
  [ "$got" -eq "$want" ]
}

expect_err_contains() {
  local needle="$1"
  grep -q -- "$needle" "$WORK/last.err"
}

expect_out_contains() {
  local needle="$1"
  grep -q -- "$needle" "$WORK/last.out"
}

cd "$WORK"
echo "== 1. keygen, init, append, checkpoint =="
"$BIN" keygen --out case-1 >/dev/null
"$BIN" ledger init --ledger ledger.jsonl --case incident-1 --key case-1.key \
  --payload '{"cluster_version":"0.1.26","topology":"single-node"}' \
  --time 2026-12-30T00:00:00Z >/dev/null
"$BIN" ledger append --ledger ledger.jsonl --key case-1.key --kind point.captured \
  --payload '{"point_id":"pt-1","of":"victim"}' --time 2026-12-30T00:00:01Z >/dev/null
"$BIN" ledger append --ledger ledger.jsonl --key case-1.key --kind fork.created \
  --payload '{"twin_id":"twin-1","point_id":"pt-1","egress":"eth0=none"}' \
  --time 2026-12-30T00:00:02Z >/dev/null
"$BIN" ledger append --ledger ledger.jsonl --key case-1.key --kind acquisition \
  --payload '{"tool":"avml","sha256":"TODO(evidence)"}' --time 2026-12-30T00:00:03Z >/dev/null
"$BIN" ledger append --ledger ledger.jsonl --key case-1.key --kind analysis \
  --payload '{"volatility":"3","yara_hits":1}' --time 2026-12-30T00:00:04Z >/dev/null
"$BIN" ledger checkpoint --ledger ledger.jsonl --key case-1.key --out checkpoint.json \
  --time 2026-12-30T00:00:09Z >/dev/null
PUB="$(cat case-1.pub)"

check "clean ledger verifies anchored (exit 0)" \
  expect_exit 0 "$BIN" verify --ledger ledger.jsonl --pubkey "$PUB" --checkpoint checkpoint.json
check "clean ledger output says VERIFIED" expect_out_contains "VERIFIED"

echo "== 2. tamper: edit one payload byte (seq 2, line 3) =="
cp ledger.jsonl edited.jsonl
sed -i.bak '3s/"twin_id":"twin-1"/"twin_id":"twin-X"/' edited.jsonl && rm -f edited.jsonl.bak
check "edited payload fails with exit 1" \
  expect_exit 1 "$BIN" verify --ledger edited.jsonl --pubkey "$PUB" --checkpoint checkpoint.json
check "failure names line=3 seq=2" expect_err_contains "line=3 seq=2 "
check "failure code is payload_hash_mismatch" expect_err_contains "code=payload_hash_mismatch"

echo "== 3. tamper: reorder entries =="
awk 'NR==3{prev=$0; next} NR==4{print; print prev; next} {print}' ledger.jsonl > reordered.jsonl
check "reordered ledger fails with exit 1" \
  expect_exit 1 "$BIN" verify --ledger reordered.jsonl --pubkey "$PUB" --checkpoint checkpoint.json
check "failure code is seq_mismatch" expect_err_contains "code=seq_mismatch"

echo "== 4. tamper: truncate the tail =="
sed '$d' ledger.jsonl > truncated.jsonl
check "truncated tail fails with exit 1" \
  expect_exit 1 "$BIN" verify --ledger truncated.jsonl --pubkey "$PUB" --checkpoint checkpoint.json
check "failure code is tail_truncation" expect_err_contains "code=tail_truncation"
check "failure names the missing seq range" expect_err_contains "missing seq 4..4"
check "truncated tail without checkpoint is UNANCHORED (exit 3)" \
  expect_exit 3 "$BIN" verify --ledger truncated.jsonl --pubkey "$PUB"
check "UNANCHORED output explains truncation is undetectable" \
  expect_out_contains "tail truncation is not detectable"

echo "== 5. attack: re-sign the edited chain with a wrong key =="
"$BIN" keygen --out attacker >/dev/null
"$BIN" ledger init --ledger forged.jsonl --case incident-1 --key attacker.key \
  --payload '{"cluster_version":"0.1.26","topology":"single-node"}' \
  --time 2026-12-30T00:00:00Z >/dev/null
"$BIN" ledger append --ledger forged.jsonl --key attacker.key --kind point.captured \
  --payload '{"point_id":"pt-1","of":"victim"}' --time 2026-12-30T00:00:01Z >/dev/null
"$BIN" ledger append --ledger forged.jsonl --key attacker.key --kind fork.created \
  --payload '{"twin_id":"twin-1","point_id":"pt-1","egress":"eth0=none"}' \
  --time 2026-12-30T00:00:02Z >/dev/null
"$BIN" ledger append --ledger forged.jsonl --key attacker.key --kind acquisition \
  --payload '{"tool":"avml","sha256":"TODO(evidence)"}' --time 2026-12-30T00:00:03Z >/dev/null
"$BIN" ledger append --ledger forged.jsonl --key attacker.key --kind analysis \
  --payload '{"volatility":"3","yara_hits":1}' --time 2026-12-30T00:00:04Z >/dev/null
"$BIN" ledger checkpoint --ledger forged.jsonl --key attacker.key --out forged-checkpoint.json \
  --time 2026-12-30T00:00:09Z >/dev/null
check "re-signed chain fails under the pinned original key" \
  expect_exit 1 "$BIN" verify --ledger forged.jsonl --pubkey "$PUB" --checkpoint forged-checkpoint.json
check "failure is at line=1 seq=0" expect_err_contains "line=1 seq=0 "
check "failure code is key_mismatch" expect_err_contains "code=key_mismatch"

echo "== 6. independent Python reference verifier agrees =="
if command -v python3 >/dev/null 2>&1; then
  check "reference verifier accepts the clean ledger" \
    expect_exit 0 python3 "$ROOT/scripts/verify_reference.py" --ledger ledger.jsonl --pubkey "$PUB" --checkpoint checkpoint.json
  check "reference verifier output says REFERENCE-VERIFIED" expect_out_contains "REFERENCE-VERIFIED"
  check "reference verifier rejects the edited ledger" \
    expect_exit 1 python3 "$ROOT/scripts/verify_reference.py" --ledger edited.jsonl --pubkey "$PUB" --checkpoint checkpoint.json
  check "reference verifier names line=3 seq=2" expect_err_contains "line=3 seq=2 "
else
  echo "SKIP  python3 not found: reference verifier cross-check skipped"
fi

echo
echo "DEMO RESULT: $PASS passed, $FAIL failed (local ledger + verifier; boxd stages are TODO(evidence))"
[ "$FAIL" -eq 0 ]
