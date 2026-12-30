#!/usr/bin/env bash
# Item H — unsupported guest profiles fail closed (7+ negative cases on the fresh v0.1.27 lab).
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "$DIR/common.sh"
BASE="$HOME/v127/negative"
mkdir -p "$BASE"
log() { echo "[$(date -u +%FT%TZ)] $*" >> "$BASE/run.log"; }

snap() {
  python3 - "$1" <<'PY'
import json, os, subprocess, sys
vx = os.path.expanduser("~/.local/bin/vx")
def run(args):
    try:
        p = subprocess.run([vx, *args, "--json"], capture_output=True, text=True, timeout=120)
    except Exception as e:
        return {"rc": -1, "err": str(e)}
    if p.returncode != 0:
        return {"rc": p.returncode, "err": p.stderr[-200:]}
    try:
        return json.loads(p.stdout)
    except Exception:
        return {"raw": p.stdout[:200]}
def ids(d):
    items = []
    if isinstance(d, list):
        items = d
    elif isinstance(d, dict):
        for k in ("machines", "points", "networks", "disks", "ports", "items", "data", "results"):
            if isinstance(d.get(k), list):
                items = d[k]
                break
    out = []
    for it in items:
        if isinstance(it, dict):
            out.append(str(it.get("id") or it.get("name") or it))
        else:
            out.append(str(it))
    return sorted(out)
res = {}
for key, args in [("machines", ["machine", "list"]), ("points", ["point", "list"]),
                  ("networks", ["network", "list"]), ("disks", ["disk", "list"]),
                  ("ports", ["port", "list"])]:
    res[key] = ids(run(args))
json.dump(res, open(sys.argv[1], "w"), indent=1)
PY
}

begin_case() {
  CASE_ID="$1"
  CASE_DESC="$2"
  CASE_DIR="$BASE/$CASE_ID"
  rm -rf "$CASE_DIR"
  mkdir -p "$CASE_DIR"
  snap "$CASE_DIR/before-vx.json"
  {
    echo "case: $CASE_ID"
    echo "desc: $CASE_DESC"
    echo "started_at: $(date -u +%FT%TZ)"
  } > "$CASE_DIR/case.log"
  : > "$CASE_DIR/checks.txt"
}

run_cmd() {
  echo "cmd: $*" >> "$CASE_DIR/case.log"
  "$@" >> "$CASE_DIR/case.log" 2>&1
  echo $? > "$CASE_DIR/rc.txt"
  echo "rc=$(cat "$CASE_DIR/rc.txt")" >> "$CASE_DIR/case.log"
}

check_rc() {
  local want="$1" got
  got=$(cat "$CASE_DIR/rc.txt")
  if [ "$got" = "$want" ]; then
    echo "rc_check: OK want=$want got=$got"
  else
    echo "rc_check: FAIL want=$want got=$got"
  fi >> "$CASE_DIR/checks.txt"
}

check_grep() {
  local pat="$1"
  if grep -qE -- "^error:.*($pat)" "$CASE_DIR/case.log"; then
    echo "pattern_check: OK /$pat/"
  else
    echo "pattern_check: FAIL /$pat/"
  fi >> "$CASE_DIR/checks.txt"
}

check_absent() {
  local p
  for p in "$@"; do
    if [ -e "$p" ]; then
      echo "absent_check: FAIL $p exists"
    else
      echo "absent_check: OK $p absent"
    fi
  done >> "$CASE_DIR/checks.txt"
}

end_case() {
  snap "$CASE_DIR/after-vx.json"
  python3 - "$CASE_DIR" >> "$CASE_DIR/checks.txt" <<'PY'
import json, sys
d = sys.argv[1]
b = json.load(open(d + "/before-vx.json"))
a = json.load(open(d + "/after-vx.json"))
print("objects_unchanged:", "true" if b == a else "false")
for k in sorted(set(b) | set(a)):
    if b.get(k) != a.get(k):
        print(f"  diff {k}: before={len(b.get(k, []))} after={len(a.get(k, []))} added={sorted(set(a.get(k, [])) - set(b.get(k, [])))} removed={sorted(set(b.get(k, [])) - set(a.get(k, [])))}")
PY
  local bad
  bad=$(grep -c 'FAIL\|objects_unchanged: false' "$CASE_DIR/checks.txt" || true)
  log "$CASE_ID rc=$(cat "$CASE_DIR/rc.txt") fail_checks=$bad"
}

VOL_PY="$HOME/vol/bin/python"
[ -x "$HOME/tf5/venv/bin/python" ] && VOL_PY="$HOME/tf5/venv/bin/python"
VOL_BIN="$HOME/vol/bin/vol"
[ -x "$HOME/tf5/venv/bin/vol" ] && VOL_BIN="$HOME/tf5/venv/bin/vol"
EFI_ISF="$HOME/tf5/isf/6.12.122+deb13-cloud-amd64.json"
RULES="$HOME/virtax-twin/scenario/rules/twin_beacon.yar"
COLD="$HOME/v127/keep/cold-01.lime"
COV_STATE="$HOME/v127/keep/coverage-trial20.state.json"
COV_DUMP="$HOME/v127/keep/coverage-trial20.lime"

# --- Case 1: unknown scenario profile ---
cd "$HOME/virtax-twin" || exit 1
begin_case case-1 "unknown scenario profile fails closed before any case/ledger/point"
rm -rf /tmp/v127-neg-1
run_cmd "$TWIN" incident --scenario no-such-profile --case /tmp/v127-neg-1
check_rc 1
check_grep 'scenario profile "no-such-profile" not found'
check_grep 'profiles: dvwa-beacon'
check_absent /tmp/v127-neg-1 /tmp/v127-neg-1/ledger.jsonl
end_case

# --- Case 2a: missing scenario file ---
begin_case case-2a "missing scenario file"
rm -rf /tmp/v127-neg-2a
run_cmd "$TWIN" incident --scenario-file /tmp/v127-missing.json --scenario dvwa-beacon --case /tmp/v127-neg-2a
check_rc 1
check_grep 'scenario|No such file|missing'
check_absent /tmp/v127-neg-2a
end_case

# --- Case 2b: malformed scenario JSON ---
printf '{ not json' > /tmp/v127-malformed.json
begin_case case-2b "malformed scenario JSON"
rm -rf /tmp/v127-neg-2b
run_cmd "$TWIN" incident --scenario-file /tmp/v127-malformed.json --scenario dvwa-beacon --case /tmp/v127-neg-2b
check_rc 1
check_grep 'scenario|parse|JSON|expected'
check_absent /tmp/v127-neg-2b
end_case

# --- Case 2c: profile missing victim.name ---
python3 - <<'PY'
import json, os
src = json.load(open(os.path.expanduser("~/virtax-twin/scenario/ground_truth.json")))
p = src["profiles"]["dvwa-beacon"]
p["victim"].pop("name", None)
json.dump(src, open("/tmp/v127-novictim.json", "w"), indent=1)
PY
begin_case case-2c "profile missing victim.name"
rm -rf /tmp/v127-neg-2c
run_cmd "$TWIN" incident --scenario-file /tmp/v127-novictim.json --scenario dvwa-beacon --case /tmp/v127-neg-2c
check_rc 1
check_grep 'has no victim\.name'
check_absent /tmp/v127-neg-2c
end_case

# --- Case 2d: profile missing mock_c2.name ---
python3 - <<'PY'
import json, os
src = json.load(open(os.path.expanduser("~/virtax-twin/scenario/ground_truth.json")))
p = src["profiles"]["dvwa-beacon"]
p["mock_c2"].pop("name", None)
json.dump(src, open("/tmp/v127-noc2.json", "w"), indent=1)
PY
begin_case case-2d "profile missing mock_c2.name"
rm -rf /tmp/v127-neg-2d
run_cmd "$TWIN" incident --scenario-file /tmp/v127-noc2.json --scenario dvwa-beacon --case /tmp/v127-neg-2d
check_rc 1
check_grep 'has no mock_c2\.name'
check_absent /tmp/v127-neg-2d
end_case

# --- Case 3a: victim name not present in lab ---
python3 - <<'PY'
import json, os
src = json.load(open(os.path.expanduser("~/virtax-twin/scenario/ground_truth.json")))
src["profiles"]["dvwa-beacon"]["victim"]["name"] = "nonexistent-victim"
json.dump(src, open("/tmp/v127-bad-profile.json", "w"), indent=1)
PY
begin_case case-3a "victim nonexistent-victim fails preflight before case/ledger/point"
rm -rf /tmp/v127-neg-3a
run_cmd "$TWIN" incident --scenario-file /tmp/v127-bad-profile.json --scenario dvwa-beacon --case /tmp/v127-neg-3a
check_rc 1
check_grep 'victim nonexistent-victim'
check_grep 'not found|no address|no such machine'
check_absent /tmp/v127-neg-3a /tmp/v127-neg-3a/ledger.jsonl
end_case

# --- Case 3b: victim is a non-scenario machine (p1-c2) ---
python3 - <<'PY'
import json, os
src = json.load(open(os.path.expanduser("~/virtax-twin/scenario/ground_truth.json")))
src["profiles"]["dvwa-beacon"]["victim"]["name"] = "p1-c2"
json.dump(src, open("/tmp/v127-bad-profile-2.json", "w"), indent=1)
PY
begin_case case-3b "victim p1-c2 (non-scenario machine) fails preflight before case/ledger/point"
rm -rf /tmp/v127-neg-3b
run_cmd "$TWIN" incident --scenario-file /tmp/v127-bad-profile-2.json --scenario dvwa-beacon --case /tmp/v127-neg-3b
check_rc 1
check_grep 'scenario preflight failed|victim|mock C2|not ready|preflight'
check_absent /tmp/v127-neg-3b /tmp/v127-neg-3b/ledger.jsonl
end_case

# --- Case 4a: analyze --path bogus ---
cd "$BASE" || exit 1
begin_case case-4a "analyze --path bogus rejected (usage)"
run_cmd "$TWIN" analyze --dump "$COLD" --isf "$EFI_ISF" --rules "$RULES" --yara-bin "$HOME/bin/yara" --yara-x "$HOME/bin/yr" --path bogus --out "$CASE_DIR/out"
check_rc 2
check_grep -- '--path must be oci, efi or auto'
check_absent "$CASE_DIR/out/summary.json"
end_case

# --- Case 4b: analyze --path oci without vol5.py ---
begin_case case-4b "analyze --path oci without vol5.py fails closed"
run_cmd "$TWIN" analyze --dump "$COLD" --isf "$EFI_ISF" --rules "$RULES" --yara-bin "$HOME/bin/yara" --yara-x "$HOME/bin/yr" --path oci --vol5 /nonexistent --vol-python "$VOL_PY" --out "$CASE_DIR/out"
check_rc 2
check_grep 'vol5\.py not found'
check_absent "$CASE_DIR/out/summary.json"
end_case

# --- Case 4c: EFI dump analysed with wrong expected banner (OCI profile expectation) ---
begin_case case-4c "EFI dump with wrong OCI banner expectation fails (banner_match=false, ground_truth_match=false)"
run_cmd "$TWIN" analyze --dump "$COLD" --isf "$EFI_ISF" --rules "$RULES" --yara-bin "$HOME/bin/yara" --yara-x "$HOME/bin/yr" --path efi --vol-bin "$VOL_BIN" --expect-banner "Linux version 6.18.66" --out "$CASE_DIR/out" --json
check_rc 1
python3 - "$CASE_DIR" >> "$CASE_DIR/checks.txt" <<'PY'
import json, os, sys
d = sys.argv[1]
p = os.path.join(d, "out", "summary.json")
if not os.path.exists(p):
    print("summary_check: FAIL out/summary.json missing")
else:
    s = json.load(open(p))
    f = s.get("findings", {}) or {}
    bm = f.get("banner_match", s.get("banner_match"))
    gt = f.get("ground_truth_match", s.get("ground_truth_match"))
    ok = (bm is False) and (gt is False)
    print(f"summary_check: {'OK' if ok else 'FAIL'} banner_match={bm} ground_truth_match={gt}")
PY
end_case

# --- Case 4d: EFI dump forced through the OCI/LA57 path with the OCI banner expectation ---
begin_case case-4d "EFI dump forced through --path oci fails banner/ground-truth check"
run_cmd "$TWIN" analyze --dump "$COLD" --isf "$EFI_ISF" --rules "$RULES" --yara-bin "$HOME/bin/yara" --yara-x "$HOME/bin/yr" --path oci --vol5 "$HOME/evidence/vol5.py" --vol-python "$VOL_PY" --vol-bin "$VOL_BIN" --expect-banner "Linux version 6.18.66" --out "$CASE_DIR/out" --json
if [ -f "$CASE_DIR/out/summary.json" ]; then
  python3 - "$CASE_DIR" >> "$CASE_DIR/checks.txt" <<'PY'
import json, os, sys
d = sys.argv[1]
s = json.load(open(os.path.join(d, "out", "summary.json")))
f = s.get("findings", {}) or {}
bm = f.get("banner_match", s.get("banner_match")); gt = f.get("ground_truth_match", s.get("ground_truth_match"))
ok = (bm is False) and (gt is False)
print(f"summary_check: {'OK' if ok else 'FAIL'} banner_match={bm} ground_truth_match={gt}")
PY
else
  echo "summary_check: no summary.json produced (failed before/at vol3); rc=$(cat "$CASE_DIR/rc.txt")" >> "$CASE_DIR/checks.txt"
fi
if [ "$(cat "$CASE_DIR/rc.txt")" != "0" ]; then echo "nonzero_rc: OK rc=$(cat "$CASE_DIR/rc.txt")" >> "$CASE_DIR/checks.txt"; else echo "nonzero_rc: FAIL rc=0" >> "$CASE_DIR/checks.txt"; fi
end_case

# --- Case 5a: unsupported acquisition tool ---
begin_case case-5a "acquire --tool bogus rejected (usage)"
run_cmd "$TWIN" acquire --fork "$V" --tool bogus --out "$CASE_DIR/out" --state "$CASE_DIR/state.json" --vx "$VX"
check_rc 2
check_grep 'unsupported acquisition tool'
check_absent "$CASE_DIR/out"
end_case

# --- Case 5b: fork --egress eth0=all without --allow-non-none ---
begin_case case-5b "fork egress eth0=all without --allow-non-none refused"
run_cmd "$TWIN" fork --point pt-bogus --name v127-neg-fork --network v127-neg-net --egress eth0=all --state "$CASE_DIR/state.json" --vx "$VX"
check_rc 2
check_grep 'refusing to fork with egress rule'
end_case

# --- Case 5c: fork naming an existing non-empty network without --reuse-network (by name) ---
begin_case case-5c "fork onto existing non-empty network by name without --reuse-network fails closed"
"$TWIN" capture --machine p1-victim --name v127-neg-pt-5c --state "$CASE_DIR/state.json" --vx "$VX" --transport auto --json > "$CASE_DIR/capture.json" 2> "$CASE_DIR/capture.err"
echo $? > "$CASE_DIR/capture.rc"
POINT=$(jq -r '.point_id // empty' "$CASE_DIR/capture.json" 2>/dev/null)
if [ -n "$POINT" ]; then
  run_cmd "$TWIN" fork --point "$POINT" --name v127-neg-fork-5c --network p1-open --egress eth0=none --state "$CASE_DIR/state.json" --vx "$VX" --transport auto --json
  check_rc 1
  check_grep 'already exists'
  "$VX" point remove "$POINT" > /dev/null 2>&1 || true
else
  echo "capture_failed: rc=$(cat "$CASE_DIR/capture.rc")" >> "$CASE_DIR/case.log"
  echo "rc_check: FAIL capture did not produce a point" >> "$CASE_DIR/checks.txt"
fi
end_case

# --- Case 5d: fork naming an existing non-empty network by id without --reuse-network ---
begin_case case-5d "fork onto existing non-empty network id without --reuse-network fails closed"
"$TWIN" capture --machine p1-victim --name v127-neg-pt-5d --state "$CASE_DIR/state.json" --vx "$VX" --transport auto --json > "$CASE_DIR/capture.json" 2> "$CASE_DIR/capture.err"
echo $? > "$CASE_DIR/capture.rc"
POINT=$(jq -r '.point_id // empty' "$CASE_DIR/capture.json" 2>/dev/null)
if [ -n "$POINT" ]; then
  run_cmd "$TWIN" fork --point "$POINT" --name v127-neg-fork-5d --network "$NET_OPEN" --egress eth0=none --state "$CASE_DIR/state.json" --vx "$VX" --transport auto --json
  check_rc 1
  check_grep 'already has [0-9]+ member|already exists'
  "$VX" point remove "$POINT" > /dev/null 2>&1 || true
else
  echo "capture_failed: rc=$(cat "$CASE_DIR/capture.rc")" >> "$CASE_DIR/case.log"
  echo "rc_check: FAIL capture did not produce a point" >> "$CASE_DIR/checks.txt"
fi
end_case

# --- Case 6a: marker-check refuses an unverified dump (wrong token) ---
BADTOKEN="TWINPROV_$(openssl rand -hex 16)"
begin_case case-6a "marker-check refuses cold-boot dump with wrong token (exit 5)"
run_cmd "$TWIN" marker-check --dump "$COLD" --state "$COV_STATE" --token "$BADTOKEN" --json
check_rc 5
python3 - "$CASE_DIR" >> "$CASE_DIR/checks.txt" <<'PY'
import json, os, re, sys
d = sys.argv[1]
txt = open(os.path.join(d, "case.log")).read()
m = re.search(r"\{.*\}", txt, re.S)
ok = False
info = "no json"
if m:
    try:
        j = json.loads(m.group(0))
        occ = j.get("marker_occurrences"); pok = j.get("provenance_marker_ok")
        ok = occ == 0 and pok is False
        info = f"marker_occurrences={occ} provenance_marker_ok={pok}"
    except Exception as e:
        info = f"json parse error: {e}"
print(f"json_check: {'OK' if ok else 'FAIL'} {info}")
PY
end_case

# --- Case 6b: marker-check accepts the target dump/token ---
begin_case case-6b "marker-check accepts the target machine dump and token (positive control)"
run_cmd "$TWIN" marker-check --dump "$COV_DUMP" --state "$COV_STATE" --machine "$V" --json
check_rc 0
python3 - "$CASE_DIR" >> "$CASE_DIR/checks.txt" <<'PY'
import json, os, re, sys
d = sys.argv[1]
txt = open(os.path.join(d, "case.log")).read()
m = re.search(r"\{.*\}", txt, re.S)
ok = False
info = "no json"
if m:
    try:
        j = json.loads(m.group(0))
        occ = j.get("marker_occurrences"); pok = j.get("provenance_marker_ok")
        ok = isinstance(occ, int) and occ > 0 and pok is True
        info = f"marker_occurrences={occ} provenance_marker_ok={pok}"
    except Exception as e:
        info = f"json parse error: {e}"
print(f"json_check: {'OK' if ok else 'FAIL'} {info}")
PY
end_case

# --- Case 7a: EFI guest with --transport vx fails closed ---
begin_case case-7a "EFI capture --transport vx fails closed (guard, exit 6)"
run_cmd "$TWIN" capture --machine p1-victim --name v127-neg-transport-vx --state "$CASE_DIR/state.json" --vx "$VX" --transport vx --json
check_rc 6
check_grep 'guard:'
end_case

# --- Case 7b: EFI guest with --transport ssh and a missing key fails closed ---
begin_case case-7b "EFI capture --transport ssh with missing key fails closed (guard, exit 6)"
run_cmd "$TWIN" capture --machine p1-victim --name v127-neg-transport-ssh --state "$CASE_DIR/state.json" --vx "$VX" --transport ssh --ssh-key /nonexistent/v127-key --json
check_rc 6
check_grep 'ssh key not found|guard:'
end_case

# --- Case 7c: OCI guest with --transport ssh (no OCI guest exists in the fresh EFI lab) ---
cat > "$BASE/case-7c-not-applicable.txt" <<'EOF'
case-7c: OCI machine with --transport ssh and no sshd/key — NOT RUN in the fresh v0.1.27 lab.
Reason: the fresh lab's scenario (scripts/efi-scenario-up.sh) creates only EFI guests (p1-victim, p1-c2);
there is no OCI guest machine in this lab. The EFI side of the transport-mismatch guard is covered by
case-7a (EFI + --transport vx -> exit 6 guard) and case-7b (EFI + --transport ssh missing key -> exit 6 guard).
Status: INCONCLUSIVE / not applicable for this lab (recorded, not claimed as passed).
EOF
log "item H done"

# Compact summary of all cases.
{
  echo "# Item H negative cases (twin-a, v0.1.27)"
  for d in "$BASE"/case-*; do
    [ -d "$d" ] || continue
    id=$(basename "$d")
    echo
    echo "## $id"
    echo "- desc: $(sed -n 's/^desc: //p' "$d/case.log")"
    echo "- rc: $(cat "$d/rc.txt" 2>/dev/null || echo NA)"
    sed 's/^/- /' "$d/checks.txt" 2>/dev/null
  done
} > "$BASE/negative-summary.md"
echo "itemH done"
