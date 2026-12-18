#!/usr/bin/env bash
# tests/target/s16-p4-taint.sh — Phase 4 S1 (docs/03b §2, docs/09 AC-DET-001/002/005).
source "$(dirname "$0")/_common.bash"

POL_CHECK="$ROOT/tests/target/policy/check_policy.py"
POLICY_PY="$ROOT/scripts/py/policy.py"
EV="$EVID/policy"
mkdir -p "$EV"
AG="$GDIR/kis_agent"
SVC64="$GDIR/svc64"
SVC32="$CDIR/kis_svc_test32"
SVC32_HOST="$CDIR_HOST/kis_svc_test32"

kill_agents() { "$GUEST" run "killall -9 kis_agent 2>/dev/null; true" >/dev/null 2>&1 || true; sleep 2; }
cleanup() {
  "$GUEST" run "killall kis_agent 2>/dev/null; true" >/dev/null 2>&1 || true
  guest_cleanup
}
trap cleanup EXIT
ensure_guest_mounts >/dev/null

push_to_guest "$REL/kis_agent" "$AG"
push_to_guest "$REL/kis_exec_helper64" "$GDIR/h64"
push_to_guest "$REL/kis_exec_helper32" "$SVC32_HOST"
push_to_guest "$REL/kis_exec_helper32" "$CDIR_HOST/kis_h32"
"$GUEST" run "cd $GDIR && cp h64 svc64 && chmod 755 svc64"

TAINT_RULES='[{"id":401,"version":1,"name":"exec taint","enabled":true,"mode":"enforce","subject":{"service_id":"svc-test","include_descendants":true},"operation":"process.exec","conditions":{"target_taint":["written_by_service"]},"action":"deny","log":true,"severity":"critical","priority":300},{"id":402,"version":1,"name":"mmap taint","enabled":true,"mode":"enforce","subject":{"service_id":"svc-test","include_descendants":true},"operation":"memory.executable","conditions":{"target_taint":["written_by_service"]},"action":"deny","log":true,"severity":"critical","priority":300}]'

compile_pol() {
  printf '{"policy_version":1,"global_mode":"enforce","rules":%s}\n' "$TAINT_RULES" > "$EV/$1.json"
  printf '%s\n' "$2" > "$EV/$1.svc.json"
  "$PY" "$POLICY_PY" compile "$EV/$1.json" --services "$EV/$1.svc.json" --out "$EV/$1.kpol" \
    > "$EV/$1.compile.json" || { fail "$1: compiler từ chối: $(cat "$EV/$1.compile.json")"; return 1; }
  "$GUEST" push "$EV/$1.kpol" "$GDIR/$1.kpol" >/dev/null
}

run_check() {
  local name=$1 out rc
  shift
  "$GUEST" pull "$GDIR/$name.jsonl" "$EV/$name.jsonl" >/dev/null || true
  out=$("$PY" "$POL_CHECK" run "$EV/$name.jsonl" --expect "$EV/$name.expect.json" "$@") && rc=0 || rc=$?
  grep -v '^  PASS' <<<"$out" || true
  echo "  $(grep -c '^  PASS' <<<"$out") điều kiện PASS [$name]"
  if [[ $rc -eq 0 ]]; then pass "$name: event khớp mọi điều kiện (${EV#"$ROOT"/}/$name.jsonl)"
  else fail "$name: có điều kiện FAIL"; fi
}

stop_agent() {
  "$GUEST" run "killall -TERM kis_agent 2>/dev/null; true" >/dev/null
  wait_stopped "$1"
}

STEPS=
g_step() {
  local n=$1 rc; shift
  echo "step $n" >> "$STEPS"
  "$GUEST" run "cd $GDIR && $* 2>&1" >> "$STEPS" && rc=0 || rc=$?   # exec bị chặn -> 42, không fatal (set -e)
  echo "rc $n $rc" >> "$STEPS"
}
g_step_c() {
  local n=$1 rc; shift
  echo "step $n" >> "$STEPS"
  "$GUEST" chroot "cd $CDIR && $* 2>&1" >> "$STEPS" && rc=0 || rc=$?
  echo "rc $n $rc" >> "$STEPS"
}

case_w()     { g_step w     ./svc64 seq copy=$GDIR/h64:$GDIR/t/p1; }
case_det1()  { g_step det1  ./svc64 tree $GDIR/t/p1; }
case_clean() { g_step clean ./svc64 tree $GDIR/clean; }
case_mv()    { g_step mv    ./svc64 tree $GDIR/t/p1mv; }
case_ln()    { g_step ln    ./svc64 tree $GDIR/t/p1ln; }
case_cp3()   { g_step cp3   ./svc64 tree $GDIR/t/p3; }
case_unrel() { g_step unrel ./h64 exec $GDIR/t/p1mv; }
case_mmx()   { g_step mmx   ./svc64 seq mmapx=$GDIR/t/p1mv; }
case_mmr()   { g_step mmr   ./svc64 seq mmapr=$GDIR/t/p1mv; }
case_mmc()   { g_step mmc   ./svc64 seq mmapx=$GDIR/clean; }
case_rd()    { g_step rd    ./svc64 seq read=$GDIR/clean fork-exec=$GDIR/clean; }

case_det32()   { g_step_c det32   $SVC32 seq copy=$CDIR/kis_h32:$CDIR/t32/p1 fork-exec=$CDIR/t32/p1; }
case_clean32() { g_step_c clean32 $SVC32 seq fork-exec=$CDIR/kis_h32; }

SVC64_JSON='{"version":1,"services":[{"service_id":"svc-test","exe":"'"$SVC64"'","root":"/"}]}'

run_main() {
  compile_pol main "$SVC64_JSON" || return
  cat > "$EV/main.expect.json" <<EOF
{"abi": "aarch64", "policy_version": 1, "enforce": true, "entries_exec": 2, "entries_net": 0,
 "rules": {"total": 2, "kernel": 2, "detection_skipped": 0, "disabled": 0}, "global_mode": "enforce",
 "taint_new_min": 1,
 "steps": [
  {"name": "det1", "op": "exec", "rc": 42, "exec_errno": 1, "target": "$GDIR/t/p1", "decision": "deny",
   "rule": 401, "severity": "critical", "depth": 2, "taint": true,
   "matched_state": {"target_taint": ["written_by_service"], "required_flags": [], "reason": "exec_tainted"}},
  {"name": "clean", "op": "exec", "rc": 0, "target": "$GDIR/clean", "decision": null},
  {"name": "mv", "op": "exec", "rc": 42, "exec_errno": 1, "target": "$GDIR/t/p1mv", "decision": "deny",
   "rule": 401, "severity": "critical", "depth": 2, "taint": true,
   "matched_state": {"target_taint": ["written_by_service"], "required_flags": [], "reason": "exec_tainted"}},
  {"name": "ln", "op": "exec", "rc": 42, "exec_errno": 1, "target": "$GDIR/t/p1ln", "decision": "deny",
   "rule": 401, "severity": "critical", "depth": 2, "taint": true,
   "matched_state": {"target_taint": ["written_by_service"], "required_flags": [], "reason": "exec_tainted"}},
  {"name": "cp3", "op": "exec", "rc": 0, "target": "$GDIR/t/p3", "decision": null},
  {"name": "unrel", "op": "exec", "rc": 0, "target": "$GDIR/t/p1mv", "decision": null, "lineage": false},
  {"name": "mmx", "op": "mmap", "errno": 1, "target": "p1mv", "decision": "deny", "rule": 402,
   "severity": "critical", "depth": 0, "taint": true,
   "matched_state": {"target_taint": ["written_by_service"], "required_flags": [], "reason": "mmap_tainted"}},
  {"name": "mmr", "op": "mmap", "errno": 0, "decision": null},
  {"name": "mmc", "op": "mmap", "errno": 0, "decision": null},
  {"name": "rd", "op": "exec", "rc": 0, "target": "$GDIR/clean", "decision": null}
 ]}
EOF
  "$GUEST" run "cd $GDIR && rm -rf t && mkdir -p t && cp h64 clean && chmod 755 clean"
  observe_bg main --service "svc-test=$SVC64" --policy main.kpol --duration 0 || return
  STEPS="$EV/main.steps"; : > "$STEPS"
  case_w; case_det1; case_clean
  "$GUEST" run "cd $GDIR && mv t/p1 t/p1mv && ln t/p1mv t/p1ln && cp t/p1mv t/p3"
  case_mv; case_ln; case_cp3; case_unrel; case_mmx; case_mmr; case_mmc; case_rd
  stop_agent main
  run_check main --steps "$EV/main.steps"
}

run_exec32() {
  local svcjson="{\"version\":1,\"services\":[{\"service_id\":\"svc-test\",\"exe\":\"$SVC32\",\"root\":\"$EMUX_FIRMWARE_ROOT\"}]}"
  compile_pol exec32 "$svcjson" || return
  cat > "$EV/exec32.expect.json" <<EOF
{"abi": "arm-eabi", "policy_version": 1, "enforce": true, "entries_exec": 2, "entries_net": 0,
 "rules": {"total": 2, "kernel": 2, "detection_skipped": 0, "disabled": 0}, "global_mode": "enforce",
 "taint_new_min": 1,
 "steps": [
  {"name": "det32", "op": "exec", "rc": 42, "exec_errno": 1, "target": "$CDIR/t32/p1", "decision": "deny",
   "rule": 401, "severity": "critical", "depth": 1, "taint": true,
   "matched_state": {"target_taint": ["written_by_service"], "required_flags": [], "reason": "exec_tainted"}},
  {"name": "clean32", "op": "exec", "rc": 0, "decision": null}
 ]}
EOF
  "$GUEST" chroot "cd $CDIR && rm -rf t32 && mkdir -p t32"
  observe_bg exec32 --service "svc-test=$SVC32@$EMUX_FIRMWARE_ROOT" --policy exec32.kpol --duration 0 || return
  STEPS="$EV/exec32.steps"; : > "$STEPS"
  case_det32; case_clean32
  stop_agent exec32
  run_check exec32 --steps "$EV/exec32.steps"
}

RETRY_RESET=kill_agents
retry_on_create_fail main "$EV/main.jsonl" run_main
check_services
retry_on_create_fail exec32 "$EV/exec32.jsonl" run_exec32
check_services

check_no_kis_bpf
check_services
[[ $fails -eq 0 ]] || die "$fails test target FAIL"
log "tầng target P4-S1: mọi test PASS"
