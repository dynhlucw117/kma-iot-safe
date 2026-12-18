#!/usr/bin/env bash
# tests/target/s17-p4-flags.sh — Phase 4 S2 (docs/03b §3, docs/09 AC-DET-003/004).
source "$(dirname "$0")/_common.bash"

POL_CHECK="$ROOT/tests/target/policy/check_policy.py"
POLICY_PY="$ROOT/scripts/py/policy.py"
EV="$EVID/policy"
mkdir -p "$EV"
AG="$GDIR/kis_agent"
SVC64="$GDIR/svc64"
SVC32="$CDIR/kis_svc_test32"
SVC32_HOST="$CDIR_HOST/kis_svc_test32"
NET=127.66.0.5
EXT=203.0.113.5

kill_agents() { "$GUEST" run "killall -9 kis_agent 2>/dev/null; true" >/dev/null 2>&1 || true; sleep 2; }
cleanup() {
  "$GUEST" run "killall kis_agent kis_svc_test64 kis_svc_test32 2>/dev/null; true" >/dev/null 2>&1 || true
  guest_cleanup
}
trap cleanup EXIT
ensure_guest_mounts >/dev/null

push_to_guest "$REL/kis_agent" "$AG"
push_to_guest "$REL/kis_exec_helper64" "$GDIR/h64"
push_to_guest "$REL/kis_exec_helper32" "$SVC32_HOST"
push_to_guest "$REL/kis_exec_helper32" "$CDIR_HOST/kis_h32"
"$GUEST" run "cd $GDIR && for f in svc64 fakesh notsh; do cp h64 \$f; chmod 755 \$f; done"
"$GUEST" run "cd $CDIR_HOST && for f in fakesh32 notsh32; do cp kis_h32 \$f; chmod 755 \$f; done"

RULES='[{"id":601,"version":1,"name":"listen shell","enabled":true,"mode":"enforce","subject":{"service_id":"svc-test","include_descendants":true},"operation":"network.listen","conditions":{"require_flags":["spawned_shell"]},"action":"deny","log":true,"severity":"critical","priority":250},{"id":602,"version":1,"name":"exec taint ext","enabled":true,"mode":"enforce","subject":{"service_id":"svc-test","include_descendants":true},"operation":"process.exec","conditions":{"target_taint":["written_by_service"],"require_flags":["connected_external"]},"action":"deny","log":true,"severity":"critical","priority":400},{"id":603,"version":1,"name":"exec taint","enabled":true,"mode":"audit","subject":{"service_id":"svc-test","include_descendants":true},"operation":"process.exec","conditions":{"target_taint":["written_by_service"]},"action":"deny","log":true,"severity":"high","priority":300},{"id":604,"version":1,"name":"allow local no-shell","enabled":true,"mode":"enforce","subject":{"service_id":"svc-test","include_descendants":true},"operation":"network.connect","conditions":{"destination_cidr":"127.66.0.0/16","destination_port":7,"protocol":"tcp","exclude_flags":["spawned_shell"]},"action":"allow","log":true,"severity":"info","priority":200},{"id":605,"version":1,"name":"deny local","enabled":true,"mode":"enforce","subject":{"service_id":"svc-test","include_descendants":true},"operation":"network.connect","conditions":{"destination_cidr":"127.66.0.0/16","destination_port":7,"protocol":"tcp"},"action":"deny","log":true,"severity":"high","priority":100}]'
L_RULES='[{"id":601,"version":1,"name":"listen shell","enabled":true,"mode":"enforce","subject":{"service_id":"svc-test","include_descendants":true},"operation":"network.listen","conditions":{"require_flags":["spawned_shell"]},"action":"deny","log":true,"severity":"critical","priority":250}]'

compile_pol() {
  printf '{"policy_version":1,"global_mode":"enforce","rules":%s}\n' "$3" > "$EV/$1.json"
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
  "$GUEST" run "cd $GDIR && $* 2>&1" >> "$STEPS" && rc=0 || rc=$?
  echo "rc $n $rc" >> "$STEPS"
}
g_step_c() {
  local n=$1 rc; shift
  echo "step $n" >> "$STEPS"
  "$GUEST" chroot "cd $CDIR && $* 2>&1" >> "$STEPS" && rc=0 || rc=$?
  echo "rc $n $rc" >> "$STEPS"
}

case_det_listen()  { g_step det-listen  ./svc64 seq fork-exec=$GDIR/fakesh seq listen=127.0.0.1:0; }
case_ok_listen()   { g_step ok-listen   ./svc64 seq fork-exec=$GDIR/notsh seq listen=127.0.0.1:0; }
case_root_listen() { g_step root-listen ./svc64 seq listen=127.0.0.1:0; }
case_det_chain()   { g_step det-chain   ./svc64 seq copy=$GDIR/h64:$GDIR/c1 conn=$EXT:7/udp fork-exec=$GDIR/c1; }
case_chain_noext() { g_step chain-noext ./svc64 seq copy=$GDIR/h64:$GDIR/c2 fork-exec=$GDIR/c2; }
case_excl_plain()  { g_step excl-plain  ./svc64 seq conn=$NET:7/tcp; }
case_excl_shell()  { g_step excl-shell  ./svc64 seq fork-exec=$GDIR/fakesh seq conn=$NET:7/tcp; }
case_det_listen32()  { g_step_c det-listen32  $SVC32 seq fork-exec=$CDIR/fakesh32 seq listen=127.0.0.1:0; }
case_ok_listen32()   { g_step_c ok-listen32   $SVC32 seq fork-exec=$CDIR/notsh32 seq listen=127.0.0.1:0; }

SVC64_JSON='{"version":1,"services":[{"service_id":"svc-test","exe":"'"$SVC64"'","root":"/"}]}'

run_main() {
  compile_pol main "$SVC64_JSON" "$RULES" || return
  cat > "$EV/main.expect.json" <<EOF
{"abi": "aarch64", "policy_version": 1, "enforce": true, "entries_exec": 2, "entries_net": 1,
 "rules": {"total": 5, "kernel": 5, "detection_skipped": 0, "disabled": 0}, "global_mode": "enforce",
 "taint_new_min": 2,
 "steps": [
  {"name": "det-listen", "op": "listen", "errno": 1, "decision": "deny", "rule": 601,
   "severity": "critical", "depth": 1,
   "matched_state": {"target_taint": [], "required_flags": ["spawned_shell"], "reason": "flags"},
   "flags": ["spawned_shell"]},
  {"name": "ok-listen", "op": "listen", "errno": 0, "decision": null},
  {"name": "root-listen", "op": "listen", "errno": 0, "decision": null},
  {"name": "det-chain", "op": "exec", "rc": 42, "exec_errno": 1, "target": "$GDIR/c1",
   "decision": "deny", "rule": 602, "severity": "critical", "depth": 1, "taint": true,
   "matched_state": {"target_taint": ["written_by_service"], "required_flags": ["connected_external"],
                     "reason": "exec_tainted"}, "flags": ["connected_external"]},
  {"name": "chain-noext", "op": "exec", "rc": 0, "exec_errno": 0, "target": "$GDIR/c2",
   "decision": "would_deny", "rule": 603, "severity": "high", "depth": 1, "taint": true,
   "matched_state": {"target_taint": ["written_by_service"], "required_flags": [], "reason": "exec_tainted"}},
  {"name": "excl-plain", "op": "connect", "errno": 111, "decision": "allow", "rule": 604,
   "severity": "info", "depth": 0, "daddr": "$NET", "dport": 7, "protocol": "tcp", "mode": "enforce",
   "matched_state": null},
  {"name": "excl-shell", "op": "connect", "errno": 1, "decision": "deny", "rule": 605,
   "severity": "high", "depth": 1, "daddr": "$NET", "dport": 7, "protocol": "tcp",
   "matched_state": null, "flags": ["spawned_shell"]}
 ]}
EOF
  "$GUEST" run "cd $GDIR && rm -f c1 c2"
  observe_bg main --service "svc-test=$SVC64" --policy main.kpol --shell "$GDIR/fakesh" --duration 0 || return
  STEPS="$EV/main.steps"; : > "$STEPS"
  case_det_listen; case_ok_listen; case_root_listen
  case_det_chain; case_chain_noext; case_excl_plain; case_excl_shell
  stop_agent main
  run_check main --steps "$EV/main.steps"
}

run_arm32() {
  local svcjson="{\"version\":1,\"services\":[{\"service_id\":\"svc-test\",\"exe\":\"$SVC32\",\"root\":\"$EMUX_FIRMWARE_ROOT\"}]}"
  compile_pol arm32 "$svcjson" "$L_RULES" || return
  cat > "$EV/arm32.expect.json" <<EOF
{"abi": "arm-eabi", "policy_version": 1, "enforce": true, "entries_exec": 1, "entries_net": 0,
 "rules": {"total": 1, "kernel": 1, "detection_skipped": 0, "disabled": 0}, "global_mode": "enforce",
 "steps": [
  {"name": "det-listen32", "op": "listen", "errno": 1, "decision": "deny", "rule": 601,
   "severity": "critical", "depth": 1,
   "matched_state": {"target_taint": [], "required_flags": ["spawned_shell"], "reason": "flags"},
   "flags": ["spawned_shell"]},
  {"name": "ok-listen32", "op": "listen", "errno": 0, "decision": null}
 ]}
EOF
  observe_bg arm32 --service "svc-test=$SVC32@$EMUX_FIRMWARE_ROOT" --policy arm32.kpol \
    --shell "$CDIR/fakesh32" --duration 0 || return
  STEPS="$EV/arm32.steps"; : > "$STEPS"
  case_det_listen32; case_ok_listen32
  stop_agent arm32
  run_check arm32 --steps "$EV/arm32.steps"
}

RETRY_RESET=kill_agents
retry_on_create_fail main "$EV/main.jsonl" run_main
check_services
retry_on_create_fail arm32 "$EV/arm32.jsonl" run_arm32
check_services

check_no_kis_bpf
check_services
[[ $fails -eq 0 ]] || die "$fails test target FAIL"
log "tầng target P4-S2: mọi test PASS"
