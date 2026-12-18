#!/usr/bin/env bash
# tests/target/s14-p3-net.sh — Phase 3 S2: miền connect (lsm/socket_connect, LPM theo CIDR + cổng
# IPv4) và bật enforce (-EPERM) cho cả exec (FR-POL-010/011, AC-ENF-001/002/003, AC-ENF-004 phần
# allow-ngoại-lệ trong blacklist; INV-2/5/6; incomplete chỉ audit).
#
# Policy enforce compile trên host. Dịch vụ test "svc-test" chạy chuỗi bước connect/exec; kết quả
# thao tác lấy từ log helper (errno connect, exit/errno exec) — nguồn độc lập với event. Checker
# tests/target/policy/check_policy.py (case run).
#   conn-enf   connect trong CIDR+cổng+proto khớp rule enforce deny -> EPERM (errno 1), event deny
#   conn-audit cùng đích, policy global_mode audit -> would_deny, connect chạy (errno 111/khác 1)
#   allow-exc  allow /32 priority cao trong deny /24 -> connect allow, không EPERM (AC-ENF-004)
#   neg-*      CIDR/cổng/proto khác, hoặc tiến trình ngoài lineage -> không event, không chặn
#   v4mapped   socket AF_INET6 tới ::ffff:a.b.c.d khớp rule IPv4 -> deny
#   exec-enf   exec đích enforce deny -> EPERM (exit 42), event deny
#   incomplete orphan sess chạy TRƯỚC agent (seed incomplete), connect đích enforce deny -> chỉ
#              would_deny (incomplete), connect chạy; pol_incomplete_audit >= 1
#   prev-deny  (INV-5) kis_prev_deny chặn exec một inode bằng -EACCES, attach TRƯỚC agent; policy
#              có allow cho inode đó -> helper nhận EACCES (errno 13), allow của ta KHÔNG đè deny
# Sau mỗi ca: httpd chạy, router 302; không event deny cho httpd. Hậu kiểm không còn prog/link/pin.
source "$(dirname "$0")/_common.bash"

POL_CHECK="$ROOT/tests/target/policy/check_policy.py"
POLICY_PY="$ROOT/scripts/py/policy.py"
EV="$EVID/policy"
mkdir -p "$EV"
# Đích connect: TEST-NET 127.66.0.0/16 không có listener -> connect trả ECONNREFUSED (111) khi
# không bị chặn, EPERM (1) khi enforce deny. Ổn định, không phụ thuộc mạng ngoài.
NET=127.66.0.5
ALLOW_IP=127.66.1.1

cleanup() {
  "$GUEST" run "killall kis_agent kis_prev_deny kis_svc_test64 2>/dev/null; true" >/dev/null 2>&1 || true
  kill_pre
  guest_cleanup
}
kill_pre() {
  local pids
  pids=$(sed -n 's/^seed .* pid=\([0-9]*\).*/\1/p' "$EV"/inc-pre.log 2>/dev/null | tr '\n' ' ')
  [[ -n "$pids" ]] && "$GUEST" run "kill -9 $pids 2>/dev/null; true" >/dev/null 2>&1 || true
}
trap cleanup EXIT
ensure_guest_mounts >/dev/null
rm -f "$EV"/inc-pre.log

log "push kis_agent, helper, kis_prev_deny -> guest:$GDIR"
push_to_guest "$REL/kis_agent" "$GDIR/kis_agent"
push_to_guest "$REL/kis_exec_helper64" "$GDIR/kis_exec_helper64"
push_to_guest "$TST/kis_prev_deny" "$GDIR/kis_prev_deny"
"$GUEST" run "cd $GDIR && cp kis_exec_helper64 svc64 && cp kis_exec_helper64 deny-e && cp kis_exec_helper64 prev-x"
SVC64="$GDIR/svc64"
SVC64_JSON=$(printf '{"version":1,"services":[{"service_id":"svc-test","exe":"%s","root":"/"}]}' "$SVC64")

svcrule() { # ID OP COND ACTION MODE PRIO [DESC=true]
  printf '{"id":%s,"version":1,"name":"r%s","enabled":true,"mode":"%s","subject":{"service_id":"svc-test","include_descendants":%s},"operation":"%s","conditions":%s,"action":"%s","log":true,"severity":"high","priority":%s}' \
    "$1" "$1" "$5" "${7:-true}" "$2" "$3" "$4" "$6"
}
compile() { # NAME POLICY_JSON
  printf '%s\n' "$2" > "$EV/$1.json"
  printf '%s\n' "$SVC64_JSON" > "$EV/$1.svc.json"
  "$PY" "$POLICY_PY" compile "$EV/$1.json" --services "$EV/$1.svc.json" --out "$EV/$1.kpol" \
    > "$EV/$1.compile.json" || { fail "$1: compiler từ chối: $(cat "$EV/$1.compile.json")"; return 1; }
  "$GUEST" push "$EV/$1.kpol" "$GDIR/$1.kpol" >/dev/null
}
run_check() { # NAME [ARGS...]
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

# ======================================================================== main: enforce
# rule 301 connect deny tcp:7 /16 enforce; 302 allow tcp:7 /32 prio 200 (ngoại lệ); 303 exec deny
# enforce; 304 connect allow inet6-mapped đi chung trie IPv4 với 301.
MAIN=$(printf '{"policy_version":1,"global_mode":"enforce","rules":[%s,%s,%s]}' \
  "$(svcrule 301 network.connect "{\"destination_cidr\":\"127.66.0.0/16\",\"destination_port\":7,\"protocol\":\"tcp\"}" deny enforce 100)" \
  "$(svcrule 302 network.connect "{\"destination_cidr\":\"$ALLOW_IP/32\",\"destination_port\":7,\"protocol\":\"tcp\"}" allow enforce 200)" \
  "$(svcrule 303 process.exec "{\"path\":\"$GDIR/deny-e\"}" deny enforce 100)")
compile main "$MAIN"
cat > "$EV/main.expect.json" <<EOF
{"abi": "aarch64", "policy_version": 1, "enforce": true, "entries_exec": 1, "entries_net": 2,
 "rules": {"total": 3, "kernel": 3, "detection_skipped": 0, "disabled": 0}, "global_mode": "enforce",
 "steps": [
  {"name": "conn-enf", "op": "connect", "errno": 1, "decision": "deny", "rule": 301, "severity": "high",
   "depth": 0, "daddr": "$NET", "dport": 7, "protocol": "tcp"},
  {"name": "allow-exc", "op": "connect", "errno": 111, "decision": "allow", "rule": 302, "severity": "high",
   "depth": 0, "daddr": "$ALLOW_IP", "dport": 7, "protocol": "tcp", "mode": "enforce"},
  {"name": "v4mapped", "op": "connect", "errno": 1, "decision": "deny", "rule": 301, "severity": "high",
   "depth": 0, "daddr": "::ffff:$NET", "dport": 7, "protocol": "tcp", "family": "inet6"},
  {"name": "neg-port", "op": "connect", "errno": 111, "decision": null},
  {"name": "neg-udp", "op": "connect", "errno": 0, "decision": null},
  {"name": "neg-cidr", "op": "connect", "errno": 111, "decision": null},
  {"name": "exec-enf", "op": "exec", "rc": 42, "exec_errno": 1, "target": "$GDIR/deny-e",
   "decision": "deny", "rule": 303, "severity": "high", "depth": 2},
  {"name": "exec-ok", "op": "exec", "decision": null},
  {"name": "unrel-conn", "op": "connect", "errno": 111, "decision": null, "lineage": false},
  {"name": "unrel-exec", "op": "exec", "decision": null, "lineage": false}
 ]}
EOF
if observe_bg main --service "svc-test=$SVC64" --policy main.kpol --duration 0; then
  "$GUEST" run "cd $GDIR
r() { n=\$1; shift; echo \"step \$n\"; \"\$@\" 2>&1; echo \"rc \$n \$?\"; }
r conn-enf   $SVC64 connect $NET 7 tcp
r allow-exc  $SVC64 connect $ALLOW_IP 7 tcp
r v4mapped   $SVC64 connect6 ::ffff:$NET 7 tcp
r neg-port   $SVC64 connect $NET 8 tcp
r neg-udp    $SVC64 connect $NET 7 udp
r neg-cidr   $SVC64 connect 127.99.0.1 7 tcp
r exec-enf   $SVC64 tree $GDIR/deny-e
r exec-ok    $SVC64 tree $GDIR/svc64 connect 127.99.0.1 7 tcp
r unrel-conn $GDIR/kis_exec_helper64 connect $NET 7 tcp
r unrel-exec $GDIR/kis_exec_helper64 exec $GDIR/deny-e" > "$EV/main.steps"
  "$GUEST" run "$GDIR/kis_agent bpf-ls" > "$EV/main-bpf-ls.json"
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://localhost:${ROUTER_WEB_PORT:-20080}/") || code=0
  [[ "$code" =~ ^[23] ]] && pass "router trả $code khi kis_pol_connect gắn" || fail "router trả $code"
  if out=$("$PY" - "$EV/main-bpf-ls.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
progs = {p["name"]: p for p in d["progs"] if p["name"].startswith("kis_pol")}
linked = {l["prog_id"] for l in d["links"]}
want = {"kis_pol_exec", "kis_pol_connect"}
ok = want <= set(progs) and all(progs[n]["id"] in linked and progs[n]["xlated_len"] > 0 for n in want)
print("; ".join(f"{n}: xlated {progs[n]['xlated_len']} B, jited {progs[n]['jited_len']} B" for n in sorted(want))
      if want <= set(progs) else f"thiếu prog: {sorted(progs)}")
sys.exit(0 if ok else 1)
PY
  ); then pass "verifier chấp nhận + có link: $out"; else fail "progsize: $out"; fi
  stop_agent main
  run_check main --steps "$EV/main.steps"
fi
check_services

# ======================================================================== audit (cùng đích -> would_deny)
AUD=$(printf '{"policy_version":1,"global_mode":"audit","rules":[%s]}' \
  "$(svcrule 311 network.connect "{\"destination_cidr\":\"127.66.0.0/16\",\"destination_port\":7,\"protocol\":\"tcp\"}" deny enforce 100)")
compile audit "$AUD"
cat > "$EV/audit.expect.json" <<EOF
{"abi": "aarch64", "policy_version": 1, "entries_exec": 0, "entries_net": 1,
 "rules": {"total": 1, "kernel": 1, "detection_skipped": 0, "disabled": 0}, "global_mode": "audit",
 "steps": [
  {"name": "conn-audit", "op": "connect", "errno": 111, "decision": "would_deny", "rule": 311,
   "severity": "high", "depth": 0, "daddr": "$NET", "dport": 7, "protocol": "tcp"}
 ]}
EOF
if observe_bg audit --service "svc-test=$SVC64" --policy audit.kpol --duration 0; then
  "$GUEST" run "cd $GDIR
r() { n=\$1; shift; echo \"step \$n\"; \"\$@\" 2>&1; echo \"rc \$n \$?\"; }
r conn-audit $SVC64 connect $NET 7 tcp" > "$EV/audit.steps"
  stop_agent audit
  run_check audit --steps "$EV/audit.steps"
fi
check_services

# ======================================================================== incomplete chỉ audit
# orphan sess chạy TRƯỚC agent -> seed incomplete; cháu mồ côi chờ GOFILE rồi connect đích enforce
# deny. Vì incomplete, quyết định phải là would_deny (audit), connect chạy.
INC=$(printf '{"policy_version":1,"global_mode":"enforce","rules":[%s]}' \
  "$(svcrule 321 network.connect "{\"destination_cidr\":\"127.66.0.0/16\",\"destination_port\":7,\"protocol\":\"tcp\"}" deny enforce 100)")
compile inc "$INC"
GO=$GDIR/inc-go
"$GUEST" run "rm -f $GO"
# orphan sess: root(setsid) -> child(thoát) -> grandchild execv(onfile GO connect ...). grandchild
# về init, cùng session gốc -> seed incomplete (như ca orphan của s11).
"$GUEST" run "cd $GDIR && nohup ./svc64 orphan inc 150 sess ./kis_exec_helper64 onfile $GO connect $NET 7 tcp > inc-pre.log 2>&1 & echo started"
sleep 2
"$GUEST" pull "$GDIR/inc-pre.log" "$EV/inc-pre.log" >/dev/null || true
if observe_bg inc --service "svc-test=$SVC64" --policy inc.kpol --duration 0 --seed-delay-ms 500; then
  wait_seeded inc
  GC=$(sed -n 's/^seed inc grandchild pid=\([0-9]*\).*/\1/p' "$EV/inc-pre.log" | head -1)
  "$GUEST" run "echo go > $GO"                   # cháu (đã seed incomplete) mới connect
  # chờ cháu connect xong (nó in "connect ..."), tối đa 20 s
  for i in $(seq 1 20); do
    "$GUEST" run "grep -q '^connect ' $GDIR/inc-pre.log 2>/dev/null" && break; sleep 1
  done
  "$GUEST" pull "$GDIR/inc-pre.log" "$EV/inc-pre.log" >/dev/null || true
  stop_agent inc
  conn=$(sed -n 's/^connect .* errno=\([0-9]*\).*/\1/p' "$EV/inc-pre.log" | head -1)
  "$GUEST" pull "$GDIR/inc.jsonl" "$EV/inc.jsonl" >/dev/null || true
  if [[ -n "$GC" ]]; then
    "$PY" - "$EV/inc.jsonl" "$GC" "$conn" <<'PY' && pass "incomplete: cháu mồ côi $GC would_deny (chỉ audit), connect chạy" || fail "incomplete: sai"
import json, sys
evs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
gc, conn = int(sys.argv[2]), sys.argv[3]
dec = [e for e in evs if e.get("event_type") == "policy_decision" and e["process"]["tgid"] == gc
       and e.get("operation") == "network.connect"]
m = next((e for e in evs if e.get("status") == "stopped"), {}).get("metrics", {})
assert len(dec) == 1, f"cần 1 quyết định connect cho {gc}, có {len(dec)}"
e = dec[0]
assert e["decision"] == "would_deny", f"decision={e['decision']} (cần would_deny: incomplete chỉ audit)"
assert e["mode"] == "audit" and e.get("decision_errno") is None, f"mode={e['mode']}"
assert e["tracking_state"] == "incomplete", f"tracking_state={e['tracking_state']}"
assert e["process"]["lineage"]["source"] == "incomplete", e["process"]["lineage"]
assert conn and conn != "1", f"connect errno={conn} (không được là EPERM=1: incomplete không chặn)"
assert m.get("pol_incomplete_audit", 0) >= 1, f"pol_incomplete_audit={m.get('pol_incomplete_audit')}"
print(f"ok: would_deny rule {e['rule_id']}, connect errno={conn}, pol_incomplete_audit={m['pol_incomplete_audit']}")
PY
  else
    fail "incomplete: không lấy được PID cháu mồ côi (xem $EV/inc-pre.log)"
  fi
fi
kill_pre
check_services

# ======================================================================== INV-5: LSM khác chặn trước
# kis_prev_deny trả -EACCES cho exec prev-x; policy có allow cho prev-x. Dù ai chạy trước, allow
# của ta KHÔNG đè deny -> helper nhận EACCES (13), không phải 0 hay EPERM.
PREV=$(printf '{"policy_version":1,"global_mode":"enforce","rules":[%s]}' \
  "$(svcrule 331 process.exec "{\"path\":\"$GDIR/prev-x\"}" allow enforce 100)")
compile prev "$PREV"
"$GUEST" run "cd $GDIR && nohup ./kis_prev_deny $GDIR/prev-x 60 > prev-deny.log 2>&1 & echo started"
for i in $(seq 1 60); do "$GUEST" run "grep -q attached $GDIR/prev-deny.log 2>/dev/null" && break; sleep 1; done
if observe_bg prev --service "svc-test=$SVC64" --policy prev.kpol --duration 0; then
  rc=$("$GUEST" run "cd $GDIR && ./svc64 exec $GDIR/prev-x; echo rc=\$?" | sed -n 's/.*rc=//p')
  err=$("$GUEST" run "grep -o 'errno=[0-9]*' $GDIR/prev-deny.log 2>/dev/null; cd $GDIR && ./svc64 exec $GDIR/prev-x 2>&1 | sed -n 's/.*errno=\\([0-9]*\\).*/pe=\\1/p'" | sed -n 's/^pe=//p' | head -1)
  "$GUEST" run "killall -TERM kis_prev_deny 2>/dev/null; true" >/dev/null
  stop_agent prev
  "$GUEST" pull "$GDIR/prev.jsonl" "$EV/prev.jsonl" >/dev/null || true
  "$PY" - "$EV/prev.jsonl" "$err" <<'PY' && pass "INV-5: LSM khác deny EACCES không bị allow của ta đè (helper errno=$err)" || fail "INV-5: sai (errno=$err)"
import json, sys
evs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
err = sys.argv[2]
assert err == "13", f"helper exec prev-x errno={err} (cần 13 = EACCES của LSM khác, không phải 0/EPERM)"
# allow của ta vẫn phát event allow (log=true) hoặc không, nhưng KHÔNG được có deny của ta
m = next((e for e in evs if e.get("status") == "stopped"), {}).get("metrics", {})
assert m.get("pol_prev_ret", 0) == 0, f"pol_prev_ret={m.get('pol_prev_ret')} (= 0 trên kernel này, xem check_policy)"
print(f"ok: helper nhận EACCES (13), pol_prev_ret={m.get('pol_prev_ret')}, pol_allow={m.get('pol_allow')}")
PY
fi
check_services

check_no_kis_bpf
check_services
[[ $fails -eq 0 ]] || die "$fails test target FAIL"
log "tầng target P3-S2: mọi test PASS"
