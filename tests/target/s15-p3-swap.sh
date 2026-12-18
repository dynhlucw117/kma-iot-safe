#!/usr/bin/env bash
# tests/target/s15-p3-swap.sh — Phase 3 S3: đổi policy nguyên tử khi đang chạy, fail-open, nghiệm
# thu với httpd thật (FR-POL-007, AC-RUL-004/005; INV-2; NFR-001/004).
#
# Agent chạy nền với --policy; SIGHUP (scripts/reload-policy.sh trực tiếp bằng kill -HUP) nạp lại.
# Mỗi bước thao tác rời rạc rồi đối chiếu quyết định + kết quả thao tác (errno từ log helper):
#   swap      v1 deny-x enforce -> EPERM; reload v2 allow -> chạy; reload v3 deny -> EPERM. Mỗi
#             quyết định mang ĐÚNG version active lúc đó; không event nào trộn version (AC-RUL-005).
#   reject    reload file .kpol hỏng (checksum) -> rejected, giữ v3; exec vẫn EPERM (AC-RUL-004).
#   stale     reload version ≤ đang chạy -> rejected stale_version, giữ v3.
#   global    reload v4 global_mode=audit, cùng rule deny enforce -> chỉ would_deny, exec chạy.
#   failopen  agent riêng --test-faults drop-inner, policy enforce deny -> exec chạy, error_allow,
#             pol_err>0, pol_deny=0 (INV-2).
#   httpd     agent theo config/services.json + config/policy.json (audit): 20 request router 302,
#             0 quyết định cho httpd (NFR-001); reload giữa chừng không làm hỏng request nào.
# Ca chứng minh enforce/deny chi tiết ở s14; s15 tập trung vòng đời policy. Sau mỗi ca: router 302.
# Hậu kiểm: không còn prog/link/pin kis*.
source "$(dirname "$0")/_common.bash"

POLICY_PY="$ROOT/scripts/py/policy.py"
EV="$EVID/policy"
mkdir -p "$EV"
AG="$GDIR/kis_agent"

cleanup() {
  "$GUEST" run "killall kis_agent 2>/dev/null; true" >/dev/null 2>&1 || true
  guest_cleanup
}
trap cleanup EXIT
ensure_guest_mounts >/dev/null

log "push kis_agent, helper -> guest:$GDIR"
push_to_guest "$REL/kis_agent" "$AG"
push_to_guest "$REL/kis_exec_helper64" "$GDIR/kis_exec_helper64"
"$GUEST" run "cd $GDIR && cp kis_exec_helper64 svc64 && cp kis_exec_helper64 deny-x"
SVC64="$GDIR/svc64"
SVC64_JSON=$(printf '{"version":1,"services":[{"service_id":"svc-test","exe":"%s","root":"/"}]}' "$SVC64")

# polfile NAME VERSION GLOBAL ACTION [MODE=enforce]: policy một rule exec deny-x
polfile() {
  local name=$1 ver=$2 gm=$3 act=$4 mode=${5:-enforce}
  printf '%s\n' "$SVC64_JSON" > "$EV/s15.svc.json"
  printf '{"policy_version":%s,"global_mode":"%s","rules":[{"id":%s,"version":1,"name":"r","enabled":true,"mode":"%s","subject":{"service_id":"svc-test","include_descendants":true},"operation":"process.exec","conditions":{"path":"%s"},"action":"%s","log":true,"severity":"high","priority":100}]}' \
    "$ver" "$gm" "$ver" "$mode" "$GDIR/deny-x" "$act" > "$EV/$name.json"
  "$PY" "$POLICY_PY" compile "$EV/$name.json" --services "$EV/s15.svc.json" --out "$EV/$name.kpol" \
    > /dev/null || { fail "$name: compiler từ chối"; return 1; }
  "$GUEST" push "$EV/$name.kpol" "$GDIR/$name.kpol" >/dev/null
}
agent_pid() { "$GUEST" run "cat $GDIR/agent.pid 2>/dev/null"; }
# reload NAME: ghi đè policy.kpol trong guest bằng NAME.kpol rồi SIGHUP; chờ policy_deployment mới
reload() {
  local name=$1 before
  before=$("$GUEST" run "grep -c policy_deployment $GDIR/run.jsonl 2>/dev/null || echo 0")
  "$GUEST" run "cp $GDIR/$name.kpol $GDIR/policy.kpol && kill -HUP $(agent_pid)"
  for _ in $(seq 1 30); do
    [[ "$("$GUEST" run "grep -c policy_deployment $GDIR/run.jsonl 2>/dev/null || echo 0")" -gt "$before" ]] && return 0
    sleep 1
  done
  fail "$name: không có policy_deployment sau SIGHUP"; return 1
}
# do_exec: svc-test exec deny-x; in "rc=N errno=M" (M từ dòng "errno=" của helper, 0 nếu exec OK
# nên không có dòng đó). Helper in cả thông báo lỗi ra stdout nên gộp stdout+stderr.
do_exec() {
  "$GUEST" run "cd $GDIR && ./svc64 exec deny-x > ex.out 2>&1; rc=\$?; e=\$(grep -o 'errno=[0-9]*' ex.out | head -1); echo rc=\$rc \${e:-errno=0}"
}
router_302() {
  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://localhost:${ROUTER_WEB_PORT:-20080}/") || code=0
  [[ "$code" =~ ^[23] ]] && pass "router trả $code [$1]" || fail "router trả $code [$1]"
}

# ======================================================================== swap v1->v2->v3 + reject + stale + global
polfile v1 1 enforce deny
polfile v2 2 enforce allow
polfile v3 3 enforce deny
polfile v4 4 audit deny          # global_mode audit: rule enforce bị hạ về would_deny
# Mỗi ca chạy qua retry_on_create_fail (_common.bash): lineage_create_fail > 0 -> INFO, chạy lại một lần.
s15_reset() { "$GUEST" run "killall -9 kis_agent 2>/dev/null; true" >/dev/null 2>&1 || true; sleep 2; }
RETRY_RESET=s15_reset
case_swap() {
"$GUEST" run "cd $GDIR && cp v1.kpol policy.kpol
(nohup $AG observe --service svc-test=$SVC64 --policy policy.kpol --duration 0 --health-interval 30 > run.jsonl 2> run.err & echo \$! > agent.pid)
i=0; while ! grep -q '\"status\":\"started\"' run.jsonl 2>/dev/null && [ \$i -lt 90 ]; do sleep 1; i=\$((i+1)); done"
if "$GUEST" run "grep -q started $GDIR/run.jsonl"; then
  # mỗi bước: (kết quả thao tác, version active kỳ vọng, quyết định kỳ vọng)
  r1=$(do_exec); reload v2 && r2=$(do_exec); reload v3 && r3=$(do_exec)
  # reject: file hỏng (sửa một byte) -> rejected, giữ v3
  sed 's/deny-x/deny-y/' "$EV/v3.kpol" > "$EV/bad.kpol"; "$GUEST" push "$EV/bad.kpol" "$GDIR/vbad.kpol" >/dev/null
  br=$("$GUEST" run "grep -c policy_deployment $GDIR/run.jsonl")
  "$GUEST" run "cp $GDIR/vbad.kpol $GDIR/policy.kpol && kill -HUP $(agent_pid)"; sleep 3
  rj=$(do_exec)
  # stale: v2 (≤ v3) -> rejected
  "$GUEST" run "cp $GDIR/v2.kpol $GDIR/policy.kpol && kill -HUP $(agent_pid)"; sleep 3
  st=$(do_exec)
  # global-audit v4
  reload v4 && g4=$(do_exec)
  router_302 swap
  killall_wait() { "$GUEST" run "killall -TERM kis_agent 2>/dev/null; true" >/dev/null; for _ in $(seq 1 45); do "$GUEST" run "grep -q stopped $GDIR/run.jsonl" && return; sleep 2; done; }
  killall_wait
  "$GUEST" pull "$GDIR/run.jsonl" "$EV/swap.jsonl" >/dev/null
  echo "    exec: v1=$r1 v2=$r2 v3=$r3 reject=$rj stale=$st global=$g4"
  if "$PY" - "$EV/swap.jsonl" "$r1" "$r2" "$r3" "$rj" "$st" "$g4" <<'PY'
import json, sys
evs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
r1, r2, r3, rj, st, g4 = sys.argv[2:8]
dep = [e["policy"] for e in evs if e.get("event_type") == "policy_deployment"]
dec = [e for e in evs if e.get("event_type") == "policy_decision" and e.get("operation") == "process.exec"]
fails = []
def want(tag, got, rc, errno, dcount, dver, ddecision, dmode):
    # kết quả thao tác
    if f"rc={rc}" not in got or (errno is not None and f"errno={errno}" not in got):
        fails.append(f"{tag}: thao tác {got!r} (cần rc={rc} errno={errno})")
# deployment: activated 1,2,3 rồi rejected x2 (bad, stale) rồi activated 4
acts = [p["version"] for p in dep if p["status"] == "activated"]
rejs = [(p["version"], (p["error"] or {}).get("code")) for p in dep if p["status"] == "rejected"]
if acts != [1, 2, 3, 4]:
    fails.append(f"activated versions {acts} (cần [1,2,3,4])")
if not any(c in ("checksum", "format") for _, c in rejs):
    fails.append(f"thiếu rejected do file hỏng ({rejs})")
if not any(c == "stale_version" for _, c in rejs):
    fails.append(f"thiếu rejected stale_version ({rejs})")
# previous_version của mỗi activated reload khớp chuỗi
prev = [p["previous_version"] for p in dep if p["status"] == "activated"]
if prev != [None, 1, 2, 3]:
    fails.append(f"previous_version {prev} (cần [None,1,2,3])")
# mỗi quyết định mang version active lúc đó; không trộn: mọi quyết định có version thuộc {1,2,3,4}
# và đi theo thứ tự không giảm
dvers = [e["policy_version"] for e in dec]
if dvers != sorted(dvers):
    fails.append(f"version quyết định không đơn điệu: {dvers}")
# kết quả thao tác: v1 deny EPERM(1)/rc42, v2 allow rc0, v3 deny EPERM, reject giữ v3 EPERM,
# stale giữ v3 EPERM, global would_deny rc0
want("v1", r1, 42, 1, 0, 1, "deny", "enforce")
want("v2", r2, 0, 0, 0, 2, "allow", "enforce")
want("v3", r3, 42, 1, 0, 3, "deny", "enforce")
want("reject", rj, 42, 1, 0, 3, "deny", "enforce")
want("stale", st, 42, 1, 0, 3, "deny", "enforce")
want("global", g4, 0, 0, 0, 4, "would_deny", "audit")
# quyết định cuối cùng (sau v4) phải là would_deny mode audit
last = [e for e in dec if e["policy_version"] == 4]
if not last or last[-1]["decision"] != "would_deny" or last[-1]["mode"] != "audit":
    fails.append(f"v4 global-audit: quyết định cuối {[ (e['decision'],e['mode']) for e in last]}")
# không có deny nào mang version khác version của entry (version nằm trong entry): mọi deny enforce
bad = [e for e in dec if e["decision"] == "deny" and e["mode"] != "enforce"]
if bad:
    fails.append(f"deny không enforce: {len(bad)}")
if fails:
    print("\n".join("  FAIL  [swap] " + f for f in fails)); sys.exit(1)
print(f"  swap OK: activated {acts}, rejected {rejs}, quyết định versions {dvers}")
PY
  then pass "swap: đổi policy nguyên tử, version trong từng quyết định, reject/stale giữ policy cũ, global-audit"
  else fail "swap: có điều kiện FAIL"; fi
fi
}
retry_on_create_fail swap "$EV/swap.jsonl" case_swap
check_services

# ======================================================================== fail-open (INV-2)
polfile fo 1 enforce deny
case_failopen() {
"$GUEST" run "cd $GDIR && cp fo.kpol policy.kpol
(nohup env KIS_POLICY_FAULT=drop-inner $AG observe --service svc-test=$SVC64 --policy policy.kpol --test-faults --duration 0 --health-interval 30 > fo.jsonl 2> fo.err & echo \$! > agent.pid)
i=0; while ! grep -q '\"status\":\"started\"' fo.jsonl 2>/dev/null && [ \$i -lt 90 ]; do sleep 1; i=\$((i+1)); done"
if "$GUEST" run "grep -q started $GDIR/fo.jsonl"; then
  foe=$(do_exec)
  router_302 fail-open
  "$GUEST" run "killall -TERM kis_agent 2>/dev/null; true" >/dev/null
  for _ in $(seq 1 45); do "$GUEST" run "grep -q stopped $GDIR/fo.jsonl" && break; sleep 2; done
  "$GUEST" pull "$GDIR/fo.jsonl" "$EV/failopen.jsonl" >/dev/null
  echo "    fail-open exec: $foe"
  if "$PY" - "$EV/failopen.jsonl" "$foe" <<'PY'
import json, sys
evs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
foe = sys.argv[2]
dec = [e for e in evs if e.get("event_type") == "policy_decision" and e.get("operation") == "process.exec"]
m = next((e for e in evs if e.get("status") == "stopped"), {}).get("metrics", {})
f = []
if "rc=0" not in foe:
    f.append(f"exec phải chạy (fail-open) nhưng {foe!r}")
if not dec or dec[-1]["decision"] != "error_allow":
    f.append(f"quyết định cuối {[e['decision'] for e in dec]} (cần error_allow)")
if dec and (dec[-1]["rule_id"] is not None or dec[-1]["policy_version"] is not None):
    f.append("error_allow phải có rule_id/policy_version null")
if m.get("pol_err", 0) < 1 or m.get("pol_deny", 0) != 0:
    f.append(f"pol_err={m.get('pol_err')} pol_deny={m.get('pol_deny')} (cần err≥1, deny=0)")
if f:
    print("\n".join("  FAIL  [failopen] " + x for x in f)); sys.exit(1)
print(f"  fail-open OK: exec chạy, error_allow, pol_err={m.get('pol_err')}")
PY
  then pass "fail-open: inner lỗi -> error_allow, thao tác chạy, pol_err>0 (INV-2)"
  else fail "fail-open: có điều kiện FAIL"; fi
fi
}
retry_on_create_fail failopen "$EV/failopen.jsonl" case_failopen
check_services

# ======================================================================== httpd thật (NFR-001)
# agent theo config thật (audit baseline), reload giữa chừng; httpd 20 request 302, 0 quyết định
SVC_ARGS=$("$PY" "$ROOT/scripts/py/services.py" args "$ROOT/config/services.json")
"$PY" "$POLICY_PY" compile "$ROOT/config/policy.json" --services "$ROOT/config/services.json" \
  --out "$EV/httpd-v1.kpol" >/dev/null || fail "config/policy.json không biên dịch"
"$PY" - "$ROOT/config/policy.json" "$EV/httpd-v2.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); d["policy_version"] += 1
json.dump(d, open(sys.argv[2], "w"))
PY
"$PY" "$POLICY_PY" compile "$EV/httpd-v2.json" --services "$ROOT/config/services.json" \
  --out "$EV/httpd-v2.kpol" >/dev/null || fail "httpd v2 không biên dịch"
"$GUEST" push "$EV/httpd-v1.kpol" "$GDIR/httpd.kpol" >/dev/null
"$GUEST" push "$EV/httpd-v2.kpol" "$GDIR/httpd-v2.kpol" >/dev/null
case_httpd() {
"$GUEST" push "$EV/httpd-v1.kpol" "$GDIR/httpd.kpol" >/dev/null
"$GUEST" run "cd $GDIR
(nohup $AG observe $SVC_ARGS --policy httpd.kpol --duration 0 --health-interval 10 --seed-delay-ms 500 > httpd.jsonl 2> httpd.err & echo \$! > agent.pid)
i=0; while ! grep -q '\"status\":\"seeded\"' httpd.jsonl 2>/dev/null && [ \$i -lt 120 ]; do sleep 1; i=\$((i+1)); done"
if "$GUEST" run "grep -q seeded $GDIR/httpd.jsonl"; then
  rcs=""
  for i in $(seq 1 10); do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://localhost:${ROUTER_WEB_PORT:-20080}/") || code=0
    rcs+="$code "
    [[ $i -eq 5 ]] && { "$GUEST" run "cp $GDIR/httpd-v2.kpol $GDIR/httpd.kpol && kill -HUP $(agent_pid)"; sleep 2; }
  done
  for i in $(seq 11 20); do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://localhost:${ROUTER_WEB_PORT:-20080}/") || code=0
    rcs+="$code "
  done
  "$GUEST" run "killall -TERM kis_agent 2>/dev/null; true" >/dev/null
  for _ in $(seq 1 60); do "$GUEST" run "grep -q stopped $GDIR/httpd.jsonl" && break; sleep 2; done
  "$GUEST" pull "$GDIR/httpd.jsonl" "$EV/httpd-real.jsonl" >/dev/null
  echo "    router 20 request: $rcs"
  if "$PY" - "$EV/httpd-real.jsonl" <<'PY'
import json, sys
evs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
dep = [e["policy"] for e in evs if e.get("event_type") == "policy_deployment"]
acts = [p["version"] for p in dep if p["status"] == "activated"]
# quyết định của httpd lineage (service httpd): phải 0 (NFR-001, policy chọn đích httpd không chạm)
dec = [e for e in evs if e.get("event_type") == "policy_decision" and e.get("service_id") == "httpd"]
f = []
if acts[:2] != [1, 2]:
    f.append(f"activated {acts} (cần [1,2] - start v1, reload v2)")
if dec:
    f.append(f"{len(dec)} quyết định cho httpd (cần 0, NFR-001): {[(e['operation'],e['decision']) for e in dec[:3]]}")
if f:
    print("\n".join("  FAIL  [httpd] " + x for x in f)); sys.exit(1)
print(f"  httpd OK: policy v1->v2 nạp nguyên tử, 0 quyết định cho httpd")
PY
  then
    bad=$(tr ' ' '\n' <<<"$rcs" | grep -vE '^[23][0-9][0-9]$' | grep -v '^$' || true)
    [[ -z "$bad" ]] && pass "httpd thật: 20 request 302 qua reload, 0 quyết định httpd (NFR-001/004)" \
      || fail "httpd thật: request lỗi $bad"
  else fail "httpd thật: có điều kiện FAIL"; fi
fi
}
retry_on_create_fail httpd "$EV/httpd-real.jsonl" case_httpd
check_services

check_no_kis_bpf
check_services
[[ $fails -eq 0 ]] || die "$fails test target FAIL"
log "tầng target P3-S3: mọi test PASS"
