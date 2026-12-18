#!/usr/bin/env bash
# tests/target/s13-p3-exec.sh — Phase 3 S1: compiler + map-in-map hai khe + miền exec tại
# lsm/bprm_check_security, CHỈ AUDIT (FR-POL-002/003/004/005/006/008/009/011, AC-ENF-001/003/005,
# AC-RUL-001/006, NFR-002; INV-1/3/4/5).
#
# Policy compile trên host bằng scripts/py/policy.py, nạp bằng `kis_agent observe --policy`.
# Dịch vụ test "svc-test" (bản copy helper) chạy một chuỗi bước; mỗi bước exec một bản copy
# helper làm đích. Kết luận do tests/target/policy/check_policy.py tính lại từ event + log
# helper (PID) + stat (dev/inode), không tin cờ của agent.
#   exec64  rule 101 deny cả gốc lẫn con cháu (đích trên rootfs ext2: kiểm đổi dev), 102 deny chỉ
#           gốc, 103 allow log, 104/105/106 xung đột cùng priority (deny ≻ allow, id nhỏ nhất),
#           107 path không tồn tại (unresolved), 108 alert (tầng phát hiện, không nạp), 109 tắt.
#           Bước: tree-a (dương, depth 2), root-a (dương, depth 0), tree-b (âm: rule chỉ gốc),
#           root-b (dương), tree-c (allow), tree-d (xung đột -> 105), tree-o (âm: không rule),
#           unrel-a (âm: tiến trình ngoài lineage exec đích của rule 101).
#           Trong lúc chạy: bpf-ls (kis_pol_exec được verifier chấp nhận, có link), fork+exec
#           ngoài lineage và router vẫn chạy.
#   exec32  svc-test ARM32 trong chroot firmware: tree-a (dương, abi arm-eabi), tree-o (âm).
#   bad-*   (âm) agent từ chối policy TRƯỚC khi nạp BPF, exit 2, một event rejected:
#           bad-sum (file bị sửa: checksum), bad-alias (hard link cùng inode, quyết định khác),
#           bad-link (đích /bin/sh của firmware là symlink busybox), bad-args (--policy thiếu
#           --service: exit 2, không event).
# P3-S1 không có đường -EPERM: mọi exec đều thành công. Sau mỗi ca: httpd chạy, router 302.
# Hậu kiểm: không còn prog/link/pin kis*.
source "$(dirname "$0")/_common.bash"

POL_CHECK="$ROOT/tests/target/policy/check_policy.py"
POLICY_PY="$ROOT/scripts/py/policy.py"
SVC32="$CDIR/kis_svc_test32"
EV="$EVID/policy"
mkdir -p "$EV"

cleanup() {
  "$GUEST" run "killall kis_agent 2>/dev/null; true" >/dev/null 2>&1 || true
  guest_cleanup
}
trap cleanup EXIT
ensure_guest_mounts >/dev/null

log "push kis_agent, helper -> guest:$GDIR, chroot:$CDIR"
push_to_guest "$REL/kis_agent" "$GDIR/kis_agent"
push_to_guest "$REL/kis_exec_helper64" "$GDIR/kis_exec_helper64"
SVC32_HOST="$CDIR_HOST/kis_svc_test32"
push_to_guest "$REL/kis_exec_helper32" "$SVC32_HOST"
push_to_guest "$REL/kis_exec_helper32" "$CDIR_HOST/kis_h32"

# đích chính của exec64 trên rootfs ext2 (254:0, st_dev != s_dev) để kiểm đổi dev (quy tắc 22)
need_kb=$(( 2 * $(stat -c %s "$REL/kis_exec_helper64") / 1024 + 256 ))
free_kb=$("$GUEST" run "df -k / | tail -1 | awk '{print \$4}'")
if [[ "$free_kb" =~ ^[0-9]+$ ]] && (( free_kb >= need_kb )); then
  XDIR=$RDIR; DEV_GT0=true
else
  XDIR=$GDIR; DEV_GT0=false
  skip "đích exec64 trên rootfs ext2: chỉ còn ${free_kb} KiB (cần ${need_kb}) — đặt ở /tmp (major 0)," \
    "đổi st_dev -> s_dev với major > 0 không được kiểm ở ca này (đã kiểm ở s3, s10 và tests/host/test_kdev.py)"
fi
SVC64="$XDIR/kis_svc_test64"
DA64="$XDIR/deny-a64"
DB64="$GDIR/deny-b64"; DC64="$GDIR/allow-c64"; DD64="$GDIR/conf-d64"; DO64="$GDIR/other64"
"$GUEST" run "mkdir -p '$XDIR' && cd '$GDIR' && cp kis_exec_helper64 '$SVC64' && cp kis_exec_helper64 '$DA64' \
  && for f in '$DB64' '$DC64' '$DD64' '$DO64'; do cp kis_exec_helper64 \$f; done \
  && ln '$DB64' '$GDIR/hl-b64' && ./kis_exec_helper64 stat '$DA64' '$DB64' '$DC64' '$DD64'" > "$EV/exec64.stat"
DA32="$CDIR/deny-a32"; DO32="$CDIR/other32"
"$GUEST" run "cd '$CDIR_HOST' && cp kis_h32 deny-a32 && cp kis_h32 other32 && chmod 755 deny-a32 other32"
"$GUEST" run "cd '$CDIR_HOST' && $GDIR/kis_exec_helper64 stat '$CDIR_HOST/deny-a32'" > "$EV/exec32.stat"

# svcfile ID EXE ROOT -> file cấu hình dịch vụ cho compiler (chỉ service_id được dùng)
svcfile() {
  printf '{"version":1,"services":[{"service_id":"%s","exe":"%s","root":"%s"}]}\n' "$1" "$2" "$3"
}
# rule ID PATH|PATH_IN_JSON ACTION SEVERITY PRIORITY [INCLUDE_DESCENDANTS=true] [ENABLED=true]
rule() {
  local cond
  if [[ "$2" == \[* ]]; then cond="\"path_in\":$2"; else cond="\"path\":\"$2\""; fi
  printf '{"id":%s,"version":1,"name":"r%s","enabled":%s,"mode":"audit","subject":{"service_id":"svc-test","include_descendants":%s},"operation":"process.exec","conditions":{%s},"action":"%s","log":true,"severity":"%s","priority":%s}' \
    "$1" "$1" "${7:-true}" "${6:-true}" "$cond" "$3" "$4" "$5"
}
# compile NAME POLICY_JSON SVC_JSON: host -> build/evidence/policy/NAME.kpol -> guest:$GDIR/NAME.kpol
compile() {
  local name=$1
  printf '%s\n' "$2" > "$EV/$name.json"
  printf '%s\n' "$3" > "$EV/$name.svc.json"
  "$PY" "$POLICY_PY" compile "$EV/$name.json" --services "$EV/$name.svc.json" --out "$EV/$name.kpol" \
    > "$EV/$name.compile.json" || { fail "$name: compiler từ chối: $(cat "$EV/$name.compile.json")"; return 1; }
  "$GUEST" push "$EV/$name.kpol" "$GDIR/$name.kpol" >/dev/null
}
# run_check CASE NAME [ARGS...]: kéo event + steps về, chạy checker
run_check() {
  local case=$1 name=$2 out rc
  shift 2
  "$GUEST" pull "$GDIR/$name.jsonl" "$EV/$name.jsonl" >/dev/null || true
  out=$("$PY" "$POL_CHECK" "$case" "$EV/$name.jsonl" --expect "$EV/$name.expect.json" "$@") && rc=0 || rc=$?
  grep -v '^  PASS' <<<"$out" || true
  echo "  $(grep -c '^  PASS' <<<"$out") điều kiện PASS [$name]"
  if [[ $rc -eq 0 ]]; then pass "$name: event khớp mọi điều kiện (${EV#"$ROOT"/}/$name.jsonl)"
  else fail "$name: có điều kiện FAIL"; fi
}
stop_agent() {
  "$GUEST" run "killall -TERM kis_agent 2>/dev/null; true" >/dev/null
  wait_stopped "$1"
}

# ======================================================================== exec64
SVC64_JSON=$(svcfile svc-test "$SVC64" /)
P64=$(printf '{"policy_version":1,"global_mode":"audit","rules":[%s,%s,%s,%s,%s,%s,%s,%s,%s]}' \
  "$(rule 101 "$DA64" deny high 100)" \
  "$(rule 102 "$DB64" deny medium 100 false)" \
  "$(rule 103 "$DC64" allow info 100)" \
  "$(rule 104 "$DD64" allow low 50)" \
  "$(rule 105 "$DD64" deny critical 50)" \
  "$(rule 106 "$DD64" deny high 50)" \
  "$(rule 107 "[\"$GDIR/khong-ton-tai\"]" deny high 100)" \
  '{"id":108,"version":1,"name":"alert","enabled":true,"mode":"audit","subject":{"service_id":"svc-test","include_descendants":true},"operation":"process.exec","conditions":{"command_contains":"wget"},"action":"alert","log":true,"severity":"medium","priority":10}' \
  "$(rule 109 "$DO64" deny high 100 true false)")
compile exec64 "$P64" "$SVC64_JSON"
cat > "$EV/exec64.expect.json" <<EOF
{"abi": "aarch64", "policy_version": 1, "entries_exec": 4,
 "rules": {"total": 9, "kernel": 7, "detection_skipped": 1, "disabled": 1},
 "unresolved": [["svc-test", "$GDIR/khong-ton-tai", "enoent"]],
 "steps": [
  {"name": "tree-a", "target": "$DA64", "decision": "would_deny", "rule": 101, "severity": "high", "depth": 2,
   "stat": "deny-a64", "dev_major_gt0": $DEV_GT0},
  {"name": "root-a", "target": "$DA64", "decision": "would_deny", "rule": 101, "severity": "high", "depth": 0},
  {"name": "tree-b", "target": "$DB64", "decision": null},
  {"name": "root-b", "target": "$DB64", "decision": "would_deny", "rule": 102, "severity": "medium", "depth": 0,
   "stat": "deny-b64"},
  {"name": "tree-c", "target": "$DC64", "decision": "allow", "rule": 103, "severity": "info", "depth": 2},
  {"name": "tree-d", "target": "$DD64", "decision": "would_deny", "rule": 105, "severity": "critical", "depth": 2},
  {"name": "tree-o", "target": "$DO64", "decision": null},
  {"name": "unrel-a", "target": "$DA64", "decision": null, "lineage": false}
 ]}
EOF

if observe_bg exec64 --service "svc-test=$SVC64" --policy exec64.kpol --duration 0; then
  "$GUEST" run "cd $GDIR
run() { n=\$1; shift; echo \"step \$n\"; \"\$@\" 2>&1; echo \"rc \$n \$?\"; }
run tree-a $SVC64 tree $DA64
run root-a $SVC64 exec $DA64
run tree-b $SVC64 tree $DB64
run root-b $SVC64 exec $DB64
run tree-c $SVC64 tree $DC64
run tree-d $SVC64 tree $DD64
run tree-o $SVC64 tree $DO64
run unrel-a $GDIR/kis_exec_helper64 exec $DA64" > "$EV/exec64.steps"
  # verifier + attach; dịch vụ khác vẫn chạy khi LSM exec gắn
  "$GUEST" run "$GDIR/kis_agent bpf-ls" > "$EV/exec64-bpf-ls.json"
  forks=$("$GUEST" run "sh -c 'n=0; for i in 1 2 3 4 5 6 7 8; do /bin/true && n=\$((n+1)); done; echo \$n'")
  [[ "$forks" == 8 ]] && pass "fork+exec ngoài lineage vẫn chạy khi kis_pol_exec gắn (8/8)" \
    || fail "fork+exec ngoài lineage: $forks/8"
  if out=$("$PY" - "$EV/exec64-bpf-ls.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
progs = {p["name"]: p for p in d["progs"] if p["name"].startswith("kis_pol")}
linked = {l["prog_id"] for l in d["links"]}
p = progs.get("kis_pol_exec")
ok = p is not None and p["xlated_len"] > 0 and p["jited_len"] > 0 and p["id"] in linked
print(f"kis_pol_exec: xlated {p['xlated_len']} B, jited {p['jited_len']} B, link={p['id'] in linked}"
      if p else f"không thấy kis_pol_exec ({sorted(progs)})")
sys.exit(0 if ok else 1)
PY
  ); then pass "verifier chấp nhận + có link: $out"; else fail "progsize: $out"; fi
  stop_agent exec64
  run_check exec64 exec64 --steps "$EV/exec64.steps" --stat "$EV/exec64.stat"
fi
check_services

# ======================================================================== exec32
SVC32_JSON=$(svcfile svc-test "$SVC32" "$EMUX_FIRMWARE_ROOT")
compile exec32 "$(printf '{"policy_version":1,"rules":[%s]}' "$(rule 201 "$DA32" deny high 100)")" "$SVC32_JSON"
cat > "$EV/exec32.expect.json" <<EOF
{"abi": "arm-eabi", "policy_version": 1, "entries_exec": 1,
 "rules": {"total": 1, "kernel": 1, "detection_skipped": 0, "disabled": 0}, "unresolved": [],
 "steps": [
  {"name": "tree-a", "target": "$DA32", "decision": "would_deny", "rule": 201, "severity": "high", "depth": 2,
   "stat": "deny-a32"},
  {"name": "tree-o", "target": "$DO32", "decision": null},
  {"name": "unrel-a", "target": "$DA32", "decision": null, "lineage": false}
 ]}
EOF
if observe_bg exec32 --service "svc-test=$SVC32@$EMUX_FIRMWARE_ROOT" --policy exec32.kpol --duration 0; then
  "$GUEST" chroot "cd $CDIR
run() { n=\$1; shift; echo \"step \$n\"; \"\$@\" 2>&1; echo \"rc \$n \$?\"; }
run tree-a $SVC32 tree $DA32
run tree-o $SVC32 tree $DO32
run unrel-a $CDIR/kis_h32 exec $DA32" > "$EV/exec32.steps"
  stop_agent exec32
  run_check exec32 exec32 --steps "$EV/exec32.steps" --stat "$EV/exec32.stat"
fi
check_services

# ======================================================================== âm: policy bị từ chối
# bad CASE ERROR_CODE VERSION_JSON SERVICE_ARG: agent exit 2, đúng một event rejected
bad() {
  local name=$1 code=$2 ver=$3 svc=$4 rc
  rc=$("$GUEST" run "cd $GDIR && ./kis_agent observe --service '$svc' --policy $name.kpol --duration 5 \
    > $name.jsonl 2> $name.err; echo \$?") || rc=?
  printf '{"error_code": "%s", "version": %s}\n' "$code" "$ver" > "$EV/$name.expect.json"
  run_check rejected "$name" --rc "$rc"
}
# bad-sum: sửa một byte sau khi compile
sed 's/deny-b64/deny-x64/' "$EV/exec64.kpol" > "$EV/bad-sum.kpol"
"$GUEST" push "$EV/bad-sum.kpol" "$GDIR/bad-sum.kpol" >/dev/null
bad bad-sum checksum null "svc-test=$SVC64"
# bad-alias: hard link của deny-b64 với quyết định khác
compile bad-alias "$(printf '{"policy_version":4,"rules":[%s,%s]}' "$(rule 111 "$DB64" deny high 100)" \
  "$(rule 112 "$GDIR/hl-b64" allow high 100)")" "$SVC64_JSON" && bad bad-alias target_alias_conflict 4 "svc-test=$SVC64"
# bad-link: /bin/sh của firmware -> busybox
compile bad-link "$(printf '{"policy_version":5,"rules":[%s]}' "$(rule 113 /bin/sh deny high 100)")" "$SVC32_JSON" \
  && bad bad-link target_is_symlink 5 "svc-test=$SVC32@$EMUX_FIRMWARE_ROOT"
# bad-args: --policy cần --service
rc=$("$GUEST" run "cd $GDIR && ./kis_agent observe --tgid 1 --policy exec64.kpol > bad-args.jsonl 2> bad-args.err; echo \$?") || rc=?
out=$("$GUEST" run "wc -c < $GDIR/bad-args.jsonl")
[[ "$rc" == 2 && "$out" == 0 ]] && pass "bad-args: --policy không có --service bị từ chối (exit 2, không event)" \
  || fail "bad-args: exit $rc, stdout $out byte (cần exit 2, 0 byte)"
check_services

# --- hậu kiểm
check_no_kis_bpf
check_services

[[ $fails -eq 0 ]] || die "$fails test target FAIL"
log "tầng target P3-S1: mọi test PASS"
