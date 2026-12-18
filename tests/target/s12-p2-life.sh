#!/usr/bin/env bash
# tests/target/s12-p2-life.sh — Phase 2 S3 (gộp S4): vòng đời nhãn lineage. FR-SVC-005/006,
# AC-SVC-003/004, FR-SVC-002/007 + AC-SVC-005 (seed lại khi agent restart), FR-OBS-007/009,
# NFR-001/003. Mọi kết luận do tests/target/life/check_life.py tính lại từ event; PID/starttime
# lấy từ log helper (mode churn/reuse/settid/threxec/hold), mốc thời gian từ `kis_h64 mark`.
#   exit-free     churn: process.exit đúng code/signal + lineage, không cho thread; census khi
#                 giữ zombie 2 -> sau reap 1 -> sau khi gốc thoát 0; cân đối tạo/giải phóng; âm:
#                 /bin/true ngoài lineage 0 event
#   reuse64/32    tiến trình KHÔNG liên quan nhận lại PID (clone3 set_tid) -> 0 event; gốc lấy lại
#                 PID -> nhãn mới tách khỏi khóa cũ. set_tid lỗi -> SKIP có lý do (ghi docs)
#   reuse-corr    thread exec bỏ lại corr[T], con mới nhận lại T -> corr_stale, không event mang
#                 nr execve cũ
#   restart       dịch vụ test bị kill theo session rồi khởi động lại (PID mới, rồi đúng PID cũ):
#                 mỗi instance một (root_tgid, root_start_ns), không lẫn; census 0 giữa các lần
#   agent-restart A1 kill -9 -> không còn prog/link/pin kis* -> khoảng hở (bản copy khác inode)
#                 -> A2 seed lại đúng nhãn; httpd thật seeded khớp /proc; progsize
#   router        curl router mỗi 3 s suốt lượt (httpd thật chỉ cần chạy bình thường, 302)
# httpd thật được đăng ký (config/services.json) ở restart/agent-restart: chỉ seed + quan sát,
# không kill, không exec từ httpd.
# An toàn: chỉ quan sát (lsm/task_alloc không bao giờ từ chối); link không pin; trap dọn agent,
# các cây test, vòng curl; hậu kiểm không còn prog/link/pin kis*, httpd chạy, router 302.
source "$(dirname "$0")/_common.bash"

LIFE_CHECK="$ROOT/tests/target/life/check_life.py"
SVC32="$CDIR/kis_svc_test32"                     # nhìn từ trong chroot
SVC32_HOST="$CDIR_HOST/kis_svc_test32"
H32="$CDIR/kis_h32"                              # helper ARM32 KHÔNG đăng ký (settid/probe)
H64="$GDIR/kis_h64"                              # helper AArch64 KHÔNG đăng ký (settid/probe/mark)
ROUTER_PID=

kill_trees() {
  "$GUEST" run "killall -9 kis_svc_test64 kis_svc_test32 kis_svc_other64 kis_h64 kis_h32 2>/dev/null; true" \
    >/dev/null 2>&1 || true
}
cleanup() {
  [[ -n "$ROUTER_PID" ]] && kill "$ROUTER_PID" 2>/dev/null
  "$GUEST" run "killall kis_agent 2>/dev/null; true" >/dev/null 2>&1 || true
  kill_trees
  guest_cleanup
}
trap cleanup EXIT
rm -f "$EVID"/life-*

ensure_guest_mounts >/dev/null                    # bpffs cho check_no_kis_bpf (kiểm pin)
log "push kis_agent, helper -> guest:$GDIR, chroot:$CDIR"
push_to_guest "$REL/kis_agent" "$GDIR/kis_agent"
push_to_guest "$REL/kis_exec_helper64" "$H64"
push_to_guest "$REL/kis_exec_helper64" "$GDIR/kis_svc_other64"   # bản copy khác inode
push_to_guest "$REL/kis_exec_helper32" "$SVC32_HOST"
push_to_guest "$REL/kis_exec_helper32" "$CDIR_HOST/kis_h32"
push_to_guest "$ROOT/tests/target/seed/loop.sh" "$GDIR/loop.sh"
push_to_guest "$ROOT/tests/target/life/reuse.sh" "$GDIR/reuse.sh"
need_kb=$(( $(stat -c %s "$REL/kis_exec_helper64") / 1024 + 256 ))
free_kb=$("$GUEST" run "df -k / | tail -1 | awk '{print \$4}'")
if [[ "$free_kb" =~ ^[0-9]+$ ]] && (( free_kb >= need_kb )); then SVC64_DIR=$RDIR
else
  SVC64_DIR=$GDIR
  skip "svc64 trên rootfs ext2: chỉ còn ${free_kb} KiB (cần ${need_kb}) — đặt ở /tmp"
fi
SVC64="$SVC64_DIR/kis_svc_test64"
"$GUEST" run "mkdir -p '$SVC64_DIR'"
push_to_guest "$REL/kis_exec_helper64" "$SVC64"
read -r -a httpd_args <<<"$("$PY" "$ROOT/scripts/py/services.py" args "$ROOT/config/services.json")"

# Vòng curl router nền suốt lượt (NFR-001): "<epoch> <mã>" mỗi 3 s
( while :; do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://localhost:${ROUTER_WEB_PORT:-20080}/") || code=000
    echo "$(date +%s) $code"
    sleep 3
  done ) > "$EVID/life-router.log" 2>&1 &
ROUTER_PID=$!

# run_check CASE ARGS...: checker trên $EVID/life-CASE.jsonl, gom PASS như s10/s11
run_check() {
  local case=$1 out rc
  shift
  out=$("$PY" "$LIFE_CHECK" "$case" "$EVID/life-$case.jsonl" "$@") && rc=0 || rc=$?
  grep -v '^  PASS' <<<"$out" || true
  echo "  $(grep -c '^  PASS' <<<"$out") điều kiện PASS [$case]"
  if [[ $rc -eq 0 ]]; then pass "$case: event khớp mọi điều kiện (${EVID#"$ROOT"/}/life-$case.jsonl)"
  else fail "$case: có điều kiện FAIL"; fi
}

# stop_agent CASE: SIGTERM agent, chờ stopped, kéo event về build/evidence
stop_agent() {
  local case=$1
  "$GUEST" run "killall -TERM kis_agent 2>/dev/null; true" >/dev/null
  wait_stopped "$case"
  "$GUEST" pull "$GDIR/$case.jsonl" "$EVID/life-$case.jsonl" >/dev/null || true
}

# pull_log NAME...: nối log guest $GDIR/NAME (hoặc đường tuyệt đối) vào stdout
pull_log() {
  local f
  for f in "$@"; do
    [[ "$f" == /* ]] || f="$GDIR/$f"
    "$GUEST" run "cat '$f' 2>/dev/null" || true
  done
}

# wait_line FILE REGEX SECS: chờ dòng khớp trong file guest
wait_line() {
  local f=$1 re=$2 n=$3 i
  for i in $(seq 1 "$n"); do
    "$GUEST" run "grep -q '$re' '$f' 2>/dev/null" && return 0
    sleep 1
  done
  return 1
}

# Mỗi ca chạy qua retry_on_create_fail (_common.bash): lineage_create_fail > 0 -> INFO, chạy lại một lần.
RETRY_RESET=kill_trees

# --- exit-free: giải phóng khi thoát (chỉ svc-test, cân đối chặt)
case_exit_free() {
if observe_bg exit-free --service "svc-test=$SVC64" --duration 0 --health-interval 2; then
  "$GUEST" run "cd $GDIR; nohup $SVC64 churn 4 4 > churn.log 2>&1 &" >/dev/null
  "$GUEST" run "for i in 1 2 3 4 5 6 7 8; do /bin/true; done"        # ngoài lineage: 0 event
  wait_line "$GDIR/churn.log" '^life root-exit' 90 || fail "exit-free: churn không kết thúc sau 90 s"
  sleep 6                                         # ≥ 2 census sau khi gốc được giải phóng
  stop_agent exit-free
  pull_log churn.log > "$EVID/life-exit-free.log"
  run_check exit-free --log "$EVID/life-exit-free.log"
fi
}
retry_on_create_fail exit-free "$EVID/life-exit-free.jsonl" case_exit_free

# --- reuse64 / reuse32: PID reuse bằng clone3 set_tid
reuse_case() {
  local case=$1 logdir=$2 svcdir=$3 svc=$4 helper=$5 root=$6 svcarg=$7
  observe_bg "$case" --service "$svcarg" --duration 0 --health-interval 2 || return
  "$GUEST" run "sh $GDIR/reuse.sh $logdir $svcdir $svc $helper $root" >/dev/null || true
  sleep 3
  stop_agent "$case"
  pull_log "$logdir/reuse.log" "$logdir/settid.log" > "$EVID/life-$case.log"
  if ! grep -q '^life settid want=.* errno=0' "$EVID/life-$case.log" \
     || ! grep -q '^life settid2 want=.* errno=0' "$EVID/life-$case.log"; then
    skip "$case: clone3 set_tid không dựng được PID reuse ($(grep -h '^life settid' "$EVID/life-$case.log" | tr '\n' ' '))" \
      "— giới hạn ghi ở docs/12 §3k"
    return
  fi
  run_check "$case" --log "$EVID/life-$case.log"
}
retry_on_create_fail reuse64 "$EVID/life-reuse64.jsonl" \
  reuse_case reuse64 "$GDIR" "$GDIR" "$SVC64" "$H64" "" "svc-test=$SVC64"
retry_on_create_fail reuse32 "$EVID/life-reuse32.jsonl" \
  reuse_case reuse32 "$CDIR_HOST" "$CDIR" "$SVC32" "$H32" "$EMUX_FIRMWARE_ROOT" "svc-test=$SVC32@$EMUX_FIRMWARE_ROOT"

# --- reuse-corr: corr theo TID của task khác
case_reuse_corr() {
if observe_bg reuse-corr --service "svc-test=$SVC64" --duration 0 --health-interval 2; then
  "$GUEST" run "cd $GDIR; $SVC64 threxec > threxec.log 2>&1" >/dev/null || true
  sleep 3
  stop_agent reuse-corr
  pull_log threxec.log > "$EVID/life-reuse-corr.log"
  if grep -q '^life corrtid want=.* errno=0' "$EVID/life-reuse-corr.log"; then
    run_check reuse-corr --log "$EVID/life-reuse-corr.log"
  else
    skip "reuse-corr: clone3 set_tid lỗi ($(grep -h '^life corrtid' "$EVID/life-reuse-corr.log"))" \
      "— corr_stale chỉ kiểm ở host, giới hạn ghi ở docs/12 §3k"
  fi
fi
}
retry_on_create_fail reuse-corr "$EVID/life-reuse-corr.jsonl" case_reuse_corr

# --- restart: dịch vụ test khởi động lại (PID mới, rồi đúng PID cũ bằng set_tid)
# start_r TAG [PID]: mốc start-TAG rồi chạy cây hold nền (PID: qua `kis_h64 settid PID`)
start_r() {
  local tag=$1 via=
  [[ -n "${2:-}" ]] && via="$H64 settid $2"
  "$GUEST" run "cd $GDIR; $H64 mark start-$tag >> restart.log; nohup $via $SVC64 hold $tag 150 /bin/sh $GDIR/loop.sh 150 \
    > restart-$tag.log 2>&1 &" >/dev/null
  sleep 8
}
# kill_r TAG: SIGTERM cả session gốc, chờ hết (tối đa 10 s, rồi SIGKILL), mốc killed-TAG
kill_r() {
  local tag=$1 r
  r=$("$GUEST" run "sed -n 's/^seed $tag root pid=\([0-9]*\).*/\1/p' $GDIR/restart-$tag.log")
  [[ "$r" =~ ^[0-9]+$ ]] || { echo "  restart: $tag không khởi động ($(pull_log restart-$tag.log | head -2))"; return 1; }
  "$GUEST" run "cd $GDIR; kill -TERM -$r; i=0; while kill -0 -$r 2>/dev/null && [ \$i -lt 50 ]; do sleep 0.2; i=\$((i+1)); done; \
    kill -9 -$r 2>/dev/null; $H64 mark killed-$tag >> restart.log" >/dev/null
  sleep 6                                         # ≥ 2 census khi không còn instance nào
  echo "$r"
}
case_restart() {
"$GUEST" run "rm -f $GDIR/restart.log $GDIR/restart-r1.log $GDIR/restart-r2.log $GDIR/restart-r3.log" >/dev/null
if observe_bg restart --service "svc-test=$SVC64" "${httpd_args[@]}" --duration 0 --health-interval 2 \
   && wait_seeded restart; then
  start_r r1
  r1=$(kill_r r1 | tail -1)
  start_r r2
  kill_r r2 >/dev/null
  if [[ "$r1" =~ ^[0-9]+$ ]]; then
    start_r r3 "$r1"
    kill_r r3 >/dev/null || skip "restart: không khởi động lại được đúng PID $r1 bằng set_tid — chỉ kiểm r1, r2"
  fi
  stop_agent restart
  pull_log restart.log restart-r1.log restart-r2.log restart-r3.log > "$EVID/life-restart.log"
  run_check restart --log "$EVID/life-restart.log"
fi
}
retry_on_create_fail restart "$EVID/life-restart.jsonl" case_restart

# --- agent-restart: A1 live -> kill -9 -> khoảng hở -> A2 seed
case_agent_restart() {
"$GUEST" run "for p in \$(pidof httpd); do cat /proc/\$p/stat; done" > "$EVID/life-agent-restart.procstat"
if observe_bg ar1 --service "svc-test=$SVC64" "${httpd_args[@]}" --duration 0 --health-interval 2 \
   && wait_seeded ar1; then
  "$GUEST" run "cd $GDIR; nohup $SVC64 hold ar 300 /bin/sh $GDIR/loop.sh 300 > ar.log 2>&1 &" >/dev/null
  sleep 8
  "$GUEST" run "killall -9 kis_agent; i=0; while pidof kis_agent >/dev/null && [ \$i -lt 50 ]; do sleep 0.2; i=\$((i+1)); done"
  "$GUEST" pull "$GDIR/ar1.jsonl" "$EVID/life-ar1.jsonl" >/dev/null || true
  for i in $(seq 1 20); do                        # nhân gỡ link/prog sau khi fd đóng (trì hoãn RCU)
    n=$("$GUEST" run "$GDIR/kis_agent bpf-ls" | "$PY" -c 'import json,sys
d = json.load(sys.stdin); print(sum(p["name"].startswith("kis") for p in d["progs"]))' 2>/dev/null) || n=?
    [[ "$n" == 0 ]] && break
    sleep 1
  done
  echo "  sau kill -9 A1:"
  check_no_kis_bpf
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://localhost:${ROUTER_WEB_PORT:-20080}/") || code=0
  [[ "$code" =~ ^[23] ]] && pass "router trả $code trong khoảng hở giữa hai agent" || fail "router trả $code giữa hai agent"
  "$GUEST" run "cd $GDIR; nohup ./kis_svc_other64 hold arx 120 /bin/sh $GDIR/loop.sh 120 > arx.log 2>&1 &" >/dev/null
  sleep 5
  "$GUEST" run "for p in \$(pidof httpd); do cat /proc/\$p/stat; done" >> "$EVID/life-agent-restart.procstat"
  if observe_bg agent-restart --service "svc-test=$SVC64" "${httpd_args[@]}" --duration 30 --health-interval 2 \
     && wait_seeded agent-restart; then
    for i in 1 2 3; do                            # census tạo link kis_seed_dump thoáng qua: chụp lại
      "$GUEST" run "$GDIR/kis_agent bpf-ls" > "$EVID/life-progsize.json"
      "$PY" -c 'import json,sys
d = json.load(open(sys.argv[1])); ids = {p["id"] for p in d["progs"] if p["name"] == "kis_seed_dump"}
sys.exit(1 if any(l["prog_id"] in ids for l in d["links"]) else 0)' "$EVID/life-progsize.json" && break
      sleep 0.5
    done
    wait_stopped agent-restart
    if out=$("$PY" - "$EVID/life-progsize.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
progs = {p["name"]: p for p in d["progs"] if p["name"].startswith("kis_")}
linked = {l["prog_id"] for l in d["links"]}
live = {"kis_lin_task_al", "kis_lin_exec", "kis_lin_free", "kis_obs_enter", "kis_obs_exit", "kis_obs_pexit"}
seed = {"kis_seed_dump", "kis_seed_apply"}
ok = (set(progs) == live | seed
      and all(progs[n]["xlated_len"] > 0 and progs[n]["jited_len"] > 0 for n in progs)
      and all(progs[n]["id"] in linked for n in live)
      and not any(progs[n]["id"] in linked for n in seed))
print("; ".join(f"{n}: xlated {p['xlated_len']} B, jited {p['jited_len']} B"
                + ("" if p["id"] in linked else " (không link)") for n, p in sorted(progs.items()))
      + ("" if ok else " — cần 6 prog có link + kis_seed_dump/apply không link"))
sys.exit(0 if ok else 1)
PY
    ); then pass "progsize: verifier chấp nhận kis_obs_pexit, 6 prog có link: $out"
    else fail "progsize: $out"; fi
  fi
  "$GUEST" pull "$GDIR/agent-restart.jsonl" "$EVID/life-agent-restart.jsonl" >/dev/null || true
  pull_log ar.log arx.log > "$EVID/life-agent-restart.log"
  run_check agent-restart --a1 "$EVID/life-ar1.jsonl" --log "$EVID/life-agent-restart.log" \
    --procstat "$EVID/life-agent-restart.procstat"
fi
}
retry_on_create_fail agent-restart "$EVID/life-ar1.jsonl $EVID/life-agent-restart.jsonl" case_agent_restart
kill_trees

# --- httpd thật suốt lượt + hậu kiểm
kill "$ROUTER_PID" 2>/dev/null; ROUTER_PID=
out=$("$PY" "$LIFE_CHECK" router "$EVID/life-router.log") && pass "${out#  PASS  }" || fail "${out#  FAIL  }"
check_no_kis_bpf
check_services

[[ $fails -eq 0 ]] || die "$fails test target FAIL"
log "tầng target P2-S3: mọi test PASS"
