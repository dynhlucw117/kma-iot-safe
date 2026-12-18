#!/usr/bin/env bash
# tests/target/s11-p2-seed.sh — Phase 2 S2: seed tiến trình có TRƯỚC agent bằng iter/task
# (dump -> decide -> apply, docs/03b §6.1). FR-SVC-002/007, AC-SVC-005, FR-OBS-002/003.
#
# Mọi kết luận do tests/target/seed/check_seed.py tính lại từ event; PID lấy từ log helper,
# khoảng cách tới init/starttime/SID từ /proc chụp trước agent (nguồn độc lập).
#   badargs-seed (âm) --seed-delay-ms không có --service -> exit 2, không nạp BPF
#   seed     các cây kis_exec_helper chạy trước agent (tests/target/seed/pre-seed.sh):
#            tree64/tree32 (gốc + thread + con + cháu sh), daemon (cha init), orphan (mồ côi có
#            session), nosess (âm), unrel (âm, khác inode), bound (chuỗi 20 đời), cộng cây
#            --spawn `hold` nhãn live + --seed-delay-ms 3000 (idempotent)
#   progsize kis_seed_dump/apply đã nạp (verifier chấp nhận), KHÔNG có link sau seed; 6 prog
#            lineage/observe có link (P2-S3 thêm kis_obs_pexit)
#   real     httpd thật (config/services.json): seeded depth 0, accept khi curl router; 0 event
#            từ daemon firmware chụp trước agent (trừ httpd và thành viên session của httpd).
#            Không kích hoạt exec từ httpd: chỉ seed, quan sát và gửi GET tới router.
# An toàn: iterator chỉ đọc/gắn nhãn, lsm/task_alloc không bao giờ từ chối; link không pin;
# alarm trong agent, trap dọn dẹp (giết các cây test); hậu kiểm không còn prog/link/pin kis*,
# httpd chạy, router 302.
source "$(dirname "$0")/_common.bash"

SEED_CHECK="$ROOT/tests/target/seed/check_seed.py"
SEED_DIR="$ROOT/tests/target/seed"
SVC32_HOST="$CDIR_HOST/kis_svc_test32"
SECS=360                                          # tuổi thọ cây (nạp BPF chậm + chờ event ≤ WAIT_MAX)
WAIT_MAX=240                                      # (P5-S2) hạn chờ mỗi tiến trình có event

# Giết các cây test theo PID trong log của chính lượt này (seed-pre.log, stderr agent)
kill_seed() {
  local pids
  pids=$(cat "$EVID/seed-pre.log" "$EVID/seed-seed.err" 2>/dev/null \
    | sed -n 's/^seed .* pid=\([0-9]*\).*/\1/p' | sort -u | tr '\n' ' ')
  "$GUEST" run "killall -9 kis_svc_test64 kis_svc_test32 kis_svc_other64 2>/dev/null; \
    kill -9 $pids 2>/dev/null; true" >/dev/null 2>&1 || true
}
cleanup() {
  "$GUEST" run "killall kis_agent 2>/dev/null; true" >/dev/null 2>&1 || true
  kill_seed
  guest_cleanup
}
trap cleanup EXIT
rm -f "$EVID"/seed-*                              # PID cũ không được dùng để kill

log "push kis_agent, helper, script seed -> guest:$GDIR, chroot:$CDIR"
push_to_guest "$REL/kis_agent" "$GDIR/kis_agent"
push_to_guest "$REL/kis_exec_helper32" "$SVC32_HOST"
push_to_guest "$REL/kis_exec_helper64" "$GDIR/kis_svc_other64"
push_to_guest "$SEED_DIR/loop.sh" "$GDIR/loop.sh"
push_to_guest "$SEED_DIR/loop.sh" "$CDIR_HOST/loop.sh"
push_to_guest "$SEED_DIR/pre-seed.sh" "$GDIR/pre-seed.sh"
push_to_guest "$SEED_DIR/snap-fw.sh" "$GDIR/snap-fw.sh"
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

# run_check CASE ARGS...: chạy check_seed.py, gom PASS như s10
run_check() {
  local case=$1 out rc
  shift
  out=$("$PY" "$SEED_CHECK" "$case" "$EVID/seed-$case.jsonl" "$@") && rc=0 || rc=$?
  grep -v -e '^  PASS' -e '^  INFO' <<<"$out" || true
  grep '^  INFO' <<<"$out" || true                # số liệu, không tính là PASS
  echo "  $(grep -c '^  PASS' <<<"$out") điều kiện PASS [$case]"
  if [[ $rc -eq 0 ]]; then pass "$case: event khớp mọi điều kiện (${EVID#"$ROOT"/}/seed-$case.jsonl)"
  else fail "$case: có điều kiện FAIL"; fi
}

# --- âm: --seed-delay-ms chỉ hợp lệ với --service
rc=$("$GUEST" run "cd $GDIR && ./kis_agent observe --tgid 1 --seed-delay-ms 10 > badargs.jsonl 2> badargs.err; echo \$?") || rc=?
out=$("$GUEST" run "wc -c < $GDIR/badargs.jsonl")
if [[ "$rc" == 2 && "$out" == 0 ]]; then pass "badargs-seed: --seed-delay-ms không có --service bị từ chối (exit 2, không event)"
else fail "badargs-seed: exit $rc, stdout $out byte (cần exit 2, 0 byte)"; fi

# (P5-S2) wait_events CASE: chờ tới khi mỗi mục của `check_seed.py want` (tgid/tid bắt buộc có
# event) xuất hiện trong event SYSCALL của $GDIR/CASE.jsonl, tối đa WAIT_MAX giây; thay cửa sổ cố định
# (trước đây agent dừng khi cây --spawn 25 s thoát, gốc poll chậm trên guest tải cao có thể 0 event).
wait_events() {
  local case=$1 want missing t0=$SECONDS chk=""
  want=$("$PY" "$SEED_CHECK" want --log "$EVID/seed-want.log" --procstat "$EVID/seed-seed.procstat") \
    || { info "$case: không tính được danh sách chờ event"; return; }
  while read -r kind n; do
    if [[ -n "$kind" ]]; then chk+="grep -q '\"$kind\":$n,' \$t || echo $kind:$n; "; fi
  done <<<"$want"
  while :; do
    missing=$("$GUEST" run "t=\$(mktemp); grep '\"event_type\":\"syscall\"' $GDIR/$case.jsonl > \$t 2>/dev/null; $chk rm -f \$t" | tr '\n' ' ')
    if [[ -z "${missing// /}" ]]; then
      info "$case: $(wc -l <<<"$want") tiến trình/thread đều có event sau $((SECONDS - t0)) s"
      return
    fi
    if (( SECONDS - t0 >= WAIT_MAX )); then
      info "$case: chạm hạn $WAIT_MAX s, còn thiếu event: $missing"
      return
    fi
    sleep 5
  done
}

# --- seed: cây có trước agent + cây --spawn live
log "khởi động các cây seed TRƯỚC agent"
"$GUEST" run "sh $GDIR/pre-seed.sh $GDIR $CDIR $EMUX_FIRMWARE_ROOT $SVC64 $SECS"
sleep 3
"$GUEST" run "for f in /proc/[0-9]*/stat; do cat \$f 2>/dev/null; done" > "$EVID/seed-seed.procstat"
"$GUEST" run "cat $GDIR/pre-*.log" > "$EVID/seed-pre.log"
if observe_bg seed --service "svc-test=$SVC64" --service "svc-test32=$CDIR/kis_svc_test32@$EMUX_FIRMWARE_ROOT" \
     --seed-delay-ms 3000 --duration 0 --spawn -- "$SVC64" hold live "$SECS" /bin/sh "$GDIR/loop.sh" "$SECS" \
   && wait_seeded seed; then
  "$GUEST" run "$GDIR/kis_agent bpf-ls" > "$EVID/seed-progsize.json"
  "$GUEST" run "cat $GDIR/seed.err" > "$EVID/seed-seed.err" 2>/dev/null || true
  cat "$EVID/seed-pre.log" "$EVID/seed-seed.err" > "$EVID/seed-want.log"
  wait_events seed
  "$GUEST" run "killall -TERM kis_agent 2>/dev/null; true" >/dev/null
  wait_stopped seed
  if out=$("$PY" - "$EVID/seed-progsize.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
progs = {p["name"]: p for p in d["progs"] if p["name"].startswith("kis_")}
linked = {l["prog_id"] for l in d["links"]}
live = {"kis_lin_task_al", "kis_lin_exec", "kis_lin_free", "kis_obs_enter", "kis_obs_exit",
        "kis_obs_pexit"}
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
  ); then pass "progsize: verifier chấp nhận, iterator seed không còn link: $out"
  else fail "progsize: $out"; fi
else
  fail "seed: agent không attach/seed"
fi
"$GUEST" pull "$GDIR/seed.jsonl" "$EVID/seed-seed.jsonl" >/dev/null || true
"$GUEST" pull "$GDIR/seed.err" "$EVID/seed-seed.err" >/dev/null || true
cat "$EVID/seed-pre.log" "$EVID/seed-seed.err" > "$EVID/seed-seed.log" 2>/dev/null || true
run_check seed --log "$EVID/seed-seed.log" --procstat "$EVID/seed-seed.procstat"
kill_seed

# --- real: httpd thật, chỉ seed + quan sát + GET router
"$GUEST" run "pidof httpd >/dev/null" || fail "real: httpd không chạy trước agent"
"$GUEST" run "sh $GDIR/snap-fw.sh $EMUX_FIRMWARE_ROOT" > "$EVID/seed-real.snap"
"$GUEST" run "echo loadavg_start \$(cat /proc/loadavg); echo cpu_start \$(head -1 /proc/stat)" > "$EVID/seed-real.load"
read -r -a svc_args <<<"$("$PY" "$ROOT/scripts/py/services.py" args "$ROOT/config/services.json")"
if observe_bg real "${svc_args[@]}" --duration 30 && wait_seeded real; then
  for i in 1 2 3; do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://localhost:${ROUTER_WEB_PORT:-20080}/") || code=0
    [[ "$code" =~ ^[23] ]] || fail "real: curl router lần $i trả $code"
  done
  wait_stopped real
fi
"$GUEST" run "echo loadavg_end \$(cat /proc/loadavg); echo cpu_end \$(head -1 /proc/stat)" >> "$EVID/seed-real.load"
"$GUEST" pull "$GDIR/real.jsonl" "$EVID/seed-real.jsonl" >/dev/null || true
run_check real --snap "$EVID/seed-real.snap" --load "$EVID/seed-real.load"

# --- hậu kiểm
check_no_kis_bpf
check_services

[[ $fails -eq 0 ]] || die "$fails test target FAIL"
log "tầng target P2-S2: mọi test PASS"
