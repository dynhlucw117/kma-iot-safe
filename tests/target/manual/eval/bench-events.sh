#!/usr/bin/env bash
# tests/target/manual/eval/bench-events.sh — tốc độ xử lý sự kiện (mục 4.3.3), CHẠY TAY.
#
#   bench-events.sh [--procs "1 2 4"] [--n N] [--ringbuf-kb "1024"] [--reps R]
#
# Tạo tải lời gọi hệ thống đã biết trước số lượng: P tiến trình kis_exec_helper (bản AArch64,
# đăng ký thành dịch vụ thử "bench") cùng chạy `burst N`, mỗi tiến trình gọi N lần getppid.
# Agent quan sát dịch vụ bench với --syscalls getppid, --health-interval 1 và kích thước ring
# buffer --ringbuf-kb. Tổng số lời gọi sinh ra = P × N, so với số event agent ghi được và bộ
# đếm ringbuf_lost (bản ghi không đặt được chỗ trong ring buffer).
# Kết quả: build/evidence/eval/events-<thời điểm>/{runs.csv, ev-*.jsonl}, rồi perf_report.py.
# Không đụng tới httpd. Số đo trên QEMU TCG chỉ dùng so sánh giữa các mức tải.
source "$(dirname "$0")/lib.bash"

PROCS="1 2 4" N=20000 RBKB="1024" REPS=3
while (( $# )); do
  case $1 in
    --procs) PROCS=$2; shift 2 ;;
    --n) N=$2; shift 2 ;;
    --ringbuf-kb) RBKB=$2; shift 2 ;;
    --reps) REPS=$2; shift 2 ;;
    *) die "tham số lạ: $1 (xem đầu file)" ;;
  esac
done
HELPER="$BUILD_DIR/release/kis_exec_helper64"
[[ -x "$HELPER" ]] || die "chưa build helper — chạy scripts/build-agent.sh"
D=/tmp/kma-iot-safe-eval
GLOG="$GUEST_RUN/eval-events.jsonl"
OUT=$(eval_outdir events)
echo "ringbuf_kb,procs,n,rep,gen_start,gen_end,log" > "$OUT/runs.csv"

cleanup() {
  "$GUEST" run "p=\$(cat '$EVAL_PID' 2>/dev/null); [ -n \"\$p\" ] && kill -TERM \$p; killall -9 gen 2>/dev/null; rm -rf '$D'; true" \
    >/dev/null 2>&1 || true
}
trap cleanup EXIT
eval_preflight
"$GUEST" run "rm -rf '$D' && mkdir -p '$D'" >/dev/null
"$GUEST" push "$HELPER" "$D/gen" >/dev/null
"$GUEST" run "chmod 755 '$D/gen'" >/dev/null
cat > "$OUT/meta.json" <<EOF
{"procs": "$PROCS", "n": $N, "ringbuf_kb": "$RBKB", "reps": $REPS,
 "started": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
 "guest_cpus": "$("$GUEST" run 'grep -c ^processor /proc/cpuinfo' 2>/dev/null || echo ?)"}
EOF

run_one() {    # KB P REP
  local kb=$1 p=$2 rep=$3 i ab name="ev-k$1-p$2-r$3.jsonl"
  "$GUEST" run "cd '$GUEST_RUN' || exit 1
rm -f '$GLOG'
nohup '$AGENT' observe --service bench='$D/gen' --duration 0 --syscalls getppid \
  --health-interval 1 --ringbuf-kb $kb > '$GLOG' 2> '$GLOG.err' &
echo \$! > '$EVAL_PID'" >/dev/null
  for i in $(seq 1 120); do
    "$GUEST" run "grep -q '\"status\":\"started\"' '$GLOG' 2>/dev/null" && break
    (( i == 120 )) && die "agent không attach: $("$GUEST" run "tail -3 '$GLOG.err'")"
    sleep 1
  done
  sleep 2
  # tải: P tiến trình song song, đo thời gian theo đồng hồ guest ngay trong guest
  ab=$("$GUEST" run "cd '$D' && a=\$(cut -d' ' -f1 /proc/uptime); i=0
while [ \$i -lt $p ]; do ./gen burst $N >/dev/null & i=\$((i+1)); done; wait
b=\$(cut -d' ' -f1 /proc/uptime); echo \"\$a \$b\"")
  sleep 5        # cho agent đọc hết phần còn trong ring buffer
  agent_stop "$GLOG" "$OUT/$name"
  echo "$kb,$p,$N,$rep,${ab% *},${ab#* },$name" >> "$OUT/runs.csv"
  log "  ringbuf ${kb} KiB, $p tiến trình × $N, lần $rep: sinh tải ${ab}"
}

for rep in $(seq 1 "$REPS"); do
  for kb in $RBKB; do
    for p in $PROCS; do
      run_one "$kb" "$p" "$rep"
    done
  done
done
trap - EXIT
cleanup
log "tổng hợp: perf_report.py events ${OUT#"$ROOT"/}"
"$PY" "$EVAL_DIR/perf_report.py" events "$OUT" | tee "$OUT/summary.txt"
