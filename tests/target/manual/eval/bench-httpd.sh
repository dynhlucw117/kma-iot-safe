#!/usr/bin/env bash
# tests/target/manual/eval/bench-httpd.sh — độ trễ xử lý yêu cầu httpd (mục 4.3.3), CHẠY TAY.
#
#   bench-httpd.sh [--rounds R] [--n N] [--warmup W] [--par P] [--par-n M]
#                  [--configs "C0 C1 C2 C3"] [--urls "/ /login.html"] [--seed S] [--getppid]
#
# Cấu hình so sánh (cùng máy, cùng phiên QEMU):
#   C0  không chạy agent (gốc)
#   C1  agent chỉ quan sát httpd (lineage, --syscalls default), không nạp chính sách
#   C2  agent + chính sách combined (4201, 4202, 4003, 4004), chế độ audit
#   C3  như C2, chế độ enforce
# Mỗi vòng (--rounds, mặc định 5) chạy đủ các cấu hình theo thứ tự xáo trộn. Trong mỗi cấu hình,
# với từng URL: W yêu cầu làm nóng (bỏ), N yêu cầu tuần tự đo time_total của curl, rồi M yêu cầu
# với P yêu cầu song song (xargs -P) đo thời gian tổng để tính số yêu cầu mỗi giây.
# --getppid: chạy thêm tests/target/manual/bench-getppid.sh (ns/lời gọi hệ thống ở 3 trạng thái).
# Kết quả: build/evidence/eval/latency-<thời điểm>/{latency.csv,par.csv,agent-metrics.csv}, rồi
# perf_report.py tổng hợp. Số đo trên QEMU TCG chỉ dùng so sánh tương đối giữa các cấu hình.
source "$(dirname "$0")/lib.bash"

ROUNDS=5 N=300 WARM=20 PAR=4 PARN=200 CONFIGS="C0 C1 C2 C3" URLS="${BENCH_URLS:-/ /login.html}" SEED=2026 GETPPID=0
while (( $# )); do
  case $1 in
    --rounds) ROUNDS=$2; shift 2 ;;
    --n) N=$2; shift 2 ;;
    --warmup) WARM=$2; shift 2 ;;
    --par) PAR=$2; shift 2 ;;
    --par-n) PARN=$2; shift 2 ;;
    --configs) CONFIGS=$2; shift 2 ;;
    --urls) URLS=$2; shift 2 ;;
    --seed) SEED=$2; shift 2 ;;
    --getppid) GETPPID=1; shift ;;
    *) die "tham số lạ: $1 (xem đầu file)" ;;
  esac
done
need_tool curl xargs

OUT=$(eval_outdir latency)
GLOG="$GUEST_RUN/eval-latency.jsonl"
CURL_EXTRA=${BENCH_CURL_EXTRA:-}
echo "round,config,url,kind,i,time_s,http_code" > "$OUT/latency.csv"
echo "round,config,url,par,requests,wall_s,ok" > "$OUT/par.csv"
echo "round,config,events_emitted,ringbuf_lost,pol_would_deny,pol_deny,pol_evt_lost" > "$OUT/agent-metrics.csv"
running=0
cleanup() { (( running )) && agent_stop "$GLOG" "$OUT/agent-last.jsonl" || true; }
trap cleanup EXIT

eval_preflight
ensure_httpd
compile_policy combined audit 100 "$OUT/audit.kpol"
compile_policy combined enforce 101 "$OUT/enforce.kpol"
cat > "$OUT/meta.json" <<EOF
{"rounds": $ROUNDS, "n": $N, "warmup": $WARM, "par": $PAR, "par_n": $PARN,
 "configs": "$CONFIGS", "urls": "$URLS", "seed": $SEED, "router_url": "$ROUTER_URL",
 "started": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
 "guest_cpus": "$("$GUEST" run 'grep -c ^processor /proc/cpuinfo' 2>/dev/null || echo ?)",
 "guest_kernel": "$("$GUEST" run 'uname -r' 2>/dev/null || echo ?)"}
EOF

setup() {      # CONFIG ROUND
  case $1 in
    C0) ;;
    C1) agent_start "$GLOG" ""; running=1 ;;
    C2) agent_start "$GLOG" "$OUT/audit.kpol"; running=1 ;;
    C3) agent_start "$GLOG" "$OUT/enforce.kpol"; running=1 ;;
    *) die "cấu hình lạ: $1" ;;
  esac
}

teardown() {   # CONFIG ROUND
  (( running )) || return 0
  agent_stop "$GLOG" "$OUT/agent-$1-r$2.jsonl"
  running=0
  "$PY" - "$OUT/agent-$1-r$2.jsonl" "$2" "$1" >> "$OUT/agent-metrics.csv" <<'PY'
import json, sys
m = {}
for line in open(sys.argv[1], errors="replace"):
    try:
        e = json.loads(line)
    except ValueError:
        continue
    if isinstance(e.get("metrics"), dict):
        m = e["metrics"]
keys = ("events_emitted", "ringbuf_lost", "pol_would_deny", "pol_deny", "pol_evt_lost")
print(",".join([sys.argv[2], sys.argv[3]] + [str(m.get(k, "")) for k in keys]))
PY
}

measure() {    # CONFIG ROUND
  local cfg=$1 r=$2 url i t0 t1 ok o
  for url in $URLS; do
    for i in $(seq 1 "$WARM"); do
      # shellcheck disable=SC2086
      curl -s -o /dev/null --max-time 20 $CURL_EXTRA "$ROUTER_URL$url" || true
    done
    for i in $(seq 1 "$N"); do
      # curl in write-out cả khi lỗi (http_code 000); thời gian khi đó vẫn ghi để không mất mẫu
      # shellcheck disable=SC2086
      o=$(curl -s -o /dev/null -w '%{time_total} %{http_code}' --max-time 20 $CURL_EXTRA "$ROUTER_URL$url") || true
      [[ "$o" == *" "* ]] || o=" 000"
      echo "$r,$cfg,$url,seq,$i,${o% *},${o#* }" >> "$OUT/latency.csv"
    done
    t0=$(date +%s.%N)
    # shellcheck disable=SC2086
    seq 1 "$PARN" | xargs -P "$PAR" -I{} curl -s -o /dev/null -w '%{time_total} %{http_code}\n' \
      --max-time 20 $CURL_EXTRA "$ROUTER_URL$url" > "$OUT/.par.tmp" || true
    t1=$(date +%s.%N)
    ok=$(awk '$2 ~ /^[23]/' "$OUT/.par.tmp" | wc -l)
    awk -v r="$r" -v c="$cfg" -v u="$url" '{print r","c","u",par,"NR","$1","$2}' "$OUT/.par.tmp" >> "$OUT/latency.csv"
    echo "$r,$cfg,$url,$PAR,$PARN,$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.4f", b-a}'),$ok" >> "$OUT/par.csv"
  done
  rm -f "$OUT/.par.tmp"
}

for r in $(seq 1 "$ROUNDS"); do
  read -r -a ORDER <<<"$("$PY" -c 'import random,sys; c=sys.argv[1].split(); random.Random(int(sys.argv[2])*100+int(sys.argv[3])).shuffle(c); print(" ".join(c))' "$CONFIGS" "$SEED" "$r")"
  log "vòng $r/$ROUNDS: thứ tự ${ORDER[*]}"
  for cfg in "${ORDER[@]}"; do
    setup "$cfg" "$r"
    ensure_httpd
    sleep 3
    measure "$cfg" "$r"
    teardown "$cfg" "$r"
    log "  $cfg xong"
  done
done
trap - EXIT

if (( GETPPID )); then
  log "bench-getppid (ns/lời gọi hệ thống)"
  "$ROOT/tests/target/manual/bench-getppid.sh" 20000 5 || log "bench-getppid lỗi — bỏ qua"
  cp "$BUILD_DIR/evidence/observer-bench.json" "$OUT/" 2>/dev/null || true
fi
log "tổng hợp: perf_report.py ${OUT#"$ROOT"/}"
"$PY" "$EVAL_DIR/perf_report.py" latency "$OUT" | tee "$OUT/summary.txt"
