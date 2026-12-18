#!/usr/bin/env bash
# tests/target/manual/bench-getppid.sh — bench ns/getppid của observer, CHẠY TAY.
#
#   tests/target/manual/bench-getppid.sh [ITERS] [ROUNDS]     (mặc định 10000 5)
#
# Đánh giá hiệu năng/overhead nằm NGOÀI PHẠM VI đồ án (NFR-006 là hướng phát triển,
# docs/01). Script này không thuộc cổng kiểm: scripts/test.sh target chỉ chạy
# tests/target/*.sh ở cấp đầu, không chạy thư mục manual/. Nó không PASS/FAIL theo số đo;
# chỉ exit khác 0 khi không chạy được bench. Số đo trên QEMU TCG (giả lập toàn phần) nhiễu
# lớn giữa các lần chạy, chỉ để tham khảo, không dùng đánh giá (docs/12 §3e, §3g).
#
# Cấu hình (kis_agent bench-getppid): none (đã nạp, chưa attach), attached_unwatched (mọi
# task trả chi phí lọc tgid), watched (bộ chọn all: corr + event exit). Kết quả JSON ghi
# build/evidence/observer-bench.json.
source "$(dirname "$0")/../_common.bash"

ITERS=${1:-10000}
ROUNDS=${2:-5}
trap guest_cleanup EXIT

"$GUEST" check
push_to_guest "$REL/kis_agent" "$GDIR/kis_agent"
log "bench-getppid --iters $ITERS --rounds $ROUNDS (QEMU TCG, chỉ tham khảo)"
out=$("$GUEST" run "$GDIR/kis_agent bench-getppid --iters $ITERS --rounds $ROUNDS") \
  || die "kis_agent bench-getppid thoát lỗi"
echo "$out" > "$EVID/observer-bench.json"
echo "  INFO  ns/getppid none=$(jget "$out" ns_per_call.none)" \
  "unwatched=$(jget "$out" ns_per_call.attached_unwatched)" \
  "watched=$(jget "$out" ns_per_call.watched) ringbuf_lost=$(jget "$out" ringbuf_lost)"
log "ghi ${EVID#"$ROOT"/}/observer-bench.json"
