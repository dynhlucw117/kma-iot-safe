#!/usr/bin/env bash
# tests/target/s5-observe.sh — observer tối thiểu raw_syscalls (Phase 0 S5)
#
# `kis_agent observe` (bpf/observe.bpf.c: raw_tp sys_enter/sys_exit, lọc tgid đầu chương
# trình, ABI tại entry, exec argv có giới hạn) -> event JSONL; mọi kết luận do
# tests/target/observer/check_observe.py tính lại từ event (kể cả validate schema).
#   exec32  con chroot firmware: agent exec helper32 (ELF32) rồi helper32 exec /bin/true
#           -> process.exec abi=arm-eabi id=11; exit của exec helper32 vẫn aarch64 (q.tắc 18)
#   exec64  helper64 exec /bin/true -> id=221
#   argv32/argv64  execargs + 10 tham số × 200 ký tự -> cắt đúng 8×128/512, truncated
#   max5    --max-events 5 -> đúng 5 event, reason=max_events, phần vượt chỉ đếm
#           (--syscalls all: từ Phase 1 mặc định là tập default, quá ít event cho ca này)
#   none    watch tgid không tồn tại, helper32 chạy song song -> 0 event (âm)
#   httpd   watch httpd thật theo exe identity, curl router -> syscall từ task ARM32 (chỉ
#           quan sát, không chặn; --syscalls all để vẫn thấy recv/send như S5)
# Bench getppid đã tách khỏi cổng kiểm (đánh giá hiệu năng ngoài phạm vi đồ án): chạy tay
# bằng tests/target/manual/bench-getppid.sh, số đo chỉ để tham khảo.
# An toàn: link không pin (tự gỡ khi agent thoát), alarm trong agent, trap dọn dẹp; hậu
# kiểm bpf-ls không còn prog/link kis*, không pin, httpd chạy, router 302.
source "$(dirname "$0")/_common.bash"

HTTPD="$EMUX_FIRMWARE_ROOT/bin/httpd"

cleanup() {
  "$GUEST" run "killall kis_agent 2>/dev/null; true" >/dev/null 2>&1 || true
  guest_cleanup
}
trap cleanup EXIT

log "push kis_agent, helper64 -> guest:$GDIR; helper32 -> chroot:$CDIR"
push_to_guest "$REL/kis_agent" "$GDIR/kis_agent"
push_to_guest "$REL/kis_exec_helper64" "$GDIR/kis_exec_helper64"
push_to_guest "$REL/kis_exec_helper32" "$CDIR_HOST/kis_exec_helper32"

# --- dương: exec ARM32 trong chroot, exec native
observe_fg exec32 --duration 30 --spawn --chroot "$EMUX_FIRMWARE_ROOT" -- \
  "$CDIR/kis_exec_helper32" exec /bin/true
check_case exec32 --helper "$CDIR/kis_exec_helper32"
observe_fg exec64 --duration 30 --spawn -- "$GDIR/kis_exec_helper64" exec /bin/true
check_case exec64 --helper "$GDIR/kis_exec_helper64"

# --- argv dài bị cắt đúng giới hạn, cả hai ABI
long=$("$PY" "$OBS_CHECK" long-args)
observe_fg argv32 --duration 30 --spawn --chroot "$EMUX_FIRMWARE_ROOT" -- \
  "$CDIR/kis_exec_helper32" execargs /bin/true "$long"
check_case argv32
observe_fg argv64 --duration 30 --spawn -- "$GDIR/kis_exec_helper64" execargs /bin/true "$long"
check_case argv64

# --- giới hạn log: --max-events 5 dừng đúng 5 event (start-agent dùng để chặn đầy tmpfs)
observe_fg max5 --duration 30 --max-events 5 --syscalls all --spawn -- "$GDIR/kis_exec_helper64" exec /bin/true
check_case max5

# --- âm: tiến trình không theo dõi -> 0 event
if observe_bg none --tgid 2147483647 --duration 15; then
  for _ in 1 2 3; do "$GUEST" chroot "$CDIR/kis_exec_helper32 exec /bin/true" >/dev/null || true; done
  wait_stopped none
fi
check_case none

# --- bằng chứng chính: httpd thật (ARM32), chỉ quan sát
if observe_bg httpd --exe "$HTTPD" --duration 25 --syscalls all; then
  for _ in 1 2 3; do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 \
      "http://localhost:${ROUTER_WEB_PORT:-20080}/") || code=0
    echo "    request router -> $code"
  done
  wait_stopped httpd
fi
check_case httpd

# --- hậu kiểm
check_no_kis_bpf
check_services

[[ $fails -eq 0 ]] || die "$fails test target FAIL"
log "tầng target S5: mọi test PASS"
