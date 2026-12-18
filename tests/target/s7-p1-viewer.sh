#!/usr/bin/env bash
# tests/target/s7-p1-viewer.sh — Phase 1 S2: CLI viewer + exit criterion Phase 1
# ("một process.exec từ task ARM32 đến CLI viewer và pass schema", docs/10).
#
#   exec32fw  agent AArch64 spawn /bin/sh của firmware (busybox ARM32) bằng `sh -s` trong
#             chroot; lệnh `exec /bin/true` đi vào qua stdin (heredoc, như scripts/guest.sh)
#             -> sh (arm-eabi) exec /bin/true. check_observe.py exec32fw kiểm event; rồi
#             scripts/view-events.sh kéo log từ guest và kis_view.py --strict --op
#             process.exec --abi arm-eabi --min-match 1 phải exit 0 (exit criterion).
#   follow    agent nền 12 s (--health-interval 3); view-events.sh --follow kéo log khi agent
#             còn đang ghi -> viewer đếm đúng mọi dòng của log cuối, 0 không hợp lệ.
#   (âm)      viewer --min-match 1 --op process.exec trên log không có exec -> exit 4;
#             view-events.sh --src file không tồn tại -> lỗi, không chạy viewer.
# An toàn: link không pin, alarm trong agent, trap dọn dẹp; hậu kiểm không còn prog/link
# kis*, httpd chạy, router 302.
source "$(dirname "$0")/_common.bash"

VIEW_EVENTS="$ROOT/scripts/view-events.sh"
VIEW="$ROOT/scripts/py/kis_view.py"

cleanup() {
  "$GUEST" run "killall kis_agent 2>/dev/null; true" >/dev/null 2>&1 || true
  guest_cleanup
}
trap cleanup EXIT

log "push kis_agent -> guest:$GDIR"
push_to_guest "$REL/kis_agent" "$GDIR/kis_agent"

# --- exit criterion: exec từ busybox ARM32 của firmware
# Script gửi nguyên văn qua stdin của `sh -s` trong guest (scripts/guest.sh run); lệnh cho
# busybox sh lại là stdin (heredoc) của agent, con --spawn kế thừa -> không có nháy lồng.
log "observe exec32fw (/bin/sh -s của firmware, stdin: exec /bin/true)"
"$GUEST" run "$(cat <<EOF
cd $GDIR || exit 1
./kis_agent observe --duration 30 --spawn --chroot $EMUX_FIRMWARE_ROOT -- /bin/sh -s \
  > exec32fw.jsonl 2> exec32fw.err <<'SH'
exec /bin/true
SH
EOF
)" || { "$GUEST" run "tail -5 $GDIR/exec32fw.err" || true; fail "exec32fw: kis_agent observe thoát lỗi"; }
check_case exec32fw

log "view-events.sh -> kis_view.py --strict --op process.exec --abi arm-eabi --min-match 1"
if out=$("$VIEW_EVENTS" --src "$GDIR/exec32fw.jsonl" -- --strict --op process.exec \
           --abi arm-eabi --min-match 1 2>&1); then
  sed 's/^/    /' <<<"$out"
  pass "exit criterion Phase 1: process.exec từ task ARM32 tới CLI viewer, mọi event đạt schema"
else
  sed 's/^/    /' <<<"$out"
  fail "viewer không thấy process.exec arm-eabi hợp lệ trong exec32fw"
fi

# --- follow: kéo log khi agent còn đang ghi
if observe_bg follow --tgid 2147483647 --duration 12 --health-interval 3; then
  out=$("$VIEW_EVENTS" --src "$GDIR/follow.jsonl" --follow --interval 1 -- --strict --max-idle 8 2>&1) \
    && rc=0 || rc=$?
  wait_stopped follow
  "$GUEST" pull "$GDIR/follow.jsonl" "$EVID/observe-follow.jsonl" >/dev/null
  n=$(grep -c . "$EVID/observe-follow.jsonl")
  sed 's/^/    /' <<<"$out" | tail -4
  if [[ $rc -eq 0 ]] && grep -q -- "-- $n event hợp lệ, 0 không hợp lệ" <<<"$out" \
     && grep -q '\[health stopped\]' <<<"$out"; then
    pass "follow: viewer đọc dần đủ $n dòng (tới event stopped), 0 không hợp lệ"
  else
    fail "follow: viewer rc=$rc, không khớp $n dòng hợp lệ của log cuối"
  fi
fi

# --- âm
if "$PY" "$VIEW" "$EVID/observe-follow.jsonl" --op process.exec --min-match 1 >/dev/null 2>&1; then
  fail "viewer --min-match 1 trên log không có exec lại exit 0"
else
  rc=$?
  [[ $rc -eq 4 ]] && pass "viewer --min-match 1 trên log không có exec -> exit 4" \
    || fail "viewer --min-match: exit $rc (cần 4)"
fi
if "$VIEW_EVENTS" --src "$GDIR/khong-ton-tai.jsonl" >/dev/null 2>&1; then
  fail "view-events.sh với file guest không tồn tại lại exit 0"
else
  pass "view-events.sh --src file không tồn tại -> lỗi"
fi

# --- hậu kiểm
check_no_kis_bpf
check_services

[[ $fails -eq 0 ]] || die "$fails test target FAIL"
log "tầng target P1-S2: mọi test PASS"
