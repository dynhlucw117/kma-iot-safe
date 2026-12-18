#!/usr/bin/env bash
# tests/target/s4-probe.sh — năng lực runtime + test verifier (Phase 0 S4, AC-ENV-004)
#
# 1. `kis_agent probe`: 14 hook LSM bắt buộc được nạp + attach (no-op, return ret) và
#    kích hoạt bằng thao tác thật (kernel_read_file/kernel_load_data chỉ attach:
#    deferred_phase4); ringbuf, task/inode storage, iter/task, raw_tp được dùng thật.
#    capabilities.py finalize + validate tính lại AC-ENV-004, ghi build/evidence/
#    capabilities.json; rồi diff phần năng lực với target/<release>/capabilities.json đã
#    commit (khác → FAIL). Test KHÔNG ghi target/; cập nhật chủ động: make capabilities.
# 2. `kis_verifier_test`: ok_bounded phải nạp được (dương), bad_unbounded phải bị verifier
#    từ chối (âm); log verifier đầy đủ lưu ở build/evidence/.
# An toàn: link không pin, alarm trong agent/loader, trap dọn dẹp; hậu kiểm không còn
# prog/link/pin kis*, httpd chạy, router 302.
source "$(dirname "$0")/_common.bash"

EVID="$BUILD_DIR/evidence"
CAPS="$TARGET_DIR/capabilities.json"
[[ -f "$TST/kis_verifier_test" ]] || die "chưa build loader test — chạy scripts/build-agent.sh"
mkdir -p "$EVID"

cleanup() {
  "$GUEST" run "killall kis_agent kis_verifier_test 2>/dev/null; rm -f /tmp/kis_probe.*; true" \
    >/dev/null 2>&1 || true
  guest_cleanup
}
trap cleanup EXIT

log "push kis_agent, kis_verifier_test -> guest:$GDIR"
push_to_guest "$REL/kis_agent" "$GDIR/kis_agent"
push_to_guest "$TST/kis_verifier_test" "$GDIR/kis_verifier_test"

# --- 1. probe năng lực (~90 s trên guest giả lập)
log "kis_agent probe"
if "$GUEST" run "$GDIR/kis_agent probe > $GDIR/caps.raw.json 2> $GDIR/probe.err"; then
  "$GUEST" pull "$GDIR/caps.raw.json" "$EVID/capabilities.raw.json" >/dev/null
  if "$PY" "$ROOT/scripts/py/capabilities.py" finalize "$EVID/capabilities.raw.json" \
       --report "$TARGET_DIR/target-report.json" --out "$EVID/capabilities.json"; then
    pass "AC-ENV-004 runtime: capabilities.json hợp lệ (${EVID#"$ROOT"/}/capabilities.json)"
    if [[ ! -f "$CAPS" ]]; then
      fail "chưa có ${CAPS#"$ROOT"/} — xem lại bản evidence rồi chạy make capabilities"
    elif "$PY" "$ROOT/scripts/py/capabilities.py" diff "$EVID/capabilities.json" --against "$CAPS"; then
      pass "năng lực runtime khớp bản đã commit (${CAPS#"$ROOT"/})"
    else
      fail "năng lực khác bản đã commit; nếu thay đổi là chủ đích: make capabilities"
    fi
  else
    fail "capabilities.json không đạt (bản lỗi ở ${EVID#"$ROOT"/}/capabilities.json)"
  fi
else
  "$GUEST" run "tail -5 $GDIR/probe.err" || true
  fail "kis_agent probe thoát lỗi"
fi

# --- 2. test verifier dương/âm
log "kis_verifier_test"
out=$("$GUEST" run "$GDIR/kis_verifier_test 2> $GDIR/verifier.log") && rc=0 || rc=$?
"$GUEST" pull "$GDIR/verifier.log" "$EVID/verifier-bad_unbounded.log" >/dev/null || true
echo "    $out"
if [[ "$(jget "$out" ok_bounded.loaded)" == True ]]; then
  pass "ok_bounded (vòng lặp + đọc user có bound) được verifier chấp nhận"
else
  fail "ok_bounded không nạp được"
fi
if [[ "$(jget "$out" bad_unbounded.loaded)" == False ]] \
   && grep -q "invalid write to stack" "$EVID/verifier-bad_unbounded.log"; then
  pass "bad_unbounded bị verifier từ chối (invalid write to stack), log ở ${EVID#"$ROOT"/}"
else
  fail "bad_unbounded KHÔNG bị từ chối như mong đợi"
fi
[[ $rc -eq 0 ]] || fail "kis_verifier_test exit $rc"

# --- hậu kiểm
check_no_kis_bpf
leftover=$("$GUEST" run "ls /tmp/kis_probe.* 2>/dev/null | wc -l")
[[ "$leftover" == 0 ]] && pass "không còn file tạm /tmp/kis_probe.*" || fail "còn $leftover file /tmp/kis_probe.*"
check_services

[[ $fails -eq 0 ]] || die "$fails test target FAIL"
log "tầng target S4: mọi test PASS"
