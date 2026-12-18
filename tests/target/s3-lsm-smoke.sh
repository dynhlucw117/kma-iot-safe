#!/usr/bin/env bash
# tests/target/s3-lsm-smoke.sh — regression lsm/bprm_check_security (Phase 0 S3)
#
# 3 chế độ × 2 ABI (baseline chưa nạp BPF / audit / deny) + 2 test âm mỗi ABI:
#   aarch64 : loader trong guest, helper64 exec target64 (bản sao riêng của helper64, đặt trên
#             rootfs ext2 254:0 để kiểm thật đổi st_dev → s_dev)
#   arm-eabi: con chroot firmware, helper32 exec target32 → caller ARM32 tại bprm_check
#   N1 không arm tgid; N2 arm deny nhưng exec /bin/true (busybox) — phải allow, 0 event.
# Target chỉ là bản sao trong /tmp test; loader từ chối target trùng helper/busybox/sh
# hoặc nằm trong thư mục hệ thống (kiểm tự động, trước khi nạp BPF).
# Link không pin, loader có alarm(30). Hậu kiểm: không còn prog/link smoke
# (kis_agent bpf-ls), không có entry kis* trong /sys/fs/bpf, httpd chạy, router 302.
source "$(dirname "$0")/_common.bash"

CHECK="$ROOT/tests/target/lsm-smoke/check_smoke.py"
[[ -f "$TST/kis_lsm_smoke" ]] || die "chưa build loader test — chạy scripts/build-agent.sh"

cleanup() {
  "$GUEST" run "killall kis_lsm_smoke 2>/dev/null; true" >/dev/null 2>&1 || true
  guest_cleanup
}
trap cleanup EXIT

log "push loader, helper, target -> guest:$GDIR và chroot:$CDIR"
push_to_guest "$TST/kis_lsm_smoke" "$GDIR/kis_lsm_smoke"
push_to_guest "$REL/kis_agent" "$GDIR/kis_agent"
push_to_guest "$REL/kis_exec_helper64" "$GDIR/kis_exec_helper64"
push_to_guest "$REL/kis_exec_helper64" "$RDIR/kis_exec_target64"   # rootfs 254:0: kiểm đổi dev
push_to_guest "$REL/kis_exec_helper32" "$CDIR_HOST/kis_exec_helper32"
push_to_guest "$REL/kis_exec_helper32" "$CDIR_HOST/kis_exec_target32"

# --- âm (an toàn): loader phải từ chối target là binary hệ thống/busybox/helper TRƯỚC khi nạp BPF
"$GUEST" run "ln -sf /bin/busybox '$GDIR/bb_link'" >/dev/null
for bad in /bin/sh "$GDIR/bb_link" "$GDIR/kis_exec_helper64"; do
  out=$("$GUEST" run "$GDIR/kis_lsm_smoke --abi aarch64 --helper $GDIR/kis_exec_helper64 --target $bad --other /bin/true" 2>&1) \
    && rc=0 || rc=$?
  stage=$(jget "$(grep '^{' <<<"$out" | tail -1)" stage)
  [[ $rc -ne 0 && "$stage" == safety ]] && pass "loader từ chối target $bad (chưa nạp BPF)" \
    || fail "loader không từ chối target $bad (rc=$rc stage=$stage)"
done

run_smoke() {   # run_smoke ABI ARGS...
  local abi=$1 out rc
  shift
  log "kis_lsm_smoke --abi $abi"
  out=$("$GUEST" run "$GDIR/kis_lsm_smoke --abi $abi $*" 2>&1) && rc=0 || rc=$?
  sed 's/^/    /' <<<"$out"
  "$PY" "$CHECK" --abi "$abi" <<<"$out" || fail "$abi: có ô FAIL"
  [[ $rc -eq 0 ]] || fail "$abi: loader exit $rc"
}

run_smoke aarch64 --helper "$GDIR/kis_exec_helper64" --target "$RDIR/kis_exec_target64" \
  --other /bin/true
run_smoke arm-eabi --chroot "$EMUX_FIRMWARE_ROOT" \
  --helper "$CDIR_HOST/kis_exec_helper32" --target "$CDIR_HOST/kis_exec_target32" \
  --other "$EMUX_FIRMWARE_ROOT/bin/true"

# --- hậu kiểm: link không pin → đã tự gỡ khi loader thoát
check_no_kis_bpf
check_services

[[ $fails -eq 0 ]] || die "$fails test target FAIL"
log "tầng target S3: mọi test PASS"
