#!/usr/bin/env bash
# tests/target/s2-binaries.sh — test trong guest cho Phase 0 S2 (chạy từ WSL2, chỉ qua guest.sh)
#
# Dương: kis_agent version khớp kernel guest; selftest load+attach raw_tp/sys_enter qua
#        verifier và đếm đủ syscall của chính nó; helper64 chạy trong guest; helper32
#        static chạy trong chroot firmware (uClibc) ở ABI arm-eabi; httpd
#        còn chạy và router trả 2xx/3xx (kiểm chức năng, không so PID).
# Âm:    selftest với tgid không tồn tại → load+attach vẫn ok nhưng hits == 0 (lọc sớm).
# Dọn thư mục test trong /tmp của guest và của chroot khi kết thúc.
source "$(dirname "$0")/_common.bash"
trap guest_cleanup EXIT

log "push build/release -> guest:$GDIR, helper32 -> chroot:$CDIR"
for f in kis_agent kis_exec_helper64 kis_exec_helper32; do
  push_to_guest "$REL/$f" "$GDIR/$f"
done
push_to_guest "$REL/kis_exec_helper32" "$CDIR_HOST/kis_exec_helper32"

# --- dương: version (AC-HOST-001)
out=$("$GUEST" run "$GDIR/kis_agent version") && rc=0 || rc=$?
echo "    $out"
if [[ $rc -eq 0 && "$(jget "$out" running_kernel_release)" == "$EXPECT_KERNEL" \
      && "$(jget "$out" kernel_match)" == True ]]; then
  pass "kis_agent version báo kernel guest $EXPECT_KERNEL"
else
  fail "kis_agent version (rc=$rc)"
fi

# --- dương: selftest đếm syscall của chính agent
out=$("$GUEST" run "$GDIR/kis_agent selftest" 2>&1) && rc=0 || rc=$?
echo "    $out"
hits=$(jget "$(tail -1 <<<"$out")" hits)
if [[ $rc -eq 0 && "$hits" =~ ^[0-9]+$ && $hits -ge 1000 ]]; then
  pass "selftest raw_tp/sys_enter load+attach, hits=$hits >= 1000"
else
  fail "selftest (rc=$rc, hits=$hits)"
fi

# --- âm: tgid không tồn tại không được đếm
out=$("$GUEST" run "$GDIR/kis_agent selftest --tgid 2147483647" 2>&1) && rc=0 || rc=$?
echo "    $out"
hits=$(jget "$(tail -1 <<<"$out")" hits)
if [[ $rc -eq 0 && "$hits" == 0 ]]; then
  pass "selftest --tgid 2147483647 → hits=0 (lọc tgid sớm)"
else
  fail "selftest âm (rc=$rc, hits=$hits)"
fi

# --- dương: helper AArch64 trong guest
out=$("$GUEST" run "$GDIR/kis_exec_helper64") && rc=0 || rc=$?
echo "    $out"
[[ $rc -eq 0 && "$out" == "helper abi=aarch64 "* ]] && pass "helper64 chạy trong guest" \
  || fail "helper64 (rc=$rc)"

# --- dương: helper ARM32 static trong chroot firmware (compat + uClibc)
out=$("$GUEST" chroot "$CDIR/kis_exec_helper32" 2>&1) && rc=0 || rc=$?
echo "    $out"
[[ $rc -eq 0 && "$out" == "helper abi=arm-eabi "* ]] && pass "helper32 chạy trong chroot firmware" \
  || fail "helper32 trong chroot (rc=$rc)"

check_services

[[ $fails -eq 0 ]] || die "$fails test target FAIL"
log "tầng target S2: mọi test PASS"
