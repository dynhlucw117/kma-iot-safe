#!/usr/bin/env bash
# tests/target/s8-p1-file.sh — Phase 1 S3: quan sát file (open/creat/openat/openat2) và
# dev/inode + ABI của image sau exec (FR-OBS-005/007/008, AC-OBS-006).
#
# Mọi kết luận do tests/target/observer/check_observe.py tính lại từ event + stat(2) chụp
# trong guest bằng `kis_exec_helper64 stat` (rootfs guest không có lệnh stat); checker đổi
# st_dev userspace sang maj:min để so với s_dev.
#   fileops64  helper64 `fileops $RDIR` trên rootfs ext2 (/dev/root 254:0, major > 0 nên
#              kiểm thật phép đổi dev): w/rw/r/path/enoent/openat2/long/bad/retry/rcreat;
#              exec agent -> helper64: image_abi=aarch64, ino khớp stat
#   fileops32  helper32 `fileops` trong chroot firmware: như trên + open(5), creat(8);
#              exec agent (aarch64) -> helper32: event abi=aarch64, image_abi=arm-eabi
#   fw32       /bin/sh -s của firmware (busybox ARM32), stdin `exec /bin/true` (heredoc):
#              ld.so uClibc mở /lib/* bằng open(5) -> file.read, f_mode=[read], dev/ino;
#              image_abi=arm-eabi, ino = busybox
#   unsel      (âm) --syscalls execve -> 0 event file, exec vẫn quan sát
#   viewer     kis_view.py --strict hiển thị event file của fileops32
# Bất biến cho mọi event file (check_file_invariants): số theo bảng ABI, operation theo flags,
# f_mode khớp access khi open thành công, open thất bại không có dev/ino.
# An toàn: link không pin, alarm trong agent, trap dọn dẹp; hậu kiểm không còn prog/link
# kis*, httpd chạy, router 302.
source "$(dirname "$0")/_common.bash"

cleanup() {
  "$GUEST" run "killall kis_agent 2>/dev/null; true" >/dev/null 2>&1 || true
  guest_cleanup
}
trap cleanup EXIT

log "push kis_agent, helper64 -> guest:$GDIR; helper32 -> chroot:$CDIR; mkdir $RDIR"
push_to_guest "$REL/kis_agent" "$GDIR/kis_agent"
push_to_guest "$REL/kis_exec_helper64" "$GDIR/kis_exec_helper64"
push_to_guest "$REL/kis_exec_helper32" "$CDIR_HOST/kis_exec_helper32"
"$GUEST" run "mkdir -p '$RDIR'"

# snap CASE PATH...: stat(2) trong guest (ngoài chroot) bằng helper64 -> build/evidence/
# stat-CASE.txt. Rootfs guest không có lệnh stat.
snap() {
  local case=$1
  shift
  "$GUEST" run "$GDIR/kis_exec_helper64 stat $*" > "$EVID/stat-$case.txt" \
    || fail "$case: stat trong guest lỗi"
}

# --- AArch64 trên rootfs ext2
observe_fg fileops64 --duration 60 --spawn -- "$GDIR/kis_exec_helper64" fileops "$RDIR"
snap fileops64 "$RDIR/w.txt" "$RDIR/retry.txt" "$RDIR/rc.txt" "$GDIR/kis_exec_helper64"
check_case fileops64 --helper "$GDIR/kis_exec_helper64" --stat "$EVID/stat-fileops64.txt"

# --- ARM32 compat trong chroot firmware
observe_fg fileops32 --duration 60 --spawn --chroot "$EMUX_FIRMWARE_ROOT" -- \
  "$CDIR/kis_exec_helper32" fileops "$CDIR"
snap fileops32 "$CDIR_HOST/w.txt" "$CDIR_HOST/c.txt" "$CDIR_HOST/retry.txt" \
  "$CDIR_HOST/rc.txt" "$CDIR_HOST/kis_exec_helper32"
check_case fileops32 --helper "$CDIR/kis_exec_helper32" --stat "$EVID/stat-fileops32.txt"

# --- busybox ARM32 của firmware (lệnh qua stdin, không nháy lồng)
log "observe fw32 (/bin/sh -s của firmware, stdin: exec /bin/true)"
"$GUEST" run "$(cat <<EOF
cd $GDIR || exit 1
./kis_agent observe --duration 30 --spawn --chroot $EMUX_FIRMWARE_ROOT -- /bin/sh -s \
  > fw32.jsonl 2> fw32.err <<'SH'
exec /bin/true
SH
EOF
)" || { "$GUEST" run "tail -5 $GDIR/fw32.err" || true; fail "fw32: kis_agent observe thoát lỗi"; }
snap fw32 "$EMUX_FIRMWARE_ROOT/bin/busybox"
check_case fw32 --stat "$EVID/stat-fw32.txt"

# --- âm: nhóm open không được chọn
observe_fg fileops-unsel --duration 60 --syscalls execve --spawn -- \
  "$GDIR/kis_exec_helper64" fileops "$RDIR"
check_case fileops-unsel

# --- viewer hiển thị event file (mọi event đạt schema)
if out=$("$PY" "$ROOT/scripts/py/kis_view.py" "$EVID/observe-fileops32.jsonl" --strict \
           --op file.write --min-match 3 2>&1); then
  sed 's/^/    /' <<<"$out" | head -8
  pass "viewer --strict hiển thị event file.write của fileops32"
else
  sed 's/^/    /' <<<"$out" | tail -5
  fail "viewer không hiển thị được event file của fileops32"
fi

# --- hậu kiểm
check_no_kis_bpf
check_services

[[ $fails -eq 0 ]] || die "$fails test target FAIL"
log "tầng target P1-S3: mọi test PASS"
