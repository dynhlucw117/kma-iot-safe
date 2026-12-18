#!/bin/sh
# tests/target/life/reuse.sh LOGDIR SVCDIR SVC HELPER [ROOT] — ca PID reuse của s12 (P2-S3), chạy
# trong guest. SVC (dịch vụ đã đăng ký) chạy mode `reuse SVCDIR`: con old1 thoát, gốc in
# "life freed1 pid=P" rồi chờ SVCDIR/go2. Script này (KHÔNG thuộc lineage) chạy
# `HELPER settid P HELPER probe 3`: một tiến trình không liên quan nhận lại đúng PID P, rồi tạo go2
# để gốc làm vòng 2 (tự lấy lại PID của old2). ROOT: chạy SVC và HELPER trong chroot (ARM32);
# SVCDIR, SVC, HELPER là đường nhìn từ trong root, LOGDIR là cùng thư mục nhìn từ guest.
# Log: LOGDIR/reuse.log (dịch vụ), LOGDIR/settid.log (tiến trình không liên quan). Thoát khi
# dịch vụ thoát.
L=$1 D=$2 S=$3 H=$4 R=$5
run() { if [ -n "$R" ]; then chroot "$R" "$@"; else "$@"; fi; }
rm -f "$L/go2" "$L/reuse.log" "$L/settid.log"
run "$S" reuse "$D" > "$L/reuse.log" 2>&1 &
svc=$!
i=0 p=
while [ $i -lt 240 ]; do
  p=$(sed -n 's/^life freed1 pid=\([0-9]*\).*/\1/p' "$L/reuse.log")
  [ -n "$p" ] && break
  sleep 0.25
  i=$((i + 1))
done
[ -n "$p" ] && run "$H" settid "$p" "$H" probe 3 > "$L/settid.log" 2>&1
: > "$L/go2"
wait $svc
