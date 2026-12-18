#!/bin/sh
# tests/target/seed/pre-seed.sh GDIR CDIR FW SVC64 SECS — khởi động các cây seed TRƯỚC agent
# (s11-p2-seed.sh). Mỗi cây chạy nền bằng nohup, log "seed TAG ROLE pid=..." vào GDIR/pre-TAG.log.
# Cha của các tiến trình nền là shell này; shell thoát ngay nên chúng về init.
G=$1 C=$2 FW=$3 S64=$4 SECS=$5
cd "$G" || exit 1
nohup "$S64" hold tree64 "$SECS" /bin/sh "$G/loop.sh" "$SECS" > pre-tree64.log 2>&1 &
nohup chroot "$FW" "$C/kis_svc_test32" hold tree32 "$SECS" /bin/sh "$C/loop.sh" "$SECS" \
  > pre-tree32.log 2>&1 &
nohup "$S64" daemon daemon "$SECS" > pre-daemon.log 2>&1 &
nohup "$S64" orphan orphan "$SECS" sess /bin/sh "$G/loop.sh" "$SECS" > pre-orphan.log 2>&1 &
nohup "$S64" orphan nosess "$SECS" nosess /bin/sh "$G/loop.sh" "$SECS" > pre-nosess.log 2>&1 &
nohup "$G/kis_svc_other64" hold unrel "$SECS" /bin/sh "$G/loop.sh" "$SECS" > pre-unrel.log 2>&1 &
nohup "$G/kis_svc_other64" chain bound 20 "$SECS" > pre-bound.log 2>&1 &
exit 0
