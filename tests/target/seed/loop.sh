#!/bin/sh
# tests/target/seed/loop.sh N — cháu của cây seed (P2-S2) exec `sh loop.sh N`: mỗi giây fork
# + exec cat (con sinh SAU agent, kiểm nhãn kế thừa origin=fork), dừng sau N lượt.
i=0
while [ "$i" -lt "${1:-60}" ]; do
  cat /proc/self/stat >/dev/null 2>&1
  sleep 1
  i=$((i + 1))
done
