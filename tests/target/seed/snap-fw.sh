#!/bin/sh
# tests/target/seed/snap-fw.sh FW — in "proc PID SID EXE" cho mọi tiến trình có exe dưới root
# firmware FW (seed-real, chụp trước agent). SID là trường 6 của /proc/PID/stat.
FW=$1
for d in /proc/[0-9]*; do
  e=$(readlink "$d/exe" 2>/dev/null) || continue
  case "$e" in
    "$FW"/*) s=$(sed 's/.*) //' "$d/stat" 2>/dev/null | awk '{print $4}')
             [ -n "$s" ] && echo "proc ${d#/proc/} $s $e" ;;
  esac
done
