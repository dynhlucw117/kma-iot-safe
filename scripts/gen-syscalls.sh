#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"

need_venv
need_tool "$CC_A64"
[[ -d "$KMA_KERNEL_SRC" ]] || die "không có source kernel $KMA_KERNEL_SRC — đặt KMA_KERNEL_SRC"
"$PY" "$ROOT/scripts/py/syscall_table.py" gen --src "$KMA_KERNEL_SRC" --release "$EXPECT_KERNEL" \
  --cc "$CC_A64" --out "$TARGET_DIR/syscalls.json" || die "sinh bảng syscall FAIL"
log "ghi ${TARGET_DIR#"$ROOT"/}/syscalls.json"
