#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"

need_venv
if ! errs=$("$PY" "$ROOT/scripts/py/target_report.py" check-btf "$TARGET_DIR"); then
  die "BTF đích không dùng được: $errs
  -> guest phải chạy kernel $EXPECT_KERNEL; chạy scripts/collect-target.sh để thu lại
     vmlinux.btf + target-report.json, rồi chạy lại scripts/build-bpf.sh"
fi
need_tool "$KMA_BPFTOOL" "$CLANG" sha256sum
need_deps

INC="$BUILD_DIR/include"
OBJ="$BUILD_DIR/bpf"
mkdir -p "$INC" "$OBJ"

btf="$TARGET_DIR/vmlinux.btf"
btf_sha=$(sha256sum "$btf" | cut -d' ' -f1)
stamp="$INC/vmlinux.h.btf-sha256"
if [[ ! -f "$INC/vmlinux.h" || "$(cat "$stamp" 2>/dev/null)" != "$btf_sha" ]]; then
  log "sinh build/include/vmlinux.h từ BTF guest ${btf_sha:0:12}…"
  rm -f "$stamp"
  "$KMA_BPFTOOL" btf dump file "$btf" format c > "$INC/vmlinux.h.tmp"
  mv "$INC/vmlinux.h.tmp" "$INC/vmlinux.h"
  echo "$btf_sha" > "$stamp"
fi

[[ -f "$TARGET_DIR/syscalls.json" ]] || die "thiếu ${TARGET_DIR#"$ROOT"/}/syscalls.json — chạy make syscalls"
"$PY" "$ROOT/scripts/py/syscall_table.py" header "$TARGET_DIR/syscalls.json" \
  --out "$INC/kis_syscalls.h" >/dev/null || die "syscalls.json không hợp lệ"

BPF_CFLAGS=(-g -O2 -Wall -Werror -target bpfel -D__TARGET_ARCH_arm64
            -I"$INC" -I"$ROOT/bpf/include" -I"$KMA_DEPS/include")

shopt -s nullglob

srcs=("$ROOT"/bpf/*.bpf.c "$ROOT"/tests/target/*/*.bpf.c)
[[ ${#srcs[@]} -gt 0 ]] || die "không có bpf/*.bpf.c"
declare -A seen=()
for src in "${srcs[@]}"; do
  name=$(basename "$src" .bpf.c)
  [[ -z "${seen[$name]:-}" ]] || die "trùng tên chương trình BPF '$name': ${seen[$name]} và $src"
  seen[$name]=$src
  log "clang bpfel: ${src#"$ROOT"/}"
  "$CLANG" "${BPF_CFLAGS[@]}" -I"$(dirname "$src")" -c "$src" -o "$OBJ/$name.bpf.o"
  "$KMA_BPFTOOL" gen skeleton "$OBJ/$name.bpf.o" name "$name" > "$INC/$name.skel.h.tmp"
  mv "$INC/$name.skel.h.tmp" "$INC/$name.skel.h"
done
log "OK -> build/bpf/*.bpf.o, build/include/*.skel.h (BTF ${btf_sha:0:12}…)"
