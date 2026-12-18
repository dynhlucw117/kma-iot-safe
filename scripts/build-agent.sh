#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"

need_venv
need_deps
need_tool "$CC_A64" "$CC_A32" "$CLANG" "$KMA_BPFTOOL" pahole file sha256sum

INC="$BUILD_DIR/include"
REL="$BUILD_DIR/release"
TST="$BUILD_DIR/test"
stamp="$INC/vmlinux.h.btf-sha256"
[[ -f "$INC/selftest.skel.h" && -f "$INC/probe_hooks.skel.h" && -f "$INC/lsm_smoke.skel.h" \
   && -f "$INC/observe.skel.h" && -f "$INC/lineage.skel.h" && -f "$INC/control.skel.h" \
   && -f "$INC/kis_syscalls.h" \
   && -f "$INC/ok_bounded.skel.h" && -f "$INC/prev_deny.skel.h" && -f "$stamp" ]] \
  || die "chưa có skeleton BPF — chạy scripts/build-bpf.sh trước"

git_rev=$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo none)
[[ -z "$(git -C "$ROOT" status --porcelain 2>/dev/null)" ]] || git_rev+="-dirty"
btf_sha=$(cat "$stamp")

mkdir -p "$REL" "$TST"
CFLAGS=(-std=gnu11 -O2 -g -Wall -Wextra -Werror)
LIBS=("$KMA_DEPS/lib/libbpf.a" "$KMA_DEPS/lib/libelf.a" "$KMA_DEPS/lib/libz.a")

log "agent AArch64 static (libbpf $(sed -n 's/^Version: *//p' "$KMA_DEPS/lib/pkgconfig/libbpf.pc"))"
"$CC_A64" "${CFLAGS[@]}" -static -I"$INC" -I"$ROOT/bpf/include" -I"$ROOT/agent" -I"$KMA_DEPS/include" \
  -DKIS_GIT_REV="\"$git_rev\"" -DKIS_KERNEL_RELEASE="\"$EXPECT_KERNEL\"" \
  -DKIS_BTF_SHA256="\"$btf_sha\"" \
  "$ROOT"/agent/*.c -o "$REL/kis_agent" \
  -Wl,--start-group "${LIBS[@]}" -Wl,--end-group -pthread

log "helper AArch64 + ARM32 static"
"$CC_A64" "${CFLAGS[@]}" -static "$ROOT/tests/helpers/kis_exec_helper.c" -o "$REL/kis_exec_helper64" -pthread
"$CC_A32" "${CFLAGS[@]}" -static "$ROOT/tests/helpers/kis_exec_helper.c" -o "$REL/kis_exec_helper32" -pthread

log "loader test kis_lsm_smoke (AArch64 static)"
"$CC_A64" "${CFLAGS[@]}" -static -I"$INC" -I"$ROOT/tests/target/lsm-smoke" -I"$KMA_DEPS/include" \
  "$ROOT/tests/target/lsm-smoke/lsm_smoke.c" -o "$TST/kis_lsm_smoke" \
  -Wl,--start-group "${LIBS[@]}" -Wl,--end-group -pthread
log "loader test kis_verifier_test (AArch64 static)"
"$CC_A64" "${CFLAGS[@]}" -static -I"$INC" -I"$KMA_DEPS/include" \
  "$ROOT/tests/target/verifier/verifier_test.c" -o "$TST/kis_verifier_test" \
  -Wl,--start-group "${LIBS[@]}" -Wl,--end-group -pthread

log "loader test kis_prev_deny (AArch64 static)"
"$CC_A64" "${CFLAGS[@]}" -static -I"$INC" -I"$ROOT/agent" -I"$KMA_DEPS/include" \
  "$ROOT/tests/target/policy/prev_deny.c" -o "$TST/kis_prev_deny" \
  -Wl,--start-group "${LIBS[@]}" -Wl,--end-group -pthread

(cd "$REL" && sha256sum kis_agent kis_exec_helper64 kis_exec_helper32 > SHA256SUMS)
(cd "$TST" && sha256sum kis_lsm_smoke kis_verifier_test kis_prev_deny > SHA256SUMS)

"$PY" "$ROOT/scripts/py/build_meta.py" write --out "$BUILD_DIR/metadata.json" \
  --git-rev "$git_rev" --kernel-release "$EXPECT_KERNEL" \
  --btf "$TARGET_DIR/vmlinux.btf" --btf-source "${TARGET_DIR#"$ROOT"/}/vmlinux.btf" \
  --report "$TARGET_DIR/target-report.json" --deps "$KMA_DEPS" \
  --clang "$CLANG" --cc-a64 "$CC_A64" --cc-a32 "$CC_A32" --bpftool "$KMA_BPFTOOL" \
  --artifact "agent:$REL/kis_agent" \
  --artifact "helper64:$REL/kis_exec_helper64" \
  --artifact "helper32:$REL/kis_exec_helper32" \
  --artifact "test_loader:$TST/kis_lsm_smoke" \
  --artifact "test_loader:$TST/kis_verifier_test" \
  --artifact "test_loader:$TST/kis_prev_deny" \
  $(for o in "$BUILD_DIR"/bpf/*.bpf.o; do printf -- '--artifact bpf:%s ' "$o"; done)

log "kiểm build/metadata.json"
"$PY" "$ROOT/scripts/py/build_meta.py" check "$BUILD_DIR/metadata.json" \
  --report "$TARGET_DIR/target-report.json" --stamp "$stamp" \
  || die "metadata/artifact FAIL"
log "OK -> build/release/, build/test/, build/metadata.json ($git_rev)"
