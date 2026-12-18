#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"

MOUNT=1
case "${1:-}" in
  --no-mount) MOUNT=0 ;;
  "") ;;
  *) sed -n '2,13p' "$0"; exit 2 ;;
esac

KMA_HOST_KCONFIG="${KMA_HOST_KCONFIG:-$HOME/kernel-lab/build-ac15-arm64-k66-lsm/.config}"
ROUTER_URL="http://localhost:${ROUTER_WEB_PORT:-20080}/"

need_tool curl sha256sum "$KMA_BPFTOOL"
need_venv

WORK="$BUILD_DIR/collect"
mkdir -p "$WORK"

"$GUEST" check --no-btf

log "thu môi trường guest (mount=$MOUNT)"
"$GUEST" run "KIS_MOUNT=$MOUNT
KIS_FW_ROOT='$EMUX_FIRMWARE_ROOT'
$(cat "$ROOT/scripts/guest/collect-env.sh")" > "$WORK/guest-env.txt"
grep -qx 'collect.status=ok' "$WORK/guest-env.txt" \
  || die "script guest không chạy hết; xem $WORK/guest-env.txt"

grep -qx 'btf.present=1' "$WORK/guest-env.txt" || die "guest không có /sys/kernel/btf/vmlinux"
"$GUEST" pull /sys/kernel/btf/vmlinux "$WORK/vmlinux.btf" >/dev/null
guest_btf_sha=$(sed -n 's/^btf\.sha256=//p' "$WORK/guest-env.txt")
host_btf_sha=$(sha256sum "$WORK/vmlinux.btf" | cut -d' ' -f1)
[[ "$guest_btf_sha" == "$host_btf_sha" ]] \
  || die "BTF kéo về lệch sha (guest $guest_btf_sha, host $host_btf_sha)"

if grep -qx 'config_gz.present=1' "$WORK/guest-env.txt"; then
  "$GUEST" run 'zcat /proc/config.gz' > "$WORK/kernel.config"
  cfg_src="guest:/proc/config.gz"
else
  [[ -f "$KMA_HOST_KCONFIG" ]] || die "guest không có /proc/config.gz và không thấy $KMA_HOST_KCONFIG"
  log "CẢNH BÁO: guest không có /proc/config.gz — dùng .config của build tree host"
  cp "$KMA_HOST_KCONFIG" "$WORK/kernel.config"
  cfg_src="host-build"
fi

log "đọc FUNC trong BTF bằng $(basename "$KMA_BPFTOOL")"
"$KMA_BPFTOOL" btf dump file "$WORK/vmlinux.btf" \
  | grep -E "^\[[0-9]+\] FUNC '(bpf_lsm_[a-z0-9_]+|bpf_task_storage_get|bpf_inode_storage_get|bpf_ringbuf_reserve|bpf_iter_task)'" \
  > "$WORK/btf-funcs.txt" || true

router_code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$ROUTER_URL") || router_code=0

git_rev=$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo none)
[[ -z "$(git -C "$ROOT" status --porcelain 2>/dev/null)" ]] || git_rev+="-dirty"

"$PY" "$ROOT/scripts/py/target_report.py" build \
  --guest-env "$WORK/guest-env.txt" --btf "$WORK/vmlinux.btf" \
  --config "$WORK/kernel.config" --config-source "$cfg_src" \
  --btf-funcs "$WORK/btf-funcs.txt" \
  --router-url "$ROUTER_URL" --router-code "$router_code" \
  --expect-kernel "$EXPECT_KERNEL" --fw-root "$EMUX_FIRMWARE_ROOT" \
  --git-rev "$git_rev" \
  --out "$WORK/target-report.json" --hooks-out "$WORK/hooks-btf.txt"

log "kiểm tra report"
if ! "$PY" "$ROOT/scripts/py/target_report.py" validate "$WORK/target-report.json"; then
  die "target report FAIL — giữ nguyên $TARGET_DIR; bản lỗi ở $WORK/"
fi

if [[ -f "$TARGET_DIR/vmlinux.btf" ]]; then
  old_sha=$(sha256sum "$TARGET_DIR/vmlinux.btf" | cut -d' ' -f1)
  [[ "$old_sha" == "$host_btf_sha" ]] || log "CẢNH BÁO: BTF ĐÃ ĐỔI ($old_sha -> $host_btf_sha) — kernel guest được build lại? Cần build lại BPF."
fi
mkdir -p "$TARGET_DIR"
cp "$WORK"/{vmlinux.btf,kernel.config,hooks-btf.txt,target-report.json} "$TARGET_DIR/"
log "OK -> ${TARGET_DIR#"$ROOT"/}"
