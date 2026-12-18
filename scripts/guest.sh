#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/config/host.env"

die() { echo "guest.sh: $*" >&2; exit 2; }

SSH_OPTS=(-p "$GUEST_SSH_PORT" -o BatchMode=yes -o ConnectTimeout=5
          -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
[[ -n "${GUEST_SSH_KEY:-}" ]] && SSH_OPTS+=(-i "$GUEST_SSH_KEY")
EXEC_OPTS=(-i)
[[ -n "${EMUX_EXEC_USER:-}" ]] && EXEC_OPTS+=(-u "$EMUX_EXEC_USER")

need_container() {
  docker ps --format '{{.Names}}' | grep -qx "$EMUX_CONTAINER" \
    || die "container '$EMUX_CONTAINER' chưa chạy. Mở terminal khác: cd ~/emux && ./run-emux-docker, rồi chạy launcher và đợi thiết bị boot."
}

in_guest() {
  docker exec "${EXEC_OPTS[@]}" "$EMUX_CONTAINER" \
    ssh "${SSH_OPTS[@]}" "${GUEST_USER}@${GUEST_IP}" "$1"
}

check_kernel() {
  local k
  k=$(printf 'uname -r\n' | in_guest 'sh -s' 2>&1) \
    || die "không SSH được vào ${GUEST_IP}:${GUEST_SSH_PORT}. QEMU đã boot chưa? Cần mật khẩu/khóa? Chi tiết: $k"
  [[ "$k" == "$EXPECT_KERNEL" ]] \
    || die "SAI KERNEL: '$k' (cần '$EXPECT_KERNEL'). Dừng để tránh nạp BPF nhầm kernel."
}

check_btf() {
  local report="$ROOT/target/$EXPECT_KERNEL/target-report.json" want got
  [[ -f "$report" ]] || die "thiếu ${report#"$ROOT"/} — chạy scripts/collect-target.sh"
  want=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["btf"]["sha256"])' "$report") \
    || die "không đọc được btf.sha256 trong ${report#"$ROOT"/}"
  got=$(printf 'sha256sum /sys/kernel/btf/vmlinux\n' | in_guest 'sh -s' | cut -d' ' -f1) || got=""
  [[ -n "$got" && "$got" == "$want" ]] \
    || die "BTF LỆCH: guest sha256 '${got:0:12}…' khác target-report.json '${want:0:12}…'
  -> kernel guest đã đổi; chạy scripts/collect-target.sh rồi scripts/build-bpf.sh"
}

cmd="${1:-}"
case "$cmd" in
  check)
    need_container; check_kernel
    if [[ "${2:-}" == --no-btf ]]; then
      echo "OK: $EMUX_CONTAINER -> ${GUEST_IP}:${GUEST_SSH_PORT}, kernel $EXPECT_KERNEL (bỏ qua so BTF)"
    else
      check_btf
      echo "OK: $EMUX_CONTAINER -> ${GUEST_IP}:${GUEST_SSH_PORT}, kernel $EXPECT_KERNEL, BTF khớp target-report.json"
    fi ;;
  run)
    need_container; check_kernel
    printf '%s\n' "${2:?thiếu lệnh}" | in_guest 'sh -s' ;;
  chroot)
    need_container; check_kernel
    printf '%s\n' "${2:?thiếu lệnh}" | in_guest "chroot '$EMUX_FIRMWARE_ROOT' /bin/sh -s" ;;
  push)
    need_container; check_kernel
    src="${2:?thiếu file nguồn}"; dst="${3:?thiếu đường dẫn đích trong guest}"
    [[ -f "$src" ]] || die "không có file '$src'"
    in_guest "mkdir -p \"\$(dirname '$dst')\" && cat > '$dst'" < "$src"
    want=$(wc -c < "$src" | tr -d ' ')
    got=$(printf "wc -c < '%s'\n" "$dst" | in_guest 'sh -s' | tr -d ' ')
    [[ "$want" == "$got" ]] || die "chép lỗi: $src ($want byte) -> $dst ($got byte)"
    echo "pushed $src -> $dst ($got byte)" ;;
  pull)
    need_container; check_kernel
    src="${2:?thiếu file nguồn trong guest}"; dst="${3:?thiếu file đích trên WSL2}"
    mkdir -p "$(dirname "$dst")"
    printf "cat '%s'\n" "$src" | in_guest 'sh -s' > "$dst"
    echo "pulled $src -> $dst ($(wc -c < "$dst" | tr -d ' ') byte)" ;;
  *)
    sed -n '2,10p' "$0"; exit 1 ;;
esac
