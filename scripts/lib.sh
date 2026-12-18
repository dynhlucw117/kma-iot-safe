# shellcheck shell=bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/config/host.env"

GUEST="$ROOT/scripts/guest.sh"
TARGET_DIR="$ROOT/target/$EXPECT_KERNEL"
BUILD_DIR="$ROOT/build"
PY="$ROOT/.venv/bin/python"

KMA_BPFTOOL="${KMA_BPFTOOL:-$HOME/kernel-lab/bpftool-host/bootstrap/bpftool}"

KMA_DEPS="${KMA_DEPS:-$HOME/kernel-lab/test/ac15-ebpf-execve/.deps}"
CLANG="${CLANG:-clang}"
CC_A64="${CC_A64:-aarch64-linux-gnu-gcc}"
CC_A32="${CC_A32:-arm-linux-gnueabi-gcc}"

KMA_KERNEL_SRC="${KMA_KERNEL_SRC:-$HOME/kernel-lab/linux-6.6.86}"

log() { echo "[$(basename "$0")] $*" >&2; }
die() { echo "[$(basename "$0")] LỖI: $*" >&2; exit 1; }

need_tool() {
  local t
  for t in "$@"; do
    command -v "$t" >/dev/null 2>&1 || [[ -x "$t" ]] || die "thiếu công cụ '$t'"
  done
}

need_venv() {
  [[ -x "$PY" ]] || die "chưa có .venv — chạy: make venv"
}

need_deps() {
  local f
  for f in lib/libbpf.a lib/libelf.a lib/libz.a include/bpf/bpf_helpers.h target-triple; do
    [[ -f "$KMA_DEPS/$f" ]] || die "thiếu $KMA_DEPS/$f — đặt KMA_DEPS tới thư mục deps AArch64 (libbpf/libelf/zlib)"
  done
  [[ "$(cat "$KMA_DEPS/target-triple")" == aarch64-linux-gnu ]] \
    || die "$KMA_DEPS không phải deps aarch64-linux-gnu"
}

GUEST_INSTALL="${KIS_GUEST_INSTALL:-${KMA_IOT_SAFE_GUEST_DIR:-/emux/kma-iot-safe}}"
GUEST_RUN=/tmp/kma-iot-safe/run
KIS_AGENT_MAX_EVENTS="${KIS_AGENT_MAX_EVENTS:-20000}"

check_install_dir() {
  [[ "$GUEST_INSTALL" == /* ]] || die "KMA_IOT_SAFE_GUEST_DIR='$GUEST_INSTALL' phải là đường tuyệt đối"
  case "${GUEST_INSTALL%/}/" in
    "${EMUX_FIRMWARE_ROOT%/}/"*)
      die "KMA_IOT_SAFE_GUEST_DIR='$GUEST_INSTALL' nằm trong rootfs firmware — tiến trình trong chroot sẽ thấy/ghi đè được agent; đặt ngoài (vd. /emux/kma-iot-safe) trong config/host.env" ;;
  esac
}
