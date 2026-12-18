#!/usr/bin/env bash
# tests/target/s9-p1-net.sh — Phase 1 S4: quan sát mạng (FR-OBS-006/007/008/009).
#
# Mọi kết luận do tests/target/observer/check_observe.py tính lại từ event (kể cả schema).
#   netops64/netops32  helper `netops` (aarch64 / ARM32 trong chroot): socket, connect bị từ
#              chối, bind :0 + listen (lport do nhân chọn = port helper in ra từ getsockname —
#              nguồn độc lập kiểm thứ tự byte: skc_num HOST order, skc_dport/sin_port NETWORK
#              order), 2 client + accept/accept4 (rport accept = lport client), sendto/sendmsg/
#              sendmmsg có đích (msghdr theo ABI), gửi trên UDP đã connect không sinh event
#              (send_nodest), [::1], unix thường + abstract, sockaddr 0x1, family 17, retry
#   net-unsel  (âm) --syscalls execve -> 0 event mạng
#   httpd-net  httpd thật (tập default): accept arm-eabi, peer do nhân resolve
#   viewer     kis_view.py --strict hiển thị event mạng của netops32
# An toàn: link không pin, alarm trong agent, trap dọn dẹp; hậu kiểm không còn prog/link
# kis*, httpd chạy, router 302.
source "$(dirname "$0")/_common.bash"

HTTPD="$EMUX_FIRMWARE_ROOT/bin/httpd"

cleanup() {
  "$GUEST" run "killall kis_agent 2>/dev/null; true" >/dev/null 2>&1 || true
  guest_cleanup
}
trap cleanup EXIT

log "push kis_agent, helper64 -> guest:$GDIR; helper32 -> chroot:$CDIR"
push_to_guest "$REL/kis_agent" "$GDIR/kis_agent"
push_to_guest "$REL/kis_exec_helper64" "$GDIR/kis_exec_helper64"
push_to_guest "$REL/kis_exec_helper32" "$CDIR_HOST/kis_exec_helper32"

# port listen helper in ra (stdout của con --spawn chuyển sang $case.err); lưu vào
# build/evidence/<ca>.port làm nguồn độc lập cho test host thứ tự byte của lport
helper_port() {
  local p
  p=$("$GUEST" run "grep -o 'netops port=[0-9]*' $GDIR/$1.err | cut -d= -f2")
  echo "$p" > "$EVID/$1.port"
  echo "    port listen helper $1 = $p (getsockname)" >&2
  echo "$p"
}

# --- AArch64 và ARM32 compat
observe_fg netops64 --duration 60 --spawn -- "$GDIR/kis_exec_helper64" netops "$GDIR"
check_case netops64 --port "$(helper_port netops64)"
observe_fg netops32 --duration 60 --spawn --chroot "$EMUX_FIRMWARE_ROOT" -- \
  "$CDIR/kis_exec_helper32" netops "$CDIR"
check_case netops32 --port "$(helper_port netops32)"

# --- âm: nhóm mạng không được chọn
observe_fg net-unsel --duration 60 --syscalls execve --spawn -- "$GDIR/kis_exec_helper64" netops "$GDIR"
check_case net-unsel

# --- httpd thật (cấu hình của start-agent)
if observe_bg httpd-net --exe "$HTTPD" --duration 25; then
  for _ in 1 2 3; do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 \
      "http://localhost:${ROUTER_WEB_PORT:-20080}/") || code=0
    echo "    request router -> $code"
  done
  wait_stopped httpd-net
fi
check_case httpd-net

# --- viewer hiển thị event mạng (mọi event đạt schema)
if out=$("$PY" "$ROOT/scripts/py/kis_view.py" "$EVID/observe-netops32.jsonl" --strict \
           --op network.connect --min-match 5 2>&1); then
  sed 's/^/    /' <<<"$out" | head -6
  pass "viewer --strict hiển thị event network.connect của netops32"
else
  sed 's/^/    /' <<<"$out" | tail -5
  fail "viewer không hiển thị được event mạng của netops32"
fi

# --- hậu kiểm
check_no_kis_bpf
check_services

[[ $fails -eq 0 ]] || die "$fails test target FAIL"
log "tầng target P1-S4: mọi test PASS"
