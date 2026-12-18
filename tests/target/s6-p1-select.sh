#!/usr/bin/env bash
# tests/target/s6-p1-select.sh — Phase 1 S1: bộ chọn syscall, exit/exit_group, metric định kỳ,
# mất event đo được (FR-OBS-001/009, AC-OBS-004/005).
#
# Mọi kết luận do tests/target/observer/check_observe.py tính lại từ event (kể cả schema).
#   sel32/sel64    --syscalls default (mặc định): helper `burst 100 /bin/true` -> có
#                  process.exec, KHÔNG có getppid, exit/exit_group tại entry (uClibc busybox
#                  ARM32 gọi exit 1; glibc gọi exit_group 248 arm / 94 a64)
#   all32/all64    --syscalls all: getppid id 64 (arm-eabi) / 173 (aarch64)
#   loss           --ringbuf-kb 4 --syscalls all + burst 20000 -> ringbuf_lost > 0 và
#                  emitted + lost ≥ 20000 (mất event được đếm, không âm thầm)
#   health         --health-interval 10 trong 25 s -> 2 ±1 event running kèm metrics;
#                  watch tgid không tồn tại -> 0 event syscall (âm)
#   httpd-default  httpd thật với tập default -> accept arm-eabi, không recv/send (cấu hình
#                  của start-agent)
#   badsel/badrb   (âm) --syscalls tên lạ / --ringbuf-kb 3 -> exit 2, không nạp BPF
#   progsize       xlated/jited của kis_obs_enter/exit (bpf-ls) ở default và
#                  all — xlated phải bằng nhau vì bộ chọn là dữ liệu map (jited chỉ ghi lại:
#                  độ dài JIT arm64 phụ thuộc địa chỉ map, xem docs/12 §3h)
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

# --- âm: tham số sai bị từ chối trước khi nạp BPF
# bad_args CASE ARGS...: exit 2, stdout rỗng (không có event started -> chưa nạp/attach)
bad_args() {
  local case=$1 rc out
  shift
  rc=$("$GUEST" run "cd $GDIR && ./kis_agent observe $* > $case.jsonl 2> $case.err; echo \$?") || rc=?
  out=$("$GUEST" run "wc -c < $GDIR/$case.jsonl")
  if [[ "$rc" == 2 && "$out" == 0 ]]; then
    pass "$case: '$*' bị từ chối (exit 2, không event, không nạp BPF): $("$GUEST" run "head -1 $GDIR/$case.err")"
  else
    fail "$case: '$*' -> exit $rc, stdout $out byte (cần exit 2, 0 byte)"
  fi
}
bad_args badsel --syscalls execve,khongtontai --tgid 1
bad_args badrb --ringbuf-kb 3 --tgid 1

# --- dương: tập default ở cả hai ABI
observe_fg sel32 --duration 30 --spawn --chroot "$EMUX_FIRMWARE_ROOT" -- \
  "$CDIR/kis_exec_helper32" burst 100 /bin/true
check_case sel32
observe_fg sel64 --duration 30 --spawn -- "$GDIR/kis_exec_helper64" burst 100 /bin/true
check_case sel64

# --- dương: --syscalls all giữ hành vi S5, số getppid theo bảng của từng ABI
observe_fg all32 --duration 30 --syscalls all --spawn --chroot "$EMUX_FIRMWARE_ROOT" -- \
  "$CDIR/kis_exec_helper32" burst 50
check_case all32
observe_fg all64 --duration 30 --syscalls all --spawn -- "$GDIR/kis_exec_helper64" burst 50
check_case all64

# --- dương: mất event đo được với ringbuf 4 KiB (AC-OBS-005)
observe_fg loss --duration 120 --syscalls all --ringbuf-kb 4 --spawn -- \
  "$GDIR/kis_exec_helper64" burst 20000
check_case loss

# --- dương: metric định kỳ; âm: tiến trình không theo dõi -> 0 event
if observe_bg health --tgid 2147483647 --duration 25 --health-interval 10; then
  for _ in 1 2 3; do "$GUEST" chroot "$CDIR/kis_exec_helper32 exec /bin/true" >/dev/null || true; done
  wait_stopped health
fi
check_case health

# --- httpd thật với cấu hình của start-agent (tập default)
if observe_bg httpd-default --exe "$HTTPD" --duration 25; then
  for _ in 1 2 3; do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 \
      "http://localhost:${ROUTER_WEB_PORT:-20080}/") || code=0
    echo "    request router -> $code"
  done
  wait_stopped httpd-default
fi
check_case httpd-default

# --- tác động tài nguyên: kích thước chương trình observe ở chế độ default và all.
# Bộ chọn là dữ liệu map, không phải mã: hai chế độ phải cho đúng cùng xlated/jited.
# progsize MODE: agent nền (watch tgid không tồn tại), lấy bpf-ls khi đã attach
progsize() {
  local mode=$1
  observe_bg "size-$mode" --tgid 2147483647 --duration 15 --syscalls "$mode" >/dev/null || return 1
  "$GUEST" run "$GDIR/kis_agent bpf-ls" > "$EVID/observe-progsize-$mode.json"
  wait_stopped "size-$mode"
}
if progsize default && progsize all; then
  if out=$("$PY" - "$EVID/observe-progsize-default.json" "$EVID/observe-progsize-all.json" <<'PY'
import json, sys
def progs(f):
    return {p["name"]: p for p in json.load(open(f))["progs"] if p["name"].startswith("kis_obs")}
d, a = progs(sys.argv[1]), progs(sys.argv[2])
want = {"kis_obs_enter", "kis_obs_exit", "kis_obs_pexit"}   # P2-S3: process.exit (tp_btf)
# So xlated (chương trình sau verifier, xác định). jited KHÔNG so: JIT arm64 nạp địa chỉ map
# (ld_imm64) bằng số lệnh movz/movk tùy địa chỉ, nên cùng một chương trình có thể lệch vài
# lệnh giữa hai lần nạp (P2-S1: cùng cấu hình default đo được 5616 và 5624 B).
ok = set(d) == want == set(a) and all(
    d[n]["xlated_len"] > 0 and d[n]["jited_len"] > 0 and a[n]["jited_len"] > 0
    and d[n]["xlated_len"] == a[n]["xlated_len"]
    for n in want)
print("; ".join(f"{n}: xlated {d[n]['xlated_len']} B, jited {d[n]['jited_len']}/{a[n]['jited_len']} B"
                for n in sorted(want & set(d) & set(a))))
sys.exit(0 if ok else 1)
PY
  ); then pass "xlated của observe giống nhau ở default và all (jited default/all) — $out"
  else fail "kích thước observe: $out"; fi
else
  fail "progsize: agent không attach/dừng"
fi

# --- hậu kiểm
check_no_kis_bpf
check_services

[[ $fails -eq 0 ]] || die "$fails test target FAIL"
log "tầng target P1-S1: mọi test PASS"
