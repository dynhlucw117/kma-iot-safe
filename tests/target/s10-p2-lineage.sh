#!/usr/bin/env bash
# tests/target/s10-p2-lineage.sh — Phase 2 S1: lineage bằng task storage cho dịch vụ khởi
# động SAU agent (FR-SVC-001/003/004, FR-OBS-002/003, AC-SVC-001/002, AC-OBS-002/004).
#
# Dịch vụ test "svc-test" = bản copy helper (inode riêng), đăng ký bằng --service theo
# (dev, ino) + root. Mọi kết luận do tests/target/lineage/check_lineage.py tính lại từ event;
# PID lấy từ log của helper `tree` (nguồn độc lập).
#   badargs*   (âm) --service sai cú pháp / trộn với --tgid -> exit 2, không nạp BPF
#   unresolved (âm) exe không tồn tại -> agent_health target_unresolved, exit 3 (quy tắc 23)
#   tree64     svc AArch64: gốc -> con -> cháu exec /bin/true; depth 0/1/2, giữ qua exec
#   tree32     svc ARM32 trong chroot firmware: cháu exec busybox sh, sh fork + exec /bin/true
#              (depth 3), giải mã arm-eabi
#   keep       cháu exec CHÍNH executable dịch vụ -> giữ gốc cũ (lineage_exec_keep)
#   neg-copy   (âm) bản copy khác inode -> 0 event
#   neg-root   (âm) đúng exe ARM32 nhưng chạy ngoài chroot -> 0 event, root_mismatch
#   progsize   kis_lin_* + kis_obs_* được verifier chấp nhận và có link khi agent chạy; fork
#              của tiến trình ngoài lineage và router vẫn chạy trong lúc task_alloc gắn
# svc64 đặt trên rootfs ext2 (254:0, st_dev != s_dev) để kiểm đổi dev (quy tắc 22); rootfs
# không đủ chỗ thì đặt ở /tmp và ghi SKIP cho điều kiện đó.
# An toàn: lsm/task_alloc không bao giờ từ chối (return ret); link không pin, agent thoát
# là gỡ; alarm trong agent, trap dọn dẹp; hậu kiểm không còn prog/link/pin kis*,
# httpd chạy, router 302.
source "$(dirname "$0")/_common.bash"

LIN_CHECK="$ROOT/tests/target/lineage/check_lineage.py"
SVC32="$CDIR/kis_svc_test32"                     # nhìn từ trong chroot
SVC32_HOST="$CDIR_HOST/kis_svc_test32"

cleanup() {
  "$GUEST" run "killall kis_agent 2>/dev/null; true" >/dev/null 2>&1 || true
  guest_cleanup
}
trap cleanup EXIT

log "push kis_agent -> guest:$GDIR; svc32 -> chroot:$CDIR"
push_to_guest "$REL/kis_agent" "$GDIR/kis_agent"
push_to_guest "$REL/kis_exec_helper32" "$SVC32_HOST"
push_to_guest "$REL/kis_exec_helper64" "$GDIR/kis_svc_other64"   # bản copy không đăng ký

need_kb=$(( $(stat -c %s "$REL/kis_exec_helper64") / 1024 + 256 ))
free_kb=$("$GUEST" run "df -k / | tail -1 | awk '{print \$4}'")
if [[ "$free_kb" =~ ^[0-9]+$ ]] && (( free_kb >= need_kb )); then
  SVC64_DIR=$RDIR
else
  SVC64_DIR=$GDIR
  skip "svc64 trên rootfs ext2: chỉ còn ${free_kb} KiB (cần ${need_kb}) — đặt ở /tmp (tmpfs, major 0)," \
    "đổi st_dev -> s_dev với major > 0 không được kiểm ở ca này (đã kiểm ở s3 và tests/host/test_kdev.py)"
fi
SVC64="$SVC64_DIR/kis_svc_test64"
"$GUEST" run "mkdir -p '$SVC64_DIR'"
push_to_guest "$REL/kis_exec_helper64" "$SVC64"
SVC64_ARG="svc-test=$SVC64"
SVC32_ARG="svc-test=$SVC32@$EMUX_FIRMWARE_ROOT"

# check_lin CASE [ARGS...]: kéo event + stderr (log helper) về build/evidence, chạy checker
check_lin() {
  local case=$1 out rc
  shift
  "$GUEST" pull "$GDIR/$case.jsonl" "$EVID/lineage-$case.jsonl" >/dev/null || true
  "$GUEST" pull "$GDIR/$case.err" "$EVID/lineage-$case.err" >/dev/null || true
  out=$("$PY" "$LIN_CHECK" "$case" "$EVID/lineage-$case.jsonl" \
          --tree-log "$EVID/lineage-$case.err" "$@") && rc=0 || rc=$?
  grep -v '^  PASS' <<<"$out" || true
  echo "  $(grep -c '^  PASS' <<<"$out") điều kiện PASS [$case]"
  if [[ $rc -eq 0 ]]; then pass "$case: event khớp mọi điều kiện (${EVID#"$ROOT"/}/lineage-$case.jsonl)"
  else fail "$case: có điều kiện FAIL"; fi
}

# --- âm: tham số sai bị từ chối trước khi nạp BPF (exit 2, không event)
bad_args() {
  local case=$1 rc out
  shift
  rc=$("$GUEST" run "cd $GDIR && ./kis_agent observe $* > $case.jsonl 2> $case.err; echo \$?") || rc=?
  out=$("$GUEST" run "wc -c < $GDIR/$case.jsonl")
  if [[ "$rc" == 2 && "$out" == 0 ]]; then pass "$case: '$*' bị từ chối (exit 2, không event, không nạp BPF)"
  else fail "$case: '$*' -> exit $rc, stdout $out byte (cần exit 2, 0 byte)"; fi
}
bad_args badargs-id --service 'bad!id=/bin/true'
bad_args badargs-rel --service svc=bin/true
bad_args badargs-mix --service svc=/bin/true --tgid 1
bad_args badargs-dup --service a=/bin/true --service a=/bin/sh

# --- âm: không resolve được dịch vụ nào -> target_unresolved, exit 3
rc=$("$GUEST" run "cd $GDIR && ./kis_agent observe --service svc-x=/khong-ton-tai \
  --service svc-y=/bin/khong-ton-tai@$EMUX_FIRMWARE_ROOT > unresolved.jsonl 2> unresolved.err; echo \$?") || rc=?
[[ "$rc" == 3 ]] && pass "unresolved: exit 3" || fail "unresolved: exit $rc (cần 3)"
check_lin unresolved

# --- dương: cây 3 đời ở hai ABI
observe_fg tree64 --service "$SVC64_ARG" --duration 60 --spawn -- "$SVC64" tree /bin/true
check_lin tree64
observe_fg tree32 --service "$SVC32_ARG" --duration 60 --spawn --chroot "$EMUX_FIRMWARE_ROOT" -- \
  "$SVC32" tree /bin/sh -c "'/bin/true; echo tree32-sh-ok'"
check_lin tree32

# --- dương: exec lại executable dịch vụ từ trong lineage giữ gốc cũ
observe_fg keep --service "$SVC64_ARG" --duration 60 --spawn -- "$SVC64" tree "$SVC64" exec /bin/true
check_lin keep --svc "$SVC64"

# --- âm: khác inode; đúng inode nhưng sai root
observe_fg neg-copy --service "$SVC64_ARG" --duration 60 --spawn -- "$GDIR/kis_svc_other64" tree /bin/true
check_lin neg-copy
observe_fg neg-root --service "$SVC32_ARG" --duration 60 --spawn -- "$SVC32_HOST" tree /bin/true
check_lin neg-root

# --- verifier/attach + dịch vụ khác vẫn chạy khi lsm/task_alloc đang gắn
if observe_bg progsize --service "$SVC64_ARG" --duration 25; then
  "$GUEST" run "$GDIR/kis_agent bpf-ls" > "$EVID/lineage-progsize.json"
  forks=$("$GUEST" run "sh -c 'n=0; for i in 1 2 3 4 5 6 7 8; do /bin/true && n=\$((n+1)); done; echo \$n'")
  [[ "$forks" == 8 ]] && pass "fork+exec ngoài lineage vẫn chạy khi task_alloc gắn (8/8)" \
    || fail "fork+exec ngoài lineage: $forks/8"
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://localhost:${ROUTER_WEB_PORT:-20080}/") || code=0
  [[ "$code" =~ ^[23] ]] && pass "router trả $code khi task_alloc gắn" || fail "router trả $code khi task_alloc gắn"
  wait_stopped progsize
  if out=$("$PY" - "$EVID/lineage-progsize.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
progs = {p["name"]: p for p in d["progs"] if p["name"].startswith("kis_")}
linked = {l["prog_id"] for l in d["links"]}
# tên prog bị nhân cắt còn 15 ký tự
want = {"kis_lin_task_al", "kis_lin_exec", "kis_lin_free", "kis_obs_enter", "kis_obs_exit",
        "kis_obs_pexit"}                     # P2-S3: process.exit
seed = {"kis_seed_dump", "kis_seed_apply"}   # P2-S2: iterator seed đã nạp, không link sau seed
ok = set(progs) == want | seed and all(progs[n]["xlated_len"] > 0 and progs[n]["jited_len"] > 0
                                       and progs[n]["id"] in linked for n in want) \
    and not any(progs[n]["id"] in linked for n in seed)
print("; ".join(f"{n}: xlated {p['xlated_len']} B, jited {p['jited_len']} B"
                for n, p in sorted(progs.items())) + ("" if ok else f" — cần đúng {sorted(want)} có link, {sorted(seed)} không link"))
sys.exit(0 if ok else 1)
PY
  ); then pass "verifier chấp nhận + có link: $out"
  else fail "progsize: $out"; fi
else
  fail "progsize: agent không attach"
fi

# --- hậu kiểm
check_no_kis_bpf
check_services

[[ $fails -eq 0 ]] || die "$fails test target FAIL"
log "tầng target P2-S1: mọi test PASS"
