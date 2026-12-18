# tests/target/_common.bash — phần dùng chung cho test target (source, không chạy trực tiếp).
# Không có đuôi .sh nên scripts/test.sh không chạy nó như một test.
# shellcheck shell=bash
source "$(dirname "${BASH_SOURCE[0]}")/../../scripts/lib.sh"

REL="$BUILD_DIR/release"
TST="$BUILD_DIR/test"
GDIR=/tmp/kma-iot-safe-test                       # trong guest, ngoài chroot
CDIR=/tmp/kma-iot-safe-test                       # nhìn từ trong chroot
CDIR_HOST="$EMUX_FIRMWARE_ROOT$CDIR"              # cùng thư mục, nhìn từ guest
# Trên rootfs ext2 của guest (/dev/root 254:0, major > 0): st_dev != s_dev, nên file test
# đặt ở đây mới thực sự kiểm phép đổi dev (quy tắc 22). /tmp, chroot là tmpfs/ramfs/NFS major 0.
RDIR=/root/kma-iot-safe-test
need_venv
[[ -f "$REL/SHA256SUMS" ]] || die "chưa build — chạy scripts/build-bpf.sh && scripts/build-agent.sh"

fails=0
pass() { echo "  PASS  $*"; }
fail() { echo "  FAIL  $*"; fails=$((fails + 1)); }
# Ca best-effort hoặc điều kiện môi trường không đủ (vd. svc64 không vừa rootfs ở s10): ghi lý
# do, KHÔNG tính là FAIL của cổng kiểm
skip() { echo "  SKIP  $*"; }
# jget JSON KEY[.KEY...] → giá trị (rỗng nếu thiếu hoặc JSON hỏng); bool in True/False
jget() {
  "$PY" -c 'import json,sys
v = json.loads(sys.argv[1])
for k in sys.argv[2].split("."):
    v = v.get(k, "") if isinstance(v, dict) else ""
print(v)' "$1" "$2" 2>/dev/null || true
}

# Dọn thư mục test của guest, chroot và rootfs (gọi qua trap EXIT)
guest_cleanup() { "$GUEST" run "rm -rf '$GDIR' '$CDIR_HOST' '$RDIR'" >/dev/null 2>&1 || true; }

# push_to_guest SRC_FILE DEST_PATH_IN_GUEST: chép, đặt 755, so sha256 với file nguồn
push_to_guest() {
  local src=$1 dst=$2 want got
  "$GUEST" push "$src" "$dst" >/dev/null
  want=$(sha256sum "$src" | cut -d' ' -f1)
  got=$("$GUEST" run "chmod 755 '$dst' && sha256sum '$dst'" | cut -d' ' -f1)
  [[ "$want" == "$got" ]] || die "sha256 $dst trong guest lệch ($got != $want)"
}

# Mount securityfs/tracefs/bpffs trong guest (idempotent, không bền qua reboot)
ensure_guest_mounts() {
  "$GUEST" run "$(cat "$ROOT/scripts/guest/ensure-mounts.sh")"
}

# Hậu kiểm: không còn prog/link BPF nào của dự án (tên prog tiền tố kis) và không có
# pin kis* trong /sys/fs/bpf. Cần $GDIR/kis_agent đã push (dùng `kis_agent bpf-ls`).
check_no_kis_bpf() {
  local out left pins
  out=$("$GUEST" run "$GDIR/kis_agent bpf-ls") || { fail "kis_agent bpf-ls lỗi"; return; }
  echo "    $out"
  left=$("$PY" -c 'import json,sys
d = json.loads(sys.argv[1])
ids = {p["id"] for p in d["progs"] if p["name"].startswith("kis")}
links = [l["id"] for l in d["links"] if l["prog_id"] in ids]
print(len(ids) + len(links))' "$out" 2>/dev/null) || left=parse-error
  [[ "$left" == 0 ]] && pass "không còn prog/link kis* trong nhân" || fail "còn prog/link kis*: $left"
  # bpffs chưa mount thì `ls /sys/fs/bpf` luôn rỗng -> kiểm pin vô nghĩa: FAIL
  if ! "$GUEST" run "grep -q ' /sys/fs/bpf bpf ' /proc/mounts"; then
    fail "bpffs chưa mount ở /sys/fs/bpf — không kiểm được pin (chạy ensure_guest_mounts)"
    return
  fi
  pins=$("$GUEST" run "ls -A /sys/fs/bpf 2>/dev/null | grep -c '^kis' || true")
  [[ "$pins" == 0 ]] && pass "không có pin kis* trong /sys/fs/bpf" || fail "còn $pins pin kis* trong /sys/fs/bpf"
}

# Dịch vụ còn hoạt động — kiểm theo chức năng, không so PID (firmware có thể tự restart)
check_services() {
  local code
  "$GUEST" run "pidof httpd >/dev/null" && pass "httpd vẫn chạy" || fail "httpd không chạy"
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://localhost:${ROUTER_WEB_PORT:-20080}/") || code=0
  [[ "$code" =~ ^[23] ]] && pass "router web vẫn trả $code" || fail "router web trả $code"
}

# ------------------------------------------------------------------ observer (S5, Phase 1)
# Cần $GDIR/kis_agent đã push. Event kéo về build/evidence/observe-<ca>.jsonl và chỉ được
# kết luận bởi tests/target/observer/check_observe.py (không tin cờ của agent).
EVID="$BUILD_DIR/evidence"
OBS_CHECK="$ROOT/tests/target/observer/check_observe.py"
mkdir -p "$EVID"

# check_case CASE [--helper PATH]: kéo event về build/evidence rồi chạy checker
check_case() {
  local case=$1 out rc
  shift
  "$GUEST" pull "$GDIR/$case.jsonl" "$EVID/observe-$case.jsonl" >/dev/null || true
  out=$("$PY" "$OBS_CHECK" "$case" "$EVID/observe-$case.jsonl" "$@") && rc=0 || rc=$?
  grep -v '^  PASS' <<<"$out" || true
  # gom các dòng PASS để log ngắn gọn
  echo "  $(grep -c '^  PASS' <<<"$out") điều kiện PASS [$case]"
  if [[ $rc -eq 0 ]]; then pass "$case: event khớp mọi điều kiện (${EVID#"$ROOT"/}/observe-$case.jsonl)"
  else fail "$case: có điều kiện FAIL"; fi
}

# observe_fg CASE ARGS...: chạy đồng bộ (dùng cho --spawn)
observe_fg() {
  local case=$1
  shift
  log "observe $case"
  "$GUEST" run "cd $GDIR && ./kis_agent observe $* > $case.jsonl 2> $case.err" \
    || { "$GUEST" run "tail -5 $GDIR/$case.err" || true; fail "$case: kis_agent observe thoát lỗi"; }
}

# observe_bg CASE ARGS...: chạy nền, chờ event started (nạp + attach xong)
observe_bg() {
  local case=$1 i
  shift
  log "observe $case (nền)"
  "$GUEST" run "cd $GDIR && nohup ./kis_agent observe $* > $case.jsonl 2> $case.err &" >/dev/null
  for i in $(seq 1 60); do
    "$GUEST" run "grep -q '\"status\":\"started\"' $GDIR/$case.jsonl 2>/dev/null" && return 0
    sleep 1
  done
  fail "$case: agent không attach sau 60 s"
  return 1
}

# wait_seeded CASE: chờ event seeded (sau started + --seed-delay-ms), P2-S2
wait_seeded() {
  local case=$1 i
  for i in $(seq 1 60); do
    "$GUEST" run "grep -q '\"status\":\"seeded\"' $GDIR/$case.jsonl 2>/dev/null" && return 0
    sleep 1
  done
  fail "$case: không có event seeded sau 60 s"
  return 1
}

info() { echo "  INFO  $*"; }

# create_fail FILE...: tổng lineage_create_fail (metrics cuối) của các log agent JSONL trên host
create_fail() {
  "$PY" - "$@" <<'PY'
import json, sys
n = 0
for f in sys.argv[1:]:
    try:
        lines = open(f, errors="replace").read().splitlines()
    except OSError:
        continue
    last = 0
    for line in lines:
        try:
            m = json.loads(line).get("metrics") or {}
        except (ValueError, AttributeError):
            continue
        last = m.get("lineage_create_fail", last)
    n += last
print(n)
PY
}

# retry_on_create_fail CASE "FILE..." FUNC [ARGS...]: chạy FUNC (output gom lại). Nếu log agent của
# ca (FILE..., đường host) báo lineage_create_fail > 0 — gắn nhãn gốc tại sched_process_exec thất bại
# do tranh chấp khóa task storage (docs/03b §6) — bỏ kết quả lượt đó, ghi INFO và chạy lại MỘT lần;
# lượt lại vẫn > 0 thì FAIL. RETRY_RESET (nếu đặt) chạy trước lượt lại để dọn trạng thái guest.
retry_on_create_fail() {
  # biến cục bộ có tiền tố _rc_: bash dùng phạm vi động, FUNC có thể dùng out/n/case...
  local _rc_case=$1 _rc_files=$2 _rc_f0=$fails _rc_out _rc_n
  shift 2
  _rc_out=$(mktemp)
  rm -f $_rc_files
  "$@" > "$_rc_out" 2>&1
  _rc_n=$(create_fail $_rc_files)
  if [[ "$_rc_n" =~ ^[0-9]+$ ]] && (( _rc_n > 0 )); then
    info "$_rc_case: lineage_create_fail=$_rc_n (docs/03b §6), bỏ kết quả lượt đầu ($((fails - _rc_f0)) FAIL), chạy lại một lần"
    fails=$_rc_f0
    [[ -n "${RETRY_RESET:-}" ]] && $RETRY_RESET
    rm -f $_rc_files
    "$@" > "$_rc_out" 2>&1
    cat "$_rc_out"
    _rc_n=$(create_fail $_rc_files)
    [[ "$_rc_n" == 0 ]] || fail "$_rc_case: lineage_create_fail=$_rc_n cả ở lượt chạy lại"
  else
    cat "$_rc_out"
  fi
  rm -f "$_rc_out"
}

wait_stopped() {
  local case=$1 i
  for i in $(seq 1 90); do
    "$GUEST" run "grep -q '\"status\":\"stopped\"' $GDIR/$case.jsonl 2>/dev/null" && return 0
    sleep 2
  done
  fail "$case: agent không dừng"
}
