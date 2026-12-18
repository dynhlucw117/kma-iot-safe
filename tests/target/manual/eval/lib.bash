# tests/target/manual/eval/lib.bash — phần dùng chung cho bộ đo đánh giá (mục 4.3.2, 4.3.3).
# Source, không chạy trực tiếp. Chỉ đi qua scripts/guest.sh như mọi script khác của repo.
# Đánh giá hiệu năng nằm ngoài cổng kiểm (scripts/test.sh không chạy thư mục manual/); số đo
# trên QEMU TCG chỉ có ý nghĩa so sánh tương đối giữa các cấu hình trên cùng máy.
# shellcheck shell=bash
EVAL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$EVAL_DIR/../../../../scripts/lib.sh"
# Cấu hình riêng của bộ đo (IP máy tấn công, cổng, lệnh PoC...). Không bắt buộc.
if [[ -f "$EVAL_DIR/eval.env" ]]; then
  # shellcheck source=/dev/null
  source "$EVAL_DIR/eval.env"
fi

AGENT="$GUEST_INSTALL/kis_agent"
PORT="${ROUTER_WEB_PORT:-20080}"
ROUTER_URL="${ROUTER_URL:-http://localhost:$PORT}"
SERVICE_ID="${SERVICE_ID:-httpd}"
EVAL_PID="$GUEST_RUN/eval-agent.pid"
need_venv

# Thư mục kết quả của một lượt chạy: build/evidence/eval/<tên>-<thời điểm>
eval_outdir() {
  local d
  d="$BUILD_DIR/evidence/eval/$1-$(date +%Y%m%d-%H%M%S)"
  mkdir -p "$d"
  echo "$d"
}

# Giờ đơn điệu của guest (giây, /proc/uptime). Event của agent mang monotonic_ns cùng gốc thời
# gian khởi động, nên cửa sổ [t0, t1] của mỗi ca được so trực tiếp với monotonic_ns/1e9.
guest_uptime() { "$GUEST" run "cut -d' ' -f1 /proc/uptime"; }

eval_preflight() {
  "$GUEST" check >/dev/null || die "guest không sẵn sàng (scripts/guest.sh check)"
  "$GUEST" run "test -x '$AGENT'" || die "chưa deploy agent — chạy scripts/deploy-agent.sh"
  if "$GUEST" run "pidof kis_agent" >/dev/null 2>&1; then
    die "đang có kis_agent chạy trong guest — dừng trước (scripts/stop-agent.sh)"
  fi
  "$GUEST" run "$(cat "$ROOT/scripts/guest/ensure-mounts.sh")" >/dev/null || die "mount trong guest lỗi"
  "$GUEST" run "mkdir -p '$GUEST_RUN'"
}

# compile_policy SET MODE VERSION OUT.kpol -> biên dịch chính sách đánh giá trên host
compile_policy() {
  local set=$1 mode=$2 ver=$3 out=$4 json="${4%.kpol}.json"
  "$PY" "$EVAL_DIR/make_policy.py" --set "$set" --mode "$mode" --version "$ver" --out "$json" \
    || die "không sinh được chính sách $set/$mode"
  "$PY" "$ROOT/scripts/py/policy.py" compile "$json" --services "$ROOT/config/services.json" \
    --out "$out" > "${out%.kpol}.compile.json" || die "chính sách $json không biên dịch được"
}

# agent_start LOG_GUEST [KPOL_HOST] [EXTRA_ARGS...]
#   Chạy observe lineage cho dịch vụ trong config/services.json (giống start-agent.sh) nhưng
#   chính sách là tùy chọn và không giới hạn --max-events. Chờ event started rồi chờ seed.
agent_start() {
  local log=$1 kpol=${2:-} pol="" svc i
  shift 2 || shift $#
  svc=$("$PY" "$ROOT/scripts/py/services.py" args "$ROOT/config/services.json") \
    || die "config/services.json không hợp lệ"
  if [[ -n "$kpol" ]]; then
    "$GUEST" push "$kpol" "$GUEST_RUN/eval.kpol" >/dev/null
    pol="--policy $GUEST_RUN/eval.kpol"
  fi
  "$GUEST" run "cd '$GUEST_RUN' || exit 1
rm -f '$log'
nohup '$AGENT' observe $svc $pol --duration 0 --syscalls default --health-interval 10 $* \
  > '$log' 2> '$log.err' &
echo \$! > '$EVAL_PID'" >/dev/null
  for i in $(seq 1 120); do
    "$GUEST" run "grep -q '\"status\":\"started\"' '$log' 2>/dev/null" && break
    if "$GUEST" run "grep -q '\"status\":\"target_unresolved\"' '$log' 2>/dev/null"; then
      die "agent không resolve được dịch vụ: $("$GUEST" run "tail -1 '$log'")"
    fi
    (( i == 120 )) && die "agent không attach sau 120 s: $("$GUEST" run "tail -3 '$log.err'")"
    sleep 1
  done
  # httpd có trước agent: chờ lượt seed xong (event seeded) nếu agent có in
  for i in $(seq 1 30); do
    "$GUEST" run "grep -q '\"status\":\"seeded\"' '$log' 2>/dev/null" && break
    sleep 1
  done
  sleep 2
}

# agent_stop LOG_GUEST HOST_COPY: SIGTERM, chờ event stopped, kéo log về host
agent_stop() {
  local log=$1 dst=$2 pid i
  pid=$("$GUEST" run "cat '$EVAL_PID' 2>/dev/null" || true)
  if [[ -n "$pid" ]]; then
    "$GUEST" run "kill -TERM $pid 2>/dev/null; true" >/dev/null
    for i in $(seq 1 60); do
      "$GUEST" run "[ -d /proc/$pid ]" || break
      sleep 1
    done
    "$GUEST" run "[ -d /proc/$pid ] && kill -KILL $pid; rm -f '$EVAL_PID'; true" >/dev/null
  fi
  "$GUEST" pull "$log" "$dst" >/dev/null || log "không kéo được $log"
  "$GUEST" pull "$log.err" "$dst.err" >/dev/null 2>&1 || true
}

# httpd còn sống và trả lời; chờ firmware tự khởi động lại tối đa 90 s, sau đó thử HTTPD_RESTART
ensure_httpd() {
  local i code
  for i in $(seq 1 45); do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$ROUTER_URL/") || code=000
    [[ "$code" =~ ^[23] ]] && return 0
    sleep 2
  done
  if [[ -n "${HTTPD_RESTART:-}" ]]; then
    log "httpd không trả lời — chạy HTTPD_RESTART"
    eval "$HTTPD_RESTART" || true
    for i in $(seq 1 45); do
      code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$ROUTER_URL/") || code=000
      [[ "$code" =~ ^[23] ]] && return 0
      sleep 2
    done
  fi
  die "httpd không trả lời ở $ROUTER_URL (đặt HTTPD_RESTART trong eval.env nếu firmware không tự khởi động lại)"
}

# ---- Máy tấn công trong container (tùy chọn) --------------------------------
# Đặt CALLBACK_CONTAINER=emux-docker trong eval.env để chạy listener.py và http.server BÊN TRONG
# container — nơi bind được 192.168.100.1, địa chỉ mà thiết bị (guest) gọi ngược về. Không đặt thì
# giữ cách cũ: dịch vụ chạy trên host. docker chỉ dùng cho listener/http.server/cp và dọn
# /tmp/kis-* trong container; không đụng QEMU, firmware hay tiến trình khác.
CALLBACK_CONTAINER="${CALLBACK_CONTAINER:-}"
ATK_CDIR="${ATK_CDIR:-/tmp/kis-atk}"

atk_in_container() { [[ -n "$CALLBACK_CONTAINER" ]]; }

# Tạo thư mục trong container + đẩy listener.py (và evil nếu có). No-op ở chế độ host.
atk_setup() {   # $1=evil_dir (có thể rỗng)
  atk_in_container || return 0
  docker exec "$CALLBACK_CONTAINER" rm -rf "$ATK_CDIR" 2>/dev/null || true
  docker exec "$CALLBACK_CONTAINER" mkdir -p "$ATK_CDIR" \
    || die "docker: không tạo được $ATK_CDIR trong $CALLBACK_CONTAINER"
  docker cp "$EVAL_DIR/listener.py" "$CALLBACK_CONTAINER:$ATK_CDIR/listener.py" >/dev/null \
    || die "docker cp listener.py vào container lỗi"
  if [[ -n "${1:-}" && -f "$1/evil" ]]; then
    docker cp "$1/evil" "$CALLBACK_CONTAINER:$ATK_CDIR/evil" >/dev/null || die "docker cp evil lỗi"
    docker exec "$CALLBACK_CONTAINER" chmod +x "$ATK_CDIR/evil"
  fi
}

# Dừng dịch vụ tấn công + xóa /tmp/kis-* trong container. An toàn gọi nhiều lần, kể cả khi lỗi.
atk_cleanup_container() {
  atk_in_container || return 0
  docker exec "$CALLBACK_CONTAINER" sh -c \
    'pkill -f "http\.server" 2>/dev/null; pkill -f "listener\.py" 2>/dev/null; rm -rf /tmp/kis-* 2>/dev/null; true' \
    2>/dev/null || true
}

# Khởi động máy phục vụ tệp (wget evil). Echo PID tiến trình nền ở host để cleanup kill.
fileserver_start() {   # $1=hport $2=bind_ip $3=evil_dir $4=hostlog
  if atk_in_container; then
    docker exec "$CALLBACK_CONTAINER" sh -c "cd '$ATK_CDIR' && exec python3 -m http.server '$1' --bind '$2'" \
      > "$4" 2>&1 &
  else
    python3 -m http.server "$1" --bind "$2" --directory "$3" > "$4" 2>&1 &
  fi
  echo $!
}

# Khởi động máy nghe cho một ca. Đặt biến toàn cục: LISTEN_PID, LISTEN_RES, LISTEN_CRES.
listener_start() {   # $1=id $2=rep $3=goal $4=outdir
  local id=$1 rep=$2 goal=$3 out=$4 probe=""
  [[ "$goal" == shell ]] && probe="--probe"
  LISTEN_RES="$out/listen/$id-$rep.json"
  LISTEN_CRES=""
  if atk_in_container; then
    LISTEN_CRES="$ATK_CDIR/res-$id-$rep.json"
    docker exec "$CALLBACK_CONTAINER" rm -f "$LISTEN_CRES" 2>/dev/null || true
    docker exec "$CALLBACK_CONTAINER" sh -c \
      "exec python3 '$ATK_CDIR/listener.py' --bind '$ATK_IP' --port '$LPORT' --secs '$((WAIT + 40))' --out '$LISTEN_CRES' $probe" \
      >/dev/null 2>&1 &
    LISTEN_PID=$!
  else
    # cách cũ: chạy trên host, giữ mặc định bind 0.0.0.0
    # shellcheck disable=SC2086
    "$PY" "$EVAL_DIR/listener.py" --port "$LPORT" --secs "$((WAIT + 40))" --out "$LISTEN_RES" $probe &
    LISTEN_PID=$!
  fi
  sleep 0.5
}

# Chờ máy nghe xong và đưa kết quả về LISTEN_RES (docker cp nếu chạy trong container).
listener_collect() {
  wait "$LISTEN_PID" 2>/dev/null || true
  if atk_in_container; then
    docker cp "$CALLBACK_CONTAINER:$LISTEN_CRES" "$LISTEN_RES" 2>/dev/null \
      || echo '{"connected": false, "peer": null, "bytes": 0, "shell_ok": false}' > "$LISTEN_RES"
  fi
}
