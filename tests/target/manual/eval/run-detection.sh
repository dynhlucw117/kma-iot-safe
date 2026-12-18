#!/usr/bin/env bash
# tests/target/manual/eval/run-detection.sh — đo độ chính xác phát hiện (mục 4.3.2), CHẠY TAY.
#
#   run-detection.sh --mode audit|enforce [--set combined|flags|taint] [--reps N]
#                    [--only attack|benign] [--cases "A01 A03 B01"] [--manual-reps N]
#                    [--idle-min M] [--wait S] [--seed N]
#
# Một lượt chạy: biên dịch chính sách đánh giá (make_policy.py), khởi động agent với chính sách
# đó, chạy lần lượt các ca trong attack-cases.tsv và benign-cases.tsv (mỗi ca --reps lần, thứ tự
# xáo trộn theo --seed), ghi cửa sổ thời gian [t0, t1] của từng lần chạy theo đồng hồ guest, kiểm
# mục tiêu tấn công có đạt không (máy nghe, tệp trong rootfs), rồi dừng agent và chấm điểm bằng
# score_detection.py. Kết quả: build/evidence/eval/detect-<set>-<mode>-<thời điểm>/.
#
# Ca tấn công gửi qua PoC CVE-2023-38823 của người chạy: đặt POC_CMD trong eval.env, có {CMD}
# là chỗ thay chuỗi lệnh chèn vào system(). Chạy audit trước (đo phát hiện, không chặn), rồi
# enforce (đo chặn thật và chức năng web còn hoạt động).
source "$(dirname "$0")/lib.bash"

MODE='' SET=combined REPS=5 ONLY='' CASES='' MANUAL_REPS=1 IDLE_MIN=0 WAIT=${WAIT:-10} SEED=2026
while (( $# )); do
  case $1 in
    --mode) MODE=$2; shift 2 ;;
    --set) SET=$2; shift 2 ;;
    --reps) REPS=$2; shift 2 ;;
    --only) ONLY=$2; shift 2 ;;
    --cases) CASES=$2; shift 2 ;;
    --manual-reps) MANUAL_REPS=$2; shift 2 ;;
    --idle-min) IDLE_MIN=$2; shift 2 ;;
    --wait) WAIT=$2; shift 2 ;;
    --seed) SEED=$2; shift 2 ;;
    *) die "tham số lạ: $1 (xem đầu file)" ;;
  esac
done
[[ "$MODE" == audit || "$MODE" == enforce ]] || die "cần --mode audit|enforce"
[[ "$SET" =~ ^(combined|flags|taint|tuned|tuned-bb)$ ]] || die "--set phải là combined|flags|taint|tuned|tuned-bb"

ATK_IP=${ATK_IP:-192.168.100.1}
LPORT=${LPORT:-4444}
HPORT=${HPORT:-8080}
FW=$EMUX_FIRMWARE_ROOT
OUT=$(eval_outdir "detect-$SET-$MODE")
REC="$OUT/cases.jsonl"
mkdir -p "$OUT/poc" "$OUT/listen"
: > "$REC"
GLOG="$GUEST_RUN/eval-detect.jsonl"
FSRV_PID=

cleanup() {
  [[ -n "$FSRV_PID" ]] && kill "$FSRV_PID" 2>/dev/null || true
  atk_cleanup_container
  agent_stop "$GLOG" "$OUT/agent.jsonl" 2>/dev/null || true
}

# ---- danh sách ca: "label<TAB>id<TAB>group<TAB>expected<TAB>goal<TAB>arg"
LIST="$OUT/case-list.tsv"
"$PY" - "$EVAL_DIR/attack-cases.tsv" "$EVAL_DIR/benign-cases.tsv" "$ONLY" "$CASES" > "$LIST" <<'PY'
import sys
atk, ben, only, pick = sys.argv[1:5]
pick = set(pick.split())
def rows(path):
    for line in open(path, encoding="utf-8"):
        if line.startswith("#") or not line.strip():
            continue
        yield line.rstrip("\n").split("\t")
out = []
if only in ("", "attack"):
    for c in rows(atk):
        if len(c) != 5:
            sys.exit(f"attack-cases.tsv: dòng sai số cột: {c}")
        out.append(["attack", c[0], c[1], c[2], c[3], c[4]])
if only in ("", "benign"):
    for c in rows(ben):
        if len(c) != 3:
            sys.exit(f"benign-cases.tsv: dòng sai số cột: {c}")
        out.append(["benign", c[0], c[1], "-", "functional", c[2]])
for r in out:
    if not pick or r[1] in pick:
        print("\t".join(r))
PY
[[ -s "$LIST" ]] || die "không có ca nào được chọn"
if grep -q '^attack' "$LIST"; then
  [[ "${POC_CMD:-}" == *"{CMD}"* ]] || die "chưa đặt POC_CMD (có {CMD}) trong eval.env — xem README"
fi

# rec KEY=VALUE...: ghi một bản ghi JSON (giá trị số/bool/null giữ kiểu)
rec() {
  "$PY" - "$@" >> "$REC" <<'PY'
import json, sys
d = {}
for kv in sys.argv[1:]:
    k, v = kv.split("=", 1)
    if v in ("true", "false", "null"):
        d[k] = {"true": True, "false": False, "null": None}[v]
        continue
    for conv in (int, float):
        try:
            d[k] = conv(v)
            break
        except ValueError:
            pass
    else:
        d[k] = v
print(json.dumps(d, ensure_ascii=False))
PY
}

guest_clean() {
  "$GUEST" run "rm -f '$FW'/tmp/kise_* '$FW'/var/kise_* 2>/dev/null
killall -9 kise_a kise_b kise_d kise_f kise_h nc telnet 2>/dev/null; true" >/dev/null 2>&1 || true
}

run_attack() {   # id group expected goal cmd rep
  local id=$1 grp=$2 exp=$3 goal=$4 cmd=$5 rep=$6 q pc t0 t1 res="" g=null det="" pid0 pid1
  cmd=${cmd//\{ATK\}/$ATK_IP}; cmd=${cmd//\{LPORT\}/$LPORT}; cmd=${cmd//\{HPORT\}/$HPORT}
  guest_clean
  pid0=$("$GUEST" run "pidof httpd" 2>/dev/null || echo "")
  if [[ "$goal" == data || "$goal" == shell ]]; then
    listener_start "$id" "$rep" "$goal" "$OUT"
    res="$LISTEN_RES"
  fi
  printf -v q '%q' "$cmd"
  pc=${POC_CMD//\{CMD\}/$q}
  t0=$(guest_uptime)
  timeout 60 bash -c "$pc" > "$OUT/poc/$id-$rep.log" 2>&1 || true
  sleep "$WAIT"
  t1=$(guest_uptime)
  case $goal in
    data|shell)
      listener_collect
      if [[ "$goal" == data ]]; then
        g=$("$PY" -c 'import json,sys; r=json.load(open(sys.argv[1])); print("true" if r["bytes"]>0 else "false")' "$res" 2>/dev/null || echo null)
      else
        g=$("$PY" -c 'import json,sys; r=json.load(open(sys.argv[1])); print("true" if r["shell_ok"] else "false")' "$res" 2>/dev/null || echo null)
      fi
      det=$(cat "$res" 2>/dev/null || true) ;;
    file:*)
      "$GUEST" run "test -e '$FW${goal#file:}'" && g=true || g=false ;;
  esac
  ensure_httpd
  pid1=$("$GUEST" run "pidof httpd" 2>/dev/null || echo "")
  rec "case=$id" label=attack "group=$grp" "expected=$exp" "goal_type=$goal" "goal=$g" \
      "rep=$rep" "mode=$MODE" "set=$SET" "t0=$t0" "t1=$t1" "httpd_restarted=$([[ "$pid0" == "$pid1" ]] && echo false || echo true)" \
      "listener=$det"
  echo "  $id (lần $rep): mục tiêu tấn công đạt=$g"
}

run_benign() {   # id kind arg rep
  local id=$1 kind=$2 arg=$3 rep=$4 t0 t1 code=000 ok=null ans
  t0=$(guest_uptime)
  case $kind in
    get)
      code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 "$ROUTER_URL$arg") || code=000
      sleep 2 ;;
    curl)
      code=$(eval "curl -s -o /dev/null -w '%{http_code}' --max-time 15 $arg") || code=000
      sleep 2 ;;
    manual)
      read -rp "  [$id] Chuẩn bị: $arg — bấm Enter để BẮT ĐẦU " _ < /dev/tty
      t0=$(guest_uptime)
      read -rp "  [$id] Thực hiện xong — bấm Enter để KẾT THÚC " _ < /dev/tty
      ;;
    *) die "loại ca bình thường lạ: $kind" ;;
  esac
  t1=$(guest_uptime)
  if [[ "$kind" == manual ]]; then
    read -rp "  [$id] Thao tác có thành công không? [y/n] " ans < /dev/tty
    [[ "$ans" =~ ^[yY] ]] && ok=true || ok=false
  else
    [[ "$code" =~ ^[23] ]] && ok=true || ok=false
  fi
  rec "case=$id" label=benign "group=$kind" expected=- goal_type=functional "functional_ok=$ok" \
      "http_code=$code" "rep=$rep" "mode=$MODE" "set=$SET" "t0=$t0" "t1=$t1" "detail=$arg"
  echo "  $id (lần $rep): chức năng hoạt động=$ok (HTTP $code)"
}

# ------------------------------------------------------------------ chạy
eval_preflight
ensure_httpd
trap cleanup EXIT
compile_policy "$SET" "$MODE" 100 "$OUT/policy.kpol"
if grep -q '{HPORT}' "$LIST"; then
  [[ -f "${EVIL_DIR:-/nonexistent}/evil" ]] || die "ca tải-rồi-chạy cần EVIL_DIR chứa tệp evil (eval.env)"
fi
atk_setup "${EVIL_DIR:-}"
if grep -q '{HPORT}' "$LIST"; then
  FSRV_PID=$(fileserver_start "$HPORT" "$ATK_IP" "$EVIL_DIR" "$OUT/file-server.log")
  sleep 1
fi
log "khởi động agent: bộ luật $SET, chế độ $MODE"
agent_start "$GLOG" "$OUT/policy.kpol"
rec case=_start label=meta "mode=$MODE" "set=$SET" "t0=$(guest_uptime)" t1=0 "reps=$REPS" "seed=$SEED"

for rep in $(seq 1 "$REPS"); do
  log "lượt lặp $rep/$REPS"
  # các ca tự động xáo trộn theo seed; ca manual để cuối lượt
  mapfile -t ORDER < <("$PY" -c 'import random,sys
lines=[l.rstrip("\n") for l in open(sys.argv[1], encoding="utf-8")]
auto=[l for l in lines if l.split("\t")[2]!="manual"]; man=[l for l in lines if l.split("\t")[2]=="manual"]
random.Random(int(sys.argv[2])*100+int(sys.argv[3])).shuffle(auto)
print("\n".join(auto+man))' "$LIST" "$SEED" "$rep")
  for line in "${ORDER[@]}"; do
    [[ -n "$line" ]] || continue
    IFS=$'\t' read -r label id grp exp goal arg <<<"$line"
    if [[ "$label" == attack ]]; then
      run_attack "$id" "$grp" "$exp" "$goal" "$arg" "$rep"
    else
      [[ "$grp" == manual ]] && (( rep > MANUAL_REPS )) && continue
      run_benign "$id" "$grp" "$arg" "$rep"
    fi
    sleep "${GAP:-3}"
  done
done

if (( IDLE_MIN > 0 )); then
  log "ca idle: để thiết bị chạy nền $IDLE_MIN phút, không thao tác"
  t0=$(guest_uptime); sleep $((IDLE_MIN * 60)); t1=$(guest_uptime)
  rec case=IDLE label=benign group=idle expected=- goal_type=functional functional_ok=null \
      rep=1 "mode=$MODE" "set=$SET" "t0=$t0" "t1=$t1" "detail=$IDLE_MIN phút chạy nền"
fi

trap - EXIT
cleanup
log "chấm điểm: score_detection.py ${OUT#"$ROOT"/}"
"$PY" "$EVAL_DIR/score_detection.py" "$OUT" | tee "$OUT/summary.txt"
log "kết quả ở ${OUT#"$ROOT"/} (report.md, per-case.csv, summary.json)"
