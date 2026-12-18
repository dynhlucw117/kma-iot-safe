#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"

OUT="$BUILD_DIR/evidence/demo"
[[ "${1:-}" == "--out" && -n "${2:-}" ]] && OUT=$2
need_venv
REL="$BUILD_DIR/release"
[[ -x "$REL/kis_agent" && -x "$REL/kis_exec_helper64" && -x "$REL/kis_exec_helper32" ]] \
  || die "chưa build — chạy scripts/build-bpf.sh && scripts/build-agent.sh"
D=/tmp/kma-iot-safe-demo
C=/tmp/kma-iot-safe-demo
CH="$EMUX_FIRMWARE_ROOT$C"
PORT="${ROUTER_WEB_PORT:-20080}"
NET=127.66.0.5

cleanup() {
  "$GUEST" run "killall kis_agent 2>/dev/null; killall -9 svc64 svc32 2>/dev/null; rm -rf '$D' '$CH'; true" \
    >/dev/null 2>&1 || true
}

"$GUEST" check >/dev/null || die "guest không sẵn sàng (scripts/guest.sh check)"
if "$GUEST" run "pidof kis_agent" >/dev/null 2>&1; then
  die "đang có kis_agent chạy trong guest — dừng trước (scripts/stop-agent.sh)"
fi
trap cleanup EXIT
"$GUEST" run "$(cat "$ROOT/scripts/guest/ensure-mounts.sh")" >/dev/null || die "mount trong guest lỗi"
mkdir -p "$OUT"
rm -f "$OUT"/{none,audit,enforce}.{jsonl,steps,router,err} "$OUT"/enforce-bpf-ls.json "$OUT"/policy-*.json "$OUT"/*.kpol

log "đẩy agent + helper -> guest:$D, chroot:$C"
"$GUEST" run "rm -rf '$D' '$CH' && mkdir -p '$D' '$CH'" >/dev/null
for f in kis_agent kis_exec_helper64; do "$GUEST" push "$REL/$f" "$D/$f" >/dev/null; done
"$GUEST" push "$REL/kis_exec_helper32" "$CH/h32" >/dev/null
"$GUEST" run "cd '$D' && chmod 755 kis_agent kis_exec_helper64 && for f in h64 svc64 deny-e clean fakesh; do cp kis_exec_helper64 \$f; chmod 755 \$f; done
cd '$CH' && chmod 755 h32 && for f in svc32 deny-a32; do cp h32 \$f; chmod 755 \$f; done" >/dev/null

read -r -a HTTPD_ARGS <<<"$("$PY" "$ROOT/scripts/py/services.py" args "$ROOT/config/services.json")"
SVC_ARGS="--service svc-test=$D/svc64 --service svc-test32=$C/svc32@$EMUX_FIRMWARE_ROOT ${HTTPD_ARGS[*]}"
"$PY" - "$ROOT/config/services.json" "$OUT/services.json" "$D" "$C" "$EMUX_FIRMWARE_ROOT" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1]))
d, c, fw = sys.argv[3:6]
cfg["services"] = [{"service_id": "svc-test", "exe": f"{d}/svc64", "root": "/"},
                   {"service_id": "svc-test32", "exe": f"{c}/svc32", "root": fw}] + cfg["services"]
json.dump(cfg, open(sys.argv[2], "w"), indent=2)
PY

policy() {
  local mode=$1
  "$PY" - "$ROOT/examples/demo-policy.json" "$ROOT/config/policy.json" "$OUT/policy-$mode.json" \
    "$mode" "$D" "$C" <<'PY'
import json, sys
src, base, out, mode, d, c = sys.argv[1:7]
p = json.loads(open(src).read().replace("@D@", d).replace("@C@", c))
p["global_mode"] = mode
p["rules"] += json.load(open(base))["rules"]
json.dump(p, open(out, "w"), ensure_ascii=False, indent=2)
PY
  "$PY" "$ROOT/scripts/py/policy.py" compile "$OUT/policy-$mode.json" --services "$OUT/services.json" \
    --out "$OUT/$mode.kpol" > "$OUT/$mode.compile.json" || die "policy $mode không biên dịch: $(cat "$OUT/$mode.compile.json")"
  "$GUEST" push "$OUT/$mode.kpol" "$D/$mode.kpol" >/dev/null
}

STEPS=
ROUTER=
router() {
  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://localhost:$PORT/") || code=000
  echo "$code" >> "$ROUTER"
}
step() {
  local n=$1 rc; shift
  echo "step $n" >> "$STEPS"
  "$GUEST" run "cd $D && $* 2>&1" >> "$STEPS" && rc=0 || rc=$?
  echo "rc $n $rc" >> "$STEPS"
  router
}
step_c() {
  local n=$1 rc; shift
  echo "step $n" >> "$STEPS"
  "$GUEST" chroot "cd $C && $* 2>&1" >> "$STEPS" && rc=0 || rc=$?
  echo "rc $n $rc" >> "$STEPS"
  router
}
wait_status() {
  local i
  for i in $(seq 1 "$3"); do
    "$GUEST" run "grep -q '\"status\":\"$2\"' $D/$1.jsonl 2>/dev/null" && return 0
    sleep 1
  done
  return 1
}

run_mode() {
  local mode=$1 pol=""
  if [[ "$mode" != none ]]; then
    policy "$mode"
    pol="--policy $mode.kpol --shell $D/fakesh"
  fi
  log "chế độ $mode: khởi động agent"
  "$GUEST" run "cd $D && rm -rf t && mkdir t && nohup ./kis_agent observe $SVC_ARGS $pol --duration 0 \
--health-interval 10 --seed-delay-ms 500 > $mode.jsonl 2> $mode.err &" >/dev/null
  wait_status "$mode" started 90 || die "$mode: agent không attach sau 90 s ($("$GUEST" run "tail -3 $D/$mode.err"))"
  wait_status "$mode" seeded 90 || die "$mode: agent không seed sau 90 s"
  STEPS="$OUT/$mode.steps"; ROUTER="$OUT/$mode.router"; : > "$STEPS"; : > "$ROUTER"
  router
  step exec-path    ./svc64 tree $D/deny-e
  step connect      ./svc64 connect $NET 7 tcp
  step taint-exec   ./svc64 seq copy=$D/h64:$D/t/x1 fork-exec=$D/t/x1
  step taint-mmap   ./svc64 seq copy=$D/h64:$D/t/m1 mmapx=$D/t/m1
  step shell-listen ./svc64 seq fork-exec=$D/fakesh seq listen=127.0.0.1:0
  step clean        ./svc64 tree $D/clean
  step_c exec-path32 $C/svc32 tree $C/deny-a32
  step_c connect32   $C/svc32 connect $NET 7 tcp
  [[ "$mode" == enforce ]] && "$GUEST" run "$D/kis_agent bpf-ls" > "$OUT/enforce-bpf-ls.json"
  "$GUEST" run "killall -TERM kis_agent 2>/dev/null; true" >/dev/null
  wait_status "$mode" stopped 120 || log "$mode: agent chưa in stopped sau 120 s"
  "$GUEST" pull "$D/$mode.jsonl" "$OUT/$mode.jsonl" >/dev/null
  "$GUEST" pull "$D/$mode.err" "$OUT/$mode.err" >/dev/null || true
  "$GUEST" run "killall -9 svc64 svc32 2>/dev/null; true" >/dev/null
}

for m in none audit enforce; do run_mode "$m"; done

log "bảng so sánh (scripts/py/report.py demo ${OUT#"$ROOT"/})"
if "$PY" "$ROOT/scripts/py/report.py" demo "$OUT" --md "$OUT/demo.md" --csv "$OUT/demo.csv"; then
  log "demo: mọi kịch bản khớp kỳ vọng; bằng chứng ở ${OUT#"$ROOT"/} (report: scripts/py/report.py all)"
else
  die "demo: có kịch bản lệch kỳ vọng (xem trên)"
fi
