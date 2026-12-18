#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"

AGENT="$GUEST_INSTALL/kis_agent"
CLOCK_MAX_SKEW=60
check_install_dir
need_venv
"$GUEST" check
"$GUEST" run "test -x '$AGENT'" || die "chưa deploy — chạy scripts/deploy-agent.sh"
"$GUEST" run "mkdir -p '$GUEST_RUN'"

log "mount securityfs/tracefs/bpffs"
"$GUEST" run "$(cat "$ROOT/scripts/guest/ensure-mounts.sh")" | sed 's/^/    /' \
  || die "mount trong guest lỗi"

host_now=$(date +%s)
guest_now=$("$GUEST" run 'date +%s')
skew=$(( guest_now - host_now ))
if (( skew > CLOCK_MAX_SKEW || skew < -CLOCK_MAX_SKEW )); then
  before=$("$GUEST" run 'date -u +%Y-%m-%dT%H:%M:%SZ')
  host_now=$(date +%s)
  "$GUEST" run "date -u -s @$host_now >/dev/null 2>&1 || date -u -s '$(date -u -d @"$host_now" '+%Y-%m-%d %H:%M:%S')' >/dev/null" \
    || die "không đặt được giờ guest"
  after=$("$GUEST" run 'date -u +%Y-%m-%dT%H:%M:%SZ')
  log "đồng hồ guest lệch ${skew}s: $before -> $after (theo WSL2)"
  "$GUEST" run "echo '$(date -u +%Y-%m-%dT%H:%M:%SZ) set skew=${skew}s before=$before after=$after' >> '$GUEST_RUN/clock.log'"
else
  log "đồng hồ guest lệch ${skew}s (≤ ${CLOCK_MAX_SKEW}s) — giữ nguyên"
fi

out=$("$GUEST" run "'$AGENT' version") || die "kis_agent version lỗi: $out"
grep -q '"kernel_match":true' <<<"$out" || die "agent đã cài không khớp kernel: $out"

if "$GUEST" run "p=\$(cat '$GUEST_RUN/agent.pid' 2>/dev/null) && [ -n \"\$p\" ] && [ \"\$(readlink /proc/\$p/exe)\" = '$AGENT' ]"; then
  log "agent đang chạy (pid $("$GUEST" run "cat '$GUEST_RUN/agent.pid'")) — không khởi động lại"
  exit 0
fi

svc_args=$("$PY" "$ROOT/scripts/py/services.py" args "$ROOT/config/services.json") \
  || die "config/services.json không hợp lệ"

pol_arg=""
if [[ -f "$ROOT/config/policy.json" ]]; then
  mkdir -p "$BUILD_DIR/evidence"
  "$PY" "$ROOT/scripts/py/policy.py" compile "$ROOT/config/policy.json" \
    --services "$ROOT/config/services.json" --out "$BUILD_DIR/evidence/active.kpol" \
    || die "config/policy.json không biên dịch được"
  "$GUEST" push "$BUILD_DIR/evidence/active.kpol" "$GUEST_RUN/policy.kpol" >/dev/null
  pol_arg="--policy $GUEST_RUN/policy.kpol"
  log "policy: $(jq -r .policy_version "$ROOT/config/policy.json" 2>/dev/null || echo ?) từ config/policy.json"
fi
log "khởi động observe lineage: $svc_args $pol_arg (max-events $KIS_AGENT_MAX_EVENTS)"
"$GUEST" run "cd '$GUEST_RUN' || exit 1
nohup '$AGENT' observe $svc_args $pol_arg \
  --duration 0 --syscalls default --health-interval 10 \
  --max-events $KIS_AGENT_MAX_EVENTS > observe.jsonl 2> agent.err &
echo \$! > agent.pid"
for _ in $(seq 1 60); do
  if "$GUEST" run "grep -q '\"status\":\"started\"' '$GUEST_RUN/observe.jsonl' 2>/dev/null"; then
    log "OK: agent pid $("$GUEST" run "cat '$GUEST_RUN/agent.pid'"), log guest:$GUEST_RUN/observe.jsonl"
    exit 0
  fi
  if "$GUEST" run "grep -q '\"status\":\"target_unresolved\"' '$GUEST_RUN/observe.jsonl' 2>/dev/null"; then
    die "không resolve được httpd: $("$GUEST" run "tail -1 '$GUEST_RUN/observe.jsonl'")"
  fi
  sleep 1
done
"$GUEST" run "tail -5 '$GUEST_RUN/agent.err'" || true
die "agent không attach sau 60 s"
