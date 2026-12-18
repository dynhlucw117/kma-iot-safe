#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"

AGENT="$GUEST_INSTALL/kis_agent"
POLICY="${1:-$ROOT/config/policy.json}"
need_venv
"$GUEST" check --no-btf
[[ -f "$POLICY" ]] || die "không có file policy '$POLICY'"
pid=$("$GUEST" run "p=\$(cat '$GUEST_RUN/agent.pid' 2>/dev/null) && [ -n \"\$p\" ] && [ \"\$(readlink /proc/\$p/exe)\" = '$AGENT' ] && echo \$p" || true)
[[ -n "$pid" ]] || die "agent không chạy (chạy scripts/start-agent.sh trước)"

mkdir -p "$BUILD_DIR/evidence"
"$PY" "$ROOT/scripts/py/policy.py" compile "$POLICY" --services "$ROOT/config/services.json" \
  --out "$BUILD_DIR/evidence/reload.kpol" || die "$POLICY không biên dịch được"
"$GUEST" push "$BUILD_DIR/evidence/reload.kpol" "$GUEST_RUN/policy.kpol" >/dev/null

before=$("$GUEST" run "grep -c policy_deployment '$GUEST_RUN/observe.jsonl' 2>/dev/null || echo 0")
log "SIGHUP agent pid $pid (policy từ ${POLICY#"$ROOT"/})"
"$GUEST" run "kill -HUP $pid"
for _ in $(seq 1 30); do
  now=$("$GUEST" run "grep -c policy_deployment '$GUEST_RUN/observe.jsonl' 2>/dev/null || echo 0")
  if (( now > before )); then
    last=$("$GUEST" run "grep policy_deployment '$GUEST_RUN/observe.jsonl' | tail -1")
    st=$("$PY" -c 'import json,sys
p = json.loads(sys.argv[1])["policy"]
e = p.get("error") or {}
msg = "{} v={} active={}".format(p["status"], p["version"], p["active_version"])
if e:
    msg += " error={}: {}".format(e.get("code"), e.get("detail"))
print(msg)' "$last")
    log "policy_deployment: $st"
    [[ "$st" == activated* ]] && exit 0 || die "policy bị từ chối: $st"
  fi
  sleep 1
done
die "agent không in policy_deployment sau 30 s"
