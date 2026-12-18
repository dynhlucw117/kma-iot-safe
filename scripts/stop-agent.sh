#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"

AGENT="$GUEST_INSTALL/kis_agent"
"$GUEST" check --no-btf

pid=$("$GUEST" run "p=\$(cat '$GUEST_RUN/agent.pid' 2>/dev/null) && [ -n \"\$p\" ] && [ \"\$(readlink /proc/\$p/exe)\" = '$AGENT' ] && echo \$p" || true)
if [[ -z "$pid" ]]; then
  log "agent không chạy"
  "$GUEST" run "rm -f '$GUEST_RUN/agent.pid'" || true
else
  log "SIGTERM agent pid $pid"
  "$GUEST" run "kill -TERM $pid"
  stopped=0
  for _ in $(seq 1 20); do
    "$GUEST" run "[ -d /proc/$pid ]" || { stopped=1; break; }
    sleep 1
  done
  if (( ! stopped )); then
    "$GUEST" run "kill -KILL $pid" || true
    log "CẢNH BÁO: agent không thoát sau 20 s -> SIGKILL (không có event stopped)"
  fi
  "$GUEST" run "rm -f '$GUEST_RUN/agent.pid'"
  last=$("$GUEST" run "tail -1 '$GUEST_RUN/observe.jsonl' 2>/dev/null" || true)
  grep -q '"status":"stopped"' <<<"$last" \
    && log "event stopped: $(grep -o '"metrics":{[^}]*}' <<<"$last") $(grep -o '"census":{"tasks":[0-9]*,"procs":[0-9]*' <<<"$last")} $(grep -o '"reason":"[a-z_]*"' <<<"$last")"
fi

out=$("$GUEST" run "'$AGENT' bpf-ls" 2>/dev/null) || die "kis_agent bpf-ls lỗi"
left=$("$PY" -c 'import json,sys
d = json.loads(sys.argv[1])
ids = {p["id"] for p in d["progs"] if p["name"].startswith("kis")}
print(len(ids) + len([l for l in d["links"] if l["prog_id"] in ids]))' "$out")
[[ "$left" == 0 ]] || die "còn $left prog/link kis* trong nhân sau khi dừng agent"
log "OK: không còn prog/link kis* trong nhân"
