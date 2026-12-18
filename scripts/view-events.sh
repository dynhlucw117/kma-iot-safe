#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"
need_venv

SRC="$GUEST_RUN/observe.jsonl"
FOLLOW=0
INTERVAL=2
while [[ $# -gt 0 ]]; do
  case "$1" in
    --src) SRC=${2:?thiếu đường dẫn}; shift 2 ;;
    --follow) FOLLOW=1; shift ;;
    --interval) INTERVAL=${2:?thiếu số giây}; shift 2 ;;
    --) shift; break ;;
    *) die "tham số lạ '$1' (tham số cho viewer đặt sau --)" ;;
  esac
done
VIEW="$ROOT/scripts/py/kis_view.py"
LIVE="$BUILD_DIR/evidence/live-observe.jsonl"
mkdir -p "$(dirname "$LIVE")"

if (( ! FOLLOW )); then
  "$GUEST" pull "$SRC" "$LIVE" >/dev/null || die "không kéo được guest:$SRC"
  exec "$PY" "$VIEW" "$LIVE" "$@"
fi

: > "$LIVE"
tmp=$(mktemp "$BUILD_DIR/evidence/.live-pull.XXXXXX")
"$PY" "$VIEW" "$LIVE" --follow "$@" &
vpid=$!
stop_viewer() { kill -TERM "$vpid" 2>/dev/null || true; }
trap 'stop_viewer; wait "$vpid" 2>/dev/null; rm -f "$tmp"; exit 130' INT TERM
trap 'rm -f "$tmp"' EXIT

have=0
while kill -0 "$vpid" 2>/dev/null; do
  if "$GUEST" pull "$SRC" "$tmp" >/dev/null 2>&1; then
    size=$(wc -c < "$tmp")
    if (( size < have )); then
      : > "$LIVE"
      have=0
    fi
    if (( size > have )); then
      tail -c +$((have + 1)) "$tmp" >> "$LIVE"
      have=$size
    fi
  fi
  sleep "$INTERVAL"
done
wait "$vpid"
