#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"

REL="$BUILD_DIR/release"
META="$BUILD_DIR/metadata.json"
check_install_dir
[[ -f "$REL/kis_agent" && -f "$REL/SHA256SUMS" && -f "$META" ]] \
  || die "chưa build — chạy scripts/build-bpf.sh && scripts/build-agent.sh"
(cd "$REL" && sha256sum --quiet -c SHA256SUMS) || die "build/release lệch SHA256SUMS — build lại"

"$GUEST" check
need_kb=$(( $(wc -c < "$REL/kis_agent") * 2 / 1024 ))
parent=$(dirname "$GUEST_INSTALL")
free_kb=$("$GUEST" run "df -k '$parent' 2>/dev/null | awk 'NR==2 {print \$4}'")
[[ "$free_kb" =~ ^[0-9]+$ && $free_kb -ge $need_kb ]] \
  || die "không đủ chỗ ở $parent (còn ${free_kb:-?} KB, cần $need_kb KB) — đặt KMA_IOT_SAFE_GUEST_DIR trên NFS /emux"
"$GUEST" run "mkdir -p '$GUEST_INSTALL'" || die "không tạo được $GUEST_INSTALL trong guest"

files=(kis_agent SHA256SUMS metadata.json)
src() { [[ $1 == metadata.json ]] && echo "$META" || echo "$REL/$1"; }

log "đẩy ${files[*]} -> guest:$GUEST_INSTALL (*.new)"
for f in "${files[@]}"; do
  "$GUEST" push "$(src "$f")" "$GUEST_INSTALL/$f.new" >/dev/null
  want=$(sha256sum "$(src "$f")" | cut -d' ' -f1)
  got=$("$GUEST" run "sha256sum '$GUEST_INSTALL/$f.new'" | cut -d' ' -f1)
  if [[ "$want" != "$got" ]]; then
    "$GUEST" run "rm -f '$GUEST_INSTALL'/*.new" || true
    die "sha256 $f trong guest lệch (${got:0:12}… != ${want:0:12}…) — giữ bản đã cài"
  fi
done

rev=$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))["git_rev"])' "$META")
agent_sha=$(sha256sum "$REL/kis_agent" | cut -d' ' -f1)
"$GUEST" run "cd '$GUEST_INSTALL' && chmod 755 kis_agent.new && for f in ${files[*]}; do mv -f \$f.new \$f; done
cat > DEPLOYED <<EOD
git_rev=$rev
kis_agent_sha256=$agent_sha
deployed_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
kernel_release=$EXPECT_KERNEL
EOD"

out=$("$GUEST" run "'$GUEST_INSTALL/kis_agent' version") || die "kis_agent version lỗi: $out"
grep -q '"kernel_match":true' <<<"$out" \
  || die "kis_agent đã cài báo kernel không khớp: $out"
log "OK: $GUEST_INSTALL/kis_agent ($rev, ${agent_sha:0:12}…), kernel $EXPECT_KERNEL"
