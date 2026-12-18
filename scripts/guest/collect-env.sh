# scripts/guest/collect-env.sh — chạy TRONG guest (ngoài chroot) qua `scripts/guest.sh run`.
# POSIX sh cho BusyBox (guest không có `stat`). Không chạy trực tiếp trên WSL2.
# Host chèn trước script này hai biến:
#   KIS_MOUNT=1|0         mount securityfs/tracefs/bpffs nếu chưa có (không bền qua reboot)
#   KIS_FW_ROOT=<đường>   gốc chroot firmware
# Đầu ra: các dòng key=value, dòng cuối `collect.status=ok`.
set -u
: "${KIS_MOUNT:=1}"
: "${KIS_FW_ROOT:?thiếu KIS_FW_ROOT}"

kv() { printf '%s=%s\n' "$1" "$2"; }
sha() { sha256sum "$1" 2>/dev/null | { read -r h _; printf '%s' "${h:-}"; }; }

is_mounted() { # <mountpoint> <fstype>
    while read -r _dev mp fs _rest; do
        [ "$mp" = "$1" ] && [ "$fs" = "$2" ] && return 0
    done < /proc/mounts
    return 1
}

ensure_mount() { # <tên> <fstype> <mountpoint>
    if is_mounted "$3" "$2"; then
        kv "mount.$1" preexisting
    elif [ "$KIS_MOUNT" != 1 ]; then
        kv "mount.$1" skipped
    elif mount -t "$2" "$2" "$3" 2>/dev/null; then
        kv "mount.$1" mounted
    else
        kv "mount.$1" failed
    fi
}

kv uname.r "$(uname -r)"
kv uname.m "$(uname -m)"
kv uname.v "$(uname -v)"
kv uname.a "$(uname -a)"
kv boot_id "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"

# BTF của chính kernel guest (AC-ENV-002, AC-HOST-006)
if [ -r /sys/kernel/btf/vmlinux ]; then
    kv btf.present 1
    kv btf.sha256 "$(sha /sys/kernel/btf/vmlinux)"
    kv btf.size "$(wc -c < /sys/kernel/btf/vmlinux)"
else
    kv btf.present 0
fi

if [ -r /proc/config.gz ]; then
    kv config_gz.present 1
    kv config_gz.sha256 "$(zcat /proc/config.gz | sha256sum | { read -r h _; printf '%s' "$h"; })"
else
    kv config_gz.present 0
fi

ensure_mount securityfs securityfs /sys/kernel/security
ensure_mount tracefs tracefs /sys/kernel/tracing
ensure_mount bpffs bpf /sys/fs/bpf

kv lsm "$(cat /sys/kernel/security/lsm 2>/dev/null)"
is_mounted /sys/fs/bpf bpf && kv bpffs.mounted 1 || kv bpffs.mounted 0

EV=/sys/kernel/tracing/available_events
for e in raw_syscalls:sys_enter raw_syscalls:sys_exit syscalls:sys_enter_execve sched:sched_process_exec; do
    if [ -r "$EV" ] && grep -qFx "$e" "$EV"; then kv "tracing.$e" 1; else kv "tracing.$e" 0; fi
done

for s in kernel/unprivileged_bpf_disabled net/core/bpf_jit_enable kernel/kptr_restrict; do
    kv "sysctl.$(printf '%s' "$s" | tr / .)" "$(cat "/proc/sys/$s" 2>/dev/null)"
done

# Inventory: process có exe dưới gốc firmware mà comm/exe gợi ý httpd.
# Ghi cả ứng viên trùng tên (vd. dhttpd) để host phân loại/loại trừ theo identity.
i=0
for d in /proc/[0-9]*; do
    exe=$(readlink "$d/exe" 2>/dev/null) || continue
    case "$exe" in "$KIS_FW_ROOT"/*) ;; *) continue ;; esac
    comm=$(cat "$d/comm" 2>/dev/null) || continue
    case "$comm $exe" in *httpd*) ;; *) continue ;; esac
    st=$(cat "$d/stat" 2>/dev/null) || continue
    rest=${st##*) }
    set -f; set -- $rest; set +f
    # sau ")": $1=state(f3) $2=ppid(f4) ... $20=starttime(f22)
    p="proc.$i"
    kv "$p.pid" "${d#/proc/}"
    kv "$p.ppid" "${2:-0}"
    kv "$p.starttime" "${20:-0}"
    kv "$p.comm" "$comm"
    kv "$p.exe" "$exe"
    kv "$p.root" "$(readlink "$d/root" 2>/dev/null)"
    kv "$p.cmdline" "$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null | tr -d '\n')"
    kv "$p.exe_sha256" "$(sha "$d/exe")"
    kv "$p.elf_hex" "$(od -An -tx1 -N 52 "$d/exe" 2>/dev/null | tr -d ' \n')"
    i=$((i + 1))
done
kv proc.count "$i"
kv collect.status ok
