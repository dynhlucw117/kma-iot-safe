# scripts/guest/ensure-mounts.sh — mount securityfs/tracefs/bpffs nếu chưa có (S6)
# POSIX sh cho BusyBox guest; host gửi nội dung file qua `guest.sh run`. Idempotent:
# chạy lại không mount chồng. Mount không bền qua reboot guest nên start-agent và
# test.sh target gọi lại mỗi lần. In `mount.<tên>=preexisting|mounted|failed`;
# exit 1 nếu có mount thất bại.
is_mounted() { # <mountpoint> <fstype>
    while read -r _dev mp fs _rest; do
        [ "$mp" = "$1" ] && [ "$fs" = "$2" ] && return 0
    done < /proc/mounts
    return 1
}
kis_mount_rc=0
ensure_mount() { # <tên> <fstype> <mountpoint>
    if is_mounted "$3" "$2"; then
        echo "mount.$1=preexisting"
    elif mount -t "$2" "$2" "$3" 2>/dev/null; then
        echo "mount.$1=mounted"
    else
        echo "mount.$1=failed"
        kis_mount_rc=1
    fi
}
ensure_mount securityfs securityfs /sys/kernel/security
ensure_mount tracefs tracefs /sys/kernel/tracing
ensure_mount bpffs bpf /sys/fs/bpf
[ "$kis_mount_rc" = 0 ]
