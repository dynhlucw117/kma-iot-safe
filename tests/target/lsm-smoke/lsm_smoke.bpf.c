// SPDX-License-Identifier: GPL-2.0
/* Smoke regression lsm/bprm_check_security (Phase 0 S3), port từ smoke build #1.
 *
 * Kiểm soát: chỉ khớp khi tgid gọi execve đã được loader arm VÀ file đang exec có
 * (dev, ino) đúng target test (bprm->file là đối tượng nhân đã resolve — quy tắc 15/21),
 * nên busybox, /bin/sh hay binary hệ thống không bao giờ khớp.
 *
 * ABI: hook chạy TRƯỚC load_elf_binary nên current vẫn là ảnh của caller; TIF_32BIT ở
 * đây là ABI của task GỌI execve, không phải của file đích (docs/03 §3). */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "lsm_smoke.h"

char LICENSE[] SEC("license") = "GPL";

/* arch/arm64/include/asm/thread_info.h (6.6.86): TIF_32BIT = 22 */
#define KIS_TIF_32BIT 22

/* (dev, ino) của target test; loader đặt trước khi load */
const volatile __u32 target_dev = 0;
const volatile __u64 target_ino = 0;

/* Rỗng trừ khi loader đang thử chính tiến trình con của nó */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, struct smoke_policy);
} targets SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 64 * 1024);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} lost SEC(".maps");

SEC("lsm/bprm_check_security")
int BPF_PROG(kis_smoke_exec, struct linux_binprm *bprm, int ret)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	struct smoke_policy *pol = bpf_map_lookup_elem(&targets, &tgid);
	struct task_struct *task;
	struct smoke_event *e;
	__u64 ino;
	__u32 dev;
	int result = ret;

	if (!pol)
		return ret;
	ino = BPF_CORE_READ(bprm, file, f_inode, i_ino);
	dev = BPF_CORE_READ(bprm, file, f_inode, i_sb, s_dev);
	if (ino != target_ino || dev != target_dev)
		return ret;

	/* INV-5: giữ nguyên từ chối của chương trình LSM trước */
	if (!ret && pol->mode == SMOKE_DENY)
		result = -SMOKE_EPERM;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (e) {
		task = bpf_get_current_task_btf();
		__builtin_memset(e, 0, sizeof(*e));
		e->monotonic_ns = bpf_ktime_get_ns();
		e->ino = ino;
		e->dev = dev;
		e->tgid = tgid;
		e->mode = pol->mode;
		e->rule_id = pol->rule_id;
		e->policy_version = pol->policy_version;
		e->previous_ret = ret;
		e->hook_ret = result;
		e->abi = (BPF_CORE_READ(task, thread_info.flags) & (1UL << KIS_TIF_32BIT))
			 ? SMOKE_ABI_ARM32 : SMOKE_ABI_AARCH64;
		bpf_get_current_comm(e->comm, sizeof(e->comm));
		bpf_ringbuf_submit(e, 0);
	} else {
		__u32 zero = 0;
		__u64 *n = bpf_map_lookup_elem(&lost, &zero);

		if (n)
			__sync_fetch_and_add(n, 1);
	}
	/* Gửi event không được đổi quyết định */
	return result;
}
