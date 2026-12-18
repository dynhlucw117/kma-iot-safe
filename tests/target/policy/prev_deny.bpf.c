// SPDX-License-Identifier: GPL-2.0
/* Test INV-5 (P3-S2): một chương trình BPF-LSM KHÁC trên cùng hook bprm_check_security, từ chối
 * exec đúng một inode bằng -EACCES (khác -EPERM của control.bpf.c để phân biệt ai chặn). Dùng để
 * kiểm allow của policy không bao giờ đè deny của LSM khác, ở cả hai thứ tự attach. */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

const volatile __u64 target_ino = 0;
const volatile __u32 target_dev = 0;	/* s_dev của nhân */
__u64 hits;

SEC("lsm/bprm_check_security")
int BPF_PROG(kis_prev_deny, struct linux_binprm *bprm, int ret)
{
	struct file *f;

	if (ret)
		return ret;
	f = BPF_CORE_READ(bprm, file);
	if (BPF_CORE_READ(f, f_inode, i_ino) != target_ino
	    || BPF_CORE_READ(f, f_inode, i_sb, s_dev) != target_dev)
		return 0;
	__sync_fetch_and_add(&hits, 1);
	return -13;			/* -EACCES */
}
