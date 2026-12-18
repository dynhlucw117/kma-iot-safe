// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "kis_probe.h"

char LICENSE[] SEC("license") = "GPL";

const volatile __u32 probe_tgid = 0;
__u64 hits[KIS_PH_MAX] = {};

static __always_inline void count(int i)
{
	struct task_struct *t = bpf_get_current_task_btf();
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;

	if (tgid != probe_tgid && BPF_CORE_READ(t, real_parent, tgid) != (int)probe_tgid)
		return;
	if (i >= 0 && i < KIS_PH_MAX)
		__sync_fetch_and_add(&hits[i], 1);
}

SEC("lsm/bprm_check_security")
int BPF_PROG(kis_p_bprm, struct linux_binprm *bprm, int ret)
{
	count(KIS_PH_BPRM_CHECK_SECURITY);
	return ret;
}

SEC("lsm/file_open")
int BPF_PROG(kis_p_file_open, struct file *file, int ret)
{
	count(KIS_PH_FILE_OPEN);
	return ret;
}

SEC("lsm/socket_connect")
int BPF_PROG(kis_p_connect, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
	count(KIS_PH_SOCKET_CONNECT);
	return ret;
}

SEC("lsm/socket_bind")
int BPF_PROG(kis_p_bind, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
	count(KIS_PH_SOCKET_BIND);
	return ret;
}

SEC("lsm/socket_listen")
int BPF_PROG(kis_p_listen, struct socket *sock, int backlog, int ret)
{
	count(KIS_PH_SOCKET_LISTEN);
	return ret;
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(kis_p_sendmsg, struct socket *sock, struct msghdr *msg, int size, int ret)
{
	count(KIS_PH_SOCKET_SENDMSG);
	return ret;
}

SEC("lsm/mmap_file")
int BPF_PROG(kis_p_mmap_file, struct file *file, unsigned long reqprot, unsigned long prot,
	     unsigned long flags, int ret)
{
	count(KIS_PH_MMAP_FILE);
	return ret;
}

SEC("lsm/file_mprotect")
int BPF_PROG(kis_p_mprotect, struct vm_area_struct *vma, unsigned long reqprot,
	     unsigned long prot, int ret)
{
	count(KIS_PH_FILE_MPROTECT);
	return ret;
}

SEC("lsm/kernel_read_file")
int BPF_PROG(kis_p_kread, struct file *file, enum kernel_read_file_id id, bool contents, int ret)
{
	count(KIS_PH_KERNEL_READ_FILE);
	return ret;
}

SEC("lsm/kernel_load_data")
int BPF_PROG(kis_p_kload, enum kernel_load_data_id id, bool contents, int ret)
{
	count(KIS_PH_KERNEL_LOAD_DATA);
	return ret;
}

SEC("lsm/task_kill")
int BPF_PROG(kis_p_task_kill, struct task_struct *p, struct kernel_siginfo *info, int sig,
	     const struct cred *cred, int ret)
{
	count(KIS_PH_TASK_KILL);
	return ret;
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(kis_p_ptrace, struct task_struct *child, unsigned int mode, int ret)
{
	count(KIS_PH_PTRACE_ACCESS_CHECK);
	return ret;
}

SEC("lsm/bpf")
int BPF_PROG(kis_p_bpf, int cmd, union bpf_attr *attr, unsigned int size, int ret)
{
	count(KIS_PH_BPF);
	return ret;
}

SEC("lsm/task_alloc")
int BPF_PROG(kis_p_task_alloc, struct task_struct *task, unsigned long clone_flags, int ret)
{
	count(KIS_PH_TASK_ALLOC);
	return ret;
}
