// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "kis_lineage.bpf.h"

char LICENSE[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, KIS_LIN_SVC_MAX);
	__type(key, struct kis_svc_key);
	__type(value, struct kis_svc_root);
} svc_roots SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, KIS_SEED_MAX);
	__type(key, struct kis_seed_key);
	__type(value, struct kis_svc_ctx);
} seed_decisions SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, KIS_LIN_M_MAX);
	__type(key, __u32);
	__type(value, __u64);
} lin_metrics SEC(".maps");

static __always_inline void count(__u32 key)
{
	__u64 *v = bpf_map_lookup_elem(&lin_metrics, &key);

	if (v)
		*v += 1;
}

SEC("lsm/task_alloc")
int BPF_PROG(kis_lin_task_alloc, struct task_struct *task, unsigned long clone_flags, int ret)
{
	struct kis_svc_ctx *parent, *c, v;

	if (ret)
		return ret;
	parent = bpf_task_storage_get(&svc_ctx, bpf_get_current_task_btf(), 0, 0);
	if (!parent)
		return 0;
	v = *parent;
	if (!(clone_flags & KIS_CLONE_THREAD)) {
		if (v.depth < 0xffff)
			v.depth++;
		v.origin = KIS_LIN_O_FORK;
	}
	c = bpf_task_storage_get(&svc_ctx, task, &v, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!c) {
		count(KIS_LIN_M_CREATE_FAIL);
		return 0;
	}
	count(KIS_LIN_M_FORK);
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(kis_lin_exec, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
	struct kis_svc_key k = {};
	struct kis_svc_root *r;
	struct kis_svc_ctx v = {}, *c;
	struct inode *ri;
	struct file *f;

	f = BPF_CORE_READ(bprm, file);
	if (!f)
		return 0;
	k.ino = BPF_CORE_READ(f, f_inode, i_ino);
	k.dev = BPF_CORE_READ(f, f_inode, i_sb, s_dev);
	r = bpf_map_lookup_elem(&svc_roots, &k);
	if (!r)
		return 0;
	if (bpf_task_storage_get(&svc_ctx, p, 0, 0)) {
		count(KIS_LIN_M_EXEC_KEEP);
		return 0;
	}
	ri = BPF_CORE_READ(p, fs, root.dentry, d_inode);
	if (!ri || BPF_CORE_READ(ri, i_ino) != r->root_ino
	    || BPF_CORE_READ(ri, i_sb, s_dev) != r->root_dev) {
		count(KIS_LIN_M_ROOT_MISMATCH);
		return 0;
	}
	v.service_idx = r->service_idx;
	v.root_tgid = BPF_CORE_READ(p, tgid);
	v.root_start_ns = BPF_CORE_READ(p, group_leader, start_boottime);
	v.origin = KIS_LIN_O_EXEC;
	v.source = KIS_LIN_SRC_LIVE;
	c = bpf_task_storage_get(&svc_ctx, p, &v, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!c) {
		count(KIS_LIN_M_CREATE_FAIL);
		return 0;
	}
	count(KIS_LIN_M_EXEC_ROOT);
	return 0;
}

#define KIS_PF_EXITING	0x00000004
#define KIS_PF_KTHREAD	0x00200000

__u64 seed_created;
__u64 seed_already;
__u64 seed_race_lost;

SEC("iter/task")
int kis_seed_dump(struct bpf_iter__task *ctx)
{
	struct task_struct *t = ctx->task;
	struct kis_seed_rec r = {};
	struct kis_svc_ctx *c;
	struct inode *ri;
	struct file *exe;
	unsigned int fl;

	if (!t)
		return 0;
	r.tid = BPF_CORE_READ(t, pid);
	r.tgid = BPF_CORE_READ(t, tgid);
	r.start_ns = BPF_CORE_READ(t, group_leader, start_boottime);
	r.ppid = BPF_CORE_READ(t, real_parent, tgid);
	r.parent_start_ns = BPF_CORE_READ(t, real_parent, group_leader, start_boottime);
	r.self_exec_id = BPF_CORE_READ(t, self_exec_id);
	r.parent_exec_id = BPF_CORE_READ(t, parent_exec_id);
	r.sid = BPF_CORE_READ(t, signal, pids[PIDTYPE_SID], numbers[0].nr);
	if (BPF_CORE_READ(t, signal, leader))
		r.flags |= KIS_SEED_F_SESS_LEADER;
	fl = BPF_CORE_READ(t, flags);
	if (fl & KIS_PF_KTHREAD)
		r.flags |= KIS_SEED_F_KTHREAD;
	if (fl & KIS_PF_EXITING)
		r.flags |= KIS_SEED_F_EXITING;
	exe = BPF_CORE_READ(t, mm, exe_file);
	if (exe) {
		r.exe_ino = BPF_CORE_READ(exe, f_inode, i_ino);
		r.exe_dev = BPF_CORE_READ(exe, f_inode, i_sb, s_dev);
	} else {
		r.flags |= KIS_SEED_F_EXE_ERR;
	}
	ri = BPF_CORE_READ(t, fs, root.dentry, d_inode);
	if (ri) {
		r.root_ino = BPF_CORE_READ(ri, i_ino);
		r.root_dev = BPF_CORE_READ(ri, i_sb, s_dev);
	} else {
		r.flags |= KIS_SEED_F_ROOT_ERR;
	}
	c = bpf_task_storage_get(&svc_ctx, t, 0, 0);
	if (c) {
		r.cur = *c;
		r.flags |= KIS_SEED_F_LABELED;
	}
	BPF_CORE_READ_INTO(&r.comm, t, comm);
	bpf_seq_write(ctx->meta->seq, &r, sizeof(r));
	return 0;
}

SEC("iter/task")
int kis_seed_apply(struct bpf_iter__task *ctx)
{
	struct task_struct *t = ctx->task;
	struct kis_seed_key k = {};
	struct kis_svc_ctx *d, v;

	if (!t)
		return 0;
	k.start_ns = BPF_CORE_READ(t, group_leader, start_boottime);
	k.tgid = BPF_CORE_READ(t, tgid);
	d = bpf_map_lookup_elem(&seed_decisions, &k);
	if (!d)
		return 0;
	if (bpf_task_storage_get(&svc_ctx, t, 0, 0)) {
		__sync_fetch_and_add(&seed_already, 1);
		return 0;
	}
	v = *d;
	if (bpf_task_storage_get(&svc_ctx, t, &v, BPF_LOCAL_STORAGE_GET_F_CREATE)) {
		__sync_fetch_and_add(&seed_created, 1);
		count(KIS_LIN_M_SEED_CREATED);
	} else
		__sync_fetch_and_add(&seed_race_lost, 1);
	return 0;
}

SEC("tp_btf/sched_process_free")
int BPF_PROG(kis_lin_free, struct task_struct *p)
{
	if (bpf_task_storage_get(&svc_ctx, p, 0, 0))
		count(KIS_LIN_M_FREED);
	return 0;
}
