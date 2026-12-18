// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "kis_probe.h"

char LICENSE[] SEC("license") = "GPL";

const volatile __u32 probe_tgid = 0;
const volatile __u64 target_ino = 0;

__u64 rb_sent = 0;
__u64 ts_value = 0;
__u64 is_set = 0;
__u64 is_seen = 0;
__u64 rawtp_hits = 0;

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4096);
} rb SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u64);
} tstore SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_INODE_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u64);
} istore SEC(".maps");

static __always_inline bool is_target(struct file *file)
{
	return (__u32)(bpf_get_current_pid_tgid() >> 32) == probe_tgid &&
	       file->f_inode->i_ino == target_ino;
}

SEC("lsm/file_open")
int BPF_PROG(kis_f_ringbuf, struct file *file, int ret)
{
	struct kis_feat_rec *r;

	if (!is_target(file))
		return ret;
	r = bpf_ringbuf_reserve(&rb, sizeof(*r), 0);
	if (r) {
		r->ino = file->f_inode->i_ino;
		r->tgid = probe_tgid;
		r->magic = (unsigned int)KIS_FEAT_INODE_MAGIC;
		bpf_ringbuf_submit(r, 0);
		__sync_fetch_and_add(&rb_sent, 1);
	}
	return ret;
}

SEC("lsm/file_open")
int BPF_PROG(kis_f_tstore, struct file *file, int ret)
{
	__u64 *v;

	if (!is_target(file))
		return ret;
	v = bpf_task_storage_get(&tstore, bpf_get_current_task_btf(), 0,
				 BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (v) {
		*v += 1;
		ts_value = *v;
	}
	return ret;
}

SEC("lsm/file_open")
int BPF_PROG(kis_f_istore, struct file *file, int ret)
{
	__u64 *v;

	if (!is_target(file))
		return ret;
	v = bpf_inode_storage_get(&istore, file->f_inode, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (v) {
		if (*v == KIS_FEAT_INODE_MAGIC) {
			__sync_fetch_and_add(&is_seen, 1);
		} else {
			*v = KIS_FEAT_INODE_MAGIC;
			__sync_fetch_and_add(&is_set, 1);
		}
	}
	return ret;
}

SEC("iter/task")
int kis_f_iter(struct bpf_iter__task *ctx)
{
	struct task_struct *task = ctx->task;

	if (!task)
		return 0;
	BPF_SEQ_PRINTF(ctx->meta->seq, "%d %d\n", task->tgid, task->pid);
	return 0;
}

SEC("raw_tp/sys_enter")
int kis_f_rawtp(void *ctx)
{
	if ((__u32)(bpf_get_current_pid_tgid() >> 32) == probe_tgid)
		__sync_fetch_and_add(&rawtp_hits, 1);
	return 0;
}
