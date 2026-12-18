#ifndef KIS_HDR_BPF_H
#define KIS_HDR_BPF_H

static __always_inline __u32 task_abi(struct task_struct *task)
{
	return (BPF_CORE_READ(task, thread_info.flags) & (1UL << KIS_TIF_32BIT))
	       ? KIS_OBS_ABI_ARM32 : KIS_OBS_ABI_AARCH64;
}

static __always_inline void fill_hdr(struct kis_obs_hdr *h, __u32 type, __u64 pid_tgid,
				     __u32 abi, __s32 nr)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct kis_svc_ctx *s = bpf_task_storage_get(&svc_ctx, task, 0, 0);
	__u64 ug = bpf_get_current_uid_gid();

	h->ts_ns = bpf_ktime_get_ns();
	h->ret = 0;
	h->type = type;
	h->abi = abi;
	h->nr = nr;
	h->pid = (__u32)pid_tgid;
	h->tgid = pid_tgid >> 32;
	h->ppid = BPF_CORE_READ(task, real_parent, tgid);
	h->uid = (__u32)ug;
	h->gid = ug >> 32;
	h->flags = 0;
	h->pad = 0;
	bpf_get_current_comm(h->comm, sizeof(h->comm));
	h->start_ns = BPF_CORE_READ(task, group_leader, start_boottime);
	if (s) {
		h->root_start_ns = s->root_start_ns;
		h->svc_idx = s->service_idx;
		h->root_tgid = s->root_tgid;
		h->depth = s->depth;
		h->origin = s->origin;
		h->source = s->source;
		h->bflags = s->behavior_flags;
	} else {
		h->root_start_ns = 0;
		h->svc_idx = 0;
		h->root_tgid = 0;
		h->depth = 0;
		h->origin = 0;
		h->source = 0;
		h->bflags = 0;
	}
}

#endif
