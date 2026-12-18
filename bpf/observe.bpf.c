// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "kis_observe.h"
#include "kis_syscalls.h"
#include "kis_lineage.bpf.h"
#include "kis_hdr.bpf.h"

char LICENSE[] SEC("license") = "GPL";

const volatile __u32 filter_mode = KIS_OBS_FILTER_WATCH;
const volatile __u32 self_tgid = 0;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, KIS_OBS_WATCH_MAX);
	__type(key, __u32);
	__type(value, __u32);
} watch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, KIS_OBS_SEL_MAX);
	__type(key, __u32);
	__type(value, struct kis_obs_sel);
} sel SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, KIS_OBS_CORR_MAX);
	__type(key, __u32);
	__type(value, struct kis_obs_corr);
} corr SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, KIS_OBS_PEND_MAX);
	__type(key, __u32);
	__type(value, struct kis_obs_pend);
} pend SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct kis_obs_pend);
} scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, KIS_OBS_RINGBUF);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, KIS_OBS_M_MAX);
	__type(key, __u32);
	__type(value, __u64);
} metrics SEC(".maps");

static __always_inline void count(__u32 key)
{
	__u64 *v = bpf_map_lookup_elem(&metrics, &key);

	if (v)
		*v += 1;
}

static __always_inline __u64 cur_tstart(void)
{
	return BPF_CORE_READ(bpf_get_current_task_btf(), start_boottime);
}

static __always_inline bool selected(__u32 abi, __s32 nr)
{
	__u32 k = abi == KIS_OBS_ABI_ARM32 ? KIS_OBS_SEL_ARM32 : KIS_OBS_SEL_AARCH64;
	struct kis_obs_sel *s = bpf_map_lookup_elem(&sel, &k);
	__u32 n, w;

	if (!s || nr < 0)
		return false;
	if (nr >= KIS_OBS_SEL_BITS)
		return s->other;
	n = (__u32)nr;
	w = n >> 6;
	barrier_var(w);
	w &= KIS_OBS_SEL_WORDS - 1;
	return (s->bits[w] >> (n & 63)) & 1;
}

static __always_inline bool watched(__u32 tgid)
{
	if (filter_mode == KIS_OBS_FILTER_LINEAGE)
		return tgid != self_tgid &&
		       bpf_task_storage_get(&svc_ctx, bpf_get_current_task_btf(), 0, 0);
	return bpf_map_lookup_elem(&watch, &tgid);
}

static __always_inline void fill_ancestors(struct kis_obs_exec *e)
{
	struct task_struct *t = bpf_get_current_task_btf();
	__u32 i, tg;

	e->anc_n = 0;
	for (i = 0; i < KIS_OBS_ANC; i++) {
		t = BPF_CORE_READ(t, real_parent);
		if (!t)
			break;
		tg = BPF_CORE_READ(t, tgid);
		e->anc_tgid[i] = tg;
		BPF_CORE_READ_STR_INTO(&e->anc_comm[i], t, comm);
		e->anc_n = i + 1;
		if (tg <= 1)
			break;
	}
}

static __always_inline int argv_ptr(__u64 argv, __u32 i, bool compat, __u64 *out)
{
	__u32 p32 = 0;

	*out = 0;
	if (compat) {
		if (bpf_probe_read_user(&p32, sizeof(p32), (void *)(argv + i * 4)))
			return -1;
		*out = p32;
		return 0;
	}
	return bpf_probe_read_user(out, sizeof(*out), (void *)(argv + i * 8)) ? -1 : 0;
}

static __always_inline void emit_exec(struct pt_regs *regs, __u64 pid_tgid, __u32 abi,
				      __s32 nr, bool at)
{
	bool compat = abi == KIS_OBS_ABI_ARM32;
	__u64 mask = compat ? 0xffffffffULL : ~0ULL;
	struct kis_obs_exec *e;
	__u64 fname, argv, p, off = 0, o, room;
	__u32 i;
	long n;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count(KIS_OBS_M_LOST);
		return;
	}
	fill_hdr(&e->h, KIS_OBS_EXEC, pid_tgid, abi, nr);
	fill_ancestors(e);
	e->argc = 0;
	e->args_len = 0;
	e->fname[0] = 0;
	e->args[0] = 0;

	if (at) {
		fname = BPF_CORE_READ(regs, regs[1]) & mask;
		argv = BPF_CORE_READ(regs, regs[2]) & mask;
	} else {
		fname = BPF_CORE_READ(regs, orig_x0) & mask;
		argv = BPF_CORE_READ(regs, regs[1]) & mask;
	}

	n = bpf_probe_read_user_str(e->fname, sizeof(e->fname), (void *)fname);
	if (n < 0) {
		e->h.flags |= KIS_OBS_F_READ_ERR;
		e->fname[0] = 0;
	} else if (n == sizeof(e->fname)) {
		e->h.flags |= KIS_OBS_F_FNAME_TRUNC;
	}

	for (i = 0; i < KIS_OBS_ARGC; i++) {
		if (argv_ptr(argv, i, compat, &p)) {
			e->h.flags |= KIS_OBS_F_READ_ERR;
			break;
		}
		if (!p)
			break;
		if (off >= KIS_OBS_ARGS) {
			e->h.flags |= KIS_OBS_F_TRUNC;
			break;
		}
		o = off;
		barrier_var(o);
		o &= KIS_OBS_ARGS - 1;
		room = KIS_OBS_ARGS - o;
		if (room > KIS_OBS_ARG)
			room = KIS_OBS_ARG;
		n = bpf_probe_read_user_str(&e->args[o], room, (void *)p);
		if (n <= 0) {
			e->h.flags |= KIS_OBS_F_READ_ERR;
			break;
		}
		if (n >= room)
			e->h.flags |= KIS_OBS_F_TRUNC;
		off += n;
		e->argc = i + 1;
	}
	if (i == KIS_OBS_ARGC && !(e->h.flags & KIS_OBS_F_READ_ERR)) {
		if (argv_ptr(argv, KIS_OBS_ARGC, compat, &p) == 0 && p)
			e->h.flags |= KIS_OBS_F_TRUNC;
	}
	e->args_len = (__u32)off;
	if (e->h.flags & KIS_OBS_F_READ_ERR)
		count(KIS_OBS_M_READ_ERR);
	bpf_ringbuf_submit(e, 0);
}

static __always_inline void emit_proc_exit(struct pt_regs *regs, __u64 pid_tgid, __u32 abi,
					   __s32 nr)
{
	struct kis_obs_hdr *h = bpf_ringbuf_reserve(&events, sizeof(*h), 0);

	if (!h) {
		count(KIS_OBS_M_LOST);
		return;
	}
	fill_hdr(h, KIS_OBS_PROC_EXIT, pid_tgid, abi, nr);
	h->ret = (__s32)BPF_CORE_READ(regs, orig_x0);
	bpf_ringbuf_submit(h, 0);
}

static __always_inline __u32 open_variant(__u32 abi, __s32 nr)
{
	if (abi == KIS_OBS_ABI_ARM32) {
		if (nr == KIS_NR_A32_open)
			return KIS_OBS_OPEN;
		if (nr == KIS_NR_A32_creat)
			return KIS_OBS_CREAT;
		if (nr == KIS_NR_A32_openat)
			return KIS_OBS_OPENAT;
		if (nr == KIS_NR_A32_openat2)
			return KIS_OBS_OPENAT2;
		return 0;
	}
	if (nr == KIS_NR_A64_openat)
		return KIS_OBS_OPENAT;
	if (nr == KIS_NR_A64_openat2)
		return KIS_OBS_OPENAT2;
	return 0;
}

static __always_inline bool is_exec_nr(__u32 abi, __s32 nr)
{
	return abi == KIS_OBS_ABI_ARM32 ? nr == KIS_NR_A32_execve || nr == KIS_NR_A32_execveat
					: nr == KIS_NR_A64_execve || nr == KIS_NR_A64_execveat;
}

static __always_inline void stash_open(struct pt_regs *regs, __u32 tid, __u32 abi,
				       __u32 variant)
{
	__u64 mask = abi == KIS_OBS_ABI_ARM32 ? 0xffffffffULL : ~0ULL;
	__u64 a0 = BPF_CORE_READ(regs, orig_x0), a1 = BPF_CORE_READ(regs, regs[1]);
	__u64 a2 = BPF_CORE_READ(regs, regs[2]), a3 = BPF_CORE_READ(regs, regs[3]);
	struct kis_obs_pend *p;
	__u64 how[2];
	__u32 zero = 0;
	long n;

	p = bpf_map_lookup_elem(&scratch, &zero);
	if (!p)
		return;
	p->pflags = 0;
	p->tstart = cur_tstart();
	p->variant = variant;
	p->dfd = KIS_AT_FDCWD;
	p->mode = 0;
	p->flags = 0;
	if (variant == KIS_OBS_OPEN) {
		p->uptr = a0 & mask;
		p->flags = a1 & 0xffffffffULL;
		p->mode = a2;
	} else if (variant == KIS_OBS_CREAT) {
		p->uptr = a0 & mask;
		p->flags = KIS_O_CREAT | KIS_O_WRONLY | KIS_O_TRUNC;
		p->mode = a1;
	} else {
		p->dfd = (__s32)a0;
		p->uptr = a1 & mask;
		if (variant == KIS_OBS_OPENAT) {
			p->flags = a2 & 0xffffffffULL;
			p->mode = a3;
		} else if (!bpf_probe_read_user(how, sizeof(how), (void *)(a2 & mask))) {
			p->flags = how[0];
			p->mode = how[1];
		} else {
			p->pflags |= KIS_OBS_F_HOW_ERR;
		}
	}
	n = bpf_probe_read_user_str(p->path, sizeof(p->path), (void *)p->uptr);
	if (n < 0) {
		p->pflags |= KIS_OBS_F_READ_ERR;
		p->path[0] = 0;
	} else if (n == sizeof(p->path)) {
		p->pflags |= KIS_OBS_F_FNAME_TRUNC;
	}
	bpf_map_update_elem(&pend, &tid, p, BPF_ANY);
}

static __always_inline struct kis_obs_pend *pend_of(__u32 tid)
{
	struct kis_obs_pend *p = bpf_map_lookup_elem(&pend, &tid);

	if (!p) {
		count(KIS_OBS_M_PEND_MISS);
		return NULL;
	}
	if (p->tstart != cur_tstart()) {
		count(KIS_OBS_M_PEND_STALE);
		bpf_map_delete_elem(&pend, &tid);
		return NULL;
	}
	return p;
}

static __always_inline struct file *fd_file(__s64 fd)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct fdtable *fdt = BPF_CORE_READ(task, files, fdt);
	struct file **fda;
	struct file *f = NULL;
	unsigned int max;

	if (!fdt || fd < 0)
		return NULL;
	max = BPF_CORE_READ(fdt, max_fds);
	fda = BPF_CORE_READ(fdt, fd);
	if (!fda || fd >= max)
		return NULL;
	if (bpf_probe_read_kernel(&f, sizeof(f), &fda[fd]))
		return NULL;
	return f;
}

static __always_inline int file_of_fd(__s64 fd, __u64 *ino, __u32 *dev, __u32 *fmode)
{
	struct file *f = fd_file(fd);

	if (!f)
		return -1;
	*ino = BPF_CORE_READ(f, f_inode, i_ino);
	*dev = BPF_CORE_READ(f, f_inode, i_sb, s_dev);
	*fmode = BPF_CORE_READ(f, f_mode);
	return 0;
}

static __always_inline bool emit_file(__u64 pid_tgid, __u32 tid, struct kis_obs_corr *c,
				      __s64 ret)
{
	struct kis_obs_pend *p = pend_of(tid);
	struct kis_obs_file *e;
	long n;

	if (!p)
		return false;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count(KIS_OBS_M_LOST);
		bpf_map_delete_elem(&pend, &tid);
		return true;
	}
	fill_hdr(&e->h, KIS_OBS_FILE, pid_tgid, c->abi, c->nr);
	e->h.ret = ret;
	e->h.flags = p->pflags;
	e->flags = p->flags;
	e->dfd = p->dfd;
	e->mode = p->mode;
	e->variant = p->variant;
	e->ino = 0;
	e->dev = 0;
	e->f_mode = 0;
	e->pad = 0;
	if (p->pflags & KIS_OBS_F_READ_ERR) {
		n = bpf_probe_read_user_str(e->path, sizeof(e->path), (void *)p->uptr);
		if (n >= 0) {
			e->h.flags &= ~KIS_OBS_F_READ_ERR;
			e->h.flags |= KIS_OBS_F_PATH_RETRY;
			if (n == sizeof(e->path))
				e->h.flags |= KIS_OBS_F_FNAME_TRUNC;
			count(KIS_OBS_M_PATH_RETRY_OK);
		} else {
			e->path[0] = 0;
			count(KIS_OBS_M_READ_ERR);
		}
	} else {
		__builtin_memcpy(e->path, p->path, sizeof(e->path));
	}
	if (ret >= 0) {
		if (file_of_fd(ret, &e->ino, &e->dev, &e->f_mode) == 0) {
			e->h.flags |= KIS_OBS_F_HAS_FILE;
		} else {
			e->h.flags |= KIS_OBS_F_FD_ERR;
			count(KIS_OBS_M_FD_ERR);
		}
	}
	bpf_ringbuf_submit(e, 0);
	bpf_map_delete_elem(&pend, &tid);
	return true;
}

static __always_inline __u32 net_variant(__u32 abi, __s32 nr)
{
	if (abi == KIS_OBS_ABI_ARM32) {
		if (nr == KIS_NR_A32_socket)
			return KIS_OBS_N_SOCKET;
		if (nr == KIS_NR_A32_bind)
			return KIS_OBS_N_BIND;
		if (nr == KIS_NR_A32_connect)
			return KIS_OBS_N_CONNECT;
		if (nr == KIS_NR_A32_listen)
			return KIS_OBS_N_LISTEN;
		if (nr == KIS_NR_A32_accept)
			return KIS_OBS_N_ACCEPT;
		if (nr == KIS_NR_A32_accept4)
			return KIS_OBS_N_ACCEPT4;
		if (nr == KIS_NR_A32_sendto)
			return KIS_OBS_N_SENDTO;
		if (nr == KIS_NR_A32_sendmsg)
			return KIS_OBS_N_SENDMSG;
		if (nr == KIS_NR_A32_sendmmsg)
			return KIS_OBS_N_SENDMMSG;
		return 0;
	}
	if (nr == KIS_NR_A64_socket)
		return KIS_OBS_N_SOCKET;
	if (nr == KIS_NR_A64_bind)
		return KIS_OBS_N_BIND;
	if (nr == KIS_NR_A64_connect)
		return KIS_OBS_N_CONNECT;
	if (nr == KIS_NR_A64_listen)
		return KIS_OBS_N_LISTEN;
	if (nr == KIS_NR_A64_accept)
		return KIS_OBS_N_ACCEPT;
	if (nr == KIS_NR_A64_accept4)
		return KIS_OBS_N_ACCEPT4;
	if (nr == KIS_NR_A64_sendto)
		return KIS_OBS_N_SENDTO;
	if (nr == KIS_NR_A64_sendmsg)
		return KIS_OBS_N_SENDMSG;
	if (nr == KIS_NR_A64_sendmmsg)
		return KIS_OBS_N_SENDMMSG;
	return 0;
}

static __always_inline long read_sa(void *dst, __u64 uptr, __u32 len)
{
	__u32 n = len;

	if (n < 2)
		return 0;
	if (n > KIS_OBS_SA_MAX)
		n = KIS_OBS_SA_MAX;
	barrier_var(n);
	n &= 127;
	if (n > KIS_OBS_SA_MAX)
		n = KIS_OBS_SA_MAX;
	if (bpf_probe_read_user(dst, n, (void *)uptr))
		return -1;
	return n;
}

static __always_inline void stash_net(struct pt_regs *regs, __u32 tid, __u32 abi,
				      __u32 variant)
{
	bool compat = abi == KIS_OBS_ABI_ARM32;
	__u64 mask = compat ? 0xffffffffULL : ~0ULL;
	__u64 a0 = BPF_CORE_READ(regs, orig_x0), a1 = BPF_CORE_READ(regs, regs[1]);
	__u64 a2 = BPF_CORE_READ(regs, regs[2]), a3 = BPF_CORE_READ(regs, regs[3]);
	struct kis_obs_pend *p;
	__u32 zero = 0, hdr32[2];
	__u64 hdr64[2], msg;
	long n;

	p = bpf_map_lookup_elem(&scratch, &zero);
	if (!p)
		return;
	p->pflags = 0;
	p->tstart = cur_tstart();
	p->variant = variant;
	p->dfd = (__s32)a0;
	p->mode = 0;
	p->flags = 0;
	p->salen = 0;
	p->uptr = 0;
	p->aux[0] = 0;
	p->aux[1] = 0;
	p->aux[2] = 0;
	if (variant == KIS_OBS_N_SOCKET) {
		p->dfd = -1;
		p->aux[0] = a0;
		p->aux[1] = a1;
		p->aux[2] = a2;
	} else if (variant == KIS_OBS_N_BIND || variant == KIS_OBS_N_CONNECT) {
		p->uptr = a1 & mask;
		p->mode = a2 & 0xffffffffULL;
	} else if (variant == KIS_OBS_N_LISTEN) {
		p->aux[0] = a1;
	} else if (variant == KIS_OBS_N_SENDTO) {
		p->flags = a3 & 0xffffffffULL;
		p->uptr = BPF_CORE_READ(regs, regs[4]) & mask;
		p->mode = BPF_CORE_READ(regs, regs[5]) & 0xffffffffULL;
		if (!p->uptr)
			p->pflags |= KIS_OBS_F_NODEST;
	} else if (variant == KIS_OBS_N_SENDMSG || variant == KIS_OBS_N_SENDMMSG) {
		msg = a1 & mask;
		if (variant == KIS_OBS_N_SENDMMSG) {
			p->aux[0] = a2;
			p->flags = a3 & 0xffffffffULL;
		} else {
			p->flags = a2 & 0xffffffffULL;
		}
		if (compat) {
			if (bpf_probe_read_user(hdr32, sizeof(hdr32), (void *)msg)) {
				p->pflags |= KIS_OBS_F_READ_ERR;
			} else {
				p->uptr = hdr32[0];
				p->mode = hdr32[1];
			}
		} else {
			if (bpf_probe_read_user(hdr64, sizeof(hdr64), (void *)msg)) {
				p->pflags |= KIS_OBS_F_READ_ERR;
			} else {
				p->uptr = hdr64[0];
				p->mode = (__u32)hdr64[1];
			}
		}
		if (!(p->pflags & KIS_OBS_F_READ_ERR) && !p->uptr)
			p->pflags |= KIS_OBS_F_NODEST;
	}
	if (p->uptr && !(p->pflags & KIS_OBS_F_NODEST)) {
		if (p->mode > KIS_OBS_SA_MAX)
			p->pflags |= KIS_OBS_F_SA_TRUNC;
		n = read_sa(p->path, p->uptr, p->mode);
		if (n < 0)
			p->pflags |= KIS_OBS_F_READ_ERR;
		else
			p->salen = n;
	}
	bpf_map_update_elem(&pend, &tid, p, BPF_ANY);
}

static __always_inline int sock_of_fd(__s64 fd, struct kis_obs_net *e)
{
	struct file *f = fd_file(fd);
	struct socket *so;
	struct sock *sk;
	__u32 a4;
	__u16 m;

	if (!f)
		return -1;
	m = BPF_CORE_READ(f, f_inode, i_mode);
	if ((m & 0170000) != 0140000)
		return -1;
	so = (struct socket *)BPF_CORE_READ(f, private_data);
	if (!so)
		return -1;
	sk = BPF_CORE_READ(so, sk);
	if (!sk)
		return -1;
	e->sk_family = BPF_CORE_READ(sk, __sk_common.skc_family);
	e->sk_type = BPF_CORE_READ(sk, sk_type);
	e->sk_protocol = BPF_CORE_READ(sk, sk_protocol);
	e->lport = BPF_CORE_READ(sk, __sk_common.skc_num);
	e->rport = BPF_CORE_READ(sk, __sk_common.skc_dport);
	if (e->sk_family == 2) {
		a4 = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
		__builtin_memcpy(e->laddr, &a4, 4);
		a4 = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		__builtin_memcpy(e->raddr, &a4, 4);
	} else if (e->sk_family == 10) {
		BPF_CORE_READ_INTO(&e->laddr, sk, __sk_common.skc_v6_rcv_saddr);
		BPF_CORE_READ_INTO(&e->raddr, sk, __sk_common.skc_v6_daddr);
	}
	return 0;
}

static __always_inline bool emit_net(__u64 pid_tgid, __u32 tid, struct kis_obs_corr *c,
				     __s64 ret)
{
	struct kis_obs_pend *p = pend_of(tid);
	struct kis_obs_net *e;
	__s64 fd;
	long n;

	if (!p)
		return false;
	if (p->pflags & KIS_OBS_F_NODEST) {
		count(KIS_OBS_M_SEND_NODEST);
		bpf_map_delete_elem(&pend, &tid);
		return true;
	}
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count(KIS_OBS_M_LOST);
		bpf_map_delete_elem(&pend, &tid);
		return true;
	}
	fill_hdr(&e->h, KIS_OBS_NET, pid_tgid, c->abi, c->nr);
	e->h.ret = ret;
	e->h.flags = p->pflags;
	e->fd = p->dfd;
	e->variant = p->variant;
	e->salen = p->salen;
	e->aux[0] = p->aux[0];
	e->aux[1] = p->aux[1];
	e->aux[2] = p->aux[2];
	e->sk_family = 0;
	e->sk_type = 0;
	e->sk_protocol = 0;
	e->lport = 0;
	e->rport = 0;
	e->pad16 = 0;
	__builtin_memset(e->laddr, 0, sizeof(e->laddr));
	__builtin_memset(e->raddr, 0, sizeof(e->raddr));
	if ((p->pflags & KIS_OBS_F_READ_ERR) && p->uptr) {
		__builtin_memset(e->sa, 0, sizeof(e->sa));
		n = read_sa(e->sa, p->uptr, p->mode);
		if (n > 0) {
			e->h.flags &= ~KIS_OBS_F_READ_ERR;
			e->h.flags |= KIS_OBS_F_ADDR_RETRY;
			e->salen = n;
			count(KIS_OBS_M_ADDR_RETRY_OK);
		} else {
			count(KIS_OBS_M_READ_ERR);
		}
	} else if (p->salen) {
		__builtin_memcpy(e->sa, p->path, sizeof(e->sa));
	} else {
		__builtin_memset(e->sa, 0, sizeof(e->sa));
		if (p->pflags & KIS_OBS_F_READ_ERR)
			count(KIS_OBS_M_READ_ERR);
	}
	if (p->variant == KIS_OBS_N_SOCKET || p->variant == KIS_OBS_N_ACCEPT ||
	    p->variant == KIS_OBS_N_ACCEPT4)
		fd = ret;
	else
		fd = p->dfd;
	if (fd >= 0) {
		if (sock_of_fd(fd, e) == 0)
			e->h.flags |= KIS_OBS_F_SOCK;
		else if (ret >= 0)
			e->h.flags |= KIS_OBS_F_SOCK_ERR;
	}
	bpf_ringbuf_submit(e, 0);
	bpf_map_delete_elem(&pend, &tid);
	return true;
}

static __always_inline void emit_exec_exit(__u64 pid_tgid, struct kis_obs_corr *c)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct kis_obs_exec_exit *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	struct file *f;

	if (!e) {
		count(KIS_OBS_M_LOST);
		return;
	}
	fill_hdr(&e->h, KIS_OBS_EXEC_EXIT, pid_tgid, c->abi, c->nr);
	e->h.ret = 0;
	e->image_abi = task_abi(task);
	e->ino = 0;
	e->dev = 0;
	f = BPF_CORE_READ(task, mm, exe_file);
	if (f) {
		e->ino = BPF_CORE_READ(f, f_inode, i_ino);
		e->dev = BPF_CORE_READ(f, f_inode, i_sb, s_dev);
		e->h.flags |= KIS_OBS_F_HAS_FILE;
	}
	bpf_ringbuf_submit(e, 0);
}

SEC("raw_tp/sys_enter")
int kis_obs_enter(struct bpf_raw_tracepoint_args *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = pid_tgid >> 32, tid = (__u32)pid_tgid;
	struct kis_obs_corr c;
	bool is_exit, is_exec, at;
	__u32 variant;
	__s32 nr;

	if (!watched(tgid))
		return 0;

	nr = (__s32)ctx->args[1];
	c.abi = task_abi(bpf_get_current_task_btf());
	c.nr = nr;
	c.ts_ns = bpf_ktime_get_ns();
	c.tstart = cur_tstart();

	if (c.abi == KIS_OBS_ABI_ARM32) {
		is_exit = nr == KIS_NR_A32_exit || nr == KIS_NR_A32_exit_group;
		is_exec = nr == KIS_NR_A32_execve || nr == KIS_NR_A32_execveat;
		at = nr == KIS_NR_A32_execveat;
	} else {
		is_exit = nr == KIS_NR_A64_exit || nr == KIS_NR_A64_exit_group;
		is_exec = nr == KIS_NR_A64_execve || nr == KIS_NR_A64_execveat;
		at = nr == KIS_NR_A64_execveat;
	}
	if (is_exec) {
		emit_exec((struct pt_regs *)ctx->args[0], pid_tgid, c.abi, nr, at);
	} else {
		if (!selected(c.abi, nr))
			return 0;
		if (is_exit) {
			emit_proc_exit((struct pt_regs *)ctx->args[0], pid_tgid, c.abi, nr);
			return 0;
		}
		variant = open_variant(c.abi, nr);
		if (variant) {
			stash_open((struct pt_regs *)ctx->args[0], tid, c.abi, variant);
		} else {
			variant = net_variant(c.abi, nr);
			if (variant)
				stash_net((struct pt_regs *)ctx->args[0], tid, c.abi, variant);
		}
	}
	bpf_map_update_elem(&corr, &tid, &c, BPF_ANY);
	return 0;
}

SEC("raw_tp/sys_exit")
int kis_obs_exit(struct bpf_raw_tracepoint_args *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = pid_tgid >> 32, tid = (__u32)pid_tgid;
	struct kis_obs_corr *c;
	struct kis_obs_hdr *h;
	__s64 ret;

	if (!watched(tgid))
		return 0;

	c = bpf_map_lookup_elem(&corr, &tid);
	if (c && c->tstart != cur_tstart()) {
		count(KIS_OBS_M_CORR_STALE);
		bpf_map_delete_elem(&corr, &tid);
		c = NULL;
	}
	if (!c) {
		struct pt_regs *regs = (struct pt_regs *)ctx->args[0];

		if (selected(task_abi(bpf_get_current_task_btf()), BPF_CORE_READ(regs, syscallno)))
			count(KIS_OBS_M_NO_ENTRY);
		return 0;
	}
	ret = (__s64)ctx->args[1];
	if (open_variant(c->abi, c->nr)) {
		if (emit_file(pid_tgid, tid, c, ret))
			goto done;
	} else if (net_variant(c->abi, c->nr)) {
		if (emit_net(pid_tgid, tid, c, ret))
			goto done;
	} else if (ret == 0 && is_exec_nr(c->abi, c->nr)) {
		emit_exec_exit(pid_tgid, c);
		goto done;
	}
	h = bpf_ringbuf_reserve(&events, sizeof(*h), 0);
	if (h) {
		fill_hdr(h, KIS_OBS_SYS_EXIT, pid_tgid, c->abi, c->nr);
		h->ret = ret;
		bpf_ringbuf_submit(h, 0);
	} else {
		count(KIS_OBS_M_LOST);
	}
done:
	bpf_map_delete_elem(&corr, &tid);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(kis_obs_pexit, struct task_struct *p)
{
	struct kis_obs_task_exit *e;
	struct task_struct *gx;
	__u32 tgid = BPF_CORE_READ(p, tgid);

	if (BPF_CORE_READ(p, pid) != tgid || tgid == self_tgid)
		return 0;
	if (filter_mode != KIS_OBS_FILTER_LINEAGE || !bpf_task_storage_get(&svc_ctx, p, 0, 0))
		return 0;
	gx = BPF_CORE_READ(p, signal, group_exec_task);
	if (gx && gx != p) {
		count(KIS_OBS_M_EXIT_DETHREAD);
		return 0;
	}
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count(KIS_OBS_M_LOST);
		return 0;
	}
	fill_hdr(&e->h, KIS_OBS_TASK_EXIT, bpf_get_current_pid_tgid(), task_abi(p), -1);
	e->exit_code = BPF_CORE_READ(p, exit_code);
	e->group_dead = BPF_CORE_READ(p, signal, live.counter) == 0;
	bpf_ringbuf_submit(e, 0);
	return 0;
}
