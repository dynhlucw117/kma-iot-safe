// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "kis_observe.h"
#include "kis_syscalls.h"
#include "kis_lineage.bpf.h"
#include "kis_hdr.bpf.h"
#include "kis_policy.h"

char LICENSE[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, KIS_OBS_RINGBUF);
} events SEC(".maps");

struct pol_exec_inner {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, KIS_POL_EXEC_MAX);
	__uint(key_size, sizeof(struct kis_pol_exec_key));
	__uint(value_size, sizeof(struct kis_pol_val));
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, KIS_POL_SLOTS);
	__type(key, __u32);
	__array(values, struct pol_exec_inner);
} pol_exec SEC(".maps");

struct pol_net_inner {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, KIS_POL_NET_MAX);
	__uint(key_size, sizeof(struct kis_pol_net_key));
	__uint(value_size, sizeof(struct kis_pol_val));
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, KIS_POL_SLOTS);
	__type(key, __u32);
	__array(values, struct pol_net_inner);
} pol_net SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_INODE_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct kis_taint);
} taint SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, KIS_SHELL_MAX);
	__uint(key_size, KIS_SHELL_PATH);
	__uint(value_size, 1);
} bf_shells SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, KIS_POL_M_MAX);
	__type(key, __u32);
	__type(value, __u64);
} pol_metrics SEC(".maps");

__u32 pol_active;

static __always_inline void count(__u32 key)
{
	__u64 *v = bpf_map_lookup_elem(&pol_metrics, &key);

	if (v)
		*v += 1;
}

static __always_inline const struct kis_pol_cand *pick(const struct kis_pol_cand *cs, __u32 st)
{
#define KIS_PICK(i)							\
	if (!cs[i].dec.action)						\
		return NULL;						\
	if ((st & cs[i].req) == cs[i].req && !(st & cs[i].excl))	\
		return &cs[i];
	KIS_PICK(0)
	KIS_PICK(1)
	KIS_PICK(2)
	KIS_PICK(3)
#undef KIS_PICK
	return NULL;
}

static __always_inline int decide(const struct kis_svc_ctx *c, const struct kis_pol_dec *d,
				  __u8 *decision)
{
	*decision = 0;
	if (!d) {
		count(KIS_POL_M_NO_SCOPE);
		return 0;
	}
	if (d->action == KIS_POL_A_DENY) {
		if (d->mode == KIS_POL_M_ENFORCE && c->source != KIS_LIN_SRC_INCOMPLETE) {
			count(KIS_POL_M_DENY);
			*decision = KIS_POL_D_DENY;
			return -KIS_POL_EPERM;
		}
		if (d->mode == KIS_POL_M_ENFORCE)
			count(KIS_POL_M_INCOMPLETE_AUDIT);
		count(KIS_POL_M_WOULD_DENY);
		*decision = KIS_POL_D_WOULD_DENY;
		return 0;
	}
	if (d->action == KIS_POL_A_ALLOW) {
		count(KIS_POL_M_ALLOW);
		if (d->flags & KIS_POL_DF_LOG)
			*decision = KIS_POL_D_ALLOW;
		return 0;
	}
	count(KIS_POL_M_NO_SCOPE);
	return 0;
}

static __always_inline __u8 ev_mode(const struct kis_pol_dec *d, __u8 decision)
{
	return !d || decision == KIS_POL_D_WOULD_DENY ? KIS_POL_M_AUDIT : d->mode;
}

static __always_inline void *active_inner(void *pol, bool *none)
{
	__u32 a = *(volatile __u32 *)&pol_active, slot;

	*none = !a;
	if (!a)
		return NULL;
	slot = (a - 1) & (KIS_POL_SLOTS - 1);
	return bpf_map_lookup_elem(pol, &slot);
}

static __always_inline __u32 target_state(struct inode *inode, __u32 svc_idx, __u32 *tsvc)
{
	struct kis_taint *t = bpf_inode_storage_get(&taint, inode, 0, 0);

	*tsvc = t ? t->svc_mask : 0;
	if (!t || !(t->svc_mask & (1u << (svc_idx & 31))))
		return 0;
	return t->flags & KIS_ST_TAINT_MASK;
}

static __always_inline struct kis_pol_val *obj_lookup(void *inner, struct kis_pol_exec_key *k)
{
	struct kis_pol_exec_key w = { .svc_idx = k->svc_idx, .op = k->op };
	struct kis_pol_val *v = bpf_map_lookup_elem(inner, k);

	if (v)
		return v;
	v = bpf_map_lookup_elem(inner, &w);
	if (v)
		count(KIS_POL_M_WILD);
	return v;
}

static __always_inline void emit_obj(__u32 type, const char *kpath, const struct kis_pol_dec *d,
				     __u32 req, __u8 decision, int ret, const struct kis_pol_exec_key *k,
				     __u32 st, __u32 tsvc, __u32 prot)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct kis_pol_exec_ev *e;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count(KIS_POL_M_EVT_LOST);
		return;
	}
	fill_hdr(&e->h, type, bpf_get_current_pid_tgid(), task_abi(task), -1);
	e->h.ret = ret;
	e->rule_id = d ? d->rule_id : 0;
	e->version = d ? d->version : 0;
	e->decision = decision;
	e->mode = ev_mode(d, decision);
	e->severity = d ? d->severity : 0;
	e->pad = 0;
	e->dev = k->dev;
	e->ino = k->ino;
	e->state = st;
	e->req = d ? req : 0;
	e->taint_svc = tsvc;
	e->prot = prot;
	if (bpf_probe_read_kernel_str(e->path, sizeof(e->path), kpath) < 0)
		e->path[0] = 0;
	bpf_ringbuf_submit(e, 0);
}

static __always_inline int obj_decide(struct kis_svc_ctx *c, struct file *file, __u16 op,
				      __u32 type, const char *kpath, __u32 prot, __u32 *st_out)
{
	struct kis_pol_exec_key k = {};
	const struct kis_pol_cand *cand;
	const struct kis_pol_dec *d;
	struct kis_pol_val *v;
	__u32 st, tsvc;
	void *inner;
	__u8 decision;
	bool none;
	int ret;

	k.ino = BPF_CORE_READ(file, f_inode, i_ino);
	k.dev = BPF_CORE_READ(file, f_inode, i_sb, s_dev);
	k.svc_idx = (__u16)c->service_idx;
	k.op = op;
	st = (c->behavior_flags & KIS_ST_FLAGS_MASK)
	     | target_state(file->f_inode, c->service_idx, &tsvc);
	*st_out = st;

	inner = active_inner(&pol_exec, &none);
	if (none) {
		count(KIS_POL_M_NO_POLICY);
		return 0;
	}
	if (!inner) {
		count(KIS_POL_M_ERR);
		emit_obj(type, kpath, NULL, 0, KIS_POL_D_ERROR_ALLOW, 0, &k, st, tsvc, prot);
		return 0;
	}
	v = obj_lookup(inner, &k);
	if (!v) {
		count(KIS_POL_M_NO_MATCH);
		return 0;
	}
	cand = pick(c->depth ? v->desc : v->root, st);
	d = cand ? &cand->dec : NULL;
	ret = decide(c, d, &decision);
	if (decision)
		emit_obj(type, kpath, d, cand ? cand->req : 0, decision, ret, &k, st, tsvc, prot);
	return ret;
}

static __always_inline struct kis_svc_ctx *svc_task(void)
{
	struct kis_svc_ctx *c = bpf_task_storage_get(&svc_ctx, bpf_get_current_task_btf(), 0, 0);

	if (c && !c->service_idx) {
		count(KIS_POL_M_SVC_NULL);
		return NULL;
	}
	return c;
}

static __always_inline void set_flag(struct kis_svc_ctx *c, __u32 flag)
{
	if (!(c->behavior_flags & flag))
		c->behavior_flags |= flag;
}

static __always_inline bool is_external(__u32 be)
{
	__u32 a = bpf_ntohl(be);
	__u8 o1 = a >> 24, o2 = (a >> 16) & 0xff;

	if (o1 == 0 || o1 == 10 || o1 == 127 || o1 >= 224)
		return false;
	if (o1 == 172 && o2 >= 16 && o2 <= 31)
		return false;
	if (o1 == 192 && o2 == 168)
		return false;
	if (o1 == 169 && o2 == 254)
		return false;
	return true;
}

static __always_inline bool interp_is_shell(struct linux_binprm *bprm)
{
	char buf[KIS_SHELL_PATH] = {};

	if (bpf_probe_read_kernel_str(buf, sizeof(buf), BPF_CORE_READ(bprm, interp)) < 0)
		return false;
	return bpf_map_lookup_elem(&bf_shells, buf) != NULL;
}

static __always_inline void emit_listen(const struct kis_pol_dec *d, __u32 req, __u8 decision,
					int ret, struct sock *sk, __u32 st)
{
	struct kis_pol_net_ev *e;
	__u16 skp;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count(KIS_POL_M_EVT_LOST);
		return;
	}
	skp = sk ? BPF_CORE_READ(sk, sk_protocol) : 0;
	fill_hdr(&e->h, KIS_OBS_POL_LISTEN, bpf_get_current_pid_tgid(),
		 task_abi(bpf_get_current_task_btf()), -1);
	e->h.ret = ret;
	e->rule_id = d ? d->rule_id : 0;
	e->version = d ? d->version : 0;
	e->decision = decision;
	e->mode = ev_mode(d, decision);
	e->severity = d ? d->severity : 0;
	e->proto = skp == KIS_IPPROTO_TCP ? KIS_POL_P_TCP
		   : skp == KIS_IPPROTO_UDP ? KIS_POL_P_UDP : KIS_POL_P_OTHER;
	e->family = KIS_AF_INET;
	e->port = sk ? bpf_htons(BPF_CORE_READ(sk, __sk_common.skc_num)) : 0;
	e->addr = sk ? BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr) : 0;
	e->sk_protocol = skp;
	e->v4mapped = 0;
	e->pad = 0;
	e->state = st;
	e->req = d ? req : 0;
	bpf_ringbuf_submit(e, 0);
}

SEC("lsm/bprm_check_security")
int BPF_PROG(kis_pol_exec, struct linux_binprm *bprm, int ret)
{
	struct kis_svc_ctx *c;
	__u32 st;

	if (ret) {
		count(KIS_POL_M_PREV_RET);
		return ret;
	}
	c = svc_task();
	if (!c)
		return 0;
	ret = obj_decide(c, bprm->file, KIS_POL_OP_EXEC, KIS_OBS_POL_EXEC, bprm->filename, 0, &st);
	if (ret == 0) {
		if (interp_is_shell(bprm))
			set_flag(c, KIS_ST_SPAWNED_SHELL);
		if (st & KIS_ST_TAINT_MASK)
			set_flag(c, KIS_ST_LOADED_TAINTED);
	}
	return ret;
}

SEC("lsm/mmap_file")
int BPF_PROG(kis_pol_mmap, struct file *file, unsigned long reqprot, unsigned long prot,
	     unsigned long flags, int ret)
{
	struct kis_svc_ctx *c;
	__u32 st;

	if (ret) {
		count(KIS_POL_M_PREV_RET);
		return ret;
	}
	if (!file || !(prot & KIS_PROT_EXEC))
		return 0;
	c = svc_task();
	if (!c)
		return 0;
	ret = obj_decide(c, file, KIS_POL_OP_MMAP, KIS_OBS_POL_MMAP,
			 (const char *)BPF_CORE_READ(file, f_path.dentry, d_name.name), (__u32)prot, &st);
	if (ret == 0 && (st & KIS_ST_TAINT_MASK))
		set_flag(c, KIS_ST_LOADED_TAINTED);
	return ret;
}

SEC("lsm/file_open")
int BPF_PROG(kis_taint_open, struct file *file, int ret)
{
	struct kis_svc_ctx *c;
	struct kis_taint *t;
	__u32 bit;

	if (ret) {
		count(KIS_POL_M_PREV_RET);
		return ret;
	}
	if (!(file->f_mode & KIS_FMODE_WRITE)
	    || (file->f_inode->i_mode & KIS_S_IFMT) != KIS_S_IFREG)
		return 0;
	c = bpf_task_storage_get(&svc_ctx, bpf_get_current_task_btf(), 0, 0);
	if (!c || !c->service_idx)
		return 0;
	t = bpf_inode_storage_get(&taint, file->f_inode, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!t) {
		count(KIS_POL_M_TAINT_FAIL);
		return 0;
	}
	bit = 1u << (c->service_idx & 31);
	if ((t->flags & KIS_ST_TAINT_WRITTEN) && (t->svc_mask & bit)) {
		count(KIS_POL_M_TAINT_AGAIN);
		return 0;
	}
	if (!t->first_ns)
		t->first_ns = bpf_ktime_get_ns();
	t->svc_mask |= bit;
	t->flags |= KIS_ST_TAINT_WRITTEN;
	count(KIS_POL_M_TAINT_NEW);
	return 0;
}

static __always_inline void emit_net(const struct kis_pol_dec *d, __u32 req, __u8 decision,
				     int ret, const struct kis_pol_net_key *k, __u16 family, __u16 skp,
				     __u8 mapped, __u32 st)
{
	struct kis_pol_net_ev *e;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count(KIS_POL_M_EVT_LOST);
		return;
	}
	fill_hdr(&e->h, KIS_OBS_POL_NET, bpf_get_current_pid_tgid(),
		 task_abi(bpf_get_current_task_btf()), -1);
	e->h.ret = ret;
	e->rule_id = d ? d->rule_id : 0;
	e->version = d ? d->version : 0;
	e->decision = decision;
	e->mode = ev_mode(d, decision);
	e->severity = d ? d->severity : 0;
	e->proto = k->proto;
	e->family = family;
	e->port = k->port;
	e->addr = k->addr;
	e->sk_protocol = skp;
	e->v4mapped = mapped;
	e->pad = 0;
	e->state = st;
	e->req = d ? req : 0;
	bpf_ringbuf_submit(e, 0);
}

SEC("lsm/socket_connect")
int BPF_PROG(kis_pol_connect, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
	struct kis_pol_net_key k = {};
	const struct kis_pol_cand *cand;
	const struct kis_pol_dec *d;
	struct kis_pol_val *v;
	struct kis_svc_ctx *c;
	__u32 st;
	union {
		struct sockaddr_in v4;
		struct sockaddr_in6 v6;
	} sa = {};
	__u16 family, skp, port;
	__u8 decision, mapped = 0;
	void *inner;
	bool none;

	if (ret) {
		count(KIS_POL_M_PREV_RET);
		return ret;
	}
	c = svc_task();
	if (!c)
		return 0;
	if (addrlen < (int)sizeof(__u16) || bpf_probe_read_kernel(&sa, sizeof(sa), address)) {
		count(KIS_POL_M_NET_SHORT);
		emit_net(NULL, 0, KIS_POL_D_ERROR_ALLOW, 0, &k, 0, 0, 0, 0);
		return 0;
	}
	family = sa.v4.sin_family;
	if (family == KIS_AF_INET) {
		if (addrlen < (int)sizeof(struct sockaddr_in))
			goto short_addr;
		k.addr = sa.v4.sin_addr.s_addr;
		port = sa.v4.sin_port;
	} else if (family == KIS_AF_INET6) {
		if (addrlen < 24)
			goto short_addr;
		if (sa.v6.sin6_addr.in6_u.u6_addr32[0] || sa.v6.sin6_addr.in6_u.u6_addr32[1]
		    || sa.v6.sin6_addr.in6_u.u6_addr32[2] != bpf_htonl(0xffff)) {
			count(KIS_POL_M_NET_V6_SKIP);
			return 0;
		}
		k.addr = sa.v6.sin6_addr.in6_u.u6_addr32[3];
		port = sa.v6.sin6_port;
		mapped = 1;
	} else {
		return 0;
	}
	skp = BPF_CORE_READ(sock, sk, sk_protocol);
	k.prefixlen = KIS_POL_NET_FIXED_BITS + 32;
	k.svc_idx = (__u8)c->service_idx;
	k.proto = skp == KIS_IPPROTO_TCP ? KIS_POL_P_TCP
		  : skp == KIS_IPPROTO_UDP ? KIS_POL_P_UDP : KIS_POL_P_OTHER;
	k.port = port;
	st = c->behavior_flags & KIS_ST_FLAGS_MASK;
	if (is_external(k.addr))
		set_flag(c, KIS_ST_CONNECTED_EXTERNAL);

	inner = active_inner(&pol_net, &none);
	if (none) {
		count(KIS_POL_M_NO_POLICY);
		return 0;
	}
	if (!inner) {
		count(KIS_POL_M_ERR);
		emit_net(NULL, 0, KIS_POL_D_ERROR_ALLOW, 0, &k, family, skp, mapped, st);
		return 0;
	}
	v = bpf_map_lookup_elem(inner, &k);
	if (!v) {
		k.port = 0;
		v = bpf_map_lookup_elem(inner, &k);
		k.port = port;
	}
	if (!v) {
		count(KIS_POL_M_NO_MATCH);
		return 0;
	}
	cand = pick(c->depth ? v->desc : v->root, st);
	d = cand ? &cand->dec : NULL;
	ret = decide(c, d, &decision);
	if (decision)
		emit_net(d, cand ? cand->req : 0, decision, ret, &k, family, skp, mapped, st);
	return ret;
short_addr:
	count(KIS_POL_M_NET_SHORT);
	emit_net(NULL, 0, KIS_POL_D_ERROR_ALLOW, 0, &k, family, 0, 0, 0);
	return 0;
}

SEC("lsm/socket_listen")
int BPF_PROG(kis_pol_listen, struct socket *sock, int backlog, int ret)
{
	struct kis_pol_exec_key k = {};
	const struct kis_pol_cand *cand;
	struct kis_pol_val *v;
	struct kis_svc_ctx *c;
	struct sock *sk;
	__u32 st;
	__u8 decision;
	void *inner;
	bool none;

	if (ret) {
		count(KIS_POL_M_PREV_RET);
		return ret;
	}
	c = svc_task();
	if (!c)
		return 0;
	k.svc_idx = (__u16)c->service_idx;
	k.op = KIS_POL_OP_LISTEN;
	st = c->behavior_flags & KIS_ST_FLAGS_MASK;
	sk = BPF_CORE_READ(sock, sk);

	inner = active_inner(&pol_exec, &none);
	if (none) {
		count(KIS_POL_M_NO_POLICY);
		goto flag;
	}
	if (!inner) {
		count(KIS_POL_M_ERR);
		emit_listen(NULL, 0, KIS_POL_D_ERROR_ALLOW, 0, sk, st);
		goto flag;
	}
	v = obj_lookup(inner, &k);
	if (!v) {
		count(KIS_POL_M_NO_MATCH);
		goto flag;
	}
	cand = pick(c->depth ? v->desc : v->root, st);
	ret = decide(c, cand ? &cand->dec : NULL, &decision);
	if (decision)
		emit_listen(cand ? &cand->dec : NULL, cand ? cand->req : 0, decision, ret, sk, st);
flag:
	if (ret == 0)
		set_flag(c, KIS_ST_BOUND_LISTEN);
	return ret;
}
