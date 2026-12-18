#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include "seed.h"

_Static_assert(sizeof(struct kis_seed_rec) == 120, "kis_seed_rec phải khớp layout BPF");

enum p_state {
	P_SKIP = 0,
	P_NONE,
	P_LABEL,
	P_DEFER,
	P_SESSION,
};

struct proc {
	const struct kis_seed_rec *rep;
	__u64 start_ns;
	__u32 tgid;
	bool exiting;
	enum p_state state;
	struct kis_svc_ctx ctx;
	__u32 reason;
	__u32 fallback;
	bool live_skip;
};

struct seed_tab {
	struct proc *p;
	size_t n;
};

static int rec_cmp(const void *a, const void *b)
{
	const struct kis_seed_rec *x = *(const struct kis_seed_rec *const *)a;
	const struct kis_seed_rec *y = *(const struct kis_seed_rec *const *)b;

	if (x->tgid != y->tgid)
		return x->tgid < y->tgid ? -1 : 1;
	if (x->start_ns != y->start_ns)
		return x->start_ns < y->start_ns ? -1 : 1;
	if (x->tid != y->tid)
		return x->tid < y->tid ? -1 : 1;
	return 0;
}

static struct proc *find_proc(const struct seed_tab *t, __u32 tgid, __u64 start_ns)
{
	size_t lo = 0, hi = t->n;

	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		const struct proc *m = &t->p[mid];

		if (m->tgid == tgid && m->start_ns == start_ns)
			return &t->p[mid];
		if (m->tgid < tgid || (m->tgid == tgid && m->start_ns < start_ns))
			lo = mid + 1;
		else
			hi = mid;
	}
	return NULL;
}

static struct proc *find_leader(const struct seed_tab *t, __u32 sid, __u64 start_ns)
{
	for (size_t i = 0; i < t->n; i++) {
		struct proc *l = &t->p[i];

		if (l->tgid == sid && (l->rep->flags & KIS_SEED_F_SESS_LEADER)
		    && l->rep->sid == sid && l->start_ns <= start_ns)
			return l;
	}
	return NULL;
}

static bool is_kthread(const struct proc *p)
{
	return p->rep->flags & KIS_SEED_F_KTHREAD;
}

static bool read_err(const struct proc *p)
{
	return p->rep->flags & (KIS_SEED_F_EXE_ERR | KIS_SEED_F_ROOT_ERR);
}

static bool labeled(const struct proc *p)
{
	return p->rep->flags & KIS_SEED_F_LABELED;
}

static __u32 match(const struct proc *p, const struct kis_seed_svc *svc, size_t nsvc)
{
	const struct kis_seed_rec *r = p->rep;

	for (size_t i = 0; i < nsvc; i++)
		if (svc[i].key.dev == r->exe_dev && svc[i].key.ino == r->exe_ino
		    && svc[i].root.root_dev == r->root_dev && svc[i].root.root_ino == r->root_ino)
			return svc[i].root.service_idx;
	return 0;
}

static __u16 depth_add(__u32 a, __u32 b)
{
	return a + b > 0xffff ? 0xffff : (__u16)(a + b);
}

static struct kis_svc_ctx mk_ctx(__u32 svc, const struct proc *root, __u32 depth, __u8 source)
{
	struct kis_svc_ctx c = {
		.service_idx = svc,
		.root_tgid = root ? root->tgid : 0,
		.root_start_ns = root ? root->start_ns : 0,
		.depth = depth_add(depth, 0),
		.origin = KIS_LIN_O_SEED,
		.source = source,
	};
	return c;
}

static void set_label(struct proc *p, struct kis_svc_ctx c, __u32 reason)
{
	p->state = P_LABEL;
	p->ctx = c;
	p->reason = reason;
}

enum walk_end { W_REAPER, W_ANCHOR, W_BOUND, W_CHAIN };

static void decide_one(struct seed_tab *t, struct proc *P, const struct kis_seed_svc *svc,
		       size_t nsvc, bool final, struct kis_seed_stats *st)
{
	struct proc *node = P, *prev = NULL, *top = NULL, *top_child = NULL;
	__u32 top_i = 0, top_svc = 0;
	int err_i = -1;
	enum walk_end end;
	__u32 i;

	for (i = 0;; i++) {
		struct proc *par;
		__u32 s;

		if (i > 0 && labeled(node)) {
			end = W_ANCHOR;
			break;
		}
		if (node->tgid == 1 || is_kthread(node)) {
			end = W_REAPER;
			break;
		}
		if (read_err(node))
			err_i = i;
		else if ((s = match(node, svc, nsvc))) {
			top = node;
			top_child = prev;
			top_i = i;
			top_svc = s;
		}
		if (node->rep->ppid == 0) {
			end = W_REAPER;
			break;
		}
		if (i == KIS_SEED_DEPTH) {
			end = W_BOUND;
			break;
		}
		par = find_proc(t, node->rep->ppid, node->rep->parent_start_ns);
		if (!par) {
			end = W_CHAIN;
			break;
		}
		prev = node;
		node = par;
	}
	if (err_i >= 0)
		st->read_err++;

	if (end == W_ANCHOR) {
		const struct kis_seed_rec *a = node->rep;
		struct kis_svc_ctx c = a->cur;

		if (a->cur.source == KIS_LIN_SRC_LIVE) {
			P->state = P_NONE;
			P->live_skip = true;
			return;
		}
		c.depth = depth_add(a->cur.depth, i);
		c.origin = KIS_LIN_O_SEED;
		if (a->cur.source != KIS_LIN_SRC_SEEDED) {
			c.source = KIS_LIN_SRC_INCOMPLETE;
			set_label(P, c, KIS_SEED_R_ANCHOR);
		} else if (a->cur.depth == 0 && prev->rep->parent_exec_id != a->self_exec_id) {
			c.source = KIS_LIN_SRC_INCOMPLETE;
			set_label(P, c, KIS_SEED_R_EXEC_ID);
		} else {
			c.source = KIS_LIN_SRC_SEEDED;
			set_label(P, c, KIS_SEED_R_ANCHOR);
		}
		return;
	}

	bool uncertain = end == W_CHAIN || (err_i >= 0 && (!top || (__u32)err_i > top_i));

	if (end == W_REAPER && !uncertain) {
		if (!top) {
			P->state = P_SESSION;
			P->fallback = 0;
			return;
		}
		if (top_i == 0)
			set_label(P, mk_ctx(top_svc, top, 0, KIS_LIN_SRC_SEEDED), KIS_SEED_R_ROOT);
		else if (top_child->rep->parent_exec_id == top->rep->self_exec_id)
			set_label(P, mk_ctx(top_svc, top, top_i, KIS_LIN_SRC_SEEDED), KIS_SEED_R_DESC);
		else
			set_label(P, mk_ctx(top_svc, top, top_i, KIS_LIN_SRC_INCOMPLETE),
				  KIS_SEED_R_EXEC_ID);
		return;
	}
	if (end != W_BOUND && !final) {
		P->state = P_DEFER;
		return;
	}
	if (end != W_BOUND)
		st->forced++;
	__u32 reason = end == W_BOUND ? KIS_SEED_R_BOUND : KIS_SEED_R_CHAIN;

	if (top) {
		set_label(P, mk_ctx(top_svc, top, top_i, KIS_LIN_SRC_INCOMPLETE), reason);
		return;
	}
	P->state = P_SESSION;
	P->fallback = reason;
}

static void decide_session(struct seed_tab *t, struct proc *P, bool final)
{
	struct proc *l = NULL;
	const struct kis_svc_ctx *lc = NULL;

	if (P->rep->sid != P->tgid)
		l = find_leader(t, P->rep->sid, P->start_ns);
	if (l && l != P) {
		if (l->state == P_LABEL)
			lc = &l->ctx;
		else if (labeled(l))
			lc = &l->rep->cur;
		else if (l->state == P_DEFER && !final) {
			P->state = P_DEFER;
			return;
		}
	}
	if (lc && lc->service_idx && lc->source != KIS_LIN_SRC_LIVE) {
		struct kis_svc_ctx c = *lc;

		c.depth = depth_add(lc->depth, 1);
		c.origin = KIS_LIN_O_SEED;
		c.source = KIS_LIN_SRC_INCOMPLETE;
		c.behavior_flags = 0;
		set_label(P, c, P->fallback ? P->fallback : KIS_SEED_R_SESSION);
		return;
	}
	if (P->fallback) {
		set_label(P, mk_ctx(0, NULL, 0, KIS_LIN_SRC_INCOMPLETE), P->fallback);
		return;
	}
	P->state = P_NONE;
}

static void count_label(const struct proc *p, struct kis_seed_stats *st)
{
	if (p->ctx.source == KIS_LIN_SRC_SEEDED) {
		if (p->reason == KIS_SEED_R_ROOT)
			st->roots++;
		else if (p->reason == KIS_SEED_R_DESC)
			st->descendants++;
		else
			st->anchored++;
		return;
	}
	st->incomplete++;
	switch (p->reason) {
	case KIS_SEED_R_ANCHOR: st->incomplete_anchor++; break;
	case KIS_SEED_R_EXEC_ID: st->incomplete_exec++; break;
	case KIS_SEED_R_SESSION: st->incomplete_session++; break;
	case KIS_SEED_R_BOUND: st->incomplete_bound++; break;
	case KIS_SEED_R_CHAIN: st->incomplete_chain++; break;
	}
}

int seed_decide(const struct kis_seed_rec *recs, size_t n, const struct kis_seed_svc *svc,
		size_t nsvc, __u32 self_tgid, bool final, struct kis_seed_decision *out,
		size_t cap, struct kis_seed_stats *st)
{
	const struct kis_seed_rec **sorted;
	struct seed_tab t = {0};
	size_t i, j, nout = 0;
	int ret = 0;

	memset(st, 0, sizeof(*st));
	st->records = n;
	if (!n)
		return 0;
	sorted = calloc(n, sizeof(*sorted));
	t.p = calloc(n, sizeof(*t.p));
	if (!sorted || !t.p) {
		free(sorted);
		free(t.p);
		return -ENOMEM;
	}
	for (i = 0; i < n; i++)
		sorted[i] = &recs[i];
	qsort(sorted, n, sizeof(*sorted), rec_cmp);

	for (i = 0; i < n; i = j) {
		struct proc *p = &t.p[t.n++];
		const struct kis_seed_rec *leader = NULL, *alive = NULL;

		for (j = i; j < n && sorted[j]->tgid == sorted[i]->tgid
		     && sorted[j]->start_ns == sorted[i]->start_ns; j++) {
			if (sorted[j]->tid == sorted[j]->tgid)
				leader = sorted[j];
			if (!alive && !(sorted[j]->flags & KIS_SEED_F_EXITING))
				alive = sorted[j];
		}
		p->tgid = sorted[i]->tgid;
		p->start_ns = sorted[i]->start_ns;
		p->exiting = !alive;
		if (leader && !(leader->flags & KIS_SEED_F_EXITING))
			p->rep = leader;
		else
			p->rep = alive ? alive : (leader ? leader : sorted[i]);
	}
	st->procs = t.n;

	for (i = 0; i < t.n; i++) {
		struct proc *p = &t.p[i];

		if (is_kthread(p))
			st->kthreads++;
		else if (p->tgid == self_tgid)
			st->self++;
		else if (p->exiting)
			st->exiting++;
		else if (labeled(p))
			st->already++;
		else
			decide_one(&t, p, svc, nsvc, final, st);
	}
	for (i = 0; i < t.n; i++)
		if (t.p[i].state == P_SESSION)
			decide_session(&t, &t.p[i], final);

	for (i = 0; i < t.n; i++) {
		struct proc *p = &t.p[i];

		if (p->state == P_DEFER) {
			st->deferred++;
		} else if (p->state == P_NONE) {
			if (p->live_skip)
				st->live_anchor_skip++;
			else
				st->unrelated++;
		} else if (p->state == P_LABEL) {
			count_label(p, st);
			if (nout == cap) {
				ret = -E2BIG;
				continue;
			}
			out[nout].key = (struct kis_seed_key){ .start_ns = p->start_ns,
							       .tgid = p->tgid };
			out[nout].ctx = p->ctx;
			out[nout].reason = p->reason;
			memcpy(out[nout].comm, p->rep->comm, sizeof(out[nout].comm));
			nout++;
		}
	}
	free(sorted);
	free(t.p);
	return ret ? ret : (int)nout;
}

const char *seed_reason_name(__u32 reason)
{
	switch (reason) {
	case KIS_SEED_R_ROOT: return "root";
	case KIS_SEED_R_DESC: return "descendant";
	case KIS_SEED_R_ANCHOR: return "anchor";
	case KIS_SEED_R_EXEC_ID: return "exec_id";
	case KIS_SEED_R_SESSION: return "session";
	case KIS_SEED_R_BOUND: return "bound";
	case KIS_SEED_R_CHAIN: return "chain";
	}
	return "?";
}
