#ifndef KIS_SEED_H
#define KIS_SEED_H

#include <stdbool.h>
#include <stddef.h>
#include <linux/types.h>
#include "kis_lineage.h"

struct kis_seed_svc {
	struct kis_svc_key key;
	struct kis_svc_root root;
};

enum kis_seed_reason {
	KIS_SEED_R_ROOT = 1,
	KIS_SEED_R_DESC,
	KIS_SEED_R_ANCHOR,
	KIS_SEED_R_EXEC_ID,
	KIS_SEED_R_SESSION,
	KIS_SEED_R_BOUND,
	KIS_SEED_R_CHAIN,
};

struct kis_seed_decision {
	struct kis_seed_key key;
	struct kis_svc_ctx ctx;
	__u32 reason;
	char comm[16];
};

struct kis_seed_stats {
	__u32 records;
	__u32 procs;
	__u32 kthreads;
	__u32 self;
	__u32 exiting;
	__u32 already;
	__u32 roots;
	__u32 descendants;
	__u32 anchored;
	__u32 incomplete;
	__u32 incomplete_anchor;
	__u32 incomplete_exec;
	__u32 incomplete_session;
	__u32 incomplete_bound;
	__u32 incomplete_chain;
	__u32 live_anchor_skip;
	__u32 unrelated;
	__u32 deferred;
	__u32 forced;
	__u32 read_err;
};

int seed_decide(const struct kis_seed_rec *recs, size_t n, const struct kis_seed_svc *svc,
		size_t nsvc, __u32 self_tgid, bool final, struct kis_seed_decision *out,
		size_t cap, struct kis_seed_stats *st);

const char *seed_reason_name(__u32 reason);

#endif
