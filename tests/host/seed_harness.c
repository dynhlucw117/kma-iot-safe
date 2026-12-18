/* Harness host cho seed_decide() (agent/seed.c), dùng bởi tests/host/test_seed_decide.py.
 *
 * stdin, mỗi dòng một mục:
 *   opt SELF_TGID FINAL
 *   svc EXE_DEV EXE_INO ROOT_DEV ROOT_INO SERVICE_IDX
 *   rec TID TGID PPID START PSTART SID SELF_EXEC PARENT_EXEC EXE_DEV EXE_INO ROOT_DEV ROOT_INO
 *       FLAGS COMM SRC SVC DEPTH ROOT_TGID ROOT_START      (SRC.. = nhãn hiện có, 0 nếu không)
 * stdout:
 *   dec TGID START SOURCE SVC DEPTH ROOT_TGID ROOT_START ORIGIN REASON COMM
 *   stat TÊN GIÁ_TRỊ
 *   ret N */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "seed.h"

#define MAXR 4096

static struct kis_seed_rec recs[MAXR];
static struct kis_seed_svc svc[KIS_LIN_SVC_MAX];
static struct kis_seed_decision out[MAXR];

int main(void)
{
	char line[512], kind[8];
	size_t n = 0, nsvc = 0;
	unsigned self = 0, final = 0;
	struct kis_seed_stats st;

	while (fgets(line, sizeof(line), stdin)) {
		if (sscanf(line, "%7s", kind) != 1)
			continue;
		if (!strcmp(kind, "opt")) {
			sscanf(line, "opt %u %u", &self, &final);
		} else if (!strcmp(kind, "svc") && nsvc < KIS_LIN_SVC_MAX) {
			struct kis_seed_svc *s = &svc[nsvc++];

			sscanf(line, "svc %u %llu %u %llu %u", &s->key.dev,
			       (unsigned long long *)&s->key.ino, &s->root.root_dev,
			       (unsigned long long *)&s->root.root_ino, &s->root.service_idx);
		} else if (!strcmp(kind, "rec") && n < MAXR) {
			struct kis_seed_rec *r = &recs[n++];
			unsigned src, sv, dep, rt;
			unsigned long long a[8];

			if (sscanf(line, "rec %u %u %u %llu %llu %u %llu %llu %u %llu %u %llu %u "
				   "%15s %u %u %u %u %llu",
				   &r->tid, &r->tgid, &r->ppid, &a[0], &a[1], &r->sid, &a[2], &a[3],
				   &r->exe_dev, &a[4], &r->root_dev, &a[5], &r->flags, r->comm,
				   &src, &sv, &dep, &rt, &a[6]) != 19) {
				fprintf(stderr, "dòng rec sai: %s", line);
				return 2;
			}
			r->start_ns = a[0];
			r->parent_start_ns = a[1];
			r->self_exec_id = a[2];
			r->parent_exec_id = a[3];
			r->exe_ino = a[4];
			r->root_ino = a[5];
			r->cur.source = src;
			r->cur.service_idx = sv;
			r->cur.depth = dep;
			r->cur.root_tgid = rt;
			r->cur.root_start_ns = a[6];
			r->cur.origin = src ? KIS_LIN_O_SEED : 0;
		}
	}
	int ret = seed_decide(recs, n, svc, nsvc, self, final, out, MAXR, &st);

	for (int i = 0; i < ret; i++)
		printf("dec %u %llu %u %u %u %u %llu %u %s %s\n", out[i].key.tgid,
		       (unsigned long long)out[i].key.start_ns, out[i].ctx.source,
		       out[i].ctx.service_idx, out[i].ctx.depth, out[i].ctx.root_tgid,
		       (unsigned long long)out[i].ctx.root_start_ns, out[i].ctx.origin,
		       seed_reason_name(out[i].reason), out[i].comm);
#define S(f) printf("stat " #f " %u\n", st.f)
	S(records); S(procs); S(kthreads); S(self); S(exiting); S(already); S(roots);
	S(descendants); S(anchored); S(incomplete); S(incomplete_anchor); S(incomplete_exec);
	S(incomplete_session); S(incomplete_bound); S(incomplete_chain); S(live_anchor_skip);
	S(unrelated); S(deferred); S(forced); S(read_err);
	printf("ret %d\n", ret);
	return 0;
}
