/* Harness host cho pol_parse()/pol_dedup() (agent/policy.c), dùng bởi
 * tests/host/test_policy_parse.py.
 *
 *   policy_harness FILE.kpol            parse
 *   policy_harness FILE.kpol dedup      parse, rồi đọc stdin gán kết quả resolve theo thứ tự
 *                                       entry trong file: "key IDX DEV INO SVC_IDX" hoặc
 *                                       "unres IDX REASON", rồi pol_dedup
 * stdout:
 *   ok VERSION GLOBAL_MODE TOTAL KERNEL DETECTION DISABLED NEXEC [NLOAD]
 *   exec|mmap SVC PATH ROOT DESC RESOLVED DUP
 *   net SVC PROTO PORT A.B.C.D/PLEN ROOT DESC   (PROTO số enum)
 *   ROOT/DESC = "-" hoặc ứng viên nối bằng ',': rule:action:mode:severity:flags:version:req:excl
 *   err CODE DETAIL */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "policy.h"

static void pcands(const struct kis_pol_cand *cs)
{
	int i;

	if (!cs[0].dec.action) {
		printf(" -");
		return;
	}
	for (i = 0; i < KIS_POL_CANDS && cs[i].dec.action; i++) {
		const struct kis_pol_dec *d = &cs[i].dec;

		printf("%c%u:%u:%u:%u:%u:%u:%x:%x", i ? ',' : ' ', d->rule_id, d->action, d->mode,
		       d->severity, d->flags, d->version, cs[i].req, cs[i].excl);
	}
}

int main(int argc, char **argv)
{
	static char buf[KIS_POL_FILE_MAX + 1];
	struct kis_pol p;
	struct kis_pol_err e;
	char line[256], kind[8];
	size_t len, i;
	int nload = -1;
	FILE *f;

	if (argc < 2 || !(f = fopen(argv[1], "rb")))
		return 2;
	len = fread(buf, 1, sizeof(buf), f);
	fclose(f);
	if (pol_parse(buf, len, &p, &e)) {
		printf("err %s %s\n", e.code, e.detail);
		return 0;
	}
	if (argc > 2 && !strcmp(argv[2], "dedup")) {
		while (fgets(line, sizeof(line), stdin)) {
			unsigned idx, dev, svc;
			unsigned long long ino;
			char reason[32];

			if (sscanf(line, "%7s", kind) != 1)
				continue;
			if (!strcmp(kind, "key") && sscanf(line, "key %u %u %llu %u", &idx, &dev, &ino,
							   &svc) == 4 && idx < p.nexec) {
				p.exec[idx].key.dev = dev;
				p.exec[idx].key.ino = ino;
				p.exec[idx].key.svc_idx = (__u16)svc;
				p.exec[idx].key.op = p.exec[idx].op;
				p.exec[idx].resolved = true;
			} else if (!strcmp(kind, "unres") && sscanf(line, "unres %u %31s", &idx, reason) == 2
				   && idx < p.nexec) {
				snprintf(p.exec[idx].unres, sizeof(p.exec[idx].unres), "%s", reason);
			} else {
				return 2;
			}
		}
		nload = pol_dedup(&p, &e);
		if (nload < 0) {
			printf("err %s %s\n", e.code, e.detail);
			pol_free(&p);
			return 0;
		}
	}
	printf("ok %u %u %u %u %u %u %zu %zu", p.version, p.global_mode, p.total, p.kernel,
	       p.detection_skipped, p.disabled, p.nexec, p.nnet);
	if (nload >= 0)
		printf(" %d", nload);
	putchar('\n');
	for (i = 0; i < p.nexec; i++) {
		printf("%s %s %s", pol_op_name(p.exec[i].op), p.exec[i].svc, p.exec[i].path);
		pcands(p.exec[i].val.root);
		pcands(p.exec[i].val.desc);
		printf(" %d %d\n", p.exec[i].resolved, p.exec[i].dup);
	}
	for (i = 0; i < p.nnet; i++) {
		const unsigned char *a = (const unsigned char *)&p.net[i].addr;

		printf("net %s %u %u %u.%u.%u.%u/%u", p.net[i].svc, p.net[i].proto, p.net[i].port,
		       a[0], a[1], a[2], a[3], p.net[i].plen);
		pcands(p.net[i].val.root);
		pcands(p.net[i].val.desc);
		putchar('\n');
	}
	pol_free(&p);
	return 0;
}
