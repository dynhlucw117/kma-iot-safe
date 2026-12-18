#ifndef KIS_AGENT_POLICY_H
#define KIS_AGENT_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <linux/types.h>
#include "kis_lineage.h"
#include "kis_policy.h"

#define KIS_POL_FORMAT		2
#define KIS_POL_FILE_MAX	(1 << 20)
#define KIS_POL_PATH		256

struct kis_pol_exec_ent {
	char svc[65];
	char path[KIS_POL_PATH];
	__u16 op;
	bool wild;
	struct kis_pol_val val;
	struct kis_pol_exec_key key;
	bool resolved;
	bool dup;
	char unres[32];
};

struct kis_pol_net_ent {
	char svc[65];
	__u8 proto;
	__u8 plen;
	__u16 port;
	__u32 addr;
	struct kis_pol_val val;
	struct kis_pol_net_key key;
	bool resolved;
	char unres[32];
};

struct kis_pol {
	__u32 version;
	__u8 global_mode;
	__u32 total, kernel, detection_skipped, disabled;
	size_t nexec, nnet;
	struct kis_pol_exec_ent *exec;
	struct kis_pol_net_ent *net;
};

struct kis_pol_err {
	char code[32];
	char detail[224];
};

struct kis_pol_svc {
	const char *id;
	const char *root;
	bool resolved;
};

int pol_parse(const char *buf, size_t len, struct kis_pol *p, struct kis_pol_err *e);
void pol_free(struct kis_pol *p);
int pol_dedup(struct kis_pol *p, struct kis_pol_err *e);
unsigned long long pol_fnv1a64(const char *buf, size_t len);
const char *pol_sev_name(__u8 s);
const char *pol_op_name(__u16 op);

int pol_read_file(const char *path, struct kis_pol *p, struct kis_pol_err *e);
int pol_resolve(struct kis_pol *p, const struct kis_pol_svc *svc, int nsvc, struct kis_pol_err *e);
int pol_activate(int exec_outer, int net_outer, __u32 *active, __u32 slot,
		 const struct kis_pol *p, int *nexec, int *nnet, struct kis_pol_err *e);

#endif
