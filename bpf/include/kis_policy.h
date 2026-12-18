#ifndef KIS_POLICY_H
#define KIS_POLICY_H

#include "kis_observe.h"

#define KIS_POL_SLOTS		2
#define KIS_POL_EXEC_MAX	1024
#define KIS_POL_CANDS		4
#define KIS_SHELL_PATH		64
#define KIS_SHELL_MAX		16
#define KIS_POL_NET_MAX		4096
#define KIS_POL_NET_FIXED_BITS	32
#define KIS_AF_INET		2
#define KIS_AF_INET6		10
#define KIS_IPPROTO_TCP		6
#define KIS_IPPROTO_UDP		17
#define KIS_POL_EPERM		1
#define KIS_FMODE_WRITE		0x2
#define KIS_S_IFMT		00170000
#define KIS_S_IFREG		0100000
#define KIS_PROT_EXEC		0x4

#define KIS_ST_CONNECTED_EXTERNAL	(1u << 0)
#define KIS_ST_WROTE_TMP		(1u << 1)
#define KIS_ST_SPAWNED_SHELL		(1u << 2)
#define KIS_ST_BOUND_LISTEN		(1u << 3)
#define KIS_ST_LOADED_TAINTED		(1u << 4)
#define KIS_ST_FLAGS_MASK		0x1fu
#define KIS_ST_TAINT_WRITTEN		(1u << 16)
#define KIS_ST_TAINT_DOWNLOADED		(1u << 17)
#define KIS_ST_TAINT_MASK		(3u << 16)

enum kis_pol_action {
	KIS_POL_A_NONE = 0,
	KIS_POL_A_DENY = 1,
	KIS_POL_A_ALLOW = 2,
};

enum kis_pol_mode {
	KIS_POL_M_AUDIT = 0,
	KIS_POL_M_ENFORCE = 1,
};

enum kis_pol_sev {
	KIS_POL_SEV_INFO = 0,
	KIS_POL_SEV_LOW,
	KIS_POL_SEV_MEDIUM,
	KIS_POL_SEV_HIGH,
	KIS_POL_SEV_CRITICAL,
};

enum kis_pol_dflag {
	KIS_POL_DF_LOG = 1,
};

struct kis_pol_dec {
	__u32 rule_id;
	__u32 version;
	__u8 action;
	__u8 mode;
	__u8 severity;
	__u8 flags;
};

struct kis_pol_cand {
	__u32 req;
	__u32 excl;
	struct kis_pol_dec dec;
};

struct kis_pol_val {
	struct kis_pol_cand root[KIS_POL_CANDS];
	struct kis_pol_cand desc[KIS_POL_CANDS];
};

enum kis_pol_proto {
	KIS_POL_P_TCP = 1,
	KIS_POL_P_UDP = 2,
	KIS_POL_P_OTHER = 3,
};

struct kis_pol_net_key {
	__u32 prefixlen;
	__u8 svc_idx;
	__u8 proto;
	__u16 port;
	__u32 addr;
};

enum kis_pol_op {
	KIS_POL_OP_EXEC = 1,
	KIS_POL_OP_MMAP = 2,
	KIS_POL_OP_LISTEN = 3,
};

struct kis_pol_exec_key {
	__u64 ino;
	__u32 dev;
	__u16 svc_idx;
	__u16 op;
};

struct kis_taint {
	__u32 svc_mask;
	__u32 flags;
	__u64 first_ns;
};

enum kis_pol_decision {
	KIS_POL_D_ALLOW = 1,
	KIS_POL_D_DENY = 2,
	KIS_POL_D_WOULD_DENY = 3,
	KIS_POL_D_ERROR_ALLOW = 4,
};

enum kis_pol_metric {
	KIS_POL_M_PREV_RET = 0,
	KIS_POL_M_SVC_NULL,
	KIS_POL_M_NO_POLICY,
	KIS_POL_M_NO_MATCH,
	KIS_POL_M_NO_SCOPE,
	KIS_POL_M_ALLOW,
	KIS_POL_M_WOULD_DENY,
	KIS_POL_M_DENY,
	KIS_POL_M_INCOMPLETE_AUDIT,
	KIS_POL_M_ERR,
	KIS_POL_M_EVT_LOST,
	KIS_POL_M_NET_V6_SKIP,
	KIS_POL_M_NET_SHORT,
	KIS_POL_M_TAINT_NEW,
	KIS_POL_M_TAINT_AGAIN,
	KIS_POL_M_TAINT_FAIL,
	KIS_POL_M_WILD,
	KIS_POL_M_MAX,
};

struct kis_pol_exec_ev {
	struct kis_obs_hdr h;
	__u32 rule_id;
	__u32 version;
	__u8 decision;
	__u8 mode;
	__u8 severity;
	__u8 pad;
	__u32 dev;
	__u64 ino;
	__u32 state;
	__u32 req;
	__u32 taint_svc;
	__u32 prot;
	char path[KIS_OBS_FNAME];
};

struct kis_pol_net_ev {
	struct kis_obs_hdr h;
	__u32 rule_id;
	__u32 version;
	__u8 decision;
	__u8 mode;
	__u8 severity;
	__u8 proto;
	__u16 family;
	__u16 port;
	__u32 addr;
	__u16 sk_protocol;
	__u8 v4mapped;
	__u8 pad;
	__u32 state;
	__u32 req;
};

#endif
