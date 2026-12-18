#ifndef KIS_LINEAGE_H
#define KIS_LINEAGE_H

#define KIS_LIN_SVC_MAX		16

#define KIS_CLONE_THREAD	0x00010000

enum kis_lin_origin {
	KIS_LIN_O_EXEC = 1,
	KIS_LIN_O_FORK = 2,
	KIS_LIN_O_SEED = 3,
};

enum kis_lin_source {
	KIS_LIN_SRC_LIVE = 1,
	KIS_LIN_SRC_SEEDED = 2,
	KIS_LIN_SRC_INCOMPLETE = 3,
};

struct kis_svc_ctx {
	__u64 root_start_ns;
	__u32 service_idx;
	__u32 root_tgid;
	__u32 behavior_flags;
	__u16 depth;
	__u8 origin;
	__u8 source;
};

struct kis_svc_key {
	__u64 ino;
	__u32 dev;
	__u32 pad;
};

struct kis_svc_root {
	__u64 root_ino;
	__u32 root_dev;
	__u32 service_idx;
};

#define KIS_SEED_DEPTH		16
#define KIS_SEED_MAX		1024

enum kis_seed_flag {
	KIS_SEED_F_LABELED	= 1 << 0,
	KIS_SEED_F_SESS_LEADER	= 1 << 1,
	KIS_SEED_F_KTHREAD	= 1 << 2,
	KIS_SEED_F_EXITING	= 1 << 3,
	KIS_SEED_F_EXE_ERR	= 1 << 4,
	KIS_SEED_F_ROOT_ERR	= 1 << 5,
};

struct kis_seed_rec {
	__u64 start_ns;
	__u64 parent_start_ns;
	__u64 self_exec_id;
	__u64 parent_exec_id;
	__u64 exe_ino;
	__u64 root_ino;
	struct kis_svc_ctx cur;
	__u32 tid;
	__u32 tgid;
	__u32 ppid;
	__u32 sid;
	__u32 exe_dev;
	__u32 root_dev;
	__u32 flags;
	__u32 pad;
	char comm[16];
};

struct kis_seed_key {
	__u64 start_ns;
	__u32 tgid;
	__u32 pad;
};

enum kis_lin_metric {
	KIS_LIN_M_EXEC_ROOT = 0,
	KIS_LIN_M_FORK,
	KIS_LIN_M_EXEC_KEEP,
	KIS_LIN_M_ROOT_MISMATCH,
	KIS_LIN_M_CREATE_FAIL,
	KIS_LIN_M_FREED,
	KIS_LIN_M_SEED_CREATED,
	KIS_LIN_M_MAX,
};

#endif
