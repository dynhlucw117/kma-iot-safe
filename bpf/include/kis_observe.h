#ifndef KIS_OBSERVE_H
#define KIS_OBSERVE_H


#define KIS_OBS_FNAME	256
#define KIS_OBS_ARGC	8
#define KIS_OBS_ARG	128
#define KIS_OBS_ARGS	512

#define KIS_OBS_PATH	256
#define KIS_OBS_PEND_MAX	1024
#define KIS_OBS_SA_MAX	110
#define KIS_OBS_SA	112

#define KIS_OBS_WATCH_MAX	64
#define KIS_OBS_ANC		4
#define KIS_OBS_CORR_MAX	4096
#define KIS_OBS_RINGBUF		(1 << 20)


#define KIS_OBS_SEL_BITS	512
#define KIS_OBS_SEL_WORDS	(KIS_OBS_SEL_BITS / 64)

#define KIS_OBS_SYSCALLS_DEFAULT \
	"execve,execveat,open,creat,openat,openat2," \
	"socket,connect,bind,listen,accept,accept4,sendto,sendmsg,sendmmsg," \
	"mount,move_mount,umount2,init_module,finit_module,delete_module," \
	"clone,clone3,fork,vfork,exit,exit_group"

enum kis_obs_filter {
	KIS_OBS_FILTER_WATCH = 0,
	KIS_OBS_FILTER_LINEAGE = 1,
};

enum kis_obs_abi {
	KIS_OBS_ABI_AARCH64 = 1,
	KIS_OBS_ABI_ARM32 = 2,
};

enum kis_obs_type {
	KIS_OBS_SYS_EXIT = 1,
	KIS_OBS_EXEC = 2,
	KIS_OBS_PROC_EXIT = 3,
	KIS_OBS_FILE = 4,
	KIS_OBS_EXEC_EXIT = 5,
	KIS_OBS_NET = 6,
	KIS_OBS_TASK_EXIT = 7,
	KIS_OBS_POL_EXEC = 8,
	KIS_OBS_POL_NET = 9,
	KIS_OBS_POL_MMAP = 10,
	KIS_OBS_POL_LISTEN = 11,
};

enum kis_obs_netop {
	KIS_OBS_N_SOCKET = 1,
	KIS_OBS_N_BIND = 2,
	KIS_OBS_N_CONNECT = 3,
	KIS_OBS_N_LISTEN = 4,
	KIS_OBS_N_ACCEPT = 5,
	KIS_OBS_N_ACCEPT4 = 6,
	KIS_OBS_N_SENDTO = 7,
	KIS_OBS_N_SENDMSG = 8,
	KIS_OBS_N_SENDMMSG = 9,
};

enum kis_obs_open {
	KIS_OBS_OPEN = 1,
	KIS_OBS_CREAT = 2,
	KIS_OBS_OPENAT = 3,
	KIS_OBS_OPENAT2 = 4,
};

#define KIS_O_WRONLY	01
#define KIS_O_CREAT	0100
#define KIS_O_TRUNC	01000
#define KIS_AT_FDCWD	(-100)

enum kis_obs_sel_idx {
	KIS_OBS_SEL_AARCH64 = 0,
	KIS_OBS_SEL_ARM32 = 1,
	KIS_OBS_SEL_MAX,
};

struct kis_obs_sel {
	__u64 bits[KIS_OBS_SEL_WORDS];
	__u32 other;
	__u32 pad;
};

enum kis_obs_flag {
	KIS_OBS_F_TRUNC = 1,
	KIS_OBS_F_READ_ERR = 2,
	KIS_OBS_F_FNAME_TRUNC = 4,
	KIS_OBS_F_PATH_RETRY = 8,
	KIS_OBS_F_FD_ERR = 16,
	KIS_OBS_F_HAS_FILE = 32,
	KIS_OBS_F_HOW_ERR = 64,
	KIS_OBS_F_NODEST = 128,
	KIS_OBS_F_ADDR_RETRY = 256,
	KIS_OBS_F_SOCK = 512,
	KIS_OBS_F_SOCK_ERR = 1024,
	KIS_OBS_F_SA_TRUNC = 2048,
};

enum kis_obs_metric {
	KIS_OBS_M_LOST = 0,
	KIS_OBS_M_NO_ENTRY,
	KIS_OBS_M_READ_ERR,
	KIS_OBS_M_PEND_MISS,
	KIS_OBS_M_PATH_RETRY_OK,
	KIS_OBS_M_FD_ERR,
	KIS_OBS_M_SEND_NODEST,
	KIS_OBS_M_ADDR_RETRY_OK,
	KIS_OBS_M_CORR_STALE,
	KIS_OBS_M_PEND_STALE,
	KIS_OBS_M_EXIT_DETHREAD,
	KIS_OBS_M_MAX,
};

struct kis_obs_hdr {
	__u64 ts_ns;
	__s64 ret;
	__u32 type;
	__u32 abi;
	__s32 nr;
	__u32 pid;
	__u32 tgid;
	__u32 ppid;
	__u32 uid;
	__u32 gid;
	__u32 flags;
	__u32 pad;
	char comm[16];
	__u64 root_start_ns;
	__u32 svc_idx;
	__u32 root_tgid;
	__u16 depth;
	__u8 origin;
	__u8 source;
	__u32 bflags;
	__u64 start_ns;
};

struct kis_obs_exec {
	struct kis_obs_hdr h;
	__u32 argc;
	__u32 args_len;
	__u32 anc_n;
	__u32 anc_tgid[KIS_OBS_ANC];
	char anc_comm[KIS_OBS_ANC][16];
	char fname[KIS_OBS_FNAME];
	char args[KIS_OBS_ARGS + KIS_OBS_ARG];
};

struct kis_obs_pend {
	__u64 uptr;
	__u64 flags;
	__s32 dfd;
	__u32 mode;
	__u32 variant;
	__u32 pflags;
	__u32 salen;
	__u32 aux[3];
	__u64 tstart;
	char path[KIS_OBS_PATH];
};

struct kis_obs_file {
	struct kis_obs_hdr h;
	__u64 flags;
	__u64 ino;
	__s32 dfd;
	__u32 mode;
	__u32 variant;
	__u32 dev;
	__u32 f_mode;
	__u32 pad;
	char path[KIS_OBS_PATH];
};

struct kis_obs_exec_exit {
	struct kis_obs_hdr h;
	__u64 ino;
	__u32 dev;
	__u32 image_abi;
};

struct kis_obs_net {
	struct kis_obs_hdr h;
	__s32 fd;
	__u32 variant;
	__u32 salen;
	__u32 aux[3];
	__u16 sk_family;
	__u16 sk_type;
	__u16 sk_protocol;
	__u16 lport;
	__u16 rport;
	__u16 pad16;
	__u8 laddr[16];
	__u8 raddr[16];
	__u8 sa[KIS_OBS_SA];
};

struct kis_obs_task_exit {
	struct kis_obs_hdr h;
	__u32 exit_code;
	__u32 group_dead;
};

struct kis_obs_corr {
	__u64 ts_ns;
	__u64 tstart;
	__s32 nr;
	__u32 abi;
};

#endif
