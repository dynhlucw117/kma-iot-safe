#ifndef KIS_PROBE_H
#define KIS_PROBE_H

enum kis_probe_hook {
	KIS_PH_BPRM_CHECK_SECURITY,
	KIS_PH_FILE_OPEN,
	KIS_PH_SOCKET_CONNECT,
	KIS_PH_SOCKET_BIND,
	KIS_PH_SOCKET_LISTEN,
	KIS_PH_SOCKET_SENDMSG,
	KIS_PH_MMAP_FILE,
	KIS_PH_FILE_MPROTECT,
	KIS_PH_KERNEL_READ_FILE,
	KIS_PH_KERNEL_LOAD_DATA,
	KIS_PH_TASK_KILL,
	KIS_PH_PTRACE_ACCESS_CHECK,
	KIS_PH_BPF,
	KIS_PH_TASK_ALLOC,
	KIS_PH_MAX,
};

#define KIS_FEAT_INODE_MAGIC 0x4b495331ULL

struct kis_feat_rec {
	unsigned long long ino;
	unsigned int tgid;
	unsigned int magic;
};
_Static_assert(sizeof(struct kis_feat_rec) == 16, "kis_feat_rec layout");

#endif
