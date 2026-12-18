/* Wire layout dùng chung BPF <-> loader cho smoke lsm/bprm_check_security (Phase 0 S3).
 * Chỉ dùng kiểu độ rộng cố định của C (không phụ thuộc vmlinux.h hay stdint.h). */
#ifndef KIS_LSM_SMOKE_H
#define KIS_LSM_SMOKE_H

enum smoke_mode { SMOKE_AUDIT = 1, SMOKE_DENY = 2 };
enum smoke_abi { SMOKE_ABI_AARCH64 = 1, SMOKE_ABI_ARM32 = 2 };

#define SMOKE_EPERM 1
#define SMOKE_DENIED_EXIT 42      /* kis_exec_helper exit khi execve trả EPERM */
#define SMOKE_RULE_ID 3001        /* in ra dưới dạng "S3-SMOKE-EXEC" */

/* Giá trị map `targets` (key = tgid đã arm) */
struct smoke_policy {
	unsigned int mode;
	unsigned int rule_id;
	unsigned int policy_version;
	unsigned int pad;
};

struct smoke_event {
	unsigned long long monotonic_ns;
	unsigned long long ino;         /* bprm->file->f_inode->i_ino */
	unsigned int dev;               /* ->i_sb->s_dev (mã hóa nhân) */
	unsigned int tgid;
	unsigned int mode;
	unsigned int rule_id;
	unsigned int policy_version;
	int previous_ret;
	int hook_ret;
	unsigned int abi;               /* ABI của task GỌI execve (xem docs/03 §3) */
	char comm[16];
};
_Static_assert(sizeof(struct smoke_event) == 64, "smoke_event layout");
_Static_assert(sizeof(struct smoke_policy) == 16, "smoke_policy layout");

#endif
