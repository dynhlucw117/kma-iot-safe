// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "kdev.h"
#include "kis_lineage.h"
#include "kis_observe.h"
#include "kis_syscalls.h"
#include "lineage.skel.h"
#include "observe.h"
#include "observe.skel.h"
#include "control.skel.h"
#include "policy.h"
#include "seed.h"

#define DEFAULT_DURATION_S 10
#define ALARM_MARGIN_S 60
#define DRAIN_MS 300

static volatile sig_atomic_t stop;
static volatile sig_atomic_t sighup;

static struct {
	char device_id[65];
	char boot_id[64];
	char session[17];
	char release[65];
	long long wall_off_ns;
	unsigned long long seq;
	unsigned long long emitted, exec, proc_exit, file, exec_exit, net, task_exit, decisions,
		by_abi[3],
		bad_size,
		max_events, over_limit;
	char svc_name[KIS_LIN_SVC_MAX + 1][65];
	int nsvc;
} ctx;

static struct {
	bool on;
	__u32 version;
	__u32 slot;
	__u8 global_mode;
} pstate;

static void on_signal(int sig)
{
	(void)sig;
	stop = 1;
}

static void on_sighup(int sig)
{
	(void)sig;
	sighup = 1;
}

static int libbpf_print(enum libbpf_print_level level, const char *fmt, va_list ap)
{
	if (level == LIBBPF_DEBUG)
		return 0;
	return vfprintf(stderr, fmt, ap);
}

static long long ns_of(clockid_t clk)
{
	struct timespec ts;

	clock_gettime(clk, &ts);
	return ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static void jesc_n(const char *s, size_t n)
{
	size_t i;

	for (i = 0; i < n && s[i]; i++) {
		unsigned char c = (unsigned char)s[i];

		if (c == '"' || c == '\\')
			printf("\\%c", c);
		else if (c < 0x20 || c >= 0x7f)
			printf("\\u%04x", c);
		else
			putchar(c);
	}
}

static void jstr_n(const char *s, size_t n)
{
	putchar('"');
	jesc_n(s, n);
	putchar('"');
}

static void jstr(const char *s)
{
	jstr_n(s, strlen(s));
}

static void jstr_utf8(const char *s, size_t n)
{
	const unsigned char *u = (const unsigned char *)s;
	size_t i = 0;

	putchar('"');
	while (i < n && u[i]) {
		unsigned int cp = 0, len = 0;

		if ((u[i] & 0xe0) == 0xc0 && i + 1 < n && (u[i + 1] & 0xc0) == 0x80)
			cp = (u[i] & 0x1f) << 6 | (u[i + 1] & 0x3f), len = 2;
		else if ((u[i] & 0xf0) == 0xe0 && i + 2 < n && (u[i + 1] & 0xc0) == 0x80
			 && (u[i + 2] & 0xc0) == 0x80)
			cp = (u[i] & 0x0f) << 12 | (u[i + 1] & 0x3f) << 6 | (u[i + 2] & 0x3f), len = 3;
		if (len && cp >= (len == 2 ? 0x80u : 0x800u) && (cp < 0xd800 || cp > 0xdfff)) {
			printf("\\u%04x", cp);
			i += len;
			continue;
		}
		jesc_n(s + i, 1);
		i++;
	}
	putchar('"');
}

static const char *sys_name(__u32 abi, __s32 nr)
{
	const struct kis_sys_name *t = abi == KIS_OBS_ABI_ARM32 ? kis_sys_arm_eabi : kis_sys_aarch64;
	size_t lo = 0, hi = abi == KIS_OBS_ABI_ARM32
		? sizeof(kis_sys_arm_eabi) / sizeof(kis_sys_arm_eabi[0])
		: sizeof(kis_sys_aarch64) / sizeof(kis_sys_aarch64[0]);

	while (lo < hi) {
		size_t mid = (lo + hi) / 2;

		if (t[mid].nr == (unsigned int)nr)
			return t[mid].name;
		if (t[mid].nr < (unsigned int)nr)
			lo = mid + 1;
		else
			hi = mid;
	}
	return NULL;
}

static const char *lin_origin(__u8 o)
{
	return o == KIS_LIN_O_EXEC ? "exec" : o == KIS_LIN_O_FORK ? "fork"
	       : o == KIS_LIN_O_SEED ? "seed" : NULL;
}

static const char *lin_source(__u8 s)
{
	return s == KIS_LIN_SRC_LIVE ? "live" : s == KIS_LIN_SRC_SEEDED ? "seeded"
	       : s == KIS_LIN_SRC_INCOMPLETE ? "incomplete" : NULL;
}

static const struct {
	__u32 bit;
	const char *name;
} st_names[] = {
	{ KIS_ST_CONNECTED_EXTERNAL, "connected_external" },
	{ KIS_ST_WROTE_TMP, "wrote_tmp" },
	{ KIS_ST_SPAWNED_SHELL, "spawned_shell" },
	{ KIS_ST_BOUND_LISTEN, "bound_listen" },
	{ KIS_ST_LOADED_TAINTED, "loaded_tainted" },
	{ KIS_ST_TAINT_WRITTEN, "written_by_service" },
	{ KIS_ST_TAINT_DOWNLOADED, "downloaded" },
};

static void jflags(const char *prefix, __u32 m)
{
	size_t i;
	bool first = true;

	printf("%s[", prefix);
	for (i = 0; i < sizeof(st_names) / sizeof(st_names[0]); i++)
		if (m & st_names[i].bit) {
			printf("%s\"%s\"", first ? "" : ",", st_names[i].name);
			first = false;
		}
	putchar(']');
}

static void ev_begin(const char *type, long long mono_ns, __u32 abi, __u32 pid, __u32 tgid,
		     __u32 ppid, __u32 uid, __u32 gid, const char *comm, size_t comm_len,
		     const struct kis_obs_hdr *h, const struct kis_obs_exec *x)
{
	bool lin = h && lin_source(h->source) && lin_origin(h->origin)
		   && h->svc_idx <= KIS_LIN_SVC_MAX
		   && (h->svc_idx || h->source == KIS_LIN_SRC_INCOMPLETE);
	__u32 i;

	long long wall = mono_ns + ctx.wall_off_ns;
	time_t sec = wall / 1000000000LL;
	struct tm tm;
	char ts[40];

	gmtime_r(&sec, &tm);
	strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", &tm);
	printf("{\"event_id\":\"%s:%s:%s:%llu\",\"device_id\":", ctx.device_id, ctx.boot_id,
	       ctx.session, ctx.seq);
	jstr(ctx.device_id);
	printf(",\"boot_id\":\"%s\",\"agent_session_id\":\"%s\",\"sequence\":%llu,"
	       "\"timestamp\":\"%s.%06lld+00:00\",\"monotonic_ns\":%lld,\"event_type\":\"%s\",",
	       ctx.boot_id, ctx.session, ctx.seq, ts, (wall % 1000000000LL) / 1000, mono_ns, type);
	if (abi)
		printf("\"architecture\":\"%s\",\"abi\":\"%s\",",
		       abi == KIS_OBS_ABI_ARM32 ? "arm" : "aarch64",
		       abi == KIS_OBS_ABI_ARM32 ? "arm-eabi" : "aarch64");
	printf("\"kernel_architecture\":\"aarch64\",\"kernel_release\":");
	jstr(ctx.release);
	printf(",\"service_id\":");
	if (lin && h->svc_idx)
		jstr(ctx.svc_name[h->svc_idx]);
	else
		printf("null");
	printf(",\"tracking_state\":%s,",
	       !h ? "null" : !lin ? "\"unprotected\""
	       : h->source == KIS_LIN_SRC_INCOMPLETE ? "\"incomplete\"" : "\"complete\"");
	printf("\"process\":{\"pid\":%u,\"tgid\":%u,\"ppid\":%u,\"uid\":%u,\"gid\":%u,\"comm\":",
	       pid, tgid, ppid, uid, gid);
	jstr_n(comm, comm_len);
	if (h)
		printf(",\"start_ns\":%llu", (unsigned long long)h->start_ns);
	if (lin)
		printf(",\"root_tgid\":%u,\"lineage\":{\"depth\":%u,\"origin\":\"%s\","
		       "\"source\":\"%s\",\"root_start_ns\":%llu}", h->root_tgid, h->depth,
		       lin_origin(h->origin), lin_source(h->source),
		       (unsigned long long)h->root_start_ns);
	else if (h)
		printf(",\"root_tgid\":null,\"lineage\":null");
	if (lin)
		jflags(",\"behavior_flags\":", h->bflags);
	if (x) {
		printf(",\"ancestors\":[");
		for (i = 0; i < x->anc_n && i < KIS_OBS_ANC; i++) {
			printf("%s{\"tgid\":%u,\"comm\":", i ? "," : "", x->anc_tgid[i]);
			jstr_n(x->anc_comm[i], sizeof(x->anc_comm[i]));
			putchar('}');
		}
		putchar(']');
	}
	putchar('}');
	ctx.seq++;
}

static void self_begin(const char *type)
{
	char comm[16] = "kis_agent";

	ev_begin(type, ns_of(CLOCK_MONOTONIC), 0, getpid(), getpid(), getppid(), getuid(),
		 getgid(), comm, sizeof(comm), NULL, NULL);
}

static long long fix_ret(const struct kis_obs_hdr *h)
{
	long long ret = h->ret;

	if (h->abi == KIS_OBS_ABI_ARM32 && ret < -4095)
		ret = (unsigned int)ret;
	return ret;
}

static void jdev(__u32 dev)
{
	printf("\"%u:%u\"", dev >> 20, dev & 0xfffff);
}

#define O_ACCMODE_ 03
#define O_PATH_ 010000000ULL
#define O_TMPFILE_ 020000000ULL
static const struct { unsigned long long bit; const char *name; } oflags[] = {
	{ 0100, "O_CREAT" }, { 0200, "O_EXCL" }, { 0400, "O_NOCTTY" }, { 01000, "O_TRUNC" },
	{ 02000, "O_APPEND" }, { 04000, "O_NONBLOCK" }, { 010000, "O_DSYNC" },
	{ 020000, "FASYNC" }, { 040000, "O_DIRECTORY" }, { 0100000, "O_NOFOLLOW" },
	{ 0200000, "O_DIRECT" }, { 0400000, "O_LARGEFILE" }, { 01000000, "O_NOATIME" },
	{ 02000000, "O_CLOEXEC" }, { 04000000, "O_SYNC" }, { O_PATH_, "O_PATH" },
	{ O_TMPFILE_, "O_TMPFILE" },
};

static void jflags_decoded(unsigned long long fl)
{
	static const char *const acc[] = { "O_RDONLY", "O_WRONLY", "O_RDWR", "O_ACCMODE" };
	unsigned long long rest = fl & ~(unsigned long long)O_ACCMODE_;
	size_t i;

	printf("[\"%s\"", acc[fl & O_ACCMODE_]);
	for (i = 0; i < sizeof(oflags) / sizeof(oflags[0]); i++)
		if (rest & oflags[i].bit) {
			printf(",\"%s\"", oflags[i].name);
			rest &= ~oflags[i].bit;
		}
	if (rest)
		printf(",\"0x%llx\"", rest);
	putchar(']');
}

static const char *file_access(unsigned long long fl)
{
	if (fl & O_PATH_)
		return "path";
	switch (fl & O_ACCMODE_) {
	case 0: return "read";
	case 1: return "write";
	default: return "read_write";
	}
}

static const char *file_operation(unsigned long long fl)
{
	if (fl & O_PATH_)
		return "file.open";
	if ((fl & O_ACCMODE_) || (fl & (0100 | 01000)))
		return "file.write";
	return "file.read";
}

static void print_file(const struct kis_obs_file *e)
{
	const struct kis_obs_hdr *h = &e->h;
	bool has_file = h->flags & KIS_OBS_F_HAS_FILE, first = true;
	bool has_mode = e->variant == KIS_OBS_CREAT || (e->flags & (0100 | O_TMPFILE_));

	printf(",\"return_value\":%lld,\"phase\":\"exit\"},\"operation\":\"%s\",\"target\":{"
	       "\"path\":", fix_ret(h), file_operation(e->flags));
	if (e->path[0])
		jstr_n(e->path, sizeof(e->path));
	else
		printf("null");
	if (h->flags & KIS_OBS_F_PATH_RETRY)
		printf(",\"path_retry\":true");
	if (e->variant == KIS_OBS_OPEN || e->variant == KIS_OBS_CREAT)
		printf(",\"dfd\":null");
	else
		printf(",\"dfd\":%d", e->dfd);
	printf(",\"flags\":%llu,\"flags_decoded\":", (unsigned long long)e->flags);
	jflags_decoded(e->flags);
	printf(",\"access\":\"%s\"", file_access(e->flags));
	if (has_mode)
		printf(",\"mode\":%u", e->mode & 07777);
	else
		printf(",\"mode\":null");
	printf(",\"dev\":");
	if (has_file) {
		jdev(e->dev);
		printf(",\"inode\":%llu,\"f_mode\":[", (unsigned long long)e->ino);
		if (e->f_mode & 0x1)
			printf("%s\"read\"", first ? "" : ","), first = false;
		if (e->f_mode & 0x2)
			printf("%s\"write\"", first ? "" : ","), first = false;
		if (e->f_mode & 0x20)
			printf("%s\"exec\"", first ? "" : ","), first = false;
		if (e->f_mode & 0x4000)
			printf("%s\"path\"", first ? "" : ","), first = false;
		putchar(']');
	} else {
		printf("null,\"inode\":null");
	}
	printf("},\"extraction_error\":");
	if (h->flags & (KIS_OBS_F_READ_ERR | KIS_OBS_F_FD_ERR | KIS_OBS_F_FNAME_TRUNC |
			KIS_OBS_F_HOW_ERR)) {
		first = true;
		putchar('"');
		if (h->flags & KIS_OBS_F_READ_ERR)
			printf("%sread_user", first ? "" : ","), first = false;
		if (h->flags & KIS_OBS_F_HOW_ERR)
			printf("%sread_open_how", first ? "" : ","), first = false;
		if (h->flags & KIS_OBS_F_FD_ERR)
			printf("%sfd_lookup", first ? "" : ","), first = false;
		if (h->flags & KIS_OBS_F_FNAME_TRUNC)
			printf("%spath_truncated", first ? "" : ","), first = false;
		putchar('"');
	} else {
		printf("null");
	}
}

static void jfamily(unsigned int f)
{
	switch (f) {
	case 1: printf("\"unix\""); break;
	case 2: printf("\"inet\""); break;
	case 10: printf("\"inet6\""); break;
	case 16: printf("\"netlink\""); break;
	case 17: printf("\"packet\""); break;
	default: printf("\"af_%u\"", f);
	}
}

static void jstype(unsigned int t)
{
	switch (t & 0xf) {
	case 1: printf("\"stream\""); break;
	case 2: printf("\"dgram\""); break;
	case 3: printf("\"raw\""); break;
	case 5: printf("\"seqpacket\""); break;
	default: printf("\"t%u\"", t & 0xf);
	}
}

static void jproto(unsigned int fam, unsigned int proto)
{
	if (fam == 2 || fam == 10) {
		switch (proto) {
		case 6: printf("\"tcp\""); return;
		case 17: printf("\"udp\""); return;
		case 1: printf("\"icmp\""); return;
		case 58: printf("\"icmpv6\""); return;
		case 255: printf("\"raw\""); return;
		}
	}
	printf("%u", proto);
}

static void jaddr(int af, const void *a)
{
	char buf[INET6_ADDRSTRLEN];

	if (inet_ntop(af, a, buf, sizeof(buf)))
		jstr(buf);
	else
		printf("null");
}

static const char *net_operation(__u32 v)
{
	switch (v) {
	case KIS_OBS_N_BIND: return "\"network.bind\"";
	case KIS_OBS_N_CONNECT: return "\"network.connect\"";
	case KIS_OBS_N_LISTEN: return "\"network.listen\"";
	case KIS_OBS_N_SENDTO:
	case KIS_OBS_N_SENDMSG:
	case KIS_OBS_N_SENDMMSG: return "\"network.sendmsg\"";
	default: return "null";
	}
}

static void jsockaddr(const struct kis_obs_net *e)
{
	const __u8 *sa = e->sa;
	__u32 n = e->salen < KIS_OBS_SA_MAX ? e->salen : KIS_OBS_SA_MAX;
	unsigned int fam;

	if (n < 2) {
		printf("\"family\":null,\"family_nr\":null,\"daddr\":null,\"dport\":null");
		return;
	}
	fam = sa[0] | sa[1] << 8;
	printf("\"family\":");
	jfamily(fam);
	printf(",\"family_nr\":%u,\"daddr\":", fam);
	if (fam == 2 && n >= 8) {
		jaddr(AF_INET, sa + 4);
		printf(",\"dport\":%u", sa[2] << 8 | sa[3]);
	} else if (fam == 10 && n >= 24) {
		jaddr(AF_INET6, sa + 8);
		printf(",\"dport\":%u", sa[2] << 8 | sa[3]);
	} else {
		printf("null,\"dport\":null");
	}
	if (fam == 1 && n > 2) {
		if (sa[2] == 0) {
			printf(",\"abstract\":true,\"path\":\"@");
			jesc_n((const char *)sa + 3, n - 3);
			putchar('"');
		} else {
			printf(",\"abstract\":false,\"path\":");
			jstr_n((const char *)sa + 2, n - 2);
		}
	}
}

static void print_net(const struct kis_obs_net *e)
{
	const struct kis_obs_hdr *h = &e->h;
	bool first = true;

	printf(",\"return_value\":%lld,\"phase\":\"exit\"},\"operation\":%s,\"target\":{",
	       fix_ret(h), net_operation(e->variant));
	if (e->variant == KIS_OBS_N_SOCKET) {
		printf("\"fd\":null,\"family\":");
		jfamily(e->aux[0]);
		printf(",\"family_nr\":%u,\"sock_type\":", e->aux[0]);
		jstype(e->aux[1]);
		printf(",\"protocol_nr\":%u", e->aux[2]);
	} else {
		printf("\"fd\":%d", e->fd);
		if (e->variant == KIS_OBS_N_BIND || e->variant == KIS_OBS_N_CONNECT ||
		    e->variant >= KIS_OBS_N_SENDTO) {
			putchar(',');
			jsockaddr(e);
		}
		if (e->variant == KIS_OBS_N_LISTEN)
			printf(",\"backlog\":%d", (int)e->aux[0]);
		if (e->variant == KIS_OBS_N_SENDMMSG)
			printf(",\"vlen\":%u,\"addrs_truncated\":%s", e->aux[0],
			       e->aux[0] > 1 ? "true" : "false");
	}
	if (h->flags & KIS_OBS_F_ADDR_RETRY)
		printf(",\"addr_retry\":true");
	printf(",\"socket\":");
	if (h->flags & KIS_OBS_F_SOCK) {
		bool inet = e->sk_family == 2 || e->sk_family == 10;
		int af = e->sk_family == 2 ? AF_INET : AF_INET6;

		printf("{\"family\":");
		jfamily(e->sk_family);
		printf(",\"type\":");
		jstype(e->sk_type);
		printf(",\"protocol\":");
		jproto(e->sk_family, e->sk_protocol);
		printf(",\"laddr\":");
		if (inet)
			jaddr(af, e->laddr);
		else
			printf("null");
		if (inet)
			printf(",\"lport\":%u,\"raddr\":", e->lport);
		else
			printf(",\"lport\":null,\"raddr\":");
		if (inet)
			jaddr(af, e->raddr);
		else
			printf("null");
		if (inet)
			printf(",\"rport\":%u}", ntohs(e->rport));
		else
			printf(",\"rport\":null}");
	} else {
		printf("null");
	}
	printf("},\"extraction_error\":");
	if (h->flags & (KIS_OBS_F_READ_ERR | KIS_OBS_F_SOCK_ERR | KIS_OBS_F_SA_TRUNC)) {
		putchar('"');
		if (h->flags & KIS_OBS_F_READ_ERR)
			printf("%sread_user", first ? "" : ","), first = false;
		if (h->flags & KIS_OBS_F_SOCK_ERR)
			printf("%ssock_lookup", first ? "" : ","), first = false;
		if (h->flags & KIS_OBS_F_SA_TRUNC)
			printf("%saddr_truncated", first ? "" : ","), first = false;
		putchar('"');
	} else {
		printf("null");
	}
}

static void print_task_exit(const struct kis_obs_task_exit *e)
{
	const struct kis_obs_hdr *h = &e->h;
	unsigned int raw = e->exit_code, sig = raw & 0x7f;

	ev_begin("lifecycle", h->ts_ns, h->abi, h->pid, h->tgid, h->ppid, h->uid, h->gid, h->comm,
		 sizeof(h->comm), h, NULL);
	printf(",\"syscall\":null,\"operation\":\"process.exit\",\"target\":null,\"exit\":{\"code\":");
	if (sig)
		printf("null,\"signal\":%u", sig);
	else
		printf("%u,\"signal\":null", (raw >> 8) & 0xff);
	printf(",\"core_dumped\":%s,\"group_dead\":%s,\"raw\":%u},\"rule_id\":null,"
	       "\"policy_version\":null,\"mode\":null,\"decision\":\"observed\"}\n",
	       sig && (raw & 0x80) ? "true" : "false", e->group_dead ? "true" : "false", raw);
	ctx.task_exit++;
	ctx.emitted++;
	if (h->abi < 3)
		ctx.by_abi[h->abi]++;
}

static const char *pol_decision_name(__u8 d)
{
	return d == KIS_POL_D_ALLOW ? "allow" : d == KIS_POL_D_DENY ? "deny"
	       : d == KIS_POL_D_WOULD_DENY ? "would_deny" : "error_allow";
}

static const char *pol_mode_name(__u8 m)
{
	return m == KIS_POL_M_ENFORCE ? "enforce" : "audit";
}

static void print_matched_state(__u32 req, const char *taint_reason)
{
	printf(",\"matched_state\":");
	if (!req) {
		printf("null");
		return;
	}
	jflags("{\"target_taint\":", req & KIS_ST_TAINT_MASK);
	jflags(",\"required_flags\":", req & KIS_ST_FLAGS_MASK);
	printf(",\"reason\":\"%s\"}", req & KIS_ST_TAINT_MASK ? taint_reason : "flags");
}

static void print_pol_rule(__u8 decision, __u32 rule_id, __u32 version, __u8 mode, __u8 severity,
			   long long ret)
{
	if (decision == KIS_POL_D_ERROR_ALLOW)
		printf(",\"rule_id\":null,\"policy_version\":null,\"mode\":null");
	else
		printf(",\"rule_id\":%u,\"policy_version\":%u,\"mode\":\"%s\",\"severity\":\"%s\"",
		       rule_id, version, pol_mode_name(mode), pol_sev_name(severity));
	printf(",\"decision\":\"%s\",\"decision_errno\":", pol_decision_name(decision));
	if (decision == KIS_POL_D_DENY)
		printf("%lld", ret);
	else
		printf("null");
}

static void print_pol_exec(const struct kis_pol_exec_ev *e)
{
	const struct kis_obs_hdr *h = &e->h;
	bool mm = h->type == KIS_OBS_POL_MMAP;
	bool first = true;
	__u32 i;

	ev_begin("policy_decision", h->ts_ns, h->abi, h->pid, h->tgid, h->ppid, h->uid, h->gid,
		 h->comm, sizeof(h->comm), h, NULL);
	printf(",\"syscall\":null,\"operation\":\"%s\",\"target\":{\"path\":",
	       mm ? "memory.executable" : "process.exec");
	if (e->path[0])
		jstr_n(e->path, sizeof(e->path));
	else
		printf("null");
	printf(",\"dev\":");
	jdev(e->dev);
	printf(",\"inode\":%llu", (unsigned long long)e->ino);
	if (mm)
		printf(",\"prot\":%u", e->prot);
	jflags(",\"taint\":", e->taint_svc ? KIS_ST_TAINT_WRITTEN : 0);
	printf(",\"taint_services\":[");
	for (i = 1; i <= KIS_LIN_SVC_MAX; i++)
		if (e->taint_svc & (1u << i)) {
			printf("%s", first ? "" : ",");
			jstr(ctx.svc_name[i][0] ? ctx.svc_name[i] : "?");
			first = false;
		}
	printf("]}");
	print_pol_rule(e->decision, e->rule_id, e->version, e->mode, e->severity, (long long)h->ret);
	print_matched_state(e->req, mm ? "mmap_tainted" : "exec_tainted");
	printf(",\"extraction_error\":null}\n");
	ctx.decisions++;
	ctx.emitted++;
	if (h->abi < 3)
		ctx.by_abi[h->abi]++;
}

static const char *pol_proto_name(__u8 p)
{
	return p == KIS_POL_P_TCP ? "tcp" : p == KIS_POL_P_UDP ? "udp" : "other";
}

static void print_pol_net(const struct kis_pol_net_ev *e)
{
	const struct kis_obs_hdr *h = &e->h;
	char a[INET_ADDRSTRLEN] = "";

	ev_begin("policy_decision", h->ts_ns, h->abi, h->pid, h->tgid, h->ppid, h->uid, h->gid,
		 h->comm, sizeof(h->comm), h, NULL);
	if (h->type == KIS_OBS_POL_LISTEN) {
		inet_ntop(AF_INET, &e->addr, a, sizeof(a));
		printf(",\"syscall\":null,\"operation\":\"network.listen\",\"target\":{\"family\":"
		       "\"inet\",\"laddr\":\"%s\",\"lport\":%u,\"protocol\":", a, ntohs(e->port));
		e->proto ? printf("\"%s\"", pol_proto_name(e->proto)) : printf("null");
		printf(",\"protocol_nr\":%u}", e->sk_protocol);
		print_pol_rule(e->decision, e->rule_id, e->version, e->mode, e->severity, (long long)h->ret);
		print_matched_state(e->req, "flags");
		printf(",\"extraction_error\":null}\n");
		ctx.decisions++;
		ctx.emitted++;
		if (h->abi < 3)
			ctx.by_abi[h->abi]++;
		return;
	}
	printf(",\"syscall\":null,\"operation\":\"network.connect\",\"target\":{\"family\":");
	if (e->family == KIS_AF_INET || e->family == KIS_AF_INET6) {
		inet_ntop(AF_INET, &e->addr, a, sizeof(a));
		printf("\"%s\",\"daddr\":\"%s%s\",\"dport\":%u,\"protocol\":",
		       e->family == KIS_AF_INET ? "inet" : "inet6", e->v4mapped ? "::ffff:" : "", a,
		       ntohs(e->port));
		e->proto ? printf("\"%s\"", pol_proto_name(e->proto)) : printf("null");
		printf(",\"protocol_nr\":%u,\"v4mapped\":%s}", e->sk_protocol,
		       e->v4mapped ? "true" : "false");
	} else {
		printf("null,\"daddr\":null,\"dport\":null}");
	}
	print_pol_rule(e->decision, e->rule_id, e->version, e->mode, e->severity, (long long)h->ret);
	print_matched_state(e->req, "flags");
	printf(",\"extraction_error\":null}\n");
	ctx.decisions++;
	ctx.emitted++;
	if (h->abi < 3)
		ctx.by_abi[h->abi]++;
}

static void print_deployment(const char *file, const struct kis_pol *p, int loaded,
			     int loaded_net, const struct kis_pol_err *e, __u32 prev_version);

static void apply_fault(struct control *ctl)
{
	const char *f = getenv("KIS_POLICY_FAULT");
	__u32 slot = pstate.slot;

	if (f && !strcmp(f, "drop-inner")) {
		bpf_map_delete_elem(bpf_map__fd(ctl->maps.pol_exec), &slot);
		bpf_map_delete_elem(bpf_map__fd(ctl->maps.pol_net), &slot);
		fprintf(stderr, "observe: TEST fault drop-inner khe %u\n", slot);
	}
}

static void reload_policy(const char *file, struct control *ctl, const struct kis_pol_svc *ps,
			  int nps, bool test_faults)
{
	struct kis_pol pol = { 0 };
	struct kis_pol_err e;
	int nexec = 0, nnet = 0;
	__u32 prev = pstate.version, slot;

	if (pol_read_file(file, &pol, &e) || pol_resolve(&pol, ps, nps, &e) || pol_dedup(&pol, &e) < 0) {
		print_deployment(file, &pol, 0, 0, &e, prev);
		pol_free(&pol);
		return;
	}
	if (pol.version <= pstate.version) {
		snprintf(e.code, sizeof(e.code), "stale_version");
		snprintf(e.detail, sizeof(e.detail), "version %u ≤ đang chạy %u", pol.version,
			 pstate.version);
		print_deployment(file, &pol, 0, 0, &e, prev);
		pol_free(&pol);
		return;
	}
	slot = pstate.slot ^ 1;
	if (pol_activate(bpf_map__fd(ctl->maps.pol_exec), bpf_map__fd(ctl->maps.pol_net),
			 &ctl->bss->pol_active, slot, &pol, &nexec, &nnet, &e)) {
		print_deployment(file, &pol, 0, 0, &e, prev);
		pol_free(&pol);
		return;
	}
	pstate.version = pol.version;
	pstate.slot = slot;
	pstate.global_mode = pol.global_mode;
	if (test_faults)
		apply_fault(ctl);
	print_deployment(file, &pol, nexec, nnet, NULL, prev);
	pol_free(&pol);
}

static void print_policy_state(void)
{
	if (pstate.version)
		printf("\"policy_state\":{\"active_version\":%u,\"slot\":%u,\"global_mode\":\"%s\"}",
		       pstate.version, pstate.slot, pol_mode_name(pstate.global_mode));
	else
		printf("\"policy_state\":{\"active_version\":null,\"slot\":null,\"global_mode\":null}");
}

#define KIS_POL_UNRES_LIST 64

static void print_deployment(const char *file, const struct kis_pol *p, int loaded,
			     int loaded_net, const struct kis_pol_err *e, __u32 prev_version)
{
	bool parsed = p && p->version;
	size_t i, nu = 0;

	self_begin("policy_deployment");
	printf(",\"policy\":{\"status\":\"%s\",\"file\":", e ? "rejected" : "activated");
	jstr(file);
	printf(",\"version\":");
	parsed ? printf("%u", p->version) : printf("null");
	printf(",\"active_version\":");
	pstate.version ? printf("%u", pstate.version) : printf("null");
	printf(",\"previous_version\":");
	prev_version ? printf("%u", prev_version) : printf("null");
	printf(",\"global_mode\":");
	parsed ? printf("\"%s\"", pol_mode_name(p->global_mode)) : printf("null");
	printf(",\"slot\":");
	pstate.version ? printf("%u", pstate.slot) : printf("null");
	printf(",\"error\":");
	if (e) {
		printf("{\"code\":");
		jstr(e->code);
		printf(",\"detail\":");
		jstr_utf8(e->detail, sizeof(e->detail));
		putchar('}');
	} else {
		printf("null");
	}
	if (parsed) {
		printf(",\"rules\":{\"total\":%u,\"kernel\":%u,\"detection_skipped\":%u,\"disabled\":%u}"
		       ",\"entries\":{\"exec\":%d,\"net\":%d},\"unresolved\":[", p->total, p->kernel,
		       p->detection_skipped, p->disabled, e ? 0 : loaded, e ? 0 : loaded_net);
		for (i = 0; i < p->nexec; i++) {
			const struct kis_pol_exec_ent *x = &p->exec[i];

			if (x->resolved || !x->unres[0])
				continue;
			if (nu++ >= KIS_POL_UNRES_LIST)
				continue;
			printf("%s{\"service_id\":", nu > 1 ? "," : "");
			jstr(x->svc);
			printf(",\"op\":\"%s\",\"path\":", pol_op_name(x->op));
			jstr_utf8(x->path, sizeof(x->path));
			printf(",\"error\":");
			jstr(x->unres);
			putchar('}');
		}
		for (i = 0; i < p->nnet; i++) {
			const struct kis_pol_net_ent *x = &p->net[i];
			char a[INET_ADDRSTRLEN] = "";

			if (x->resolved || !x->unres[0])
				continue;
			if (nu++ >= KIS_POL_UNRES_LIST)
				continue;
			inet_ntop(AF_INET, &x->addr, a, sizeof(a));
			printf("%s{\"service_id\":", nu > 1 ? "," : "");
			jstr(x->svc);
			printf(",\"target\":\"%s:%u:%s/%u\",\"error\":", pol_proto_name(x->proto),
			       x->port, a, x->plen);
			jstr(x->unres);
			putchar('}');
		}
		printf("],\"unresolved_truncated\":%s", nu > KIS_POL_UNRES_LIST ? "true" : "false");
	}
	printf("},\"decision\":\"observed\"}\n");
	fflush(stdout);
}

static int handle_event(void *data, void *raw, size_t size)
{
	const struct kis_obs_hdr *h = raw;
	const char *name;

	(void)data;
	if (size < sizeof(*h) || (h->type == KIS_OBS_EXEC && size < sizeof(struct kis_obs_exec))
	    || (h->type == KIS_OBS_FILE && size < sizeof(struct kis_obs_file))
	    || (h->type == KIS_OBS_EXEC_EXIT && size < sizeof(struct kis_obs_exec_exit))
	    || (h->type == KIS_OBS_NET && size < sizeof(struct kis_obs_net))
	    || (h->type == KIS_OBS_TASK_EXIT && size < sizeof(struct kis_obs_task_exit))
	    || ((h->type == KIS_OBS_POL_EXEC || h->type == KIS_OBS_POL_MMAP)
		&& size < sizeof(struct kis_pol_exec_ev))
	    || ((h->type == KIS_OBS_POL_NET || h->type == KIS_OBS_POL_LISTEN)
		&& size < sizeof(struct kis_pol_net_ev))) {
		ctx.bad_size++;
		return 0;
	}
	if (ctx.max_events && ctx.emitted >= ctx.max_events) {
		ctx.over_limit++;
		stop = 1;
		return 0;
	}
	if (h->type == KIS_OBS_TASK_EXIT) {
		print_task_exit(raw);
		return 0;
	}
	if (h->type == KIS_OBS_POL_EXEC || h->type == KIS_OBS_POL_MMAP) {
		print_pol_exec(raw);
		return 0;
	}
	if (h->type == KIS_OBS_POL_NET || h->type == KIS_OBS_POL_LISTEN) {
		print_pol_net(raw);
		return 0;
	}
	name = sys_name(h->abi, h->nr);

	ev_begin("syscall", h->ts_ns, h->abi, h->pid, h->tgid, h->ppid, h->uid, h->gid,
		 h->comm, sizeof(h->comm), h,
		 h->type == KIS_OBS_EXEC ? (const struct kis_obs_exec *)raw : NULL);
	printf(",\"syscall\":{\"id\":%d,\"name\":", h->nr);
	if (name)
		jstr(name);
	else
		printf("\"unknown\"");

	if (h->type == KIS_OBS_EXEC) {
		const struct kis_obs_exec *e = raw;
		__u32 len = e->args_len < KIS_OBS_ARGS ? e->args_len : KIS_OBS_ARGS;
		__u32 off = 0, i;

		printf(",\"return_value\":null,\"phase\":\"enter\",\"argv\":[");
		for (i = 0; i < e->argc && off < len; i++) {
			size_t n = strnlen(e->args + off, len - off);

			if (i)
				putchar(',');
			jstr_n(e->args + off, n);
			off += n + 1;
		}
		printf("],\"command\":\"");
		for (off = 0, i = 0; i < e->argc && off < len; i++) {
			size_t n = strnlen(e->args + off, len - off);

			if (i)
				putchar(' ');
			jesc_n(e->args + off, n);
			off += n + 1;
		}
		printf("\",\"args_truncated\":%s},\"operation\":\"process.exec\",\"target\":{\"path\":",
		       (h->flags & KIS_OBS_F_TRUNC) ? "true" : "false");
		if (e->fname[0])
			jstr_n(e->fname, sizeof(e->fname));
		else
			printf("null");
		printf(",\"dev\":null,\"inode\":null},\"extraction_error\":%s",
		       (h->flags & KIS_OBS_F_READ_ERR) ? "\"read_user\""
		       : (h->flags & KIS_OBS_F_FNAME_TRUNC) ? "\"filename_truncated\"" : "null");
		ctx.exec++;
	} else if (h->type == KIS_OBS_PROC_EXIT) {
		printf(",\"return_value\":null,\"phase\":\"enter\",\"exit_code\":%d},"
		       "\"operation\":null,\"target\":null", (int)h->ret);
		ctx.proc_exit++;
	} else if (h->type == KIS_OBS_FILE) {
		print_file(raw);
		ctx.file++;
	} else if (h->type == KIS_OBS_NET) {
		print_net(raw);
		ctx.net++;
	} else if (h->type == KIS_OBS_EXEC_EXIT) {
		const struct kis_obs_exec_exit *x = raw;

		printf(",\"return_value\":0,\"phase\":\"exit\"},\"operation\":null,\"target\":{"
		       "\"image_abi\":\"%s\",\"dev\":",
		       x->image_abi == KIS_OBS_ABI_ARM32 ? "arm-eabi" : "aarch64");
		if (h->flags & KIS_OBS_F_HAS_FILE) {
			jdev(x->dev);
			printf(",\"inode\":%llu},\"extraction_error\":null",
			       (unsigned long long)x->ino);
		} else {
			printf("null,\"inode\":null},\"extraction_error\":\"exe_file\"");
		}
		ctx.exec_exit++;
	} else {
		printf(",\"return_value\":%lld,\"phase\":\"exit\"},\"operation\":null,\"target\":null",
		       fix_ret(h));
	}
	printf(",\"rule_id\":null,\"policy_version\":null,\"mode\":null,\"decision\":\"observed\"}\n");
	ctx.emitted++;
	if (h->abi < 3)
		ctx.by_abi[h->abi]++;
	return 0;
}

struct watched {
	__u32 tgid;
	unsigned long long starttime;
};

static unsigned long long proc_starttime(pid_t pid)
{
	char path[64], buf[1024], *p;
	unsigned long long st = 0;
	int fd, i;
	ssize_t n;

	snprintf(path, sizeof(path), "/proc/%d/stat", pid);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return 0;
	buf[n] = 0;
	p = strrchr(buf, ')');
	if (!p)
		return 0;
	for (i = 3, p += 2; i < 22 && p; i++) {
		p = strchr(p, ' ');
		if (p)
			p++;
	}
	if (p)
		st = strtoull(p, NULL, 10);
	return st;
}

static int resolve_exe(const char *path, struct watched *out, int max)
{
	struct stat want, st;
	struct dirent *d;
	char p[64];
	DIR *dir;
	int n = 0;

	if (stat(path, &want))
		return -errno;
	dir = opendir("/proc");
	if (!dir)
		return -errno;
	while ((d = readdir(dir)) && n < max) {
		char *end;
		long pid = strtol(d->d_name, &end, 10);

		if (*end || pid <= 0)
			continue;
		snprintf(p, sizeof(p), "/proc/%ld/exe", pid);
		if (stat(p, &st) || st.st_dev != want.st_dev || st.st_ino != want.st_ino)
			continue;
		out[n].tgid = pid;
		out[n].starttime = proc_starttime(pid);
		n++;
	}
	closedir(dir);
	return n;
}

struct service {
	char id[65];
	const char *exe;
	const char *root;
	int err;
	struct kis_svc_key key;
	struct kis_svc_root val;
};

static struct lineage *lin_skel;
static struct control *ctl_skel;

static int parse_service(char *arg, struct service *sv)
{
	char *eq = strchr(arg, '='), *at, *c;

	if (!eq || eq == arg || eq - arg > 64)
		return -1;
	for (c = arg; c < eq; c++)
		if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9')
		      || *c == '.' || *c == '_' || *c == '-'))
			return -1;
	memset(sv, 0, sizeof(*sv));
	memcpy(sv->id, arg, eq - arg);
	sv->exe = eq + 1;
	sv->root = "/";
	at = strchr(eq + 1, '@');
	if (at) {
		*at = 0;
		sv->root = at + 1;
	}
	return sv->exe[0] == '/' && sv->root[0] == '/' ? 0 : -1;
}

static void resolve_service(struct service *sv)
{
	struct open_how how = { .flags = O_PATH | O_CLOEXEC, .resolve = RESOLVE_IN_ROOT };
	struct stat rst, est;
	int rfd, fd;

	rfd = open(sv->root, O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (rfd < 0 || fstat(rfd, &rst)) {
		sv->err = -errno;
		goto out;
	}
	fd = syscall(SYS_openat2, rfd, sv->exe, &how, sizeof(how));
	if (fd < 0) {
		sv->err = -errno;
		goto out;
	}
	if (fstat(fd, &est))
		sv->err = -errno;
	else if (!S_ISREG(est.st_mode))
		sv->err = -EINVAL;
	close(fd);
	if (sv->err)
		goto out;
	sv->key.ino = est.st_ino;
	sv->key.dev = kis_kdev_from_st(est.st_dev);
	sv->val.root_ino = rst.st_ino;
	sv->val.root_dev = kis_kdev_from_st(rst.st_dev);
out:
	if (rfd >= 0)
		close(rfd);
}

static void print_services(const struct service *sv, int n)
{
	int i;

	printf("\"services\":[");
	for (i = 0; i < n; i++) {
		printf("%s{\"service_id\":", i ? "," : "");
		jstr(sv[i].id);
		printf(",\"exe\":");
		jstr(sv[i].exe);
		printf(",\"root\":");
		jstr(sv[i].root);
		if (sv[i].err)
			printf(",\"resolved\":false,\"error\":%d}", sv[i].err);
		else
			printf(",\"resolved\":true,\"dev\":\"%u:%u\",\"inode\":%llu,"
			       "\"root_dev\":\"%u:%u\",\"root_inode\":%llu}",
			       sv[i].key.dev >> 20, sv[i].key.dev & 0xfffff,
			       (unsigned long long)sv[i].key.ino, sv[i].val.root_dev >> 20,
			       sv[i].val.root_dev & 0xfffff, (unsigned long long)sv[i].val.root_ino);
	}
	putchar(']');
}

static struct lineage *load_lineage(struct service *sv, int n)
{
	struct lineage *lin = lineage__open();
	int i, err;

	if (!lin)
		return NULL;
	bpf_program__set_autoattach(lin->progs.kis_seed_dump, false);
	bpf_program__set_autoattach(lin->progs.kis_seed_apply, false);
	if ((err = lineage__load(lin))) {
		fprintf(stderr, "observe: nạp lineage lỗi: %d\n", err);
		goto fail;
	}
	for (i = 0; i < n; i++) {
		if (sv[i].err)
			continue;
		sv[i].val.service_idx = i + 1;
		err = bpf_map_update_elem(bpf_map__fd(lin->maps.svc_roots), &sv[i].key, &sv[i].val,
					  BPF_NOEXIST);
		if (err) {
			fprintf(stderr, "observe: svc_roots %s: %d (trùng executable?)\n", sv[i].id, err);
			goto fail;
		}
	}
	return lin;
fail:
	lineage__destroy(lin);
	return NULL;
}

#define KIS_SEED_PASSES		4
#define KIS_SEED_INC_LIST	16

struct seed_apply_cnt {
	unsigned long long created, already, race_lost;
};

struct seed_pass_rep {
	__u32 records, procs, decisions, deferred, forced;
	struct seed_apply_cnt apply;
};

struct seed_report {
	int passes;
	bool converged, forced_final;
	const char *error;
	struct seed_pass_rep pass[KIS_SEED_PASSES];
	struct kis_seed_stats sum;
	int cleared_before, cleared_after;
	long long duration_ms;
	struct kis_seed_decision inc[KIS_SEED_INC_LIST];
	int ninc;
	bool inc_truncated;
};

static struct bpf_link *seed_dump_link, *seed_apply_link;

static int seed_iter_run(struct bpf_link *link, char **buf, size_t *len)
{
	size_t cap = 0, max = (size_t)KIS_SEED_MAX * 8 * sizeof(struct kis_seed_rec);
	int fd = bpf_iter_create(bpf_link__fd(link));
	int err = 0;
	ssize_t r;

	*buf = NULL;
	*len = 0;
	if (fd < 0)
		return -errno;
	for (;;) {
		if (*len == cap) {
			char *nb;

			if (cap >= max) {
				err = -E2BIG;
				break;
			}
			cap = cap ? cap * 2 : 1 << 16;
			nb = realloc(*buf, cap);
			if (!nb) {
				err = -ENOMEM;
				break;
			}
			*buf = nb;
		}
		r = read(fd, *buf + *len, cap - *len);
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0) {
			err = -errno;
			break;
		}
		if (!r)
			break;
		*len += r;
	}
	close(fd);
	if (err) {
		free(*buf);
		*buf = NULL;
	}
	return err;
}

static int seed_dump(struct bpf_link *link, struct kis_seed_rec **recs, size_t *n)
{
	char *buf;
	size_t len;
	int err = seed_iter_run(link, &buf, &len);

	*recs = NULL;
	*n = 0;
	if (err)
		return err;
	if (len % sizeof(struct kis_seed_rec)) {
		free(buf);
		return -EPROTO;
	}
	*recs = (struct kis_seed_rec *)buf;
	*n = len / sizeof(struct kis_seed_rec);
	return 0;
}

static int seed_apply(struct seed_apply_cnt *c)
{
	char *buf;
	size_t len;
	int err;

	lin_skel->bss->seed_created = 0;
	lin_skel->bss->seed_already = 0;
	lin_skel->bss->seed_race_lost = 0;
	err = seed_iter_run(seed_apply_link, &buf, &len);
	free(buf);
	c->created = lin_skel->bss->seed_created;
	c->already = lin_skel->bss->seed_already;
	c->race_lost = lin_skel->bss->seed_race_lost;
	return err;
}

static int seed_clear(int fd)
{
	struct kis_seed_key k;
	int n = 0;

	while (!bpf_map_get_next_key(fd, NULL, &k)) {
		if (bpf_map_delete_elem(fd, &k))
			return -errno;
		if (++n > 2 * KIS_SEED_MAX)
			return -E2BIG;
	}
	return errno == ENOENT ? n : -errno;
}

static void seed_sum(struct kis_seed_stats *sum, const struct kis_seed_stats *st)
{
	sum->roots += st->roots;
	sum->descendants += st->descendants;
	sum->anchored += st->anchored;
	sum->incomplete += st->incomplete;
	sum->incomplete_anchor += st->incomplete_anchor;
	sum->incomplete_exec += st->incomplete_exec;
	sum->incomplete_session += st->incomplete_session;
	sum->incomplete_bound += st->incomplete_bound;
	sum->incomplete_chain += st->incomplete_chain;
	sum->records = st->records;
	sum->procs = st->procs;
	sum->kthreads = st->kthreads;
	sum->self = st->self;
	sum->exiting = st->exiting;
	sum->already = st->already;
	sum->live_anchor_skip = st->live_anchor_skip;
	sum->unrelated = st->unrelated;
	sum->read_err = st->read_err;
}

static void print_seed(const struct seed_report *r)
{
	const struct kis_seed_stats *s = &r->sum;
	int i;

	self_begin("agent_health");
	printf(",\"status\":\"seeded\",\"filter\":\"lineage\",\"seed\":{\"passes\":%d,"
	       "\"converged\":%s,\"forced_final\":%s,\"error\":", r->passes,
	       r->converged ? "true" : "false", r->forced_final ? "true" : "false");
	if (r->error)
		jstr(r->error);
	else
		printf("null");
	printf(",\"pass\":[");
	for (i = 0; i < r->passes; i++) {
		const struct seed_pass_rep *p = &r->pass[i];

		printf("%s{\"records\":%u,\"procs\":%u,\"decisions\":%u,\"deferred\":%u,"
		       "\"forced\":%u,\"created\":%llu,\"already\":%llu,\"race_lost\":%llu}",
		       i ? "," : "", p->records, p->procs, p->decisions, p->deferred, p->forced,
		       p->apply.created, p->apply.already, p->apply.race_lost);
	}
	printf("],\"roots\":%u,\"descendants\":%u,\"anchored\":%u,\"incomplete\":%u,"
	       "\"incomplete_anchor\":%u,\"incomplete_exec\":%u,\"incomplete_session\":%u,"
	       "\"incomplete_bound\":%u,\"incomplete_chain\":%u,\"records\":%u,\"procs\":%u,"
	       "\"kthreads\":%u,\"exiting\":%u,\"already\":%u,\"live_anchor_skip\":%u,"
	       "\"unrelated\":%u,\"read_err\":%u,\"decisions_cleared\":{\"before\":%d,"
	       "\"after\":%d},\"duration_ms\":%lld,\"incomplete_tasks\":[",
	       s->roots, s->descendants, s->anchored, s->incomplete, s->incomplete_anchor,
	       s->incomplete_exec, s->incomplete_session, s->incomplete_bound,
	       s->incomplete_chain, s->records, s->procs, s->kthreads, s->exiting, s->already,
	       s->live_anchor_skip, s->unrelated, s->read_err, r->cleared_before,
	       r->cleared_after, r->duration_ms);
	for (i = 0; i < r->ninc; i++) {
		const struct kis_seed_decision *d = &r->inc[i];

		printf("%s{\"tgid\":%u,\"start_ns\":%llu,\"comm\":", i ? "," : "", d->key.tgid,
		       (unsigned long long)d->key.start_ns);
		jstr_n(d->comm, sizeof(d->comm));
		printf(",\"service_id\":");
		if (d->ctx.service_idx && d->ctx.service_idx <= KIS_LIN_SVC_MAX)
			jstr(ctx.svc_name[d->ctx.service_idx]);
		else
			printf("null");
		printf(",\"root_tgid\":%u,\"depth\":%u,\"reason\":\"%s\"}", d->ctx.root_tgid,
		       d->ctx.depth, seed_reason_name(d->reason));
	}
	printf("],\"incomplete_truncated\":%s},\"decision\":\"observed\"}\n",
	       r->inc_truncated ? "true" : "false");
	fflush(stdout);
}

static void run_seed(const struct service *sv, int nsv)
{
	struct seed_report r = { 0 };
	struct kis_seed_svc svc[KIS_LIN_SVC_MAX];
	struct kis_seed_decision *dec = calloc(KIS_SEED_MAX, sizeof(*dec));
	struct kis_seed_rec *recs = NULL;
	int dfd = bpf_map__fd(lin_skel->maps.seed_decisions);
	long long t0 = ns_of(CLOCK_MONOTONIC);
	size_t nsvc = 0, n;
	int p, i, nd;

	for (i = 0; i < nsv; i++) {
		if (sv[i].err)
			continue;
		svc[nsvc].key = sv[i].key;
		svc[nsvc++].root = sv[i].val;
	}
	if (!dec) {
		r.error = "nomem";
		goto out;
	}
	seed_dump_link = bpf_program__attach_iter(lin_skel->progs.kis_seed_dump, NULL);
	seed_apply_link = bpf_program__attach_iter(lin_skel->progs.kis_seed_apply, NULL);
	if (!seed_dump_link || !seed_apply_link) {
		r.error = "iter_attach";
		goto out;
	}
	r.cleared_before = seed_clear(dfd);
	if (r.cleared_before < 0) {
		r.error = "decisions_clear";
		goto out;
	}
	for (p = 0; p < KIS_SEED_PASSES; p++) {
		bool final = p == KIS_SEED_PASSES - 1;
		struct seed_pass_rep *pr = &r.pass[p];
		struct kis_seed_stats st;

		if (p && seed_clear(dfd) < 0) {
			r.error = "decisions_clear";
			break;
		}
		free(recs);
		if (seed_dump(seed_dump_link, &recs, &n)) {
			r.error = "dump";
			break;
		}
		nd = seed_decide(recs, n, svc, nsvc, getpid(), final, dec, KIS_SEED_MAX, &st);
		if (nd < 0) {
			r.error = nd == -E2BIG ? "decisions_overflow" : "decide";
			break;
		}
		for (i = 0; i < nd; i++) {
			if (bpf_map_update_elem(dfd, &dec[i].key, &dec[i].ctx, BPF_ANY))
				break;
			if (dec[i].ctx.source != KIS_LIN_SRC_INCOMPLETE)
				continue;
			if (r.ninc < KIS_SEED_INC_LIST)
				r.inc[r.ninc++] = dec[i];
			else
				r.inc_truncated = true;
		}
		if (i < nd) {
			r.error = "decisions_write";
			break;
		}
		if (seed_apply(&pr->apply)) {
			r.error = "apply";
			break;
		}
		r.passes = p + 1;
		pr->records = st.records;
		pr->procs = st.procs;
		pr->decisions = nd;
		pr->deferred = st.deferred;
		pr->forced = st.forced;
		seed_sum(&r.sum, &st);
		if (!pr->apply.created && !st.deferred && !st.forced) {
			r.converged = true;
			break;
		}
		if (final && st.forced)
			r.forced_final = true;
	}
out:
	bpf_link__destroy(seed_dump_link);
	bpf_link__destroy(seed_apply_link);
	seed_dump_link = seed_apply_link = NULL;
	r.cleared_after = seed_clear(dfd);
	if (r.cleared_after < 0 && !r.error)
		r.error = "decisions_clear";
	r.duration_ms = (ns_of(CLOCK_MONOTONIC) - t0) / 1000000;
	print_seed(&r);
	free(recs);
	free(dec);
}

struct census {
	unsigned int tasks, procs, incomplete;
	unsigned int svc_tasks[KIS_LIN_SVC_MAX + 1], svc_procs[KIS_LIN_SVC_MAX + 1];
	const char *error;
};

static void census_run(struct census *c)
{
	struct bpf_link *link;
	struct kis_seed_rec *recs = NULL;
	size_t n = 0, i;
	__u32 idx;

	memset(c, 0, sizeof(*c));
	link = bpf_program__attach_iter(lin_skel->progs.kis_seed_dump, NULL);
	if (!link) {
		c->error = "iter_attach";
		return;
	}
	if (seed_dump(link, &recs, &n))
		c->error = "dump";
	bpf_link__destroy(link);
	for (i = 0; i < n; i++) {
		if (!(recs[i].flags & KIS_SEED_F_LABELED))
			continue;
		c->tasks++;
		c->procs += recs[i].tid == recs[i].tgid;
		idx = recs[i].cur.service_idx;
		if (!idx) {
			c->incomplete++;
		} else if (idx <= KIS_LIN_SVC_MAX) {
			c->svc_tasks[idx]++;
			c->svc_procs[idx] += recs[i].tid == recs[i].tgid;
		}
	}
	free(recs);
}

static void print_census(const struct census *c)
{
	int i;

	printf(",\"census\":{\"tasks\":%u,\"procs\":%u,\"by_service\":{", c->tasks, c->procs);
	for (i = 1; i <= ctx.nsvc; i++) {
		printf("%s", i > 1 ? "," : "");
		jstr(ctx.svc_name[i]);
		printf(":{\"tasks\":%u,\"procs\":%u}", c->svc_tasks[i], c->svc_procs[i]);
	}
	printf("},\"incomplete\":%u,\"error\":", c->incomplete);
	if (c->error)
		jstr(c->error);
	else
		printf("null");
	putchar('}');
}

static void read_line(const char *path, char *buf, size_t len, const char *dflt)
{
	FILE *f = fopen(path, "re");

	snprintf(buf, len, "%s", dflt);
	if (f) {
		if (fgets(buf, len, f))
			buf[strcspn(buf, "\n")] = 0;
		fclose(f);
	}
}

static void init_ctx(void)
{
	unsigned char r[8] = { 0 };
	struct utsname u;
	int fd, i;

	memset(&ctx, 0, sizeof(ctx));
	if (gethostname(ctx.device_id, sizeof(ctx.device_id) - 1) || !ctx.device_id[0])
		snprintf(ctx.device_id, sizeof(ctx.device_id), "unknown");
	read_line("/proc/sys/kernel/random/boot_id", ctx.boot_id, sizeof(ctx.boot_id), "unknown");
	fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		if (read(fd, r, sizeof(r)) != sizeof(r))
			memset(r, 0, sizeof(r));
		close(fd);
	}
	for (i = 0; i < 8; i++)
		snprintf(ctx.session + 2 * i, 3, "%02x", r[i]);
	if (!uname(&u))
		snprintf(ctx.release, sizeof(ctx.release), "%s", u.release);
	ctx.wall_off_ns = ns_of(CLOCK_REALTIME) - ns_of(CLOCK_MONOTONIC);
}

static void metrics_sum(struct observe *skel, unsigned long long *out)
{
	int ncpu = libbpf_num_possible_cpus(), c;
	__u64 *vals;
	__u32 k;

	memset(out, 0, sizeof(*out) * KIS_OBS_M_MAX);
	if (ncpu <= 0 || !(vals = calloc(ncpu, sizeof(*vals))))
		return;
	for (k = 0; k < KIS_OBS_M_MAX; k++) {
		if (bpf_map_lookup_elem(bpf_map__fd(skel->maps.metrics), &k, vals))
			continue;
		for (c = 0; c < ncpu; c++)
			out[k] += vals[c];
	}
	free(vals);
}

static void print_metrics(struct observe *skel)
{
	unsigned long long m[KIS_OBS_M_MAX];

	metrics_sum(skel, m);
	printf("\"metrics\":{\"ringbuf_lost\":%llu,\"exit_without_entry\":%llu,\"read_err\":%llu,"
	       "\"pend_miss\":%llu,\"path_retry_ok\":%llu,\"fd_err\":%llu,"
	       "\"send_nodest\":%llu,\"addr_retry_ok\":%llu,\"corr_stale\":%llu,\"pend_stale\":%llu,"
	       "\"proc_exit_dethread\":%llu,"
	       "\"events_emitted\":%llu,\"events_exec\":%llu,\"events_proc_exit\":%llu,"
	       "\"events_process_exit\":%llu,"
	       "\"events_file\":%llu,\"events_exec_exit\":%llu,\"events_net\":%llu,"
	       "\"events_arm_eabi\":%llu,\"events_aarch64\":%llu,\"events_bad_size\":%llu,"
	       "\"events_over_limit\":%llu",
	       m[KIS_OBS_M_LOST], m[KIS_OBS_M_NO_ENTRY], m[KIS_OBS_M_READ_ERR],
	       m[KIS_OBS_M_PEND_MISS], m[KIS_OBS_M_PATH_RETRY_OK], m[KIS_OBS_M_FD_ERR],
	       m[KIS_OBS_M_SEND_NODEST], m[KIS_OBS_M_ADDR_RETRY_OK], m[KIS_OBS_M_CORR_STALE],
	       m[KIS_OBS_M_PEND_STALE], m[KIS_OBS_M_EXIT_DETHREAD], ctx.emitted,
	       ctx.exec, ctx.proc_exit, ctx.task_exit, ctx.file, ctx.exec_exit, ctx.net, ctx.by_abi[KIS_OBS_ABI_ARM32],
	       ctx.by_abi[KIS_OBS_ABI_AARCH64], ctx.bad_size, ctx.over_limit);
	if (lin_skel) {
		static const char *const names[KIS_LIN_M_MAX] = {
			[KIS_LIN_M_EXEC_ROOT] = "lineage_exec_root",
			[KIS_LIN_M_FORK] = "lineage_fork",
			[KIS_LIN_M_EXEC_KEEP] = "lineage_exec_keep",
			[KIS_LIN_M_ROOT_MISMATCH] = "lineage_root_mismatch",
			[KIS_LIN_M_CREATE_FAIL] = "lineage_create_fail",
			[KIS_LIN_M_FREED] = "lineage_freed",
			[KIS_LIN_M_SEED_CREATED] = "lineage_seed_created",
		};
		int ncpu = libbpf_num_possible_cpus(), c;
		__u64 *vals = ncpu > 0 ? calloc(ncpu, sizeof(*vals)) : NULL;
		unsigned long long sum;
		__u32 k;

		for (k = 0; vals && k < KIS_LIN_M_MAX; k++) {
			sum = 0;
			if (!bpf_map_lookup_elem(bpf_map__fd(lin_skel->maps.lin_metrics), &k, vals))
				for (c = 0; c < ncpu; c++)
					sum += vals[c];
			printf(",\"%s\":%llu", names[k], sum);
		}
		free(vals);
	}
	if (ctl_skel) {
		static const char *const names[KIS_POL_M_MAX] = {
			[KIS_POL_M_PREV_RET] = "pol_prev_ret",
			[KIS_POL_M_SVC_NULL] = "pol_svc_null",
			[KIS_POL_M_NO_POLICY] = "pol_no_policy",
			[KIS_POL_M_NO_MATCH] = "pol_no_match",
			[KIS_POL_M_NO_SCOPE] = "pol_no_scope",
			[KIS_POL_M_ALLOW] = "pol_allow",
			[KIS_POL_M_WOULD_DENY] = "pol_would_deny",
			[KIS_POL_M_DENY] = "pol_deny",
			[KIS_POL_M_INCOMPLETE_AUDIT] = "pol_incomplete_audit",
			[KIS_POL_M_ERR] = "pol_err",
			[KIS_POL_M_EVT_LOST] = "pol_evt_lost",
			[KIS_POL_M_NET_V6_SKIP] = "pol_net_v6_skip",
			[KIS_POL_M_NET_SHORT] = "pol_net_short",
			[KIS_POL_M_TAINT_NEW] = "pol_taint_new",
			[KIS_POL_M_TAINT_AGAIN] = "pol_taint_again",
			[KIS_POL_M_TAINT_FAIL] = "pol_taint_fail",
			[KIS_POL_M_WILD] = "pol_wild",
		};
		int ncpu = libbpf_num_possible_cpus(), c;
		__u64 *vals = ncpu > 0 ? calloc(ncpu, sizeof(*vals)) : NULL;
		unsigned long long sum;
		__u32 k;

		for (k = 0; vals && k < KIS_POL_M_MAX; k++) {
			sum = 0;
			if (!bpf_map_lookup_elem(bpf_map__fd(ctl_skel->maps.pol_metrics), &k, vals))
				for (c = 0; c < ncpu; c++)
					sum += vals[c];
			printf(",\"%s\":%llu", names[k], sum);
		}
		free(vals);
		printf(",\"events_decision\":%llu", ctx.decisions);
	}
	putchar('}');
}

static struct observe *load_observe(unsigned int ringbuf_bytes,
				    const struct kis_obs_sel sel[KIS_OBS_SEL_MAX],
				    struct lineage *lin)
{
	struct observe *skel = observe__open();
	__u32 k;
	int err;

	if (!skel)
		return NULL;
	skel->rodata->self_tgid = (__u32)getpid();
	if (lin) {
		skel->rodata->filter_mode = KIS_OBS_FILTER_LINEAGE;
		err = bpf_map__reuse_fd(skel->maps.svc_ctx, bpf_map__fd(lin->maps.svc_ctx));
		if (err) {
			fprintf(stderr, "observe: reuse_fd svc_ctx: %d\n", err);
			goto fail;
		}
	}
	if (ringbuf_bytes && (err = bpf_map__set_max_entries(skel->maps.events, ringbuf_bytes))) {
		fprintf(stderr, "observe: ringbuf %u byte: %d\n", ringbuf_bytes, err);
		goto fail;
	}
	if ((err = observe__load(skel))) {
		fprintf(stderr, "observe: load lỗi: %d\n", err);
		goto fail;
	}
	for (k = 0; k < KIS_OBS_SEL_MAX; k++)
		if ((err = bpf_map_update_elem(bpf_map__fd(skel->maps.sel), &k, &sel[k], BPF_ANY))) {
			fprintf(stderr, "observe: sel[%u]: %d\n", k, err);
			goto fail;
		}
	return skel;
fail:
	observe__destroy(skel);
	return NULL;
}

static struct control *load_control(struct observe *obs, struct lineage *lin)
{
	struct control *c = control__open();
	int err;

	if (!c)
		return NULL;
	if ((err = bpf_map__reuse_fd(c->maps.svc_ctx, bpf_map__fd(lin->maps.svc_ctx)))
	    || (err = bpf_map__reuse_fd(c->maps.events, bpf_map__fd(obs->maps.events)))) {
		fprintf(stderr, "observe: control reuse_fd: %d\n", err);
		goto fail;
	}
	if ((err = control__load(c))) {
		fprintf(stderr, "observe: nạp control lỗi: %d\n", err);
		goto fail;
	}
	return c;
fail:
	control__destroy(c);
	return NULL;
}

static const char *const SHELL_DEFAULT[] = { "/bin/sh", "/bin/ash", "/bin/bash", "/bin/hush" };

static int load_shells(struct control *c, const char *const *shells, int nsh)
{
	char key[KIS_SHELL_PATH];
	__u8 one = 1;
	int fd = bpf_map__fd(c->maps.bf_shells), i;

	if (!nsh) {
		shells = SHELL_DEFAULT;
		nsh = sizeof(SHELL_DEFAULT) / sizeof(SHELL_DEFAULT[0]);
	}
	for (i = 0; i < nsh; i++) {
		if (shells[i][0] != '/' || strlen(shells[i]) >= KIS_SHELL_PATH) {
			fprintf(stderr, "observe: --shell không hợp lệ (tuyệt đối, < %d byte): %s\n",
				KIS_SHELL_PATH, shells[i]);
			return -1;
		}
		memset(key, 0, sizeof(key));
		memcpy(key, shells[i], strlen(shells[i]));
		if (bpf_map_update_elem(fd, key, &one, BPF_ANY)) {
			fprintf(stderr, "observe: nạp shell %s lỗi\n", shells[i]);
			return -1;
		}
	}
	return 0;
}

static void sel_set(struct kis_obs_sel *s, unsigned int nr)
{
	if (nr < KIS_OBS_SEL_BITS)
		s->bits[nr / 64] |= 1ULL << (nr % 64);
	else
		s->other = 1;
}

static int sel_name(struct kis_obs_sel sel[KIS_OBS_SEL_MAX], const char *name)
{
	size_t i, n32 = sizeof(kis_sys_arm_eabi) / sizeof(kis_sys_arm_eabi[0]),
		  n64 = sizeof(kis_sys_aarch64) / sizeof(kis_sys_aarch64[0]);
	int found = 0;

	for (i = 0; i < n32; i++)
		if (!strcmp(kis_sys_arm_eabi[i].name, name)) {
			sel_set(&sel[KIS_OBS_SEL_ARM32], kis_sys_arm_eabi[i].nr);
			found++;
			break;
		}
	for (i = 0; i < n64; i++)
		if (!strcmp(kis_sys_aarch64[i].name, name)) {
			sel_set(&sel[KIS_OBS_SEL_AARCH64], kis_sys_aarch64[i].nr);
			found++;
			break;
		}
	return found;
}

static int parse_syscalls_default(struct kis_obs_sel sel[KIS_OBS_SEL_MAX])
{
	char buf[] = KIS_OBS_SYSCALLS_DEFAULT, *tok, *save = NULL;
	int rc = 0;

	for (tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save))
		if (!sel_name(sel, tok)) {
			fprintf(stderr, "observe: tập default có '%s' không thuộc bảng nào\n", tok);
			rc = -1;
		}
	return rc;
}

static int parse_syscalls(const char *spec, struct kis_obs_sel sel[KIS_OBS_SEL_MAX])
{
	char buf[1024], *tok, *save = NULL;
	int k, rc = 0;

	memset(sel, 0, sizeof(*sel) * KIS_OBS_SEL_MAX);
	if (snprintf(buf, sizeof(buf), "%s", spec) >= (int)sizeof(buf) || !buf[0])
		return -1;
	for (tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
		if (!strcmp(tok, "all")) {
			for (k = 0; k < KIS_OBS_SEL_MAX; k++) {
				memset(sel[k].bits, 0xff, sizeof(sel[k].bits));
				sel[k].other = 1;
			}
		} else if (!strcmp(tok, "default")) {
			if (parse_syscalls_default(sel))
				rc = -1;
		} else if (!sel_name(sel, tok)) {
			fprintf(stderr, "observe: syscall '%s' không có trong bảng arm-eabi lẫn aarch64\n",
				tok);
			rc = -1;
		}
	}
	return rc;
}

static int usage_observe(void)
{
	fprintf(stderr, "usage: kis_agent observe [--tgid N]... [--exe PATH] | "
		"[--service ID=EXE[@ROOT]]... [--duration S|0] "
		"[--max-events N] [--syscalls default|all|NAME,...] [--health-interval S] "
		"[--ringbuf-kb N] [--seed-delay-ms N] [--policy FILE.kpol [--test-faults]] "
		"[--spawn [--chroot DIR] -- CMD [ARG...]]\n");
	return 2;
}

int cmd_observe(int argc, char **argv)
{
	struct watched w[KIS_OBS_WATCH_MAX];
	struct service sv[KIS_LIN_SVC_MAX];
	int nsv = 0, nres = 0;
	const char *exe = NULL, *chroot_dir = NULL;
	char **cmd = NULL;
	struct observe *skel = NULL;
	struct ring_buffer *rb = NULL;
	struct kis_obs_sel sel[KIS_OBS_SEL_MAX];
	const char *syscalls = "default";
	unsigned int ringbuf_bytes = 0;
	int seed_delay_ms = -1;
	int nw = 0, duration = DEFAULT_DURATION_S, i, err, rc = 0, child_status = -1;
	int health = 0;
	long long next_health = 0;
	int sync_pipe[2] = { -1, -1 };
	bool spawn = false;
	pid_t child = 0;
	long long deadline, drain_until = 0;
	unsigned long long max_events = 0;
	const char *reason = "duration";
	struct census stop_census;
	__u32 one = 1;
	const char *policy_file = NULL;
	struct kis_pol pol = { 0 };
	struct kis_pol_err perr;
	int pol_loaded = 0, pol_loaded_net = 0, nps = 0;
	struct kis_pol_svc ps[KIS_LIN_SVC_MAX];
	bool test_faults = false;
	const char *shells[KIS_SHELL_MAX];
	int nsh = 0;

	for (i = 0; i < argc; i++) {
		if (!strcmp(argv[i], "--tgid") && i + 1 < argc && nw < KIS_OBS_WATCH_MAX) {
			char *end;
			long v = strtol(argv[++i], &end, 10);

			if (*end || v <= 0 || v > 0x7fffffff)
				return usage_observe();
			w[nw].tgid = v;
			w[nw++].starttime = proc_starttime(v);
		} else if (!strcmp(argv[i], "--exe") && i + 1 < argc) {
			exe = argv[++i];
		} else if (!strcmp(argv[i], "--service") && i + 1 < argc) {
			int j;

			if (nsv >= KIS_LIN_SVC_MAX || parse_service(argv[++i], &sv[nsv]))
				return usage_observe();
			for (j = 0; j < nsv; j++)
				if (!strcmp(sv[j].id, sv[nsv].id))
					return usage_observe();
			nsv++;
		} else if (!strcmp(argv[i], "--duration") && i + 1 < argc) {
			duration = atoi(argv[++i]);
			if (duration < 0 || duration > 3600)
				return usage_observe();
		} else if (!strcmp(argv[i], "--max-events") && i + 1 < argc) {
			char *end;

			max_events = strtoull(argv[++i], &end, 10);
			if (*end || !max_events)
				return usage_observe();
		} else if (!strcmp(argv[i], "--syscalls") && i + 1 < argc) {
			syscalls = argv[++i];
		} else if (!strcmp(argv[i], "--health-interval") && i + 1 < argc) {
			health = atoi(argv[++i]);
			if (health < 0 || health > 3600)
				return usage_observe();
		} else if (!strcmp(argv[i], "--ringbuf-kb") && i + 1 < argc) {
			char *end;
			unsigned long kb = strtoul(argv[++i], &end, 10);
			long page = sysconf(_SC_PAGESIZE);

			if (*end || !kb || kb > 65536 || (kb & (kb - 1)) || kb * 1024 < (unsigned long)page)
				return usage_observe();
			ringbuf_bytes = kb * 1024;
		} else if (!strcmp(argv[i], "--seed-delay-ms") && i + 1 < argc) {
			char *end;
			long v = strtol(argv[++i], &end, 10);

			if (*end || v < 0 || v > 60000)
				return usage_observe();
			seed_delay_ms = v;
		} else if (!strcmp(argv[i], "--policy") && i + 1 < argc) {
			policy_file = argv[++i];
		} else if (!strcmp(argv[i], "--shell") && i + 1 < argc) {
			if (nsh >= KIS_SHELL_MAX)
				return usage_observe();
			shells[nsh++] = argv[++i];
		} else if (!strcmp(argv[i], "--test-faults")) {
			test_faults = true;
		} else if (!strcmp(argv[i], "--spawn")) {
			spawn = true;
		} else if (!strcmp(argv[i], "--chroot") && i + 1 < argc) {
			chroot_dir = argv[++i];
		} else if (!strcmp(argv[i], "--") && i + 1 < argc) {
			cmd = &argv[i + 1];
			break;
		} else {
			return usage_observe();
		}
	}
	if (spawn != (cmd != NULL) || (chroot_dir && !spawn) || (!spawn && !exe && !nw && !nsv)
	    || (nsv && (exe || nw))
	    || (seed_delay_ms >= 0 && !nsv)
	    || (policy_file && !nsv)
	    || (test_faults && !policy_file)
	    || (nsh && !policy_file))
		return usage_observe();
	if (parse_syscalls(syscalls, sel))
		return usage_observe();

	init_ctx();
	ctx.max_events = max_events;
	setvbuf(stdout, NULL, _IOFBF, 1 << 16);
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	signal(SIGPIPE, SIG_IGN);
	if (policy_file)
		signal(SIGHUP, on_sighup);
	if (duration)
		alarm(duration + ALARM_MARGIN_S);
	libbpf_set_print(libbpf_print);

	for (i = 0; i < nsv; i++) {
		resolve_service(&sv[i]);
		memcpy(ctx.svc_name[i + 1], sv[i].id, sizeof(sv[i].id));
		ctx.nsvc = i + 1;
		nres += !sv[i].err;
	}
	if (nsv && !nres) {
		self_begin("agent_health");
		printf(",\"status\":\"target_unresolved\",\"filter\":\"lineage\",");
		print_services(sv, nsv);
		printf(",\"decision\":\"observed\"}\n");
		fflush(stdout);
		return 3;
	}
	if (exe) {
		int n = resolve_exe(exe, w + nw, KIS_OBS_WATCH_MAX - nw);

		if (n <= 0) {
			self_begin("agent_health");
			printf(",\"status\":\"target_unresolved\",\"target_exe\":");
			jstr(exe);
			printf(",\"error\":%d,\"decision\":\"observed\"}\n", n);
			fflush(stdout);
			return 3;
		}
		nw += n;
	}
	if (policy_file) {
		for (i = 0; i < nsv; i++)
			ps[i] = (struct kis_pol_svc){ sv[i].id, sv[i].root, !sv[i].err };
		nps = nsv;
		pstate.on = true;
		if (pol_read_file(policy_file, &pol, &perr) || pol_resolve(&pol, ps, nsv, &perr)
		    || (pol_loaded = pol_dedup(&pol, &perr)) < 0) {
			print_deployment(policy_file, &pol, 0, 0, &perr, 0);
			pol_free(&pol);
			return 2;
		}
	}

	if (nsv && !(lin_skel = load_lineage(sv, nsv)))
		return 1;
	skel = load_observe(ringbuf_bytes, sel, lin_skel);
	if (!skel) {
		rc = 1;
		goto out;
	}
	if (policy_file) {
		if (!(ctl_skel = load_control(skel, lin_skel))) {
			rc = 1;
			goto out;
		}
		if (load_shells(ctl_skel, shells, nsh)) {
			rc = 1;
			goto out;
		}
		if (pol_activate(bpf_map__fd(ctl_skel->maps.pol_exec),
				 bpf_map__fd(ctl_skel->maps.pol_net), &ctl_skel->bss->pol_active, 0,
				 &pol, &pol_loaded, &pol_loaded_net, &perr)) {
			print_deployment(policy_file, &pol, 0, 0, &perr, 0);
			rc = 1;
			goto out;
		}
		pstate.version = pol.version;
		pstate.slot = 0;
		pstate.global_mode = pol.global_mode;
		if (test_faults)
			apply_fault(ctl_skel);
	}
	if (spawn) {
		if (pipe2(sync_pipe, O_CLOEXEC)) {
			rc = 1;
			goto out;
		}
		child = fork();
		if (child < 0) {
			rc = 1;
			goto out;
		}
		if (child == 0) {
			char b;

			close(sync_pipe[1]);
			if (dup2(STDERR_FILENO, STDOUT_FILENO) < 0)
				_exit(124);
			if (read(sync_pipe[0], &b, 1) != 1)
				_exit(126);
			if (chroot_dir && (chroot(chroot_dir) || chdir("/")))
				_exit(125);
			execv(cmd[0], cmd);
			_exit(127);
		}
		close(sync_pipe[0]);
		sync_pipe[0] = -1;
		if (!nsv) {
			w[nw].tgid = child;
			w[nw++].starttime = proc_starttime(child);
		}
	}
	for (i = 0; i < nw; i++) {
		err = bpf_map_update_elem(bpf_map__fd(skel->maps.watch), &w[i].tgid, &one, BPF_ANY);
		if (err) {
			fprintf(stderr, "observe: watch tgid %u: %d\n", w[i].tgid, err);
			rc = 1;
			goto out;
		}
	}
	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
	if (!rb) {
		rc = 1;
		goto out;
	}
	if (lin_skel && (err = lineage__attach(lin_skel))) {
		fprintf(stderr, "observe: attach lineage lỗi: %d\n", err);
		rc = 1;
		goto out;
	}
	err = observe__attach(skel);
	if (err) {
		fprintf(stderr, "observe: attach lỗi: %d\n", err);
		rc = 1;
		goto out;
	}
	if (ctl_skel && (err = control__attach(ctl_skel))) {
		fprintf(stderr, "observe: attach control lỗi: %d\n", err);
		rc = 1;
		goto out;
	}

	self_begin("agent_health");
	printf(",\"status\":\"started\",\"filter\":\"%s\",", nsv ? "lineage" : "watch");
	if (nsv) {
		print_services(sv, nsv);
		putchar(',');
	}
	printf("\"watch\":[");
	for (i = 0; i < nw; i++)
		printf("%s{\"tgid\":%u,\"starttime\":%llu}", i ? "," : "", w[i].tgid, w[i].starttime);
	printf("],\"target_exe\":");
	if (exe)
		jstr(exe);
	else
		printf("null");
	printf(",\"duration_s\":%d,\"max_events\":%llu,\"syscalls\":", duration, max_events);
	jstr(syscalls);
	printf(",\"health_interval_s\":%d,\"ringbuf_bytes\":%u,", health,
	       ringbuf_bytes ? ringbuf_bytes : KIS_OBS_RINGBUF);
	if (pstate.on) {
		const char *const *sh = nsh ? shells : SHELL_DEFAULT;
		int k, n = nsh ? nsh : (int)(sizeof(SHELL_DEFAULT) / sizeof(SHELL_DEFAULT[0]));

		print_policy_state();
		printf(",\"shells\":[");
		for (k = 0; k < n; k++) {
			if (k)
				putchar(',');
			jstr(sh[k]);
		}
		printf("],");
	}
	printf("\"decision\":\"observed\"}\n");
	fflush(stdout);
	if (policy_file)
		print_deployment(policy_file, &pol, pol_loaded, pol_loaded_net, NULL, 0);

	if (spawn) {
		if (write(sync_pipe[1], "g", 1) != 1) {
			rc = 1;
			goto out;
		}
		close(sync_pipe[1]);
		sync_pipe[1] = -1;
	}

	if (lin_skel) {
		long long until = ns_of(CLOCK_MONOTONIC) + (seed_delay_ms > 0 ? seed_delay_ms : 0)
				  * 1000000LL;

		while (!stop && ns_of(CLOCK_MONOTONIC) < until) {
			if (ring_buffer__poll(rb, 100) > 0)
				fflush(stdout);
		}
		run_seed(sv, nsv);
	}

	deadline = duration ? ns_of(CLOCK_MONOTONIC) + duration * 1000000000LL : 0;
	if (health)
		next_health = ns_of(CLOCK_MONOTONIC) + health * 1000000000LL;
	for (;;) {
		long long now = ns_of(CLOCK_MONOTONIC);

		if (sighup) {
			sighup = 0;
			reload_policy(policy_file, ctl_skel, ps, nps, test_faults);
			fflush(stdout);
		}
		if (health && now >= next_health) {
			struct census cs;

			if (lin_skel)
				census_run(&cs);
			self_begin("agent_health");
			printf(",\"status\":\"running\",");
			print_metrics(skel);
			if (lin_skel)
				print_census(&cs);
			if (pstate.on) {
				putchar(',');
				print_policy_state();
			}
			printf(",\"decision\":\"observed\"}\n");
			fflush(stdout);
			next_health += health * 1000000000LL;
		}

		if (stop) {
			reason = ctx.over_limit ? "max_events" : "signal";
			break;
		}
		err = ring_buffer__poll(rb, 100);
		if (err < 0 && err != -EINTR) {
			fprintf(stderr, "observe: ring_buffer__poll: %d\n", err);
			rc = 1;
			reason = "error";
			break;
		}
		if (err > 0)
			fflush(stdout);
		if (child > 0 && !drain_until && waitpid(child, &child_status, WNOHANG) == child)
			drain_until = now + DRAIN_MS * 1000000LL;
		if (drain_until && now >= drain_until) {
			reason = "child_exit";
			break;
		}
		if (deadline && now >= deadline)
			break;
	}
	if (ctl_skel)
		control__detach(ctl_skel);
	observe__detach(skel);
	if (lin_skel)
		lineage__detach(lin_skel);
	ring_buffer__consume(rb);
	if (lin_skel)
		census_run(&stop_census);
	if (child > 0 && !drain_until) {
		kill(child, SIGKILL);
		waitpid(child, &child_status, 0);
	}

	self_begin("agent_health");
	printf(",\"status\":\"stopped\",");
	print_metrics(skel);
	if (lin_skel)
		print_census(&stop_census);
	if (pstate.on) {
		putchar(',');
		print_policy_state();
	}
	printf(",\"reason\":\"%s\",\"child_exit\":%d,\"decision\":\"observed\"}\n", reason,
	       child > 0 && WIFEXITED(child_status) ? WEXITSTATUS(child_status) : -1);
out:
	fflush(stdout);
	if (sync_pipe[0] >= 0)
		close(sync_pipe[0]);
	if (sync_pipe[1] >= 0)
		close(sync_pipe[1]);
	if (child > 0 && rc) {
		kill(child, SIGKILL);
		waitpid(child, NULL, 0);
	}
	ring_buffer__free(rb);
	control__destroy(ctl_skel);
	ctl_skel = NULL;
	observe__destroy(skel);
	lineage__destroy(lin_skel);
	lin_skel = NULL;
	pol_free(&pol);
	return rc;
}

static int count_event(void *data, void *raw, size_t size)
{
	(void)raw;
	(void)size;
	(*(unsigned long long *)data)++;
	return 0;
}

static int cmp_ll(const void *a, const void *b)
{
	long long x = *(const long long *)a, y = *(const long long *)b;

	return (x > y) - (x < y);
}

#define BENCH_MAX_ROUNDS 21


static double bench_round(int iters, int rounds, struct ring_buffer *rb, double *samples)
{
	long long v[BENCH_MAX_ROUNDS];
	int r, i;

	for (r = 0; r < rounds; r++) {
		long long t0 = ns_of(CLOCK_MONOTONIC);

		for (i = 0; i < iters; i++)
			syscall(SYS_getppid);
		v[r] = ns_of(CLOCK_MONOTONIC) - t0;
		if (rb)
			ring_buffer__consume(rb);
		samples[r] = (double)v[r] / iters;
	}
	qsort(v, rounds, sizeof(v[0]), cmp_ll);
	return (double)v[rounds / 2] / iters;
}

static void print_samples(const char *name, const double *s, int rounds)
{
	int r;

	printf("\"%s\":[", name);
	for (r = 0; r < rounds; r++)
		printf("%s%.1f", r ? "," : "", s[r]);
	putchar(']');
}

int cmd_bench_getppid(int argc, char **argv)
{
	double none, unwatched, watched, s_none[BENCH_MAX_ROUNDS], s_unw[BENCH_MAX_ROUNDS],
		s_w[BENCH_MAX_ROUNDS];
	unsigned long long m[KIS_OBS_M_MAX], seen = 0;
	int iters = 10000, rounds = 5, i, rc = 1;
	struct ring_buffer *rb = NULL;
	struct kis_obs_sel sel[KIS_OBS_SEL_MAX];
	struct observe *skel;
	__u32 me = getpid(), one = 1;

	for (i = 0; i < argc; i++) {
		if (!strcmp(argv[i], "--iters") && i + 1 < argc)
			iters = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--rounds") && i + 1 < argc)
			rounds = atoi(argv[++i]);
		else
			goto usage;
	}
	if (iters <= 0 || iters > 12000 || rounds <= 0 || rounds > BENCH_MAX_ROUNDS)
		goto usage;
	alarm(600);
	libbpf_set_print(libbpf_print);
	parse_syscalls("all", sel);
	skel = load_observe(0, sel, NULL);
	if (!skel)
		return 1;
	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), count_event, &seen, NULL);
	if (!rb)
		goto out;

	none = bench_round(iters, rounds, NULL, s_none);
	if (observe__attach(skel))
		goto out;
	unwatched = bench_round(iters, rounds, rb, s_unw);
	if (bpf_map_update_elem(bpf_map__fd(skel->maps.watch), &me, &one, BPF_ANY))
		goto out;
	watched = bench_round(iters, rounds, rb, s_w);
	bpf_map_delete_elem(bpf_map__fd(skel->maps.watch), &me);
	observe__detach(skel);
	ring_buffer__consume(rb);
	metrics_sum(skel, m);

	printf("{\"bench\":\"getppid\",\"iters\":%d,\"rounds\":%d,\"ns_per_call\":{"
	       "\"none\":%.1f,\"attached_unwatched\":%.1f,\"watched\":%.1f},\"samples\":{",
	       iters, rounds, none, unwatched, watched);
	print_samples("none", s_none, rounds);
	putchar(',');
	print_samples("attached_unwatched", s_unw, rounds);
	putchar(',');
	print_samples("watched", s_w, rounds);
	printf("},\"events_seen\":%llu,\"ringbuf_lost\":%llu,\"exit_without_entry\":%llu}\n",
	       seen, m[KIS_OBS_M_LOST], m[KIS_OBS_M_NO_ENTRY]);
	rc = 0;
out:
	ring_buffer__free(rb);
	observe__destroy(skel);
	return rc;
usage:
	fprintf(stderr, "usage: kis_agent bench-getppid [--iters N≤12000] [--rounds R≤%d]\n",
		BENCH_MAX_ROUNDS);
	return 2;
}
