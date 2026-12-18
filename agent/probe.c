// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "kis_probe.h"
#include "probe.h"
#include "probe_feat.skel.h"
#include "probe_hooks.skel.h"

#define PROBE_TIMEOUT_S 300
#define CHILD_TIMEOUT_MS 5000
#define RAWTP_SYSCALLS 1000
#define ITER_MAX_BYTES (1 << 20)
#define LOG_TAIL 600

static char test_file[64];
static bool debug;
static long long now_ms(void);
static long long t_start;

static void dbg(const char *what, const char *name)
{
	if (debug) {
		fprintf(stderr, "probe: +%lldms %s %s\n", now_ms() - t_start, what, name);
		fflush(stderr);
	}
}

static char logbuf[8192];
static size_t loglen;

static int capture_print(enum libbpf_print_level level, const char *fmt, va_list ap)
{
	char tmp[1024];
	int n;

	if (level == LIBBPF_DEBUG)
		return 0;
	n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
	if (n <= 0)
		return n;
	if ((size_t)n >= sizeof(tmp))
		n = sizeof(tmp) - 1;
	if (loglen + n >= sizeof(logbuf)) {
		size_t keep = sizeof(logbuf) / 2;

		memmove(logbuf, logbuf + loglen - keep, keep);
		loglen = keep;
	}
	memcpy(logbuf + loglen, tmp, n);
	loglen += n;
	logbuf[loglen] = '\0';
	return n;
}

static void json_esc(const char *s, size_t tail)
{
	size_t len = strlen(s);

	if (len > tail)
		s += len - tail;
	for (; *s; s++) {
		unsigned char c = (unsigned char)*s;

		if (c == '"' || c == '\\')
			printf("\\%c", c);
		else if (c == '\n')
			fputs("\\n", stdout);
		else if (c < 0x20)
			putchar(' ');
		else
			putchar(c);
	}
}

static void json_str(const char *s, size_t tail)
{
	putchar('"');
	json_esc(s, tail);
	putchar('"');
}

static int wait_child(pid_t pid, int *status)
{
	int waited = 0, st = 0;
	pid_t r;

	for (;;) {
		r = waitpid(pid, &st, WNOHANG);
		if (r == pid)
			break;
		if (r < 0 && errno != EINTR)
			return -errno;
		if (waited >= CHILD_TIMEOUT_MS) {
			kill(pid, SIGKILL);
			while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
				;
			return -ETIMEDOUT;
		}
		usleep(10000);
		waited += 10;
	}
	if (status)
		*status = st;
	return 0;
}

static pid_t spawn_sleeper(void)
{
	pid_t owner = getpid(), pid = fork();

	if (pid == 0) {
		if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != owner)
			_exit(125);
		for (;;)
			pause();
	}
	return pid;
}

static void reap(pid_t pid)
{
	kill(pid, SIGKILL);
	wait_child(pid, NULL);
}

static int trig_bprm(void)
{
	pid_t pid = fork();
	int st = 0, err;

	if (pid < 0)
		return -errno;
	if (pid == 0) {
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		execl("/bin/true", "true", (char *)NULL);
		_exit(127);
	}
	err = wait_child(pid, &st);
	if (err)
		return err;
	return WIFEXITED(st) && WEXITSTATUS(st) == 0 ? 0 : -EIO;
}

static int trig_task_alloc(void)
{
	pid_t pid = fork();

	if (pid < 0)
		return -errno;
	if (pid == 0)
		_exit(0);
	return wait_child(pid, NULL);
}

static int trig_file_open(void)
{
	int fd = open(test_file, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return -errno;
	close(fd);
	return 0;
}

static int trig_mmap_file(void)
{
	int fd = open(test_file, O_RDONLY | O_CLOEXEC), err = 0;
	void *p;

	if (fd < 0)
		return -errno;
	p = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
	if (p == MAP_FAILED)
		err = -errno;
	else
		munmap(p, 4096);
	close(fd);
	return err;
}

static int trig_mprotect(void)
{
	void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	int err = 0;

	if (p == MAP_FAILED)
		return -errno;
	if (mprotect(p, 4096, PROT_READ))
		err = -errno;
	munmap(p, 4096);
	return err;
}

static struct sockaddr_in loopback(unsigned short port)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };

	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	return a;
}

static int trig_sock(int type, bool do_bind, bool do_listen, bool do_connect, bool do_send)
{
	struct sockaddr_in a;
	int s = socket(AF_INET, type | SOCK_CLOEXEC, 0), err = 0;

	if (s < 0)
		return -errno;
	if (do_bind) {
		a = loopback(0);
		if (bind(s, (struct sockaddr *)&a, sizeof(a)))
			err = -errno;
	}
	if (!err && do_listen && listen(s, 1))
		err = -errno;
	if (!err && do_connect) {
		a = loopback(9);
		if (connect(s, (struct sockaddr *)&a, sizeof(a)))
			err = -errno;
	}
	if (!err && do_send) {
		a = loopback(9);
		if (sendto(s, "k", 1, 0, (struct sockaddr *)&a, sizeof(a)) < 0)
			err = -errno;
	}
	close(s);
	return err;
}

static int trig_bind(void) { return trig_sock(SOCK_STREAM, true, false, false, false); }
static int trig_listen(void) { return trig_sock(SOCK_STREAM, true, true, false, false); }
static int trig_connect(void) { return trig_sock(SOCK_DGRAM, false, false, true, false); }
static int trig_sendmsg(void) { return trig_sock(SOCK_DGRAM, false, false, false, true); }

static int trig_task_kill(void)
{
	pid_t pid = spawn_sleeper();
	int err = 0;

	if (pid < 0)
		return -errno;
	if (kill(pid, 0))
		err = -errno;
	reap(pid);
	return err;
}

static int trig_ptrace(void)
{
	pid_t pid = spawn_sleeper();
	char path[64], buf[64];
	int fd, err = 0;

	if (pid < 0)
		return -errno;
	snprintf(path, sizeof(path), "/proc/%d/environ", (int)pid);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		err = -errno;
	} else {
		if (read(fd, buf, sizeof(buf)) < 0)
			err = -errno;
		close(fd);
	}
	reap(pid);
	return err;
}

static int trig_bpf(void)
{
	__u32 id = 0;
	int err = bpf_prog_get_next_id(0, &id);

	return err == -ENOENT ? 0 : err;
}

struct hook_spec {
	const char *hook, *prog, *trigger;
	int (*fn)(void);
};

static const struct hook_spec hooks[KIS_PH_MAX] = {
	{ "bprm_check_security", "kis_p_bprm", "fork + execve /bin/true", trig_bprm },
	{ "file_open", "kis_p_file_open", "open file test", trig_file_open },
	{ "socket_connect", "kis_p_connect", "UDP connect 127.0.0.1:9", trig_connect },
	{ "socket_bind", "kis_p_bind", "TCP bind 127.0.0.1:0", trig_bind },
	{ "socket_listen", "kis_p_listen", "TCP bind + listen 127.0.0.1", trig_listen },
	{ "socket_sendmsg", "kis_p_sendmsg", "UDP sendto 127.0.0.1:9", trig_sendmsg },
	{ "mmap_file", "kis_p_mmap_file", "mmap PROT_READ file test", trig_mmap_file },
	{ "file_mprotect", "kis_p_mprotect", "mprotect vùng anon RW -> R", trig_mprotect },
	{ "kernel_read_file", "kis_p_kread", "không kích hoạt (Phase 4)", NULL },
	{ "kernel_load_data", "kis_p_kload", "không kích hoạt (Phase 4)", NULL },
	{ "task_kill", "kis_p_task_kill", "kill(con, 0)", trig_task_kill },
	{ "ptrace_access_check", "kis_p_ptrace", "đọc /proc/<con>/environ", trig_ptrace },
	{ "bpf", "kis_p_bpf", "bpf(BPF_PROG_GET_NEXT_ID)", trig_bpf },
	{ "task_alloc", "kis_p_task_alloc", "fork()", trig_task_alloc },
};

static void prog_lens(struct bpf_program *prog, __u32 *xl, __u32 *jl)
{
	struct bpf_prog_info info = {};
	__u32 len = sizeof(info);

	*xl = *jl = 0;
	if (!bpf_prog_get_info_by_fd(bpf_program__fd(prog), &info, &len)) {
		*xl = info.xlated_prog_len;
		*jl = info.jited_prog_len;
	}
}

static struct bpf_program *find_prog(struct bpf_object *obj, const char *name)
{
	struct bpf_program *p;

	bpf_object__for_each_program(p, obj)
		if (!strcmp(bpf_program__name(p), name))
			return p;
	return NULL;
}

static void log_reset(void)
{
	loglen = 0;
	logbuf[0] = '\0';
}

static void emit_hook_fail(int i, const char *stage, int err)
{
	printf("{\"hook\":\"%s\",\"attach_ok\":false,\"stage\":\"%s\",\"error\":%d,\"log_tail\":",
	       hooks[i].hook, stage, err);
	json_str(logbuf, LOG_TAIL);
	putchar('}');
}

static void attach_and_trigger(struct probe_hooks *skel, struct bpf_program *prog, int i)
{
	const struct hook_spec *h = &hooks[i];
	unsigned long long before, after;
	struct bpf_link *link;
	__u32 xl, jl;
	int tret = 0;

	log_reset();
	dbg("attach", h->hook);
	link = bpf_program__attach(prog);
	if (!link) {
		emit_hook_fail(i, "attach", -errno);
		return;
	}
	dbg("trigger", h->hook);
	before = __atomic_load_n(&skel->bss->hits[i], __ATOMIC_RELAXED);
	if (h->fn)
		tret = h->fn();
	after = __atomic_load_n(&skel->bss->hits[i], __ATOMIC_RELAXED);
	bpf_link__destroy(link);
	prog_lens(prog, &xl, &jl);

	printf("{\"hook\":\"%s\",\"attach_ok\":true,", h->hook);
	if (h->fn)
		printf("\"fired\":%s,", after > before ? "true" : "false");
	else
		printf("\"fired\":\"deferred_phase4\",");
	printf("\"hits\":%llu,\"trigger\":", after - before);
	json_str(h->trigger, 200);
	printf(",\"trigger_ret\":%d,\"xlated_len\":%u,\"jited_len\":%u}", tret, xl, jl);
}

static int probe_hooks_batch(void)
{
	struct probe_hooks *skel;
	int i, err;

	log_reset();
	skel = probe_hooks__open();
	if (!skel)
		return -errno;
	skel->rodata->probe_tgid = (__u32)getpid();
	dbg("load", "14 hook (gộp)");
	err = probe_hooks__load(skel);
	if (err) {
		probe_hooks__destroy(skel);
		return err;
	}
	for (i = 0; i < KIS_PH_MAX; i++) {
		struct bpf_program *prog = find_prog(skel->obj, hooks[i].prog);

		if (i)
			putchar(',');
		if (prog)
			attach_and_trigger(skel, prog, i);
		else
			emit_hook_fail(i, "find", -ENOENT);
		fflush(stdout);
	}
	probe_hooks__destroy(skel);
	return 0;
}

static void probe_hook_isolated(int i)
{
	struct probe_hooks *skel;
	struct bpf_program *p, *prog = NULL;
	int err;

	log_reset();
	skel = probe_hooks__open();
	if (!skel) {
		emit_hook_fail(i, "open", -errno);
		return;
	}
	skel->rodata->probe_tgid = (__u32)getpid();
	bpf_object__for_each_program(p, skel->obj) {
		bool mine = !strcmp(bpf_program__name(p), hooks[i].prog);

		bpf_program__set_autoload(p, mine);
		if (mine)
			prog = p;
	}
	dbg("load", hooks[i].hook);
	err = prog ? probe_hooks__load(skel) : -ENOENT;
	if (err)
		emit_hook_fail(i, prog ? "load" : "find", err);
	else
		attach_and_trigger(skel, prog, i);
	probe_hooks__destroy(skel);
}

enum feat { F_RINGBUF, F_TSTORE, F_ISTORE, F_ITER, F_RAWTP, F_MAX };

static const struct {
	const char *name, *prog;
	enum bpf_map_type map_type;
} feats[F_MAX] = {
	[F_RINGBUF] = { "ringbuf", "kis_f_ringbuf", BPF_MAP_TYPE_RINGBUF },
	[F_TSTORE] = { "task_storage", "kis_f_tstore", BPF_MAP_TYPE_TASK_STORAGE },
	[F_ISTORE] = { "inode_storage", "kis_f_istore", BPF_MAP_TYPE_INODE_STORAGE },
	[F_ITER] = { "iter_task", "kis_f_iter", 0 },
	[F_RAWTP] = { "raw_tp", "kis_f_rawtp", 0 },
};

struct rb_ctx {
	unsigned long long ino;
	unsigned int got, good;
};

static int on_rb(void *ctx, void *data, size_t size)
{
	struct rb_ctx *c = ctx;
	const struct kis_feat_rec *r = data;

	c->got++;
	if (size == sizeof(*r) && r->ino == c->ino && r->tgid == (unsigned int)getpid() &&
	    r->magic == (unsigned int)KIS_FEAT_INODE_MAGIC)
		c->good++;
	return 0;
}

static int iter_read(struct bpf_link *link, char *detail, size_t dlen)
{
	char *buf = malloc(ITER_MAX_BYTES), *line, *save = NULL;
	ssize_t n, total = 0;
	int fd, tasks = 0, self = 0;

	if (!buf)
		return -ENOMEM;
	fd = bpf_iter_create(bpf_link__fd(link));
	if (fd < 0) {
		free(buf);
		return fd;
	}
	while (total < ITER_MAX_BYTES - 1 &&
	       (n = read(fd, buf + total, ITER_MAX_BYTES - 1 - total)) > 0)
		total += n;
	close(fd);
	buf[total] = '\0';
	for (line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		int tgid, pid;

		if (sscanf(line, "%d %d", &tgid, &pid) == 2) {
			tasks++;
			if (tgid == getpid())
				self = 1;
		}
	}
	free(buf);
	snprintf(detail, dlen, "đọc %d task qua iter/task, %s PID probe", tasks,
		 self ? "có" : "KHÔNG có");
	return tasks >= 1 && self ? 0 : -ENODATA;
}

static void emit_feat(enum feat f, bool ok, const char *detail)
{
	printf("%s\"%s\":{\"ok\":%s,\"detail\":", f ? "," : "", feats[f].name, ok ? "true" : "false");
	putchar('"');
	json_esc(detail, 256);
	if (!ok && loglen) {
		fputs("; log: ", stdout);
		json_esc(logbuf, LOG_TAIL);
	}
	fputs("\"}", stdout);
	fflush(stdout);
}

static void emit_feat_fail(enum feat f, const char *stage, int err)
{
	char detail[256];
	int probe = feats[f].map_type ? libbpf_probe_bpf_map_type(feats[f].map_type, NULL) : -1;

	snprintf(detail, sizeof(detail), "lỗi ở %s (%d: %s); libbpf_probe map type=%d",
		 stage, err, strerror(err < 0 ? -err : err), probe);
	emit_feat(f, false, detail);
}

static void feature_use(struct probe_feat *skel, enum feat f, unsigned long long ino)
{
	struct bpf_program *prog = find_prog(skel->obj, feats[f].prog);
	struct ring_buffer *ring = NULL;
	struct bpf_link *link = NULL;
	struct rb_ctx rbc = { .ino = ino };
	char detail[256] = "";
	bool ok = false;
	int err = 0, i;

	log_reset();
	if (!prog) {
		emit_feat_fail(f, "find", -ENOENT);
		return;
	}
	if (f == F_RINGBUF) {
		ring = ring_buffer__new(bpf_map__fd(skel->maps.rb), on_rb, &rbc, NULL);
		if (!ring) {
			emit_feat_fail(f, "ring_buffer__new", -errno);
			return;
		}
	}
	dbg("attach", feats[f].name);
	link = f == F_ITER ? bpf_program__attach_iter(prog, NULL) : bpf_program__attach(prog);
	if (!link) {
		err = -errno;
		ring_buffer__free(ring);
		emit_feat_fail(f, "attach", err);
		return;
	}
	switch (f) {
	case F_RINGBUF:
		err = trig_file_open();
		for (i = 0; !err && i < 20 && !rbc.got; i++)
			ring_buffer__poll(ring, 50);
		ok = !err && rbc.got == 1 && rbc.good == 1 && skel->bss->rb_sent == 1;
		snprintf(detail, sizeof(detail), "lsm/file_open submit, userspace nhận %u/%llu record đúng tgid+ino",
			 rbc.good, (unsigned long long)skel->bss->rb_sent);
		break;
	case F_TSTORE:
		err = trig_file_open();
		if (!err)
			err = trig_file_open();
		ok = !err && skel->bss->ts_value == 2;
		snprintf(detail, sizeof(detail),
			 "bpf_task_storage_get từ lsm/file_open: đếm %llu sau 2 lần open",
			 (unsigned long long)skel->bss->ts_value);
		break;
	case F_ISTORE:
		err = trig_file_open();
		if (!err)
			err = trig_file_open();
		ok = !err && skel->bss->is_set == 1 && skel->bss->is_seen == 1;
		snprintf(detail, sizeof(detail),
			 "bpf_inode_storage_get: đặt magic %llu lần, thấy lại %llu lần (ino %llu)",
			 (unsigned long long)skel->bss->is_set,
			 (unsigned long long)skel->bss->is_seen, ino);
		break;
	case F_ITER:
		err = iter_read(link, detail, sizeof(detail));
		ok = !err;
		break;
	case F_RAWTP:
		for (i = 0; i < RAWTP_SYSCALLS; i++)
			(void)getppid();
		ok = skel->bss->rawtp_hits >= RAWTP_SYSCALLS;
		snprintf(detail, sizeof(detail), "%d getppid -> %llu hit", RAWTP_SYSCALLS,
			 (unsigned long long)skel->bss->rawtp_hits);
		break;
	default:
		break;
	}
	bpf_link__destroy(link);
	ring_buffer__free(ring);
	if (err && !ok && !detail[0])
		snprintf(detail, sizeof(detail), "lỗi khi dùng (%d)", err);
	emit_feat(f, ok, detail);
}

static struct probe_feat *feat_open(unsigned long long ino)
{
	struct probe_feat *skel = probe_feat__open();

	if (skel) {
		skel->rodata->probe_tgid = (__u32)getpid();
		skel->rodata->target_ino = ino;
	}
	return skel;
}

static int probe_features_batch(unsigned long long ino)
{
	struct probe_feat *skel = feat_open(ino);
	int f, err;

	log_reset();
	if (!skel)
		return -errno;
	dbg("load", "tính năng (gộp)");
	err = probe_feat__load(skel);
	if (err) {
		probe_feat__destroy(skel);
		return err;
	}
	for (f = 0; f < F_MAX; f++)
		feature_use(skel, (enum feat)f, ino);
	probe_feat__destroy(skel);
	return 0;
}

static void probe_feature_isolated(enum feat f, unsigned long long ino)
{
	struct probe_feat *skel = feat_open(ino);
	struct bpf_program *p;
	struct bpf_map *m;
	int err;

	log_reset();
	if (!skel) {
		emit_feat_fail(f, "open", -errno);
		return;
	}
	bpf_object__for_each_program(p, skel->obj)
		bpf_program__set_autoload(p, !strcmp(bpf_program__name(p), feats[f].prog));
	bpf_object__for_each_map(m, skel->obj) {
		enum bpf_map_type t = bpf_map__type(m);

		if (t == BPF_MAP_TYPE_RINGBUF || t == BPF_MAP_TYPE_TASK_STORAGE ||
		    t == BPF_MAP_TYPE_INODE_STORAGE)
			bpf_map__set_autocreate(m, t == feats[f].map_type);
	}
	dbg("load", feats[f].name);
	err = probe_feat__load(skel);
	if (err)
		emit_feat_fail(f, "load", err);
	else
		feature_use(skel, f, ino);
	probe_feat__destroy(skel);
}

static long long now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void read_boot_id(char *out, size_t len)
{
	FILE *f = fopen("/proc/sys/kernel/random/boot_id", "re");

	out[0] = '\0';
	if (f) {
		if (fgets(out, (int)len, f))
			out[strcspn(out, "\n")] = '\0';
		fclose(f);
	}
	if (!out[0])
		snprintf(out, len, "unknown");
}

static int make_test_file(void)
{
	char page[4096];
	int fd;

	snprintf(test_file, sizeof(test_file), "/tmp/kis_probe.%d", (int)getpid());
	fd = open(test_file, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (fd < 0)
		return -errno;
	memset(page, 'k', sizeof(page));
	if (write(fd, page, sizeof(page)) != (ssize_t)sizeof(page)) {
		close(fd);
		unlink(test_file);
		return -EIO;
	}
	close(fd);
	return 0;
}

int cmd_probe(const char *git_rev, const char *btf_sha256)
{
	const char *tmo = getenv("KIS_PROBE_TIMEOUT");
	const char *hooks_load = "batch", *feats_load = "batch";
	struct utsname u;
	struct stat st;
	char boot_id[64];
	int i, err;

	t_start = now_ms();
	alarm(tmo ? (unsigned int)atoi(tmo) : PROBE_TIMEOUT_S);
	debug = getenv("KIS_PROBE_DEBUG") != NULL;
	libbpf_set_print(capture_print);
	if (uname(&u)) {
		perror("uname");
		return 1;
	}
	read_boot_id(boot_id, sizeof(boot_id));
	err = make_test_file();
	if (err || stat(test_file, &st)) {
		fprintf(stderr, "kis_agent probe: không tạo được file test %s\n", test_file);
		return 1;
	}

	printf("{\"capabilities_version\":1,\"kernel\":{\"release\":\"%s\",\"version\":", u.release);
	json_str(u.version, 200);
	printf(",\"machine\":\"%s\",\"boot_id\":\"%s\"},", u.machine, boot_id);
	printf("\"agent\":{\"git_rev\":\"%s\",\"btf_sha256\":\"%s\",\"libbpf\":\"%s\",\"probe_tgid\":%d},",
	       git_rev, btf_sha256, libbpf_version_string(), (int)getpid());
	printf("\"hooks\":[");
	fflush(stdout);
	if (probe_hooks_batch()) {
		hooks_load = "isolated";
		for (i = 0; i < KIS_PH_MAX; i++) {
			if (i)
				putchar(',');
			probe_hook_isolated(i);
			fflush(stdout);
		}
	}
	printf("],\"features\":{");
	fflush(stdout);
	if (probe_features_batch(st.st_ino)) {
		feats_load = "isolated";
		for (i = 0; i < F_MAX; i++)
			probe_feature_isolated((enum feat)i, st.st_ino);
	}
	printf("},\"hooks_load\":\"%s\",\"features_load\":\"%s\",\"elapsed_ms\":%lld}\n",
	       hooks_load, feats_load, now_ms() - t_start);
	unlink(test_file);
	alarm(0);
	return 0;
}
