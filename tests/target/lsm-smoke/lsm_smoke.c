// SPDX-License-Identifier: GPL-2.0
/* kis_lsm_smoke — regression lsm/bprm_check_security cho một ABI (Phase 0 S3).
 *
 *   kis_lsm_smoke --abi aarch64|arm-eabi --helper P --target P --other P [--chroot DIR]
 *
 * Mọi path nhìn từ guest (ngoài chroot); với --chroot, path phải nằm dưới DIR và được
 * đổi sang path trong chroot khi exec. Mỗi trường hợp:
 *   loader fork → con [chroot] chờ pipe → loader arm tgid con → con execve(helper,
 *   "exec", target) [file = helper: không khớp] → helper execve(target) [khớp inode
 *   target; caller = helper của ABI cần thử].
 * Trường hợp: baseline (chưa load BPF), audit, deny, N1 (không arm), N2 (arm deny,
 * helper exec --other = binary hệ thống). In mỗi trường hợp một dòng JSON; exit 0 khi
 * tất cả PASS. Link KHÔNG pin: tự gỡ khi loader thoát; alarm(30) cho toàn bộ.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "kdev.h"
#include "lsm_smoke.h"
#include "lsm_smoke.skel.h"

#define OVERALL_TIMEOUT_S 30
#define CASE_TIMEOUT_MS 10000
#define POLICY_VERSION 1
#define RULE_ID_STR "S3-SMOKE-EXEC"

static volatile sig_atomic_t stopping;

struct opts {
	const char *abi, *helper, *target, *other, *chroot;
	unsigned int abi_id;
};

struct obj_id {
	unsigned int kdev;
	unsigned long long ino;
};

struct observed {
	unsigned int tgid, mode, abi;
	struct obj_id target;
	unsigned int count, invalid;
	struct smoke_event last;
};

static void on_signal(int sig)
{
	(void)sig;
	stopping = 1;
}

static long long now_ms(void)
{
	struct timespec t;

	if (clock_gettime(CLOCK_MONOTONIC, &t))
		return -1;
	return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static const char *abi_str(unsigned int abi)
{
	return abi == SMOKE_ABI_ARM32 ? "arm-eabi" : abi == SMOKE_ABI_AARCH64 ? "aarch64" : "unknown";
}

static const char *decision_str(const struct smoke_event *e)
{
	if (e->previous_ret)
		return "previous_denial";
	return e->mode == SMOKE_DENY ? "deny" : "would_deny";
}

static int print_libbpf(enum libbpf_print_level level, const char *fmt, va_list ap)
{
	if (level == LIBBPF_DEBUG)
		return 0;
	return vfprintf(stderr, fmt, ap);
}

static int on_event(void *ctx, void *data, size_t size)
{
	struct observed *seen = ctx;
	const struct smoke_event *e = data;
	int want_ret = seen->mode == SMOKE_DENY ? -SMOKE_EPERM : 0;

	if (size != sizeof(*e)) {
		seen->invalid++;
		return 0;
	}
	seen->count++;
	seen->last = *e;
	if (e->tgid != seen->tgid || e->mode != seen->mode || e->previous_ret != 0 ||
	    e->hook_ret != want_ret || e->abi != seen->abi || e->ino != seen->target.ino ||
	    e->dev != seen->target.kdev || e->rule_id != SMOKE_RULE_ID ||
	    e->policy_version != POLICY_VERSION)
		seen->invalid++;
	return 0;
}

/* Chờ con thoát (WNOWAIT: chưa reap nên PID không bị tái dùng khi policy còn). */
static int wait_exit(pid_t child, struct ring_buffer *ring)
{
	long long start = now_ms();

	while (!stopping) {
		siginfo_t info = {0};

		if (waitid(P_PID, (id_t)child, &info, WEXITED | WNOHANG | WNOWAIT)) {
			if (errno == EINTR)
				continue;
			perror("waitid");
			return -1;
		}
		if (info.si_pid == child)
			return 0;
		if (ring) {
			int n = ring_buffer__poll(ring, 25);

			if (n < 0 && n != -EINTR) {
				fprintf(stderr, "ring_buffer__poll: %d\n", n);
				return -1;
			}
		} else {
			usleep(25000);
		}
		if (now_ms() - start > CASE_TIMEOUT_MS) {
			fprintf(stderr, "timeout chờ tiến trình con %ld\n", (long)child);
			return -1;
		}
	}
	return -1;
}

/* path nhìn từ guest -> path nhìn từ trong chroot */
static const char *in_root(const struct opts *o, const char *path)
{
	size_t n;

	if (!o->chroot)
		return path;
	n = strlen(o->chroot);
	return path + n;
}

static int run_case(const char *label, const struct opts *o, unsigned int mode, bool arm,
		    const char *exec_target, int want_exit, unsigned int want_events,
		    int targets_fd, struct ring_buffer *ring, struct observed *seen,
		    struct bpf_link **link)
{
	pid_t owner = getpid(), child, waited;
	struct smoke_policy pol = { .mode = mode, .rule_id = SMOKE_RULE_ID,
				    .policy_version = POLICY_VERSION };
	unsigned int key;
	int pfd[2], status = 0, complete = 0, armed = 0, pass;

	seen->mode = mode;
	seen->count = seen->invalid = 0;
	memset(&seen->last, 0, sizeof(seen->last));
	if (pipe2(pfd, O_CLOEXEC)) {
		perror("pipe2");
		return -1;
	}
	fflush(stdout);
	child = fork();
	if (child < 0) {
		perror("fork");
		return -1;
	}
	if (child == 0) {
		char go;
		char *argv[] = { "kis_exec_helper", "exec", (char *)in_root(o, exec_target), NULL };

		close(pfd[1]);
		if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != owner)
			_exit(125);
		if (o->chroot && (chroot(o->chroot) || chdir("/")))
			_exit(126);
		if (read(pfd[0], &go, 1) != 1)
			_exit(124);
		execv(in_root(o, o->helper), argv);
		_exit(127);
	}
	close(pfd[0]);
	key = (unsigned int)child;
	seen->tgid = key;
	if (arm) {
		if (bpf_map_update_elem(targets_fd, &key, &pol, BPF_NOEXIST)) {
			perror("arm tgid");
			goto cleanup;
		}
		armed = 1;
	}
	if (write(pfd[1], "g", 1) != 1) {
		perror("write pipe");
		goto cleanup;
	}
	if (wait_exit(child, ring))
		goto cleanup;
	complete = 1;

cleanup:
	close(pfd[1]);
	/* Gỡ policy TRƯỚC khi reap, kể cả khi lỗi */
	if (armed && bpf_map_delete_elem(targets_fd, &key)) {
		perror("gỡ policy");
		bpf_link__destroy(*link);
		*link = NULL;
		stopping = 1;
		complete = 0;
	}
	if (!complete)
		kill(child, SIGKILL);
	do {
		waited = waitpid(child, &status, 0);
	} while (waited < 0 && errno == EINTR);
	if (waited != child)
		complete = 0;
	if (ring && ring_buffer__consume(ring) < 0)
		complete = 0;

	pass = complete && WIFEXITED(status) && WEXITSTATUS(status) == want_exit &&
	       !seen->invalid && seen->count == want_events;
	printf("{\"case\":\"%s\",\"abi\":\"%s\",\"armed\":%s,\"exec\":\"%s\",\"exit\":%d,"
	       "\"want_exit\":%d,\"events\":%u,\"want_events\":%u,\"invalid_events\":%u",
	       label, o->abi, arm ? "true" : "false", in_root(o, exec_target),
	       WIFEXITED(status) ? WEXITSTATUS(status) : -1, want_exit, seen->count,
	       want_events, seen->invalid);
	if (seen->count) {
		const struct smoke_event *e = &seen->last;

		printf(",\"event\":{\"decision\":\"%s\",\"mode\":\"%s\",\"previous_ret\":%d,"
		       "\"hook_ret\":%d,\"abi\":\"%s\",\"tgid\":%u,\"comm\":\"%.16s\","
		       "\"ino\":%llu,\"dev\":%u,\"rule_id\":\"%s\",\"policy_version\":%u}",
		       decision_str(e), e->mode == SMOKE_DENY ? "enforce" : "audit",
		       e->previous_ret, e->hook_ret, abi_str(e->abi), e->tgid, e->comm,
		       e->ino, e->dev, e->rule_id == SMOKE_RULE_ID ? RULE_ID_STR : "unknown",
		       e->policy_version);
	}
	printf(",\"pass\":%s}\n", pass ? "true" : "false");
	return pass ? 0 : -1;
}

static int stat_id(const char *path, struct obj_id *id)
{
	struct stat st;

	if (stat(path, &st)) {
		fprintf(stderr, "stat %s: %s\n", path, strerror(errno));
		return -1;
	}
	id->kdev = kis_kdev_from_st(st.st_dev);
	id->ino = st.st_ino;
	return 0;
}

static bool same(const struct obj_id *a, const struct obj_id *b)
{
	return a->kdev == b->kdev && a->ino == b->ino;
}

/* An toàn: target phải là file test riêng, không trùng helper/busybox/sh/thư mục hệ thống */
static int check_safety(const struct opts *o, struct obj_id *target)
{
	static const char *const sys_dirs[] = { "/bin/", "/sbin/", "/usr/", "/lib/" };
	struct obj_id helper, other, sh;
	char sh_path[4096];
	const char *t = in_root(o, o->target);
	size_t i;

	if (o->chroot) {
		size_t n = strlen(o->chroot);

		if (n < 2 || o->chroot[0] != '/' ||
		    strncmp(o->helper, o->chroot, n) || o->helper[n] != '/' ||
		    strncmp(o->target, o->chroot, n) || o->target[n] != '/' ||
		    strncmp(o->other, o->chroot, n) || o->other[n] != '/') {
			fprintf(stderr, "helper/target/other phải nằm dưới --chroot %s\n", o->chroot);
			return -1;
		}
	}
	for (i = 0; i < sizeof(sys_dirs) / sizeof(sys_dirs[0]); i++) {
		if (!strncmp(t, sys_dirs[i], strlen(sys_dirs[i]))) {
			fprintf(stderr, "từ chối: target %s nằm trong thư mục hệ thống\n", t);
			return -1;
		}
	}
	snprintf(sh_path, sizeof(sh_path), "%s/bin/sh", o->chroot ? o->chroot : "");
	if (stat_id(o->target, target) || stat_id(o->helper, &helper) ||
	    stat_id(o->other, &other) || stat_id(sh_path, &sh))
		return -1;
	if (same(target, &helper) || same(target, &other) || same(target, &sh)) {
		fprintf(stderr, "từ chối: target trùng inode với helper, %s hoặc %s\n",
			o->other, sh_path);
		return -1;
	}
	return 0;
}

static void usage(void)
{
	fprintf(stderr, "usage: kis_lsm_smoke --abi aarch64|arm-eabi --helper P --target P "
			"--other P [--chroot DIR]\n");
}

int main(int argc, char **argv)
{
	struct opts o = {0};
	struct observed seen = {0};
	struct sigaction sa = { .sa_handler = on_signal };
	struct lsm_smoke *skel = NULL;
	struct ring_buffer *ring = NULL;
	struct bpf_link *link = NULL;
	struct bpf_prog_info info = {};
	__u32 info_len = sizeof(info);
	unsigned long long lost = 0;
	unsigned int zero = 0;
	const char *stage = "args";
	int i, err = 0, fails = 0, targets_fd;

	for (i = 1; i + 1 < argc; i += 2) {
		if (!strcmp(argv[i], "--abi"))
			o.abi = argv[i + 1];
		else if (!strcmp(argv[i], "--helper"))
			o.helper = argv[i + 1];
		else if (!strcmp(argv[i], "--target"))
			o.target = argv[i + 1];
		else if (!strcmp(argv[i], "--other"))
			o.other = argv[i + 1];
		else if (!strcmp(argv[i], "--chroot"))
			o.chroot = argv[i + 1];
		else
			break;
	}
	if (i != argc || !o.abi || !o.helper || !o.target || !o.other) {
		usage();
		return 2;
	}
	if (!strcmp(o.abi, "aarch64"))
		o.abi_id = SMOKE_ABI_AARCH64;
	else if (!strcmp(o.abi, "arm-eabi"))
		o.abi_id = SMOKE_ABI_ARM32;
	else {
		usage();
		return 2;
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	libbpf_set_print(print_libbpf);
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGINT, &sa, NULL) || sigaction(SIGTERM, &sa, NULL) ||
	    sigaction(SIGALRM, &sa, NULL)) {
		perror("sigaction");
		return 1;
	}
	alarm(OVERALL_TIMEOUT_S);

	stage = "safety";
	if (check_safety(&o, &seen.target))
		goto out;
	seen.abi = o.abi_id;

	/* baseline: chưa nạp BPF */
	stage = "baseline";
	if (run_case("baseline", &o, 0, false, o.target, 0, 0, -1, NULL, &seen, &link))
		fails++;

	stage = "open";
	skel = lsm_smoke__open();
	if (!skel) {
		err = -errno;
		goto out;
	}
	skel->rodata->target_dev = seen.target.kdev;
	skel->rodata->target_ino = seen.target.ino;
	stage = "load (verifier)";
	err = lsm_smoke__load(skel);
	if (err)
		goto out;
	stage = "ring buffer";
	ring = ring_buffer__new(bpf_map__fd(skel->maps.events), on_event, &seen, NULL);
	if (!ring) {
		err = -errno;
		goto out;
	}
	stage = "attach lsm/bprm_check_security";
	link = bpf_program__attach_lsm(skel->progs.kis_smoke_exec);
	if (!link) {
		err = -errno;
		goto out;
	}
	targets_fd = bpf_map__fd(skel->maps.targets);

	stage = "cases";
	if (run_case("audit", &o, SMOKE_AUDIT, true, o.target, 0, 1, targets_fd, ring, &seen, &link))
		fails++;
	if (!stopping && run_case("deny", &o, SMOKE_DENY, true, o.target, SMOKE_DENIED_EXIT, 1,
				  targets_fd, ring, &seen, &link))
		fails++;
	if (!stopping && run_case("neg_unarmed", &o, SMOKE_DENY, false, o.target, 0, 0,
				  targets_fd, ring, &seen, &link))
		fails++;
	if (!stopping && run_case("neg_system_binary", &o, SMOKE_DENY, true, o.other, 0, 0,
				  targets_fd, ring, &seen, &link))
		fails++;
	if (stopping)
		goto out;

	stage = "metrics";
	if (bpf_map_lookup_elem(bpf_map__fd(skel->maps.lost), &zero, &lost) ||
	    bpf_prog_get_info_by_fd(bpf_program__fd(skel->progs.kis_smoke_exec), &info, &info_len)) {
		err = -errno;
		goto out;
	}
	stage = "done";

out:
	if (strcmp(stage, "done"))
		fails++;
	printf("{\"summary\":\"lsm/bprm_check_security\",\"abi\":\"%s\",\"stage\":\"%s\","
	       "\"error\":%d,\"stopped\":%s,\"lost_events\":%llu,\"xlated_len\":%u,"
	       "\"jited_len\":%u,\"pass\":%s}\n",
	       o.abi, stage, err, stopping ? "true" : "false", lost, info.xlated_prog_len,
	       info.jited_prog_len, !fails && !lost ? "true" : "false");
	bpf_link__destroy(link);
	ring_buffer__free(ring);
	lsm_smoke__destroy(skel);
	return !fails && !lost ? 0 : 1;
}
