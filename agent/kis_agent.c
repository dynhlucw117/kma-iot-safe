// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <errno.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "kis_selftest.h"
#include "observe.h"
#include "probe.h"
#include "selftest.skel.h"

#ifndef KIS_GIT_REV
#define KIS_GIT_REV "unknown"
#endif
#ifndef KIS_KERNEL_RELEASE
#define KIS_KERNEL_RELEASE "unknown"
#endif
#ifndef KIS_BTF_SHA256
#define KIS_BTF_SHA256 "unknown"
#endif

#define SELFTEST_SYSCALLS 1000

static int libbpf_print(enum libbpf_print_level level, const char *fmt, va_list ap)
{
	if (level == LIBBPF_DEBUG)
		return 0;
	return vfprintf(stderr, fmt, ap);
}

static int cmd_version(void)
{
	struct utsname u;

	if (uname(&u)) {
		perror("uname");
		return 1;
	}
	printf("{\"agent\":\"kis_agent\",\"git_rev\":\"%s\",\"libbpf\":\"%s\","
	       "\"build_kernel_release\":\"%s\",\"build_btf_sha256\":\"%s\","
	       "\"running_kernel_release\":\"%s\",\"machine\":\"%s\","
	       "\"kernel_match\":%s}\n",
	       KIS_GIT_REV, libbpf_version_string(), KIS_KERNEL_RELEASE, KIS_BTF_SHA256,
	       u.release, u.machine,
	       strcmp(u.release, KIS_KERNEL_RELEASE) ? "false" : "true");
	if (strcmp(u.release, KIS_KERNEL_RELEASE)) {
		fprintf(stderr, "kis_agent: kernel đang chạy %s khác kernel lúc build %s\n",
			u.release, KIS_KERNEL_RELEASE);
		return 1;
	}
	return 0;
}

static int cmd_selftest(__u32 tgid)
{
	struct bpf_prog_info info = {};
	__u32 info_len = sizeof(info);
	struct selftest *skel;
	unsigned long long total = 0;
	__u64 *vals = NULL;
	__u32 key = KIS_ST_HITS;
	int ncpu, err, i;
	bool loaded = false, attached = false;
	const char *stage = "open";

	libbpf_set_print(libbpf_print);
	ncpu = libbpf_num_possible_cpus();
	if (ncpu <= 0) {
		fprintf(stderr, "libbpf_num_possible_cpus: %d\n", ncpu);
		return 1;
	}
	skel = selftest__open();
	if (!skel) {
		err = -errno;
		goto fail;
	}
	skel->rodata->target_tgid = tgid;

	stage = "load";
	err = selftest__load(skel);
	if (err)
		goto fail;
	loaded = true;

	stage = "attach";
	err = selftest__attach(skel);
	if (err)
		goto fail;
	attached = true;

	for (i = 0; i < SELFTEST_SYSCALLS; i++)
		(void)getppid();
	selftest__detach(skel);

	stage = "read";
	vals = calloc(ncpu, sizeof(*vals));
	if (!vals) {
		err = -ENOMEM;
		goto fail;
	}
	err = bpf_map_lookup_elem(bpf_map__fd(skel->maps.hits), &key, vals);
	if (err)
		goto fail;
	for (i = 0; i < ncpu; i++)
		total += vals[i];
	err = bpf_prog_get_info_by_fd(bpf_program__fd(skel->progs.kis_selftest), &info, &info_len);
	if (err)
		goto fail;

	printf("{\"selftest\":\"raw_tp/sys_enter\",\"load\":true,\"attach\":true,"
	       "\"target_tgid\":%u,\"syscalls_issued\":%d,\"hits\":%llu,"
	       "\"xlated_len\":%u,\"jited_len\":%u,\"possible_cpus\":%d,"
	       "\"map_value_bytes\":%zu}\n",
	       tgid, SELFTEST_SYSCALLS, total, info.xlated_prog_len, info.jited_prog_len,
	       ncpu, (size_t)ncpu * KIS_ST_MAX * sizeof(__u64));
	free(vals);
	selftest__destroy(skel);
	return 0;

fail:
	printf("{\"selftest\":\"raw_tp/sys_enter\",\"stage\":\"%s\",\"error\":%d,"
	       "\"load\":%s,\"attach\":%s}\n",
	       stage, err, loaded ? "true" : "false", attached ? "true" : "false");
	free(vals);
	selftest__destroy(skel);
	return 1;
}

static void print_name(const char *name, size_t len)
{
	size_t i;

	putchar('"');
	for (i = 0; i < len && name[i]; i++) {
		char c = name[i];

		putchar((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '.' ? c : '?');
	}
	putchar('"');
}

static int cmd_bpf_ls(void)
{
	const char *t;
	__u32 id = 0;
	int fd, n = 0;

	printf("{\"progs\":[");
	while (!bpf_prog_get_next_id(id, &id)) {
		struct bpf_prog_info info = {};
		__u32 len = sizeof(info);

		fd = bpf_prog_get_fd_by_id(id);
		if (fd < 0)
			continue;
		if (!bpf_prog_get_info_by_fd(fd, &info, &len)) {
			t = libbpf_bpf_prog_type_str(info.type);
			printf("%s{\"id\":%u,\"type\":\"%s\",\"name\":", n++ ? "," : "", id,
			       t ? t : "unknown");
			print_name(info.name, sizeof(info.name));
			printf(",\"xlated_len\":%u,\"jited_len\":%u}", info.xlated_prog_len,
			       info.jited_prog_len);
		}
		close(fd);
	}
	if (errno != ENOENT) {
		perror("bpf_prog_get_next_id");
		return 1;
	}
	printf("],\"links\":[");
	id = 0;
	n = 0;
	while (!bpf_link_get_next_id(id, &id)) {
		struct bpf_link_info info = {};
		__u32 len = sizeof(info);

		fd = bpf_link_get_fd_by_id(id);
		if (fd < 0)
			continue;
		if (!bpf_link_get_info_by_fd(fd, &info, &len)) {
			t = libbpf_bpf_link_type_str(info.type);
			printf("%s{\"id\":%u,\"type\":\"%s\",\"prog_id\":%u}", n++ ? "," : "", id,
			       t ? t : "unknown", info.prog_id);
		}
		close(fd);
	}
	if (errno != ENOENT) {
		perror("bpf_link_get_next_id");
		return 1;
	}
	printf("]}\n");
	return 0;
}

static void usage(void)
{
	fprintf(stderr, "usage: kis_agent version\n"
			"       kis_agent selftest [--tgid N]\n"
			"       kis_agent bpf-ls\n"
			"       kis_agent probe\n"
			"       kis_agent observe [--tgid N]... [--exe PATH] | [--service ID=EXE[@ROOT]]...\n"
			"                         [--seed-delay-ms N]\n"
			"                         [--duration S|0] [--max-events N]\n"
			"                         [--syscalls default|all|NAME,...] [--health-interval S]\n"
			"                         [--ringbuf-kb N] [--spawn [--chroot DIR] -- CMD [ARG...]]\n"
			"       kis_agent bench-getppid [--iters N] [--rounds R]\n");
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc == 2 && !strcmp(argv[1], "version"))
		return cmd_version();
	if (argc == 2 && !strcmp(argv[1], "bpf-ls"))
		return cmd_bpf_ls();
	if (argc == 2 && !strcmp(argv[1], "probe"))
		return cmd_probe(KIS_GIT_REV, KIS_BTF_SHA256);
	if (argc >= 2 && !strcmp(argv[1], "observe"))
		return cmd_observe(argc - 2, argv + 2);
	if (argc >= 2 && !strcmp(argv[1], "bench-getppid"))
		return cmd_bench_getppid(argc - 2, argv + 2);
	if (argc >= 2 && !strcmp(argv[1], "selftest")) {
		__u32 tgid = (__u32)getpid();

		if (argc == 4 && !strcmp(argv[2], "--tgid")) {
			char *end;
			unsigned long v;

			errno = 0;
			v = strtoul(argv[3], &end, 10);
			if (errno || *end || !*argv[3] || v > 0xffffffffUL) {
				usage();
				return 2;
			}
			tgid = (__u32)v;
		} else if (argc != 2) {
			usage();
			return 2;
		}
		return cmd_selftest(tgid);
	}
	usage();
	return 2;
}
