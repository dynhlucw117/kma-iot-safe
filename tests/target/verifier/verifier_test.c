// SPDX-License-Identifier: GPL-2.0
/* kis_verifier_test — test verifier dương/âm (Phase 0 S4, quy tắc 7/8, docs/03a §4).
 *
 *   kis_verifier_test        in 1 dòng JSON ra stdout; log verifier đầy đủ của
 *                            bad_unbounded ra stderr (làm bằng chứng)
 * Exit 0 ⇔ ok_bounded nạp được VÀ bad_unbounded bị verifier từ chối. Chỉ nạp, không
 * attach; object được đóng ngay. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "bad_unbounded.skel.h"
#include "ok_bounded.skel.h"

#define LOG_SIZE (1 << 20)
#define TAIL 400

static int quiet(enum libbpf_print_level level, const char *fmt, va_list ap)
{
	(void)level, (void)fmt, (void)ap;
	return 0;
}

static void json_tail(const char *s)
{
	size_t len = strlen(s);

	/* bỏ dòng trống cuối, lấy TAIL byte cuối */
	while (len && (s[len - 1] == '\n' || s[len - 1] == ' '))
		len--;
	putchar('"');
	for (size_t i = len > TAIL ? len - TAIL : 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];

		if (c == '"' || c == '\\')
			printf("\\%c", c);
		else if (c == '\n')
			fputs("\\n", stdout);
		else if (c < 0x20)
			putchar(' ');
		else
			putchar(c);
	}
	putchar('"');
}

int main(void)
{
	struct ok_bounded *ok = NULL;
	struct bad_unbounded *bad = NULL;
	struct bpf_prog_info info = {};
	__u32 info_len = sizeof(info);
	char *log = calloc(1, LOG_SIZE);
	bool ok_loaded = false, bad_loaded = false;
	int ok_err = 0, bad_err = 0;

	if (!log)
		return 1;
	setvbuf(stdout, NULL, _IOLBF, 0);
	libbpf_set_print(quiet);
	alarm(120);

	ok = ok_bounded__open();
	if (ok) {
		ok_err = ok_bounded__load(ok);
		ok_loaded = !ok_err;
		if (ok_loaded &&
		    bpf_prog_get_info_by_fd(bpf_program__fd(ok->progs.kis_v_ok), &info, &info_len))
			memset(&info, 0, sizeof(info));
	} else {
		ok_err = -errno;
	}

	bad = bad_unbounded__open();
	if (bad) {
		bpf_program__set_log_buf(bad->progs.kis_v_bad, log, LOG_SIZE);
		bpf_program__set_log_level(bad->progs.kis_v_bad, 1);
		bad_err = bad_unbounded__load(bad);
		bad_loaded = !bad_err;
	} else {
		bad_err = -errno;
	}
	fputs(log, stderr);

	printf("{\"ok_bounded\":{\"loaded\":%s,\"error\":%d,\"xlated_len\":%u,\"jited_len\":%u},"
	       "\"bad_unbounded\":{\"loaded\":%s,\"error\":%d,\"log_bytes\":%zu,\"log_tail\":",
	       ok_loaded ? "true" : "false", ok_err, info.xlated_prog_len, info.jited_prog_len,
	       bad_loaded ? "true" : "false", bad_err, strlen(log));
	json_tail(log);
	printf("},\"pass\":%s}\n", ok_loaded && !bad_loaded ? "true" : "false");

	ok_bounded__destroy(ok);
	bad_unbounded__destroy(bad);
	free(log);
	return ok_loaded && !bad_loaded ? 0 : 1;
}
