/* kis_prev_deny PATH SECS — loader test INV-5 (P3-S2), build/test/ (không phải sản phẩm).
 * Nạp tests/target/policy/prev_deny.bpf.c với (s_dev, ino) của PATH, attach lsm/bprm_check_security,
 * in "prev_deny attached dev=D ino=I", chạy tới SIGTERM hoặc hết SECS giây, in "prev_deny hits=N".
 * Link không pin: loader thoát là nhân gỡ chương trình. */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include "kdev.h"
#include "prev_deny.skel.h"

static volatile sig_atomic_t stop;

static void on_signal(int sig)
{
	(void)sig;
	stop = 1;
}

int main(int argc, char **argv)
{
	struct timespec ts = { 0, 100000000 };
	struct prev_deny *skel;
	struct stat st;
	long secs, i;

	if (argc != 3 || stat(argv[1], &st) || (secs = strtol(argv[2], NULL, 10)) <= 0 || secs > 3600) {
		fprintf(stderr, "usage: kis_prev_deny PATH SECS\n");
		return 2;
	}
	signal(SIGTERM, on_signal);
	signal(SIGINT, on_signal);
	setvbuf(stdout, NULL, _IOLBF, 0);
	skel = prev_deny__open();
	if (!skel)
		return 1;
	skel->rodata->target_ino = st.st_ino;
	skel->rodata->target_dev = kis_kdev_from_st(st.st_dev);
	if (prev_deny__load(skel) || prev_deny__attach(skel)) {
		fprintf(stderr, "prev_deny: nạp/attach lỗi\n");
		prev_deny__destroy(skel);
		return 1;
	}
	printf("prev_deny attached dev=%u:%u ino=%llu\n", skel->rodata->target_dev >> 20,
	       skel->rodata->target_dev & 0xfffff, (unsigned long long)st.st_ino);
	for (i = 0; i < secs * 10 && !stop; i++)
		nanosleep(&ts, NULL);
	printf("prev_deny hits=%llu\n", (unsigned long long)skel->bss->hits);
	prev_deny__destroy(skel);
	return 0;
}
