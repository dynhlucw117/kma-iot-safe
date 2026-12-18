#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "kdev.h"
#include "policy.h"

static int fail(struct kis_pol_err *e, const char *code, const char *fmt, ...)
{
	va_list ap;

	snprintf(e->code, sizeof(e->code), "%s", code);
	va_start(ap, fmt);
	vsnprintf(e->detail, sizeof(e->detail), fmt, ap);
	va_end(ap);
	return -1;
}

int pol_read_file(const char *path, struct kis_pol *p, struct kis_pol_err *e)
{
	char *buf = NULL;
	size_t len = 0;
	ssize_t n;
	int fd, rc;

	memset(p, 0, sizeof(*p));
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return fail(e, "io", "open %s: %s", path, strerror(errno));
	buf = malloc(KIS_POL_FILE_MAX + 1);
	if (!buf) {
		close(fd);
		return fail(e, "io", "hết bộ nhớ");
	}
	while ((n = read(fd, buf + len, KIS_POL_FILE_MAX + 1 - len)) > 0) {
		len += n;
		if (len > KIS_POL_FILE_MAX)
			break;
	}
	close(fd);
	if (n < 0)
		rc = fail(e, "io", "read %s: %s", path, strerror(errno));
	else if (len > KIS_POL_FILE_MAX)
		rc = fail(e, "io", "%s lớn hơn %d byte", path, KIS_POL_FILE_MAX);
	else
		rc = pol_parse(buf, len, p, e);
	free(buf);
	return rc;
}

static const char *errno_name(int err)
{
	switch (err) {
	case ENOENT: return "enoent";
	case ENOTDIR: return "enotdir";
	case EACCES: return "eacces";
	case ELOOP: return "eloop";
	case EXDEV: return "exdev";
	default: return "error";
	}
}

int pol_resolve(struct kis_pol *p, const struct kis_pol_svc *svc, int nsvc, struct kis_pol_err *e)
{
	struct open_how how = { .flags = O_PATH | O_NOFOLLOW | O_CLOEXEC,
				.resolve = RESOLVE_IN_ROOT };
	size_t i;
	int j;

	for (i = 0; i < p->nexec; i++) {
		struct kis_pol_exec_ent *x = &p->exec[i];
		struct stat st;
		int rfd, fd;

		x->resolved = false;
		for (j = 0; j < nsvc; j++)
			if (!strcmp(svc[j].id, x->svc))
				break;
		if (j == nsvc) {
			snprintf(x->unres, sizeof(x->unres), "unknown_service");
			continue;
		}
		if (!svc[j].resolved) {
			snprintf(x->unres, sizeof(x->unres), "service_unresolved");
			continue;
		}
		if (x->wild) {
			x->key = (struct kis_pol_exec_key){ .svc_idx = (__u16)(j + 1), .op = x->op };
			x->resolved = true;
			x->unres[0] = 0;
			continue;
		}
		rfd = open(svc[j].root, O_PATH | O_DIRECTORY | O_CLOEXEC);
		if (rfd < 0) {
			snprintf(x->unres, sizeof(x->unres), "root_%s", errno_name(errno));
			continue;
		}
		fd = syscall(SYS_openat2, rfd, x->path, &how, sizeof(how));
		if (fd < 0) {
			snprintf(x->unres, sizeof(x->unres), "%s", errno_name(errno));
			close(rfd);
			continue;
		}
		if (fstat(fd, &st)) {
			snprintf(x->unres, sizeof(x->unres), "%s", errno_name(errno));
		} else if (S_ISLNK(st.st_mode)) {
			close(fd);
			close(rfd);
			return fail(e, "target_is_symlink", "%s: %s là symlink (vd. busybox applet); "
				    "rule phải nêu file thật", x->svc, x->path);
		} else if (!S_ISREG(st.st_mode)) {
			close(fd);
			close(rfd);
			return fail(e, "target_not_regular", "%s: %s không phải file thường",
				    x->svc, x->path);
		} else {
			x->key.ino = st.st_ino;
			x->key.dev = kis_kdev_from_st(st.st_dev);
			x->key.svc_idx = (__u16)(j + 1);
			x->key.op = x->op;
			x->resolved = true;
			x->unres[0] = 0;
		}
		close(fd);
		close(rfd);
	}
	for (i = 0; i < p->nnet; i++) {
		struct kis_pol_net_ent *x = &p->net[i];

		x->resolved = false;
		for (j = 0; j < nsvc; j++)
			if (!strcmp(svc[j].id, x->svc))
				break;
		if (j == nsvc || !svc[j].resolved) {
			snprintf(x->unres, sizeof(x->unres), j == nsvc ? "unknown_service"
				 : "service_unresolved");
			continue;
		}
		x->key.prefixlen = KIS_POL_NET_FIXED_BITS + x->plen;
		x->key.svc_idx = (__u8)(j + 1);
		x->key.proto = x->proto;
		x->key.port = htons(x->port);
		x->key.addr = x->addr;
		x->resolved = true;
		x->unres[0] = 0;
	}
	return 0;
}

int pol_activate(int exec_outer, int net_outer, __u32 *active, __u32 slot,
		 const struct kis_pol *p, int *nexec, int *nnet, struct kis_pol_err *e)
{
	LIBBPF_OPTS(bpf_map_create_opts, lpm, .map_flags = BPF_F_NO_PREALLOC);
	int xi = -1, ni = -1, rc = -1;
	size_t i;

	*nexec = *nnet = 0;
	if (slot >= KIS_POL_SLOTS)
		return fail(e, "map", "khe %u không hợp lệ", slot);
	xi = bpf_map_create(BPF_MAP_TYPE_HASH, "kis_pol_exec", sizeof(struct kis_pol_exec_key),
			    sizeof(struct kis_pol_val), KIS_POL_EXEC_MAX, NULL);
	ni = bpf_map_create(BPF_MAP_TYPE_LPM_TRIE, "kis_pol_net", sizeof(struct kis_pol_net_key),
			    sizeof(struct kis_pol_val), KIS_POL_NET_MAX, &lpm);
	if (xi < 0 || ni < 0) {
		fail(e, "map", "tạo inner map: %s", strerror(errno));
		goto out;
	}
	for (i = 0; i < p->nexec; i++) {
		const struct kis_pol_exec_ent *x = &p->exec[i];

		if (!x->resolved || x->dup)
			continue;
		if (bpf_map_update_elem(xi, &x->key, &x->val, BPF_NOEXIST)) {
			fail(e, "map", "ghi entry %s %s %s: %s", pol_op_name(x->op), x->svc, x->path,
			     strerror(errno));
			goto out;
		}
		(*nexec)++;
	}
	for (i = 0; i < p->nnet; i++) {
		const struct kis_pol_net_ent *x = &p->net[i];

		if (!x->resolved)
			continue;
		if (bpf_map_update_elem(ni, &x->key, &x->val, BPF_NOEXIST)) {
			fail(e, "map", "ghi entry net %s %u/%u: %s", x->svc, x->port, x->plen,
			     strerror(errno));
			goto out;
		}
		(*nnet)++;
	}
	if (bpf_map_update_elem(exec_outer, &slot, &xi, BPF_ANY)
	    || bpf_map_update_elem(net_outer, &slot, &ni, BPF_ANY)) {
		fail(e, "map", "đặt inner vào khe %u: %s", slot, strerror(errno));
		goto out;
	}
	__atomic_store_n(active, slot + 1, __ATOMIC_SEQ_CST);
	rc = 0;
out:
	if (xi >= 0)
		close(xi);
	if (ni >= 0)
		close(ni);
	return rc;
}
