#include <arpa/inet.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "policy.h"

static const char *const sev_names[] = { "info", "low", "medium", "high", "critical" };

const char *pol_sev_name(__u8 s)
{
	return s < sizeof(sev_names) / sizeof(sev_names[0]) ? sev_names[s] : "info";
}

const char *pol_op_name(__u16 op)
{
	return op == KIS_POL_OP_MMAP ? "mmap" : op == KIS_POL_OP_LISTEN ? "listen" : "exec";
}

static int fail(struct kis_pol_err *e, const char *code, const char *fmt, ...)
{
	va_list ap;

	snprintf(e->code, sizeof(e->code), "%s", code);
	va_start(ap, fmt);
	vsnprintf(e->detail, sizeof(e->detail), fmt, ap);
	va_end(ap);
	return -1;
}

unsigned long long pol_fnv1a64(const char *buf, size_t len)
{
	unsigned long long h = 0xcbf29ce484222325ULL;
	size_t i;

	for (i = 0; i < len; i++) {
		h ^= (unsigned char)buf[i];
		h *= 0x100000001b3ULL;
	}
	return h;
}

static int parse_u32(const char *s, __u32 *out)
{
	unsigned long long v = 0;

	if (!*s || (s[0] == '0' && s[1]))
		return -1;
	for (; *s; s++) {
		if (*s < '0' || *s > '9')
			return -1;
		v = v * 10 + (*s - '0');
		if (v > 0xffffffffULL)
			return -1;
	}
	*out = (__u32)v;
	return 0;
}

static int hexval(char c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

static int decode_path(const char *s, char *out)
{
	size_t n = 0;

	for (; *s; s++) {
		int c = (unsigned char)*s;

		if (c == '%') {
			int hi = hexval(s[1]), lo = hi < 0 ? -1 : hexval(s[2]);

			if (lo < 0)
				return -1;
			c = hi << 4 | lo;
			s += 2;
		} else if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			     || c == '/' || c == '.' || c == '_' || c == '+' || c == '-')) {
			return -1;
		}
		if (!c || n >= KIS_POL_PATH - 1)
			return -1;
		out[n++] = (char)c;
	}
	out[n] = 0;
	return n && out[0] == '/' ? 0 : -1;
}

static int valid_svc(const char *s)
{
	size_t n = strlen(s), i;

	if (!n || n > 64)
		return 0;
	for (i = 0; i < n; i++)
		if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z')
		      || (s[i] >= '0' && s[i] <= '9') || s[i] == '.' || s[i] == '_' || s[i] == '-'))
			return 0;
	return 1;
}

static int parse_hex(const char *s, __u32 *out)
{
	__u32 v = 0;
	size_t n = strlen(s), i;

	if (!n || n > 8 || (s[0] == '0' && n > 1))
		return -1;
	for (i = 0; i < n; i++) {
		int d = s[i] >= '0' && s[i] <= '9' ? s[i] - '0' : s[i] >= 'a' && s[i] <= 'f'
			? s[i] - 'a' + 10 : -1;

		if (d < 0)
			return -1;
		v = v << 4 | (__u32)d;
	}
	*out = v;
	return 0;
}

static int parse_cand(char *s, __u32 version, struct kis_pol_cand *c)
{
	char *f[7], *save = NULL, *t;
	struct kis_pol_dec *d = &c->dec;
	int n = 0;
	__u32 v;
	size_t i;

	for (t = strtok_r(s, ":", &save); t && n < 7; t = strtok_r(NULL, ":", &save))
		f[n++] = t;
	if (n != 7 || t)
		return -1;
	if (parse_u32(f[0], &d->rule_id) || !d->rule_id)
		return -1;
	if (!strcmp(f[1], "deny"))
		d->action = KIS_POL_A_DENY;
	else if (!strcmp(f[1], "allow"))
		d->action = KIS_POL_A_ALLOW;
	else
		return -1;
	if (!strcmp(f[2], "audit"))
		d->mode = KIS_POL_M_AUDIT;
	else if (!strcmp(f[2], "enforce"))
		d->mode = KIS_POL_M_ENFORCE;
	else
		return -1;
	for (i = 0; i < sizeof(sev_names) / sizeof(sev_names[0]); i++)
		if (!strcmp(f[3], sev_names[i]))
			break;
	if (i == sizeof(sev_names) / sizeof(sev_names[0]))
		return -1;
	d->severity = (__u8)i;
	if (parse_u32(f[4], &v) || v > 1)
		return -1;
	d->flags = v ? KIS_POL_DF_LOG : 0;
	d->version = version;
	if (parse_hex(f[5], &c->req) || parse_hex(f[6], &c->excl)
	    || (c->req & ~(KIS_ST_FLAGS_MASK | KIS_ST_TAINT_MASK)) || (c->excl & ~KIS_ST_FLAGS_MASK)
	    || (c->req & c->excl))
		return -1;
	return 0;
}

static int parse_cands(char *s, __u32 version, struct kis_pol_cand *cs)
{
	char *save = NULL, *t;
	int n = 0;

	memset(cs, 0, sizeof(*cs) * KIS_POL_CANDS);
	if (!strcmp(s, "-"))
		return 0;
	if (!*s || s[strlen(s) - 1] == ',' || strstr(s, ",,"))
		return -1;
	for (t = strtok_r(s, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
		if (n == KIS_POL_CANDS || (n && !cs[n - 1].req && !cs[n - 1].excl))
			return -1;
		if (parse_cand(t, version, &cs[n]))
			return -1;
		n++;
	}
	return n ? 0 : -1;
}

static int parse_cidr(const char *s, __u32 *addr_be, __u8 *plen)
{
	char buf[32], *slash, *tok, *save = NULL;
	__u32 v, a = 0, mask;
	int n = 0;

	if (strlen(s) >= sizeof(buf))
		return -1;
	snprintf(buf, sizeof(buf), "%s", s);
	slash = strchr(buf, '/');
	if (!slash || parse_u32(slash + 1, &v) || v > 32)
		return -1;
	*plen = (__u8)v;
	*slash = 0;
	if (buf[0] == '.' || slash[-1] == '.' || strstr(buf, ".."))
		return -1;
	for (tok = strtok_r(buf, ".", &save); tok; tok = strtok_r(NULL, ".", &save)) {
		if (n == 4 || parse_u32(tok, &v) || v > 255)
			return -1;
		a = a << 8 | v;
		n++;
	}
	if (n != 4)
		return -1;
	mask = *plen ? 0xffffffffu << (32 - *plen) : 0;
	if (a & ~mask)
		return -1;
	*addr_be = htonl(a);
	return 0;
}

static int split(char *line, char **f, int max)
{
	int n = 0;
	char *p = line;

	for (;;) {
		char *sp = strchr(p, ' ');

		if (n == max || !*p)
			return -1;
		f[n++] = p;
		if (!sp)
			return n;
		*sp = 0;
		p = sp + 1;
	}
}

void pol_free(struct kis_pol *p)
{
	free(p->exec);
	free(p->net);
	p->exec = NULL;
	p->net = NULL;
	p->nexec = p->nnet = 0;
}

int pol_parse(const char *buf, size_t len, struct kis_pol *p, struct kis_pol_err *e)
{
	char line[1024], *f[8];
	size_t off = 0, end_off = 0, cap = KIS_POL_EXEC_MAX;
	int ln = 0, nf, stage = 0;
	__u32 a, b, c, d;

	memset(p, 0, sizeof(*p));
	memset(e, 0, sizeof(*e));
	if (!len || buf[len - 1] != '\n')
		return fail(e, "format", "file rỗng hoặc không kết thúc bằng xuống dòng (cụt?)");
	p->exec = calloc(cap, sizeof(*p->exec));
	p->net = calloc(KIS_POL_NET_MAX, sizeof(*p->net));
	if (!p->exec || !p->net) {
		pol_free(p);
		return fail(e, "io", "hết bộ nhớ");
	}
	while (off < len) {
		const char *nl = memchr(buf + off, '\n', len - off);
		size_t n = nl - (buf + off);

		ln++;
		if (n >= sizeof(line) || memchr(buf + off, 0, n)) {
			fail(e, "format", "dòng %d quá dài hoặc có NUL", ln);
			goto bad;
		}
		memcpy(line, buf + off, n);
		line[n] = 0;
		if (stage == 3 && !strncmp(line, "end ", 4))
			end_off = off;
		off += n + 1;
		nf = split(line, f, 8);
		if (nf < 0)
			goto bad_line;
		switch (stage) {
		case 0:
			if (nf != 2 || strcmp(f[0], "kpol") || parse_u32(f[1], &a) || a != KIS_POL_FORMAT)
				goto bad_line;
			stage = 1;
			break;
		case 1:
			if (nf != 3 || strcmp(f[0], "policy") || parse_u32(f[1], &p->version)
			    || !p->version)
				goto bad_line;
			if (!strcmp(f[2], "audit"))
				p->global_mode = KIS_POL_M_AUDIT;
			else if (!strcmp(f[2], "enforce"))
				p->global_mode = KIS_POL_M_ENFORCE;
			else
				goto bad_line;
			stage = 2;
			break;
		case 2:
			if (nf != 5 || strcmp(f[0], "info") || parse_u32(f[1], &a) || parse_u32(f[2], &b)
			    || parse_u32(f[3], &c) || parse_u32(f[4], &d)
			    || (unsigned long long)b + c + d > a)
				goto bad_line;
			p->total = a, p->kernel = b, p->detection_skipped = c, p->disabled = d;
			stage = 3;
			break;
		case 3:
			if (nf == 5 && (!strcmp(f[0], "exec") || !strcmp(f[0], "mmap")
					|| !strcmp(f[0], "listen"))) {
				struct kis_pol_exec_ent *x;

				if (p->nexec >= cap) {
					fail(e, "too_many_entries", "> %d entry đối tượng", KIS_POL_EXEC_MAX);
					goto bad;
				}
				x = &p->exec[p->nexec];
				x->op = !strcmp(f[0], "exec") ? KIS_POL_OP_EXEC
					: !strcmp(f[0], "mmap") ? KIS_POL_OP_MMAP : KIS_POL_OP_LISTEN;
				x->wild = !strcmp(f[2], "*");
				if (x->wild)
					snprintf(x->path, sizeof(x->path), "*");
				if (!valid_svc(f[1]) || (!x->wild && decode_path(f[2], x->path))
				    || parse_cands(f[3], p->version, x->val.root)
				    || parse_cands(f[4], p->version, x->val.desc)
				    || (!x->val.root[0].dec.action && !x->val.desc[0].dec.action))
					goto bad_line;
				snprintf(x->svc, sizeof(x->svc), "%s", f[1]);
				p->nexec++;
			} else if (nf == 7 && !strcmp(f[0], "net")) {
				struct kis_pol_net_ent *x;

				if (p->nnet >= KIS_POL_NET_MAX) {
					fail(e, "too_many_entries", "> %d entry net", KIS_POL_NET_MAX);
					goto bad;
				}
				x = &p->net[p->nnet];
				if (!strcmp(f[2], "tcp"))
					x->proto = KIS_POL_P_TCP;
				else if (!strcmp(f[2], "udp"))
					x->proto = KIS_POL_P_UDP;
				else if (!strcmp(f[2], "other"))
					x->proto = KIS_POL_P_OTHER;
				else
					goto bad_line;
				if (!valid_svc(f[1]) || parse_u32(f[3], &a) || a > 65535
				    || parse_cidr(f[4], &x->addr, &x->plen)
				    || parse_cands(f[5], p->version, x->val.root)
				    || parse_cands(f[6], p->version, x->val.desc)
				    || (!x->val.root[0].dec.action && !x->val.desc[0].dec.action))
					goto bad_line;
				x->port = (__u16)a;
				snprintf(x->svc, sizeof(x->svc), "%s", f[1]);
				p->nnet++;
			} else if (nf == 3 && !strcmp(f[0], "end")) {
				unsigned long long want;
				char *endp;

				if (parse_u32(f[1], &a) || a != p->nexec + p->nnet)
					goto bad_line;
				if (strlen(f[2]) != 16)
					goto bad_line;
				want = strtoull(f[2], &endp, 16);
				if (*endp)
					goto bad_line;
				if (pol_fnv1a64(buf, end_off) != want) {
					fail(e, "checksum", "fnv1a64 lệch ở dòng end %d (file bị sửa/cụt)", ln);
					goto bad;
				}
				stage = 4;
			} else {
				goto bad_line;
			}
			break;
		default:
			goto bad_line;
		}
	}
	if (stage != 4) {
		fail(e, "format", "thiếu dòng end (file cụt?)");
		goto bad;
	}
	return 0;
bad_line:
	fail(e, "format", "dòng %d không hợp lệ", ln);
bad:
	pol_free(p);
	memset(p, 0, sizeof(*p));
	return -1;
}

static int key_cmp(const void *x, const void *y)
{
	const struct kis_pol_exec_ent *a = x, *b = y;

	if (a->resolved != b->resolved)
		return a->resolved ? -1 : 1;
	if (a->resolved) {
		if (a->key.svc_idx != b->key.svc_idx)
			return a->key.svc_idx < b->key.svc_idx ? -1 : 1;
		if (a->key.op != b->key.op)
			return a->key.op < b->key.op ? -1 : 1;
		if (a->key.dev != b->key.dev)
			return a->key.dev < b->key.dev ? -1 : 1;
		if (a->key.ino != b->key.ino)
			return a->key.ino < b->key.ino ? -1 : 1;
	}
	if (a->op != b->op)
		return a->op < b->op ? -1 : 1;
	return strcmp(a->path, b->path);
}

int pol_dedup(struct kis_pol *p, struct kis_pol_err *e)
{
	size_t i, n = 0;

	qsort(p->exec, p->nexec, sizeof(*p->exec), key_cmp);
	for (i = 0; i < p->nexec; i++) {
		struct kis_pol_exec_ent *x = &p->exec[i], *prev = i ? &p->exec[i - 1] : NULL;

		x->dup = false;
		if (!x->resolved)
			continue;
		if (prev && prev->resolved && !memcmp(&prev->key, &x->key, sizeof(x->key))) {
			if (memcmp(&prev->val, &x->val, sizeof(x->val)))
				return fail(e, "target_alias_conflict",
					    "%s: %s và %s cùng inode nhưng quyết định khác (%s)", x->svc,
					    prev->path, x->path, pol_op_name(x->op));
			x->dup = true;
			continue;
		}
		n++;
	}
	return (int)n;
}
