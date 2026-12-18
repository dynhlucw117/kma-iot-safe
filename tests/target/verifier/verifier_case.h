/* Thân chung của test verifier (Phase 0 S4, quy tắc 7/8, docs/03a §4).
 * KIS_CLAMP=1: n bị chặn ≤ sizeof(buf) → verifier phải chấp nhận.
 * KIS_CLAMP=0: n lấy thẳng từ map, không chặn → vòng lặp ghi buf[i] vượt stack khi
 *              i = 64 → verifier phải TỪ CHỐI. Chỉ nạp để kiểm verifier, không attach. */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

#define BUF_LEN 64

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, char[BUF_LEN]);
} out SEC(".maps");

static __always_inline int verifier_case(void)
{
	char buf[BUF_LEN] = {};
	__u32 k = 0;
	__u64 *np, n, i;

	np = bpf_map_lookup_elem(&cfg, &k);
	if (!np)
		return 0;
	n = *np;
	/* Đọc user có độ dài cố định (quy tắc 7) — địa chỉ chỉ là giá trị map, không attach */
	bpf_probe_read_user_str(buf, sizeof(buf), (const void *)(unsigned long)n);
#if KIS_CLAMP
	if (n > BUF_LEN)
		n = BUF_LEN;
#endif
#pragma clang loop unroll(disable)
	for (i = 0; i < n; i++)
		buf[i] = (char)(i ^ n);
	bpf_map_update_elem(&out, &k, buf, BPF_ANY);
	return 0;
}
