// SPDX-License-Identifier: GPL-2.0
/* Test verifier âm: n không bị chặn → ghi ngoài stack → verifier phải từ chối. */
#define KIS_CLAMP 0
#include "verifier_case.h"

SEC("raw_tp/sys_enter")
int kis_v_bad(void *ctx)
{
	return verifier_case();
}
