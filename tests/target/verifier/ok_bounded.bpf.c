// SPDX-License-Identifier: GPL-2.0
/* Test verifier dương: vòng lặp và đọc user có bound tĩnh → phải nạp được. */
#define KIS_CLAMP 1
#include "verifier_case.h"

SEC("raw_tp/sys_enter")
int kis_v_ok(void *ctx)
{
	return verifier_case();
}
