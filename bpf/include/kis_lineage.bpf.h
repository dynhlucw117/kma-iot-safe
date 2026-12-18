#ifndef KIS_LINEAGE_BPF_H
#define KIS_LINEAGE_BPF_H

#include "kis_lineage.h"

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct kis_svc_ctx);
} svc_ctx SEC(".maps");

#endif
