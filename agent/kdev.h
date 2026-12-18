#ifndef KIS_KDEV_H
#define KIS_KDEV_H

#include <sys/sysmacros.h>
#include <sys/types.h>

#define KIS_MINORBITS 20

static inline unsigned int kis_kdev_from_st(dev_t d)
{
	return ((unsigned int)major(d) << KIS_MINORBITS) |
	       ((unsigned int)minor(d) & ((1U << KIS_MINORBITS) - 1));
}

#endif
