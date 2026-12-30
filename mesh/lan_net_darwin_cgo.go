//go:build darwin && !ios && cgo

package mesh

/*
#include <errno.h>
#include <stddef.h>
#include <sys/sysctl.h>

static int noliSysctl(const int *mib, unsigned int mibLen, void *oldp, size_t *oldlenp) {
	if (sysctl((int *)mib, mibLen, oldp, oldlenp, NULL, 0) != 0) {
		return errno;
	}
	return 0;
}
*/
import "C"

import (
	"syscall"
	"unsafe"
)

// sysctlRouteMIB invokes libSystem's sysctl(3) via cgo (never raw Syscall6,
// which Apple explicitly rejects on modern macOS / darwin/arm64) with bounded
// ENOMEM retries if the kernel RIB/ARP table grows between sizing and fetch.
func sysctlRouteMIB(mib []int32) ([]byte, error) {
	if len(mib) == 0 {
		return nil, syscall.EINVAL
	}
	cMIB := make([]C.int, len(mib))
	for i, v := range mib {
		cMIB[i] = C.int(v)
	}
	for attempt := 0; attempt < 5; attempt++ {
		var n C.size_t
		if rc := C.noliSysctl(&cMIB[0], C.uint(len(cMIB)), nil, &n); rc != 0 {
			return nil, syscall.Errno(rc)
		}
		if n == 0 {
			return nil, nil
		}
		size := int(n) + 1024
		buf := make([]byte, size)
		got := C.size_t(len(buf))
		rc := C.noliSysctl(&cMIB[0], C.uint(len(cMIB)), unsafe.Pointer(&buf[0]), &got)
		if rc == 0 {
			if int(got) > len(buf) {
				got = C.size_t(len(buf))
			}
			return buf[:int(got)], nil
		}
		if syscall.Errno(rc) == syscall.ENOMEM {
			continue
		}
		return nil, syscall.Errno(rc)
	}
	return nil, syscall.ENOMEM
}
