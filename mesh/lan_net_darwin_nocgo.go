//go:build darwin && !ios && !cgo

package mesh

import "golang.org/x/sys/unix"

// Non-cgo Darwin cross-build stub: desktop macOS release helpers always build
// with CGO_ENABLED=1 (libSystem sysctl + Bonjour <dns_sd.h>).
func sysctlRouteMIB(_ []int32) ([]byte, error) {
	return nil, unix.ENOSYS
}
