//go:build unix

package desktop

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestContainerEndpointUnixSunLenBoundary(t *testing.T) {
	dir := makePrivateScratchDir(t)
	ing := filepath.Join(dir, "ingress.sock")
	brk := filepath.Join(dir, "broker.sock")

	// Unix SUN_LEN boundary check: control + ".c2c" must fit within maxUnixSocketPath()
	// when remote C2C is enabled, while --local-only allows full maxUnixSocketPath() for control.
	maxLen := maxUnixSocketPath()
	prefix := "/tmp/"
	exactCtrl := prefix + strings.Repeat("a", maxLen-len(prefix)-4)
	if err := validateServeEndpoints(exactCtrl, ing, brk, false); err != nil {
		t.Fatalf("exact SUN_LEN boundary rejected (len=%d, max=%d): %v", len(exactCtrl+".c2c"), maxLen, err)
	}
	overCtrl := exactCtrl + "a"
	if err := validateServeEndpoints(overCtrl, ing, brk, false); err == nil {
		t.Fatalf("over-SUN_LEN control+.c2c accepted (len=%d, max=%d)", len(overCtrl+".c2c"), maxLen)
	}
	fullLocalCtrl := prefix + strings.Repeat("b", maxLen-len(prefix))
	if err := validateServeEndpoints(fullLocalCtrl, "", brk, true); err != nil {
		t.Fatalf("local-only full SUN_LEN control path rejected: %v", err)
	}
}
