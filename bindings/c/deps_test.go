package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The mobile library must not link SSH, desktop IPC or host execution code.
// go list needs no C toolchain, so this runs on every host.
func TestMobileDependencyGraphExcludesSSHAndDesktop(t *testing.T) {
	forbidden := []string{
		"golang.org/x/crypto/ssh",
		"github.com/Noli-HQ/noli-mesh-core/internal/sshhost",
		"github.com/Noli-HQ/noli-mesh-core/internal/desktop",
		"github.com/creack/pty",
		"github.com/pkg/sftp",
		"tailscale.com/ssh/tailssh",
	}
	for _, goos := range []string{"ios", "android"} {
		t.Run(goos, func(t *testing.T) {
			list := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "list", "-deps", ".")
			list.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=arm64", "CGO_ENABLED=1")
			output, err := list.Output()
			if err != nil {
				t.Fatal(err)
			}
			deps := strings.Fields(string(output))
			present := map[string]bool{}
			for _, dep := range deps {
				present[dep] = true
			}
			for _, dep := range forbidden {
				if present[dep] || hasPrefixIn(deps, dep+"/") {
					t.Errorf("%s mobile ABI depends on %s", goos, dep)
				}
			}
			// Positive control: the graph is the real one.
			for _, dep := range []string{"github.com/Noli-HQ/noli-mesh-core/mesh", "tailscale.com/tsnet"} {
				if !present[dep] {
					t.Fatalf("%s graph lacks %s; go list did not resolve the ABI package", goos, dep)
				}
			}
			t.Logf("%s/arm64: %d packages", goos, len(deps))
			// The cgo ABI needs a mobile C toolchain (scripts/mobile); the Go
			// packages it wraps must still compile for the platform everywhere.
			build := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "../../mesh", "../../internal/fdbridge")
			build.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=arm64", "CGO_ENABLED=0")
			if output, err := build.CombinedOutput(); err != nil {
				t.Fatalf("mesh does not build for %s: %v\n%s", goos, err, output)
			}
			verifyMobileMeshFileSelection(t, goos, "")
		})
	}
	// Positive desktop control: desktop builds select desktop container files and exclude container_mobile.go.
	for _, goos := range []string{"darwin", "linux", "windows"} {
		t.Run("desktop_files_"+goos, func(t *testing.T) {
			files := listMeshGoFiles(t, goos, "amd64", "")
			for _, want := range []string{"container.go", "container_wire.go", "container_c2c.go", "container_ssh.go"} {
				if !files[want] {
					t.Errorf("desktop %s mesh build missing %s", goos, want)
				}
			}
			if files["container_mobile.go"] {
				t.Errorf("desktop %s mesh build unexpectedly selected container_mobile.go", goos)
			}
		})
	}
	// Negative control: the desktop helper does link SSH.
	list := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "list", "-deps", "../../cmd/noli-mesh")
	list.Env = append(os.Environ(), "GOOS=darwin", "GOARCH=arm64")
	output, err := list.Output()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(output), "golang.org/x/crypto/ssh\n") {
		t.Fatal("negative control: desktop helper graph lacks x/crypto/ssh")
	}
}

func mobileReleaseTags(t *testing.T) string {
	t.Helper()
	candidates := []string{"python3", "python"}
	if runtime.GOOS == "windows" {
		candidates = []string{"python", "python3"}
	}
	var python string
	for _, name := range candidates {
		if path, err := exec.LookPath(name); err == nil {
			python = path
			break
		}
	}
	if python == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("python interpreter unavailable in CI")
		}
		t.Skip("python interpreter unavailable")
	}
	cmd := exec.Command(python, filepath.Join("..", "..", "scripts", "release", "mobile.py"), "tags")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("mobile.py tags failed: %v\n%s", err, out)
	}
	tags := strings.TrimSpace(string(out))
	if tags == "" {
		t.Fatal("mobile.py tags returned empty output")
	}
	return tags
}

// TestMobileTaggedDependencyGraphExcludesSlimmedFeatures verifies that the
// single-source MOBILE_TAGS list drops ACME, portmapper, web client, proxyproto,
// logtail/netlog, oauthkey and syspolicy while keeping tsnet and mesh building.
func TestMobileTaggedDependencyGraphExcludesSlimmedFeatures(t *testing.T) {
	tags := mobileReleaseTags(t)
	// Exact-match exclusions (magicsock/netcheck still import portmappertype).
	forbiddenExact := []string{
		"tailscale.com/net/portmapper",
	}
	forbiddenSubtrees := []string{
		"tailscale.com/feature/acme",
		"tailscale.com/tempfork/acme",
		"tailscale.com/feature/portmapper",
		"github.com/huin/goupnp",
		"tailscale.com/client/web",
		"github.com/tailscale/web-client-prebuilt",
		"github.com/pires/go-proxyproto",
		"github.com/creachadair/msync/trigger",
		"tailscale.com/feature/netlog",
		"tailscale.com/feature/oauthkey",
		"tailscale.com/feature/syspolicy",
	}
	for _, goos := range []string{"ios", "android"} {
		t.Run(goos, func(t *testing.T) {
			list := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "list", "-tags", tags, "-deps", ".")
			list.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=arm64", "CGO_ENABLED=1")
			output, err := list.Output()
			if err != nil {
				t.Fatalf("go list -tags %s failed: %v", tags, err)
			}
			deps := strings.Fields(string(output))
			present := map[string]bool{}
			for _, dep := range deps {
				present[dep] = true
			}
			for _, dep := range forbiddenExact {
				if present[dep] {
					t.Errorf("%s tagged mobile ABI depends on %s", goos, dep)
				}
			}
			for _, dep := range forbiddenSubtrees {
				if present[dep] || hasPrefixIn(deps, dep+"/") {
					t.Errorf("%s tagged mobile ABI depends on %s", goos, dep)
				}
			}
			for _, dep := range []string{"github.com/Noli-HQ/noli-mesh-core/mesh", "tailscale.com/tsnet"} {
				if !present[dep] {
					t.Fatalf("%s tagged graph lacks %s", goos, dep)
				}
			}
			t.Logf("%s/arm64 (MOBILE_TAGS): %d packages", goos, len(deps))
			build := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-tags", tags, "../../mesh", "../../internal/fdbridge")
			build.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=arm64", "CGO_ENABLED=0")
			if output, err := build.CombinedOutput(); err != nil {
				t.Fatalf("mesh does not build for %s with MOBILE_TAGS: %v\n%s", goos, err, output)
			}
			verifyMobileMeshFileSelection(t, goos, tags)
		})
	}
}

func listMeshGoFiles(t *testing.T, goos, goarch, tags string) map[string]bool {
	t.Helper()
	args := []string{"list", "-f", `{{join .GoFiles " "}}`}
	if tags != "" {
		args = append(args, "-tags", tags)
	}
	args = append(args, "../../mesh")
	cmd := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), args...)
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list GoFiles for %s/%s (tags=%q) failed: %v\n%s", goos, goarch, tags, err, out)
	}
	present := map[string]bool{}
	for _, f := range strings.Fields(string(out)) {
		present[f] = true
	}
	return present
}

func verifyMobileMeshFileSelection(t *testing.T, goos, tags string) {
	t.Helper()
	files := listMeshGoFiles(t, goos, "arm64", tags)
	if !files["container_mobile.go"] {
		t.Errorf("%s mobile mesh build (tags=%q) did not select container_mobile.go", goos, tags)
	}
	for _, forbidden := range []string{"container.go", "container_wire.go", "container_c2c.go", "container_ssh.go", "ssh.go"} {
		if files[forbidden] {
			t.Errorf("%s mobile mesh build (tags=%q) unexpectedly selected %s", goos, tags, forbidden)
		}
	}
}

func hasPrefixIn(values []string, prefix string) bool {
	for _, value := range values {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}
