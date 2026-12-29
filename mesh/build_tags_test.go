package mesh

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"tailscale.com/feature/buildfeatures"
	"tailscale.com/feature/featuretags"
)

// TestCommonBuildFeatureFlags asserts at compile time that every build
// (untagged, DESKTOP_TAGS, and MOBILE_TAGS) retains all 12 common kept
// Tailscale features required by noli-mesh-core.
func TestCommonBuildFeatureFlags(t *testing.T) {
	checks := []struct {
		name string
		have bool
	}{
		{"HasBakedRoots", buildfeatures.HasBakedRoots},
		{"HasCacheNetMap", buildfeatures.HasCacheNetMap},
		{"HasDNS", buildfeatures.HasDNS},
		{"HasGRO", buildfeatures.HasGRO},
		{"HasHealth", buildfeatures.HasHealth},
		{"HasIPNBus", buildfeatures.HasIPNBus},
		{"HasListenRawDisco", buildfeatures.HasListenRawDisco},
		{"HasNATTraversal", buildfeatures.HasNATTraversal},
		{"HasNetstack", buildfeatures.HasNetstack},
		{"HasTailnetLock", buildfeatures.HasTailnetLock},
		{"HasUDPTransport", buildfeatures.HasUDPTransport},
		{"HasUseProxy", buildfeatures.HasUseProxy},
	}
	for _, c := range checks {
		if !c.have {
			t.Errorf("build missing required common feature %s", c.name)
		}
	}
}

func pythonBinary(t *testing.T) string {
	t.Helper()
	candidates := []string{"python3", "python"}
	if runtime.GOOS == "windows" {
		candidates = []string{"python", "python3"}
	}
	for _, name := range candidates {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	if os.Getenv("CI") != "" {
		t.Fatal("python interpreter unavailable in CI")
	}
	t.Skip("python interpreter unavailable")
	return ""
}

func readScriptTags(t *testing.T, python, script string) []string {
	t.Helper()
	cmd := exec.Command(python, filepath.Join("..", "scripts", "release", script), "tags")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s tags failed: %v\n%s", script, err, out)
	}
	raw := strings.TrimSpace(string(out))
	if raw == "" {
		t.Fatalf("%s tags returned empty output", script)
	}
	return strings.Split(raw, ",")
}

func readScriptKeepFeatures(t *testing.T, python string) (desktopKeep, mobileKeep map[featuretags.FeatureTag]bool) {
	t.Helper()
	scriptDir := filepath.Join("..", "scripts", "release")
	code := `import json, sys; sys.path.insert(0, sys.argv[1]); import mobile; ` +
		`print(json.dumps({"common": sorted(mobile.COMMON_KEEP_FEATURES), "desktop_only": sorted(mobile.DESKTOP_ONLY_KEEP_FEATURES)}))`
	cmd := exec.Command(python, "-c", code, scriptDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("reading mobile.py keep features failed: %v\n%s", err, out)
	}
	var parsed struct {
		Common      []string `json:"common"`
		DesktopOnly []string `json:"desktop_only"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("decoding mobile.py keep features: %v\n%s", err, out)
	}
	desktopKeep = map[featuretags.FeatureTag]bool{}
	mobileKeep = map[featuretags.FeatureTag]bool{}
	for _, f := range parsed.Common {
		ft := featuretags.FeatureTag(f)
		desktopKeep[ft] = true
		mobileKeep[ft] = true
	}
	for _, f := range parsed.DesktopOnly {
		ft := featuretags.FeatureTag(f)
		if mobileKeep[ft] {
			t.Fatalf("feature %q appears in both COMMON_KEEP_FEATURES and DESKTOP_ONLY_KEEP_FEATURES", f)
		}
		desktopKeep[ft] = true
	}
	return desktopKeep, mobileKeep
}

// TestFeatureTagsClassification ensures every omittable feature in upstream
// tailscale.com/feature/featuretags.Features is explicitly classified for both
// desktop and mobile release builds, with every kept feature's dependencies
// satisfied (including serve's implicit PeerAPI server dependency for Funnel
// /v0/ingress). A Tailscale upgrade adding new features will fail loudly here.
func TestFeatureTagsClassification(t *testing.T) {
	python := pythonBinary(t)
	desktopOmit := readScriptTags(t, python, "build.py")
	mobileOmit := readScriptTags(t, python, "mobile.py")
	desktopKeep, mobileKeep := readScriptKeepFeatures(t, python)

	checkSet := func(label string, tags []string, keep map[featuretags.FeatureTag]bool) {
		t.Helper()
		if !slices.IsSorted(tags) {
			t.Fatalf("%s tags are not sorted", label)
		}
		omitted := map[featuretags.FeatureTag]bool{}
		for _, tag := range tags {
			ftName, ok := strings.CutPrefix(tag, "ts_omit_")
			if !ok {
				t.Fatalf("%s tag %q does not start with ts_omit_", label, tag)
			}
			ft := featuretags.FeatureTag(ftName)
			if omitted[ft] {
				t.Fatalf("%s has duplicate tag %q", label, tag)
			}
			meta, exists := featuretags.Features[ft]
			if !exists || !ft.IsOmittable() {
				t.Fatalf("%s references unknown or non-omittable feature %q (%+v)", label, ft, meta)
			}
			if keep[ft] {
				t.Fatalf("%s both keeps and omits %q", label, ft)
			}
			omitted[ft] = true
		}
		for ft := range keep {
			if _, exists := featuretags.Features[ft]; !exists || !ft.IsOmittable() {
				t.Fatalf("%s keep-list references unknown or non-omittable feature %q", label, ft)
			}
		}
		for ft := range featuretags.Features {
			if !ft.IsOmittable() {
				continue
			}
			if !keep[ft] && !omitted[ft] {
				t.Errorf("%s leaves upstream feature %q unclassified", label, ft)
			}
		}
		for ft := range keep {
			for dep := range featuretags.Requires(ft) {
				if dep == featuretags.CLI {
					continue
				}
				if !keep[dep] {
					t.Errorf("%s keeps %q without required dependency %q", label, ft, dep)
				}
			}
		}
		if keep["serve"] && !keep["peerapiserver"] {
			t.Errorf("%s keeps serve without peerapiserver (required for Funnel /v0/ingress)", label)
		}
	}

	checkSet("desktop", desktopOmit, desktopKeep)
	checkSet("mobile", mobileOmit, mobileKeep)
}
