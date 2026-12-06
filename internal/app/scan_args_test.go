package app

import (
	"strings"
	"testing"

	"github.com/Kevin-Umali/repyy/internal/scan"
)

func TestRegistryCheckIsOptInAndHostOnly(t *testing.T) {
	t.Parallel()
	defaults, err := parseScanArgs([]string{"."})
	if err != nil || defaults.registryCheck {
		t.Fatalf("registry lookups must be off by default: %+v, %v", defaults, err)
	}
	enabled, err := parseScanArgs([]string{"--registry-check", "."})
	if err != nil || !enabled.registryCheck || len(enabled.targets) != 1 {
		t.Fatalf("--registry-check should be a boolean flag: %+v, %v", enabled, err)
	}
	if _, err := parseScanArgs([]string{".", "--registry-check", "--sandbox=docker"}); err == nil || !strings.Contains(err.Error(), "--registry-check") {
		t.Fatalf("docker scans have no network and must reject --registry-check, got %v", err)
	}
}

func TestProfileDefaultsToBalanced(t *testing.T) {
	t.Parallel()
	defaults, err := parseScanArgs([]string{"."})
	if err != nil || defaults.profile != scan.ProfileBalanced {
		t.Fatalf("default profile = %q, %v; want balanced", defaults.profile, err)
	}
	comprehensive, err := parseScanArgs([]string{"--profile", "comprehensive", "."})
	if err != nil || comprehensive.profile != scan.ProfileComprehensive {
		t.Fatalf("--profile comprehensive = %q, %v", comprehensive.profile, err)
	}
	if _, err := parseScanArgs([]string{"--profile", "paranoid", "."}); err == nil || !strings.Contains(err.Error(), "--profile") {
		t.Fatalf("unknown profile must be rejected, got %v", err)
	}
}

func TestRepeatCacheIsOptInAndHostOnly(t *testing.T) {
	t.Parallel()
	defaults, err := parseScanArgs([]string{"."})
	if err != nil || defaults.cacheDir != "" {
		t.Fatalf("file analysis reuse must be off by default: %+v, %v", defaults, err)
	}
	enabled, err := parseScanArgs([]string{".", "--cache-dir", "/private/cache"})
	if err != nil || enabled.cacheDir != "/private/cache" || len(enabled.targets) != 1 {
		t.Fatalf("cache-dir parsing failed: %+v, %v", enabled, err)
	}
	if _, err := parseScanArgs([]string{".", "--cache-dir", "/private/cache", "--sandbox=docker"}); err == nil || !strings.Contains(err.Error(), "--cache-dir") {
		t.Fatalf("unsupported cache mount must be rejected, got %v", err)
	}
}
