package app

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Kevin-Umali/repyy/internal/model"
)

func TestScanCacheRejectsContainmentAcrossTargetsBeforeWriting(t *testing.T) {
	for _, variant := range []string{"later-target", "earlier-target", "parallel", "target-list", "target-symlink", "cache-symlink", "cache-case-alias", "cache-is-target", "missing-target", "missing-target-symlink", "missing-target-case-alias"} {
		t.Run(variant, func(t *testing.T) {
			base := t.TempDir()
			first, second := filepath.Join(base, "first"), filepath.Join(base, "second")
			for _, root := range []string{first, second} {
				if root == second && strings.HasPrefix(variant, "missing-target") {
					continue
				}
				if err := os.Mkdir(root, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			cache := filepath.Join(second, "new", "cache")
			targets := []string{first, second}
			jobs := "1"
			switch variant {
			case "earlier-target":
				targets = []string{second, first}
			case "parallel":
				jobs = "2"
			case "target-list":
				list := filepath.Join(base, "targets.txt")
				if err := os.WriteFile(list, []byte("# local targets\n"+second+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				targets = []string{first, "--file", list}
			case "target-symlink", "missing-target-symlink":
				alias := filepath.Join(base, "target-alias")
				if err := os.Symlink("second", alias); err != nil {
					t.Skip(err)
				}
				targets[1] = alias
			case "cache-symlink":
				alias := filepath.Join(base, "cache-alias")
				if err := os.Symlink(second, alias); err != nil {
					t.Skip(err)
				}
				cache = filepath.Join(alias, "new", "cache")
			case "missing-target-case-alias":
				cache = filepath.Join(base, "SECOND", "new", "cache")
			case "cache-is-target":
				cache = second
			case "cache-case-alias":
				alias := filepath.Join(base, "SECOND")
				info, err := os.Stat(alias)
				actual, actualErr := os.Stat(second)
				if err != nil || actualErr != nil || !os.SameFile(info, actual) {
					t.Skip("filesystem does not provide this case alias")
				}
				cache = filepath.Join(alias, "new", "cache")
			}
			output := filepath.Join(base, "report.json")
			args := append([]string{"scan"}, targets...)
			args = append(args, "--cache-dir", cache, "--jobs", jobs, "--format=json", "--progress=quiet", "--output", output)
			var stdout, stderr bytes.Buffer
			code, err := Run(args, &stdout, &stderr, "test")
			if code != 3 || err == nil || !strings.Contains(err.Error(), "outside the scanned repository") {
				t.Fatalf("unsafe cache must fail preflight: code=%d err=%v output=%s", code, err, stdout.String())
			}
			entries, err := os.ReadDir(second)
			missing := strings.HasPrefix(variant, "missing-target")
			if missing && !os.IsNotExist(err) || !missing && (err != nil || len(entries) != 0) {
				t.Fatalf("preflight wrote inside target: entries=%v err=%v", entries, err)
			}
			if _, err := os.Stat(output); !os.IsNotExist(err) {
				t.Fatalf("preflight wrote a report: %v", err)
			}
		})
	}
}

func TestScanCacheOutsideTargetsPreservesInvalidTargets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("repeat cache requires Unix ownership and permission checks")
	}
	base := t.TempDir()
	t.Setenv("REPYY_CACHE_DIR", filepath.Join(base, "intelligence"))
	first, second := filepath.Join(base, "first"), filepath.Join(base, "second")
	for _, root := range []string{first, second} {
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"README.md", "LICENSE", "main.go"} {
			if err := os.WriteFile(filepath.Join(root, name), []byte("fixture\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	cache := filepath.Join(base, "cache")
	var stdout, stderr bytes.Buffer
	code, err := Run([]string{"scan", first, second, filepath.Join(base, "missing"), filepath.Join(first, "main.go"), "file://" + first, "--cache-dir", cache, "--format=json", "--progress=quiet"}, &stdout, &stderr, "test")
	if err != nil || code != 2 {
		t.Fatalf("invalid targets must remain result failures: code=%d err=%v output=%s", code, err, stdout.String())
	}
	var report model.Report
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Results) != 5 {
		t.Fatalf("results=%+v", report.Results)
	}
	for i, result := range report.Results {
		if i < 2 && (!result.Coverage.Complete || result.Error != "") {
			t.Fatalf("valid target failed: %+v", result)
		}
		if i >= 2 && (result.Error == "" || result.Verdict != model.VerdictIncomplete) {
			t.Fatalf("invalid target changed behavior: %+v", result)
		}
	}
	entries, err := filepath.Glob(filepath.Join(cache, "*.cache"))
	if err != nil || len(entries) != 2 {
		t.Fatalf("valid targets did not populate separate caches: entries=%v err=%v", entries, err)
	}
}
