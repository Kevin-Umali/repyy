package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kevin-Umali/repyy/internal/intel"
)

func TestSharedAdvisoryGeneration(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("fake gh shell script requires Unix")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "requests")
	script := `#!/bin/sh
if [ "$GITHUB_TOKEN" != "inert-github" ] || [ -n "$GITLAB_TOKEN$BITBUCKET_TOKEN" ]; then
  printf 'unexpected credentials\n' >> "$FIXTURE_LOG"
fi
printf 'request\n' >> "$FIXTURE_LOG"
if [ "$FIXTURE_PAD" = yes ]; then printf '%16777216s' ' '; fi
printf '%s\n' "$FIXTURE_RESPONSE"
`
	if err := os.WriteFile(filepath.Join(dir, "gh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("GITHUB_TOKEN", "inert-github")
	t.Setenv("GH_TOKEN", "")
	t.Setenv("GITLAB_TOKEN", "inert-gitlab")
	t.Setenv("BITBUCKET_TOKEN", "inert-bitbucket")
	t.Setenv("FIXTURE_LOG", log)
	t.Setenv("FIXTURE_RESPONSE", `{
		"ghsa_id":"GHSA-fixture","summary":"Fixture","published_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-02T00:00:00Z",
		"vulnerabilities":[
			{"package":{"ecosystem":"npm","name":"alpha"},"vulnerable_version_range":"= 1.0.0"},
			{"package":{"ecosystem":"npm","name":"beta"},"vulnerable_version_range":"= 2.0.0"}
		] }`)
	original := intel.Packages
	t.Cleanup(func() { intel.Packages = original })
	intel.Packages = []intel.Package{
		{AdvisoryID: "GHSA-fixture", Ecosystem: "npm", Name: "alpha"},
		{AdvisoryID: "GHSA-fixture", Ecosystem: "npm", Name: "beta"},
	}
	output := filepath.Join(dir, "metadata.go")
	if err := run(output); err != nil {
		t.Fatal(err)
	}
	requests, err := os.ReadFile(log)
	if err != nil || bytes.Count(requests, []byte("request")) != 1 {
		t.Error("shared advisory should use one response")
	}
	if bytes.Contains(requests, []byte("unexpected credentials")) {
		t.Error("gh received credentials for another provider or lost GitHub authentication")
	}
	t.Run("oversized response", func(t *testing.T) {
		t.Setenv("FIXTURE_PAD", "yes")
		if _, err := fetch("GHSA-fixture"); err == nil {
			t.Error("accepted a single advisory larger than the entire snapshot limit")
		}
	})
	generated, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{"alpha", "= 1.0.0"}, {"beta", "= 2.0.0"}} {
		found := false
		for line := range strings.SplitSeq(string(generated), "\n") {
			if strings.Contains(line, pair[0]) && strings.Contains(line, pair[1]) {
				found = true
			}
		}
		if !found {
			t.Errorf("generated metadata lost the affected range for %s", pair[0])
		}
	}
	for _, response := range []string{
		`{"ghsa_id":"GHSA-fixture","withdrawn_at":"2026-01-03T00:00:00Z"}`,
		`{"ghsa_id":"token=inert-unexpected"}`,
		`{"ghsa_id":"GHSA-fixture","published_at":"token=inert-unexpected"}`,
		`{"ghsa_id":"GHSA-fixture","summary":"undated"}`,
		`{"ghsa_id":"GHSA-fixture","summary":"fixture","published_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-02T00:00:00Z","references":["https://user:inert-unexpected@example.invalid/ref"]}`,
	} {
		t.Setenv("FIXTURE_RESPONSE", response)
		if err := run(output); err == nil || strings.Contains(err.Error(), "inert-unexpected") {
			t.Error("invalid advisory was accepted or exposed in diagnostics")
		}
		after, err := os.ReadFile(output)
		if err != nil || !bytes.Equal(after, generated) {
			t.Error("failed refresh replaced the prior metadata")
		}
	}
}
