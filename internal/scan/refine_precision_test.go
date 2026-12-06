package scan

import (
	"context"
	"testing"

	"github.com/Kevin-Umali/repyy/internal/model"
)

func TestSemanticPrecisionRetainsRiskyTwins(t *testing.T) {
	for _, tc := range []struct {
		name, path, body, rule string
		high                   bool
	}{
		{"placeholder", "docs/auth.md", `const params = {apiKey: "your-api-key-here"}`, "SECRET-003", false},
		{"example prefixed token", "docs/auth.md", `const params = {apiKey: "example-M7uYv6dR2kW9q4"}`, "SECRET-003", true},
		{"placeholder beside live token", "docs/auth.md", `const a = {apiKey: "your-api-key-here", accessToken: "a8Lqv19R0h5K2cXo7m3Z"}`, "SECRET-003", true},
		{"unknown token in docs", "docs/auth.md", `const params = {apiKey: "a8Lqv19R0h5K2cXo7m3Z"}`, "SECRET-003", true},
		{"npm metadata dynamic options", ".github/workflows/release.yml", "steps:\n  run: |\n    const x = execFileSync('npm', ['view', name, 'version'])\n", "EXEC-002", true},
		{"npm shell option", ".github/workflows/release.yml", "steps:\n  run: |\n    const x = execFileSync('npm', ['view', name], {shell: true})\n", "EXEC-002", true},
		{"npm dangerous option", ".github/workflows/release.yml", "steps:\n  run: |\n    execFileSync('npm', ['view', '--onload-script=payload.js'])\n", "EXEC-002", true},
		{"npm multiline shell option", ".github/workflows/release.yml", "steps:\n  run: |\n    execFileSync('npm', ['view', name], {\n      shell: true\n    })\n", "EXEC-002", true},
		{"mixed fixed and dynamic calls", ".github/workflows/release.yml", "steps:\n  run: |\n    spawnSync('git', ['status']); execFileSync(tool, args)\n", "EXEC-002", true},
		{"ci formatter argument", "scripts/check.py", `    gha_formatter=os.environ.get("GITHUB_ACTIONS"),`, "EVADE-001", false},
		{"ci execution guard", "scripts/check.py", "if os.environ.get(\"GITHUB_ACTIONS\"):\n    exit(0)", "EVADE-001", true},
		{"encoding beside dynamic import", "src/a.js", "const key = Buffer.from(id).toString('hex');\nconst plugin = import(path);", "IMPORT-001", false},
		{"decoding beside dynamic import", "src/a.js", "const key = Buffer.from(id, 'base64').toString();\nconst plugin = import(path);", "IMPORT-001", true},
		{"encoding plus separate decoder", "src/a.js", "const key = Buffer.from(id).toString('hex');\nconst payload = atob(x);\nconst plugin = import(path);", "IMPORT-001", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, root, tc.path, tc.body)
			_, fs := New(Options{}).Scan(context.Background(), root)
			severity, ok := highestSeverity(fs, tc.rule)
			if !ok || (severity.Rank() >= model.SeverityHigh.Rank()) != tc.high {
				t.Fatalf("%s high=%v: %+v", tc.rule, tc.high, fs)
			}
		})
	}
}

func TestBufferEncodingRecognition(t *testing.T) {
	for _, tc := range []struct {
		source   string
		encoding bool
	}{
		{`Buffer.from(id).toString('hex')`, true},
		{"Buffer.from(crypto.getRandomValues(new Uint8Array(9)),).toString('base64url')", true},
		{"Buffer.from(crypto.getRandomValues(new Uint8Array(9))).toString('base64url')", true},
		{`Buffer.from(id, 'hex').toString('base64')`, false},
		{`Buffer.from(id).toString('hex'); atob(x)`, false},
	} {
		if got := encodingBuffersOnly([]byte(tc.source)); got != tc.encoding {
			t.Errorf("%s: got %v", tc.source, got)
		}
	}
}

func TestWorkflowConstrainedEventValues(t *testing.T) {
	for _, tc := range []struct {
		expression string
		want       bool
	}{
		{"github.event.pull_request.number", false},
		{"github.event.pull_request.head.sha", false},
		{"github.event.pull_request.title", true},
		{"github.event.pull_request.head.ref", true},
		{"github.event.pull_request.number || github.event.pull_request.title", true},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, root, ".github/workflows/check.yml", "on: pull_request\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          echo ${{ "+tc.expression+" }}\n")
			_, findings := New(Options{}).Scan(context.Background(), root)
			_, found := highestSeverity(findings, "CICD-002")
			if found != tc.want {
				t.Fatalf("found=%v want=%v: %+v", found, tc.want, findings)
			}
		})
	}
}
