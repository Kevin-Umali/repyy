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
		{"fixed launch with nested arguments", "build.config.js", `spawn("git", [arg()], {shell: false});`, "EXEC-002", false},
		{"fixed launch with explicitly disabled shell", "setup.py", `subprocess.run(["git", "status"], shell=False)`, "EXEC-002", false},
		{"pinned Python runner", ".mcp.json", `{"mcpServers":{"x":{"command":"uvx","args":["helper==1.2.3"]}}}`, "AGENT-001", false},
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
		{"// id\r\nBuffer.from(\r\n crypto.getRandomValues(new Uint8Array(9)),\r\n).toString('base64url')", true},
		{"Buffer.from(crypto.getRandomValues(new Uint8Array(9))).toString('base64url')", true},
		{`Buffer.from(id, 'hex').toString('base64')`, false},
		{`Buffer.from(id).toString('hex'); atob(x)`, false},
	} {
		root := t.TempDir()
		writeFixture(t, root, "app.js", tc.source)
		_, findings := New(Options{}).Scan(t.Context(), root)
		if got := !hasRule(findings, decodingRule); got != tc.encoding {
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
			for _, prefix := range []string{"", "|\n          "} {
				root := t.TempDir()
				writeFixture(t, root, ".github/workflows/check.yml", "on: pull_request\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: "+prefix+"echo ${{ "+tc.expression+" }}\n")
				_, findings := New(Options{}).Scan(context.Background(), root)
				_, found := highestSeverity(findings, "CICD-002")
				if found != tc.want {
					t.Fatalf("prefix=%q found=%v want=%v: %+v", prefix, found, tc.want, findings)
				}
			}
		})
	}
}

func TestCILookupsAndExecutionGuards(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ path, lookup, command string }{
		{"main.py", `ci = os.getenv("GITHUB_ACTIONS")`, `subprocess.run(["git", "status"])`},
		{"main.js", `const ci = process.env.GITHUB_ACTIONS;`, `spawn("git", ["status"]);`},
		{"Main.java", `String ci = System.getenv("GITHUB_ACTIONS");`, `new ProcessBuilder("git", "status");`},
		{"main.rb", `ci = ENV["GITHUB_ACTIONS"]`, `Kernel.system("git", "status")`},
		{"main.rs", `let ci = std::env::var("GITHUB_ACTIONS");`, `Command::new("git").spawn();`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, root, tc.path, tc.lookup+"\n"+tc.command)
			_, fs := New(Options{}).Scan(t.Context(), root)
			if hasRule(fs, "COMBO-003") || !hasRule(fs, "EXEC-002") {
				t.Fatalf("unused CI value confused with a guard: %+v", fs)
			}
		})
	}
	root := t.TempDir()
	writeFixture(t, root, "main.py", "ci = os.getenv('GITHUB_ACTIONS')\nif not ci:\n    subprocess.run(args)\n")
	_, fs := New(Options{}).Scan(t.Context(), root)
	if !hasRule(fs, "COMBO-003") {
		t.Fatalf("lost CI guard: %+v", fs)
	}
}

func TestRoutineAndRealCallsOnSameLine(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ path, body, rule string }{
		{"app.ts", `const re = /@import(?:x)/; import(moduleName)`, "IMPORT-001"},
		{"app.js", `Buffer.from(data).toString("hex"); atob(value)`, "OBFS-002"},
		{"main.rs", `std::thread::spawn(|| 2); Command::new("git").spawn();`, "EXEC-002"},
	} {
		root := t.TempDir()
		writeFixture(t, root, tc.path, tc.body)
		_, fs := New(Options{}).Scan(t.Context(), root)
		if f, ok := ruleFinding(fs, tc.rule); !ok || f.Occurrences != 1 {
			t.Errorf("%s: %+v", tc.path, fs)
		}
	}
}
