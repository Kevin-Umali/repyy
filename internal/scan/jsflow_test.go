package scan

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Kevin-Umali/repyy/internal/model"
)

func TestJSAxiosFlowCompletesLargeOrdinarySource(t *testing.T) {
	t.Parallel()
	var source strings.Builder
	source.WriteString(strings.Repeat("console.log(value);\n", 13500))
	source.WriteString("async function load() {\n")
	for i := 0; i < 24; i++ {
		fmt.Fprintf(&source, "const reply%d = await axios.get('https://example.invalid/data');\n", i)
	}
	for i := 0; i < 24; i++ {
		fmt.Fprintf(&source, "eval(reply%d.data);\n", i)
	}
	source.WriteString("}\n")
	scanner := New(Options{})
	for run := 0; run < 3; run++ {
		coverage := model.Coverage{Complete: true}
		var findings []model.Finding
		// Keep the production work limit. Race instrumentation can take longer
		// than the emergency deadline, which has a separate test below.
		budget := newJSAnalysisBudget(t.Context(), "flow", jsFlowMaxWork, time.Minute)
		scanner.scanJSAxiosFlowWithBudget("source.js", []byte(source.String()), func(f model.Finding) { findings = append(findings, f) }, &coverage, budget)
		if !coverage.Complete || len(findings) != 24 {
			t.Fatalf("run %d lost supported Axios flows: %+v; %d findings", run, coverage, len(findings))
		}
		for i, finding := range findings {
			if finding.RuleID != "FLOW-001" || len(finding.Locations) != 2 || finding.Locations[0].StartLine != 13502+i || finding.Locations[1].StartLine != 13526+i {
				t.Fatalf("source/sink provenance changed: %+v", finding)
			}
		}
	}
}

func TestJSAxiosFlowWorkLimitIsIncomplete(t *testing.T) {
	t.Parallel()
	source := []byte("async function load() { const reply = await axios.get(''); eval(reply.data); }")
	for run := 0; run < 3; run++ {
		coverage := model.Coverage{Complete: true}
		found := false
		budget := newJSAnalysisBudget(t.Context(), "flow", 2*len(source), time.Minute)
		New(Options{}).scanJSAxiosFlowWithBudget("source.js", source, func(model.Finding) { found = true }, &coverage, budget)
		if coverage.Complete || found || len(coverage.Skipped) != 1 || !strings.Contains(coverage.Skipped[0], "flow work limit") {
			t.Fatalf("run %d did not stop deterministically: %+v; findings=%v", run, coverage, found)
		}
	}
	// Several distant calls can exhaust the work budget even when they
	// share the same aliases. Retain the earlier supported flow.
	distant := "async function load() { const reply = await axios.get(endpoint);\n" +
		"const item = reply.data; eval(item);\n" + strings.Repeat(" ", 32<<10) +
		strings.Repeat("pattern.eval(local);\n", 40) + "}"
	coverage := model.Coverage{Complete: true}
	findings := 0
	budget := newJSAnalysisBudget(t.Context(), "flow", 1<<20, time.Minute)
	New(Options{}).scanJSAxiosFlowWithBudget("source.js", []byte(distant), func(model.Finding) { findings++ }, &coverage, budget)
	if coverage.Complete || findings != 1 || len(coverage.Skipped) != 1 || !strings.Contains(coverage.Skipped[0], "flow work limit") {
		t.Fatalf("overlapping source-to-sink spans lost evidence or bypassed the work limit: %+v; findings=%d", coverage, findings)
	}
}

func TestJSAxiosFlowAliasesFollowDeclarationOrder(t *testing.T) {
	t.Parallel()
	source := "async function load() {\n" +
		"const reply = await axios.get(endpoint);\n" +
		"eval(later);\n" +
		"const first = reply.data;\n" +
		"eval(first);\n" +
		"const later = reply . data;\n" +
		"eval(later);\n" +
		"eval(first);\n"
	for i := range 6 {
		source += fmt.Sprintf("const next%d = reply.data;\n", i)
	}
	source += "eval(reply.data);\n}"
	coverage := model.Coverage{Complete: true}
	var lines []int
	New(Options{}).scanJSAxiosFlow(t.Context(), "source.js", []byte(source), func(f model.Finding) {
		lines = append(lines, f.Line)
	}, &coverage)
	if len(lines) != 3 || lines[0] != 5 || lines[1] != 7 || lines[2] != 8 ||
		coverage.Complete || len(coverage.Skipped) != 1 || !strings.Contains(coverage.Skipped[0], "response-alias limit") {
		t.Fatalf("unexpected sinks or alias limit: lines=%v coverage=%+v", lines, coverage)
	}
}

func TestJSAxiosFlowLimitsPreserveCoverage(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, source, reason string }{
		{"bytes", "axios;" + strings.Repeat(" ", jsFlowMaxSource), "source-byte limit"},
		{"scopes", "axios;" + strings.Repeat("function helper() {}\n", 129), "scope limit"},
		{"sources", strings.Repeat("axios.get('');\n", 129), "source/sink limit"},
		{"sinks", "axios;" + strings.Repeat("eval(value);\n", 257), "source/sink limit"},
		{"axios aliases", strings.Repeat("const client = axios;\n", 129), "axios-alias limit"},
		{"response aliases", "async function load() { const reply = await axios.get('');\n" + strings.Repeat("const payload = reply.data;\n", 8) + "eval(payload); }", "response-alias limit"},
		{"alias bytes", "async function load() { const reply = await axios.get(''); const " + strings.Repeat("x", 257) + " = reply.data; eval(reply.data); }", "identifier-byte limit"},
		{"findings", "async function load() { const reply = await axios.get('');\n" + strings.Repeat("eval(reply.data);\n", 65) + "}", "finding limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			coverage := model.Coverage{Complete: true}
			New(Options{}).scanJSAxiosFlow(t.Context(), "source.js", []byte(tc.source), func(model.Finding) {}, &coverage)
			if coverage.Complete || len(coverage.Skipped) != 1 || !strings.Contains(coverage.Skipped[0], tc.reason) {
				t.Fatalf("analysis limit was reported complete: %+v", coverage)
			}
		})
	}
}

func TestJSAnalysisCancellationDuringFindings(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, source string
		scan         func(*Scanner, context.Context, string, []byte, func(model.Finding), *model.Coverage)
	}{
		{"decoder", `const a = '\x2essh\x2fid_rsa'; const b = '\x2essh\x2fid_rsa';`, (*Scanner).scanJSDecoded},
		{"decoder final finding", `const a = '\x2essh\x2fid_rsa';`, (*Scanner).scanJSDecoded},
		{"flow", "async function load() { const reply = await axios.get(''); eval(reply.data); eval(reply.data); }", (*Scanner).scanJSAxiosFlow},
		{"flow final finding", "async function load() { const reply = await axios.get(''); eval(reply.data); }", (*Scanner).scanJSAxiosFlow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			coverage := model.Coverage{Complete: true}
			found := 0
			rule := Rule{ID: "CRED-TEST", Category: "credential-harvesting", Description: "sensitive path", Pattern: "id_rsa", Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh}
			if err := rule.Compile(); err != nil {
				t.Fatal(err)
			}
			tc.scan(New(Options{Rules: []Rule{rule}}), ctx, "source.js", []byte(tc.source), func(model.Finding) { found++; cancel() }, &coverage)
			if coverage.Complete || found != 1 || len(coverage.Skipped) != 1 || !strings.Contains(coverage.Skipped[0], "context canceled") {
				t.Fatalf("cancellation lost prior evidence or continued analysis: %+v; %d findings", coverage, found)
			}
		})
	}
}

func TestJSAxiosFlowHonorsEmergencyDeadline(t *testing.T) {
	t.Parallel()
	budget := newJSAnalysisBudget(context.Background(), "flow", jsFlowMaxWork, -time.Second)
	coverage := model.Coverage{Complete: true}
	New(Options{}).scanJSAxiosFlowWithBudget("source.js", []byte("axios.get('');"), func(model.Finding) { t.Fatal("expired analysis emitted a finding") }, &coverage, budget)
	if coverage.Complete || len(coverage.Skipped) != 1 || !strings.Contains(coverage.Skipped[0], "emergency time limit") {
		t.Fatalf("emergency deadline was ignored: %+v", coverage)
	}
}
