package supplychain

import (
	"strings"
	"testing"

	"github.com/Kevin-Umali/repyy/internal/model"
)

func TestXMLFindingsUseElementStartLines(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		data     string
		scan     func(Detector, string, []byte, func(model.Finding))
		lines    []int
		evidence []string
	}{
		{
			name:     "MSBuild repeated and escaped commands",
			data:     "<?xml version=\"1.0\"?>\n<Project>\n<!-- echo same -->\n<Target>\n<Exec Command=\"echo same\"/>\n<Exec Command=\"echo same\"/>\n<Exec\n Command=\"echo &quot;one&quot; &amp;&amp; echo two\"/>\n</Target>\n</Project>",
			scan:     Detector.scanMSBuildCommands,
			lines:    []int{5, 6, 7},
			evidence: []string{"echo same", "echo same", `echo "one" && echo two`},
		},
		{
			name:     "NuGet repeated and escaped sources",
			data:     "<configuration>\r\n<packageSources>\r\n<!-- https://fixture.invalid/feed -->\r\n<add key=\"one\" value=\"https://fixture.invalid/feed\"/>\r\n<add key=\"two\" value=\"https://fixture.invalid/feed\"/>\r\n<add\r\n key=\"three\" value=\"http://fixture.invalid/feed?a=1&amp;b=2\"/>\r\n</packageSources>\r\n</configuration>",
			scan:     Detector.scanNuGetSources,
			lines:    []int{4, 5, 6},
			evidence: []string{"https://fixture.invalid/feed", "https://fixture.invalid/feed", "http://fixture.invalid/feed?a=1&b=2"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var findings []model.Finding
			tc.scan(xmlTestDetector(), "fixture.xml", []byte(tc.data), func(f model.Finding) { findings = append(findings, f) })
			if len(findings) != len(tc.lines) {
				t.Fatalf("findings: %+v", findings)
			}
			for i, f := range findings {
				if f.Line != tc.lines[i] || !strings.Contains(f.Evidence, tc.evidence[i]) {
					t.Errorf("finding %d: line=%d evidence=%q; want line=%d evidence containing %q", i, f.Line, f.Evidence, tc.lines[i], tc.evidence[i])
				}
			}
		})
	}
}

func BenchmarkMSBuildCommands(b *testing.B) {
	data := []byte("<Project><Target>\n" + strings.Repeat("<Exec Command=\"echo hello &amp;&amp; echo again\"/>\n", 2000) + "</Target></Project>")
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		xmlTestDetector().scanMSBuildCommands("fixture.targets", data, func(model.Finding) {})
	}
}

func xmlTestDetector() Detector {
	return New(func(id, category string, severity model.Severity, confidence model.Confidence, path string, line int, message, evidence, remediation string) model.Finding {
		return model.Finding{RuleID: id, Line: line, Evidence: evidence}
	}, func(data []byte) string { return string(data) })
}
