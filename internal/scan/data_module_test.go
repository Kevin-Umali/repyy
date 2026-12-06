package scan

import (
	"context"
	"testing"

	"github.com/Kevin-Umali/repyy/internal/model"
)

func TestStaticDataModuleSeverity(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	files := map[string]string{
		"literal.js":     `import name from "data:text/javascript,export%20default%20'hello'";`,
		"encoded.js":     `import name from "data:text/javascript;base64,ZXhwb3J0IGRlZmF1bHQgJ2hpJw==";`,
		"side-effect.js": `import name from "data:text/javascript,export default 'hello'; console.log(1)";`,
		"mixed.js":       `import name from "data:text/javascript,export default 'hello'"; import("https://example.invalid/module");`,
	}
	for name, body := range files {
		writeFixture(t, root, name, body)
	}
	_, findings := New(Options{}).Scan(context.Background(), root)
	seen := make(map[string]model.Severity)
	for _, f := range findings {
		if f.RuleID == "IMPORT-002" {
			seen[f.Path] = f.Severity
			if f.Severity == model.SeverityMedium && f.Disposition != model.DispositionReview {
				t.Errorf("%s: routine import disposition %s", f.Path, f.Disposition)
			}
		}
	}
	for name := range files {
		want := model.SeverityCritical
		if name == "literal.js" || name == "encoded.js" {
			want = model.SeverityMedium
		}
		if seen[name] != want {
			t.Errorf("%s: severity %q, want %q", name, seen[name], want)
		}
	}
}
