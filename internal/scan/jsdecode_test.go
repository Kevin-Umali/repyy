package scan

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Kevin-Umali/repyy/internal/model"
)

func decodeJS(path string, data []byte) ([]jsRecovered, string) {
	return decodeJSContext(context.Background(), path, data)
}

func decodeJSContext(ctx context.Context, path string, data []byte) ([]jsRecovered, string) {
	return decodeJSWithinBudget(path, data, newJSAnalysisBudget(ctx, "decoder", jsDecodeMaxWork, jsEmergencyTimeout))
}

func decodeJSWithBudget(path string, data []byte, timeout time.Duration) ([]jsRecovered, string) {
	return decodeJSWithinBudget(path, data, newJSAnalysisBudget(context.Background(), "decoder", jsDecodeMaxWork, timeout))
}

func jsDecodeRotatedTable(data []byte, deadline time.Time) ([]jsRecovered, string) {
	budget := newJSAnalysisBudget(context.Background(), "decoder", jsDecodeMaxWork, jsEmergencyTimeout)
	budget.deadline = deadline
	return jsDecodeRotatedTableWithinBudget(data, budget)
}

func TestLiteralDecoderIgnoresUnrelatedTableOperations(t *testing.T) {
	t.Parallel()
	for _, prefix := range []string{"", "const empty = []; const spread = [...items];\n"} {
		source := prefix + strings.Repeat("a=b;\n", jsDecodeMaxValues+1) + `const marker = '\x2essh\x2fid_rsa';`
		values, limited := decodeJSWithBudget("source.js", []byte(source), time.Minute)
		if limited != "" || len(values) != 1 || values[0].value != ".ssh/id_rsa" {
			t.Fatalf("unrelated assignments limited literal recovery: %q %+v", limited, values)
		}
	}
}

func TestLiteralDecoderPreservesExpressionAndTableGuards(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, source, value, reason string
	}{
		{"character call whitespace", "String.fromCharCode \n (46,115,115,104,47,105,100,95,114,115,97)", ".ssh/id_rsa", ""},
		{"byte array whitespace", "new\tUint8Array \n ([46,115,115,104,47,105,100,95,114,115,97])", ".ssh/id_rsa", ""},
		{"unsupported character expression", "String.fromCharCode(dynamic())", "", "unsupported JavaScript literal expression"},
		{"rotation without literal table", "items['push'](items['shift']())", "", "dynamic string-table rotation"},
		{"alias at limit with literal table", "const pieces = ['a'];\n" + strings.Repeat("a=b;\n", jsDecodeMaxValues), "", ""},
		{"alias limit with literal table", "const pieces = ['a'];\n" + strings.Repeat("a=b;\n", jsDecodeMaxValues+1), "", "decoder alias limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values, limited := decodeJSWithBudget("source.js", []byte(tc.source), time.Minute)
			if tc.reason != "" {
				if !strings.Contains(limited, tc.reason) {
					t.Fatalf("decoder lost its guard: %q %+v", limited, values)
				}
				return
			}
			wantValues := 0
			if tc.value != "" {
				wantValues = 1
			}
			if limited != "" || len(values) != wantValues || wantValues != 0 && values[0].value != tc.value {
				t.Fatalf("decoder lost supported literal: %q %+v", limited, values)
			}
		})
	}
}

const jsBoundedRotationFixture = `var palette=['amber','blue','cyan'];(function(items,turns){var spin=function(remaining){while(--remaining){items['push'](items['shift']());}};spin(++turns);}(palette,4));var pick=function(position){return palette[position];};const color=pick(0)+pick('1');`

func TestBoundedLiteralRotationValuesAndOrigins(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, source, want string
	}{
		{"literal loop", jsBoundedRotationFixture, "bluecyan"},
		{"zero rotations", strings.Replace(jsBoundedRotationFixture, "(palette,4)", "(palette,0)", 1), "amberblue"},
		{"full cycle", strings.Replace(jsBoundedRotationFixture, "(palette,4)", "(palette,3)", 1), "amberblue"},
		{"bounded maximum", strings.Replace(jsBoundedRotationFixture, "(palette,4)", "(palette,4096)", 1), "bluecyan"},
		{"hex numeric index", strings.Replace(jsBoundedRotationFixture, "pick(0)", "pick(0x0)", 1), "bluecyan"},
		{"alternate call syntax", strings.Replace(jsBoundedRotationFixture, "}(palette,4))", "})(palette,4)", 1), "bluecyan"},
		{"dot methods", strings.NewReplacer("['push']", ".push", "['shift']", ".shift").Replace(jsBoundedRotationFixture), "bluecyan"},
		{"alternate bindings", strings.NewReplacer("palette", "$table", "items", "arr", "turns", "total", "spin", "rotate", "remaining", "count", "pick", "lookup", "position", "index", "var", "let", "(palette,4)", "($table,0x4)").Replace(jsBoundedRotationFixture), "bluecyan"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values, limited := decodeJS("source.js", []byte(tc.source))
			if limited != "" || len(values) != 1 || values[0].value != tc.want || values[0].method != "static rotated string-table lookup" {
				t.Fatalf("rotation did not recover the proven value: %q %+v", limited, values)
			}
			value := values[0]
			if len(value.origins) != 2 || !strings.Contains(tc.source[value.start:value.end], "+") {
				t.Fatalf("lookup expression provenance lost: %+v", value)
			}
			var originals string
			for _, origin := range value.origins {
				part, _, _, ok := jsString([]byte(tc.source), origin.start)
				if !ok || origin.end <= origin.start || origin.end > value.start {
					t.Fatalf("literal provenance lost: %+v", origin)
				}
				originals += part
			}
			if originals != tc.want {
				t.Fatalf("provenance points to wrong rotated literals: %q", originals)
			}
		})
	}
}

func TestBoundedLiteralRotationFailsClosed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, source string }{
		{"unrecognized prefix", "sideEffect();" + jsBoundedRotationFixture},
		{"unrecognized suffix", jsBoundedRotationFixture + "sideEffect();"},
		{"extra rotation", strings.Replace(jsBoundedRotationFixture, ";var pick", ";palette.push(palette.shift());var pick", 1)},
		{"extra loop mutation", strings.Replace(jsBoundedRotationFixture, "items['push']", "items.reverse();items['push']", 1)},
		{"array alias", strings.Replace(jsBoundedRotationFixture, ";var pick", ";const alias=palette;var pick", 1)},
		{"binding overwrite", strings.Replace(jsBoundedRotationFixture, ";var pick", ";palette=['changed'];var pick", 1)},
		{"wrapper overwrite", strings.Replace(jsBoundedRotationFixture, ";const color", ";pick=external;const color", 1)},
		{"shadowed table", strings.ReplaceAll(jsBoundedRotationFixture, "position", "palette")},
		{"shadowed loop binding", strings.ReplaceAll(jsBoundedRotationFixture, "turns", "items")},
		{"return newline", strings.Replace(jsBoundedRotationFixture, "return palette", "return\npalette", 1)},
		{"return comment newline", strings.Replace(jsBoundedRotationFixture, "return palette", "return/*\n*/palette", 1)},
		{"return Unicode line separator", strings.Replace(jsBoundedRotationFixture, "return palette", "return/*\u2028*/palette", 1)},
		{"return Unicode paragraph separator", strings.Replace(jsBoundedRotationFixture, "return palette", "return/*\u2029*/palette", 1)},
		{"return carriage return", strings.Replace(jsBoundedRotationFixture, "return palette", "return\rpalette", 1)},
		{"mutation after CR comment", jsBoundedRotationFixture + "//comment\rpalette.reverse();"},
		{"rotation hidden by comment match", "//items['push'](items['shift']())\n" + strings.Replace(jsBoundedRotationFixture, "(palette,4)", "(palette,input)", 1)},
		{"rotation hidden by string match", `const decoy="items['push'](items['shift']())";` + jsBoundedRotationFixture},
		{"rotation overlapping a string match", `var decoy="['push'](";` + jsBoundedRotationFixture},
		{"reserved binding", strings.ReplaceAll(jsBoundedRotationFixture, "palette", "return")},
		{"dynamic lookup", strings.Replace(jsBoundedRotationFixture, "pick(0)", "pick(input)", 1)},
		{"mixed dynamic lookup", strings.Replace(jsBoundedRotationFixture, "pick('1')", "pick(input)", 1)},
		{"lookup expression", strings.Replace(jsBoundedRotationFixture, "pick(0)", "pick(0+input)", 1)},
		{"dynamic count", strings.Replace(jsBoundedRotationFixture, "(palette,4)", "(palette,input)", 1)},
		{"excessive count", strings.Replace(jsBoundedRotationFixture, "(palette,4)", "(palette,4097)", 1)},
		{"legacy octal count", strings.Replace(jsBoundedRotationFixture, "(palette,4)", "(palette,010)", 1)},
		{"invalid numeric lookup", strings.Replace(jsBoundedRotationFixture, "pick(0)", "pick(0xnope)", 1)},
		{"unknown concatenated property", strings.Replace(jsBoundedRotationFixture, "pick(0)", "pick('0x0')", 1)},
		{"different loop semantics", strings.Replace(jsBoundedRotationFixture, "while(--remaining)", "while(remaining--)", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values, limited := decodeJS("source.js", []byte(tc.source))
			if limited == "" {
				t.Fatalf("unproven program reported complete coverage: %+v", values)
			}
			for _, value := range values {
				if value.method == "static rotated string-table lookup" {
					t.Fatalf("unproven program recovered a rotated lookup: %+v", value)
				}
			}
		})
	}
}

func TestBoundedLiteralRotationConstantProperties(t *testing.T) {
	t.Parallel()
	prefix := jsBoundedRotationFixture[:strings.Index(jsBoundedRotationFixture, "const color=")]
	for _, key := range []string{"'0x0'", "'00'", "'4294967295'", "3"} {
		values, limited := decodeJS("source.js", []byte(prefix+"pick("+key+");"))
		if limited != "" || len(values) != 0 {
			t.Fatalf("non-index or absent property recovered a string: %s %q %+v", key, limited, values)
		}
	}
}

func TestObfuscatorFixtureRotationIsStaticallyBounded(t *testing.T) {
	t.Parallel()
	// Inert benchmark source, inspected as text only. The hex string is a named
	// property: this identity wrapper never converts it to a numeric index.
	source := `var _0x4f2a=['\x65\x76\x61\x6c','\x6c\x6f\x67'];(function(_0x1,_0x2){var _0x3=function(_0x4){while(--_0x4){_0x1['push'](_0x1['shift']());}};_0x3(++_0x2);}(_0x4f2a,0x1b3));var _0x5=function(_0x6){return _0x4f2a[_0x6];};globalThis[_0x5('0x0')]('1');`
	values, limited := decodeJS("src/app.js", []byte(source))
	if limited != "" || len(values) != 2 || values[0].value != "eval" || values[1].value != "log" {
		t.Fatalf("benchmark rotation was not proven: %q %+v", limited, values)
	}
	values, limited = decodeJS("src/app.js", []byte(strings.Replace(source, "_0x5('0x0')", "_0x5(0x0)", 1)))
	if limited != "" || len(values) != 3 || values[2].value != "log" || len(values[2].origins) != 1 {
		t.Fatalf("numeric fixture lookup lost the actual rotated order: %q %+v", limited, values)
	}
}

func TestBoundedLiteralRotationHonorsTimeLimit(t *testing.T) {
	values, limited := jsDecodeRotatedTable([]byte(jsBoundedRotationFixture), time.Now().Add(-time.Second))
	if !strings.Contains(limited, "time limit") || len(values) != 0 {
		t.Fatalf("expired budget allowed rotation parsing: %q %+v", limited, values)
	}
}

func TestUnrelatedDotMethodsDoNotTriggerRotation(t *testing.T) {
	values, limited := decodeJS("source.js", []byte(`queue.push(value); queue.shift(); const marker='\\x61';`))
	if limited != "" || len(values) != 1 || values[0].value != `\x61` {
		t.Fatalf("unrelated dot methods were treated as a rotation: %q %+v", limited, values)
	}
}

func TestBoundedLiteralRotationOutputLimit(t *testing.T) {
	source := strings.Replace(jsBoundedRotationFixture, "['amber','blue','cyan']", "['"+strings.Repeat("a", 64<<10)+"']", 1)
	source = strings.Replace(source, "pick(0)+pick('1')", strings.TrimSuffix(strings.Repeat("pick(0)+", 17), "+"), 1)
	values, limited := jsDecodeRotatedTable([]byte(source), time.Now().Add(5*time.Second))
	if !strings.Contains(limited, "output/value limit") {
		t.Fatalf("rotation output bound was not enforced: %q %+v", limited, values)
	}
}

func TestRotatedLiteralDecodeRetainsSourceLocation(t *testing.T) {
	t.Parallel()
	source := strings.NewReplacer("['amber','blue','cyan']", "[\n'id_rsa',\n'.ssh/'\n]", "(palette,4)", "(palette,1)", ";const color", ";\nconst color").Replace(jsBoundedRotationFixture)
	root := t.TempDir()
	writeFixture(t, root, "source.js", source)
	coverage, findings := New(Options{}).Scan(context.Background(), root)
	if !coverage.Complete {
		t.Fatalf("proven rotation was reported incomplete: %+v", coverage)
	}
	for _, finding := range findings {
		if finding.RuleID != "DECODE-001" {
			continue
		}
		if finding.Line != 5 || len(finding.Locations) != 3 || finding.Locations[1].StartLine != 3 || finding.Locations[2].StartLine != 2 || len(finding.ContributingRuleIDs) != 1 || finding.ContributingRuleIDs[0] != "CRED-001" {
			t.Fatalf("rotated lookup lost its evidence locations: %+v", finding)
		}
		return
	}
	t.Fatalf("statically reconstructed benign marker was missed: %+v", findings)
}

func TestLiteralDecoderCompletesLargeOrdinarySource(t *testing.T) {
	t.Parallel()
	source := []byte("const colors = [\"blue\", \"green\"];\n" + strings.Repeat("console.log(value);\n", 13500) + "const color = colors[0];")
	for run := 0; run < 3; run++ {
		values, limited := decodeJSWithBudget("source.js", source, time.Minute)
		if limited != "" || len(values) != 0 {
			t.Fatalf("run %d changed ordinary source coverage: %q %+v", run, limited, values)
		}
	}
	// Unrelated code must not hide a recoverable indicator at the end of the file.
	source = append(source, []byte(`const marker = '\x2essh\x2fid_rsa';`)...)
	values, limited := decodeJSWithBudget("source.js", source, time.Minute)
	if limited != "" || len(values) != 1 || values[0].value != ".ssh/id_rsa" {
		t.Fatalf("large source lost literal recovery: %q %+v", limited, values)
	}
}

func TestLiteralDecoderRetainsValuesAtWorkLimit(t *testing.T) {
	t.Parallel()
	source := []byte(`const marker = '\x2essh\x2fid_rsa';` + strings.Repeat("console.log(value);\n", 100))
	budget := newJSAnalysisBudget(context.Background(), "decoder", 2*len(source), time.Minute)
	values, limited := decodeJSWithinBudget("source.js", source, budget)
	if !strings.Contains(limited, "decoder work limit") || len(values) != 1 || values[0].value != ".ssh/id_rsa" {
		t.Fatalf("work exhaustion lost earlier recovery or reported complete: %q %+v", limited, values)
	}
}

func TestLiteralDecoderCancellationAndEmergencyDeadline(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	values, limited := decodeJSContext(ctx, "source.js", []byte(`const marker = '\x2essh';`))
	if len(values) != 0 || !strings.Contains(limited, "context canceled") {
		t.Fatalf("canceled analysis continued: %q %+v", limited, values)
	}
	values, limited = decodeJSWithBudget("source.js", []byte(`const marker = '\x2essh';`), -time.Second)
	if len(values) != 0 || !strings.Contains(limited, "emergency time limit") {
		t.Fatalf("emergency deadline was ignored: %q %+v", limited, values)
	}
}

func TestDecodedIndicatorsRetainOriginalCaseAndUnicode(t *testing.T) {
	t.Parallel()
	rule := Rule{ID: "CRED-TEST", Category: "custom", Description: "sample marker", Pattern: `(?i:snow\s+kite)|LABEL`, Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh}
	if err := rule.Compile(); err != nil {
		t.Fatal(err)
	}
	source := []byte(`const first = '\x6cabel';
const second = '\u017fnow\n\u212Aite';
const third = '\x4cABEL';`)
	coverage := model.Coverage{Complete: true}
	var findings []model.Finding
	New(Options{Rules: []Rule{rule}}).scanJSDecoded(t.Context(), "source.js", source, func(f model.Finding) {
		findings = append(findings, f)
	}, &coverage)
	if !coverage.Complete || len(findings) != 2 || findings[0].Line != 2 || findings[0].Evidence != "ſnow\nKite" ||
		findings[1].Line != 3 || findings[1].Evidence != "LABEL" {
		t.Fatalf("unexpected decoded match or evidence: coverage=%+v findings=%+v", coverage, findings)
	}
}

func TestLiteralDecoderParseLimitKeepsFinding(t *testing.T) {
	t.Parallel()
	source := []byte(`const marker = '\x2essh\x2fid_rsa'; const table = ['value'];` + strings.Repeat("a=b;\n", jsDecodeMaxValues+1))
	coverage := model.Coverage{Complete: true}
	var findings []model.Finding
	New(Options{}).scanJSDecoded(t.Context(), "source.js", source, func(f model.Finding) { findings = append(findings, f) }, &coverage)
	if coverage.Complete || len(coverage.Skipped) != 1 || !strings.Contains(coverage.Skipped[0], "alias limit") {
		t.Fatalf("parse limit was reported complete: %+v", coverage)
	}
	for _, finding := range findings {
		if finding.RuleID == "DECODE-001" && len(finding.ContributingRuleIDs) == 1 && finding.ContributingRuleIDs[0] == "CRED-001" {
			return
		}
	}
	t.Fatalf("parse limit discarded a recovered indicator: %+v", findings)
}
