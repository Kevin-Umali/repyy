package scan

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Kevin-Umali/repyy/internal/model"
)

const (
	jsFlowMaxSource = 1 << 20
	jsFlowMaxWork   = 64 << 20
)

var (
	jsAxiosCall     = regexp.MustCompile(`\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(?:get|post|request)\s*\(`)
	jsAxiosAlias    = regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*axios\s*;`)
	jsAwaitResult   = regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*await\s*$`)
	jsAwait         = regexp.MustCompile(`\bawait\s*$`)
	jsThen          = regexp.MustCompile(`^\s*\.then\s*\(\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)?\s*=>\s*\{`)
	jsThenValue     = regexp.MustCompile(`^\s*\.then\s*\(\s*[A-Za-z_$][A-Za-z0-9_$]*\s*=>\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\.\s*data\s*\)`)
	jsCatchCallback = regexp.MustCompile(`^\s*\.catch\s*\(\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)?\s*=>\s*\{`)
	jsSink          = regexp.MustCompile(`\b(?:eval|Function)\s*\(|\bnew\s+Function\s*\(|\b(?:child_process|childProcess)\s*\.\s*(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\(`)
	jsFunction      = regexp.MustCompile(`\bfunction(?:\s+[A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^)]*\)\s*\{|(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>\s*\{`)
	jsCatch         = regexp.MustCompile(`\bcatch\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)\s*\{`)
	jsTry           = regexp.MustCompile(`\btry\s*\{`)
)

type jsScope struct{ start, end int }

func jsBraceEnd(code []byte, opening int, budget *jsAnalysisBudget) (int, string) {
	depth := 0
	charged := opening
	for i := opening; i < len(code); i++ {
		if i == charged {
			work := min(4096, len(code)-i)
			if limited := budget.check(work); limited != "" {
				return -1, limited
			}
			charged += work
		}
		switch code[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i, ""
			}
		}
	}
	return -1, ""
}

func jsScopes(code []byte, pattern *regexp.Regexp, budget *jsAnalysisBudget) ([]jsScope, string) {
	if limited := budget.check(len(code)); limited != "" {
		return nil, limited
	}
	var scopes []jsScope
	matches := pattern.FindAllIndex(code, 129)
	if len(matches) > 128 {
		return nil, "JavaScript flow scope limit"
	}
	for _, match := range matches {
		opening := match[1] - 1
		end, limited := jsBraceEnd(code, opening, budget)
		if limited != "" {
			return nil, limited
		}
		if end >= 0 {
			scopes = append(scopes, jsScope{opening, end})
		}
	}
	return scopes, ""
}

func jsContainingScope(scopes []jsScope, offset int) jsScope {
	best := jsScope{-1, -1}
	for _, scope := range scopes {
		if scope.start < offset && offset < scope.end && (best.start < 0 || scope.end-scope.start < best.end-best.start) {
			best = scope
		}
	}
	return best
}

func jsCatchForSource(code []byte, tries []jsScope, source int, budget *jsAnalysisBudget) (string, jsScope, string) {
	best := jsContainingScope(tries, source)
	if best.start < 0 {
		return "", best, ""
	}
	rest := code[best.end+1:]
	if len(rest) > 256 {
		rest = rest[:256]
	}
	match := jsCatch.FindSubmatchIndex(rest)
	if match == nil || len(bytes.TrimSpace(rest[:match[0]])) != 0 {
		return "", jsScope{-1, -1}, ""
	}
	opening := best.end + 1 + match[1] - 1
	end, limited := jsBraceEnd(code, opening, budget)
	return string(rest[match[2]:match[3]]), jsScope{opening, end}, limited
}

func appendJSResponseAliases(aliases []string, code []byte, pattern *regexp.Regexp) ([]string, string) {
	if !bytes.Contains(code, []byte("data")) {
		return aliases, ""
	}
	for _, match := range pattern.FindAllSubmatch(code, 8) {
		if len(aliases) >= 8 {
			return nil, "JavaScript flow response-alias limit"
		}
		if len(match[1]) > 256 {
			return nil, "JavaScript flow identifier-byte limit"
		}
		aliases = append(aliases, string(match[1]))
	}
	return aliases, ""
}

type jsSinkPattern struct {
	alias         string
	errorResponse bool
}

type jsSinkPatterns map[jsSinkPattern]*regexp.Regexp

func (patterns jsSinkPatterns) uses(arg string, aliases []string, errorResponse bool) bool {
	for _, alias := range aliases {
		if alias == "" {
			continue
		}
		key := jsSinkPattern{alias, errorResponse}
		pattern := patterns[key]
		if pattern == nil {
			quoted := regexp.QuoteMeta(alias)
			if errorResponse {
				pattern = regexp.MustCompile(`\b` + quoted + `\s*\.\s*response\s*\.\s*data\b`)
			} else {
				pattern = regexp.MustCompile(`\b` + quoted + `\s*\.\s*data\b|^\s*` + quoted + `\s*(?:[,)]|$)`)
			}
			patterns[key] = pattern
		}
		if pattern.MatchString(arg) {
			return true
		}
	}
	return false
}

func (s *Scanner) scanJSAxiosFlow(ctx context.Context, path string, data []byte, add func(model.Finding), coverage *model.Coverage) {
	s.scanJSAxiosFlowWithBudget(path, data, add, coverage, newJSAnalysisBudget(ctx, "flow", jsFlowMaxWork, jsEmergencyTimeout))
}

func (s *Scanner) scanJSAxiosFlowWithBudget(path string, data []byte, add func(model.Finding), coverage *model.Coverage, budget *jsAnalysisBudget) {
	stopped := false
	incomplete := func(reason string) {
		stopped = true
		coverage.Complete = false
		coverage.Skipped = append(coverage.Skipped, path+" ("+reason+")")
	}
	if limited := budget.check(0); limited != "" {
		incomplete(limited)
		return
	}
	defer func() {
		if limited := budget.check(0); limited != "" && !stopped {
			incomplete(limited)
		}
	}()
	// Only Axios is a supported source. Files without that identifier cannot
	// contain a supported flow, so their unrelated function count is immaterial.
	if !bytes.Contains(data, []byte("axios")) {
		return
	}
	if len(data) > jsFlowMaxSource {
		incomplete("JavaScript flow source-byte limit")
		return
	}
	if limited := budget.check(2 * len(data)); limited != "" {
		incomplete(limited)
		return
	}
	code := codeProjection(path, data)
	scopes, limited := jsScopes(code, jsFunction, budget)
	if limited != "" {
		incomplete(limited)
		return
	}
	// Resolve try blocks once. Searching every prefix for each awaited
	// request makes identical code cost more near the end of a large file.
	tries, limited := jsScopes(code, jsTry, budget)
	if limited != "" {
		incomplete(limited)
		return
	}
	if limited := budget.check(3 * len(code)); limited != "" {
		incomplete(limited)
		return
	}
	sources := jsAxiosCall.FindAllSubmatchIndex(code, 129)
	sinks := jsSink.FindAllIndex(code, 257)
	aliases := jsAxiosAlias.FindAllSubmatchIndex(code, 129)
	if len(aliases) > 128 {
		incomplete("JavaScript flow axios-alias limit")
		return
	}
	if len(sources) > 128 || len(sinks) > 256 {
		incomplete("JavaScript flow source/sink limit")
		return
	}
	found := 0
	pairs := 0
	sinkPatterns := make(jsSinkPatterns)
	for _, source := range sources {
		if limited := budget.check(0); limited != "" {
			incomplete(limited)
			return
		}
		start, end := source[0], source[1]
		function := jsContainingScope(scopes, start)
		name := string(code[source[2]:source[3]])
		if name != "axios" {
			validAlias := false
			for _, alias := range aliases {
				if alias[0] >= start {
					break
				}
				aliasScope := jsContainingScope(scopes, alias[0])
				if string(code[alias[2]:alias[3]]) == name && (aliasScope == function || aliasScope.start < 0) {
					validAlias = true
					break
				}
			}
			if !validAlias {
				continue
			}
		}
		response := ""
		prefixStart := start - 180
		if prefixStart < 0 {
			prefixStart = 0
		}
		if match := jsAwaitResult.FindSubmatch(code[prefixStart:start]); match != nil {
			response = string(match[1])
		}
		awaited := jsAwait.Match(code[prefixStart:start])
		catchName, catchScope := "", jsScope{-1, -1}
		if awaited {
			catchName, catchScope, limited = jsCatchForSource(code, tries, start, budget)
			if limited != "" {
				incomplete(limited)
				return
			}
		}
		thenName, thenScope, thenError := "", jsScope{-1, -1}, false
		if response == "" {
			// A literal call's closing parenthesis is required before .then.
			callEnd := bytes.IndexByte(code[end:min(end+1024, len(code))], ')')
			if callEnd >= 0 && callEnd < 1024 {
				candidate := code[end+callEnd+1:]
				if len(candidate) > 256 {
					candidate = candidate[:256]
				}
				m := jsThen.FindSubmatchIndex(candidate)
				if m == nil {
					m = jsCatchCallback.FindSubmatchIndex(candidate)
					thenError = m != nil
				}
				if m == nil {
					if preceding := jsThenValue.FindIndex(candidate); preceding != nil {
						remainder := candidate[preceding[1]:]
						if nested := jsCatchCallback.FindSubmatchIndex(remainder); nested != nil {
							for i := range nested {
								nested[i] += preceding[1]
							}
							m = nested
							thenError = true
						}
					}
				}
				if m != nil {
					thenName = string(candidate[m[2]:m[3]])
					opening := end + callEnd + 1 + m[1] - 1
					closing, limited := jsBraceEnd(code, opening, budget)
					if limited != "" {
						incomplete(limited)
						return
					}
					thenScope = jsScope{opening, closing}
				}
			}
		}
		var aliasPattern *regexp.Regexp
		responseAliases := []string{response}
		aliasStart := end
		for _, sink := range sinks {
			pairs++
			if pairs > 8192 {
				incomplete("JavaScript flow work limit")
				return
			}
			if limited := budget.check(256); limited != "" {
				incomplete(limited)
				return
			}
			if sink[0] <= start || sink[0]-start > 64<<10 {
				continue
			}
			argument := code[sink[1]:]
			if len(argument) > 256 {
				argument = argument[:256]
			}
			if stop := bytes.IndexByte(argument, ')'); stop >= 0 {
				argument = argument[:stop]
			}
			arg := string(argument)
			matched := false
			moduleScope := function.start < 0 && (strings.EqualFold(filepath.Ext(path), ".mjs") || strings.EqualFold(filepath.Ext(path), ".mts"))
			if (function.start >= 0 || moduleScope) && jsContainingScope(scopes, sink[0]) == function {
				if response != "" {
					if aliasPattern == nil {
						aliasPattern = regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` + regexp.QuoteMeta(response) + `\s*\.\s*data\b`)
					}
					// Charge the same source-to-sink distance even when reusing aliases.
					if limited := budget.check(sink[0] - end); limited != "" {
						incomplete(limited)
						return
					}
					// Sinks are ordered. Each starts at a word boundary and cannot
					// occur inside a response.data declaration.
					responseAliases, limited = appendJSResponseAliases(responseAliases, code[aliasStart:sink[0]], aliasPattern)
					aliasStart = sink[0]
					if limited != "" {
						incomplete(limited)
						return
					}
					matched = sinkPatterns.uses(arg, responseAliases, false)
				}
				if !matched && catchScope.start < sink[0] && sink[0] < catchScope.end {
					matched = sinkPatterns.uses(arg, []string{catchName}, true)
				}
			}
			if thenScope.start >= 0 && thenScope.end > sink[0] && sink[0] > thenScope.start && thenName != "" {
				matched = sinkPatterns.uses(arg, []string{thenName}, thenError)
			}
			if !matched {
				continue
			}
			sourceLine := 1 + bytes.Count(data[:start], []byte{'\n'})
			sinkLine := 1 + bytes.Count(data[:sink[0]], []byte{'\n'})
			f := s.finding("FLOW-001", "remote-response-execution", model.SeverityCritical, model.ConfidenceHigh, path, sinkLine, fmt.Sprintf("Axios response data from line %d reaches execution at line %d", sourceLine, sinkLine), fmt.Sprintf("Axios source line %d; execution sink line %d", sourceLine, sinkLine), "Do not execute remote response data. Review both the request and execution path.")
			f.Context = classifyContext(path, nil)
			f.Disposition = model.DispositionBlock
			f.Locations = []model.Location{{Path: path, StartLine: sourceLine, EndLine: sourceLine, Evidence: safeEvidence(data[start:end])}, {Path: path, StartLine: sinkLine, EndLine: sinkLine, Evidence: safeEvidence(data[sink[0]:sink[1]])}}
			add(f)
			found++
			if found >= 64 {
				incomplete("JavaScript flow finding limit")
				return
			}
		}
	}
}
