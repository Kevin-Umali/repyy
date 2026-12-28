package scan

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Kevin-Umali/repyy/internal/intel"
	"github.com/Kevin-Umali/repyy/internal/manifest"
	"github.com/Kevin-Umali/repyy/internal/model"
	"github.com/Kevin-Umali/repyy/internal/redact"
	"github.com/Kevin-Umali/repyy/internal/registry"
	"github.com/Kevin-Umali/repyy/internal/scan/media"
	"github.com/Kevin-Umali/repyy/internal/scan/supplychain"
	"github.com/Kevin-Umali/repyy/internal/scan/workflow"
	"gopkg.in/yaml.v3"
)

const (
	maxLocationsPerFinding = model.MaxLocationsPerFinding
	maxLocationsPerRepo    = model.MaxLocationsPerRepo
	maxRuleLines           = 250_000
)

// Limits bounds repository and archive work performed on untrusted input. Zero fields use their defaults.
type Limits struct {
	MaxFiles        int
	MaxFileBytes    int64
	MaxArchiveFiles int
	MaxArchiveBytes int64
	MaxArchiveDepth int
}

// DefaultLimits returns conservative bounds suitable for interactive scans.
func DefaultLimits() Limits {
	return Limits{MaxFiles: 100_000, MaxFileBytes: 50 << 20, MaxArchiveFiles: 10_000, MaxArchiveBytes: 1 << 30, MaxArchiveDepth: 3}
}

// Probe one byte beyond the limit without wrapping the largest valid limit.
func (l Limits) fileReadLimit() int64 {
	return min(l.MaxFileBytes, math.MaxInt64-1) + 1
}

// Options configures scanner rules, intelligence, dependency traversal, and limits.
type Options struct {
	Profile             Profile
	Rules               []Rule
	Intelligence        *intel.Database
	IncludeDependencies bool
	Limits              Limits
	Progress            func(files int, bytes int64)
	// CacheDir opts into a private, external cache; every hit requires fresh confined content reads.
	CacheDir string
	// Registry enables network lookups of declared dependencies. Nil, the default,
	// keeps the scan offline.
	Registry *registry.Client
}

// Profile chooses how capability findings are tiered.
type Profile string

const (
	// ProfileBalanced, the default, keeps a capability such as spawning a process
	// high only beside a threat signal or on an auto-run surface.
	ProfileBalanced Profile = "balanced"
	// ProfileComprehensive keeps every capability at its rule severity.
	ProfileComprehensive Profile = "comprehensive"
)

// Scanner performs deterministic, read-only static inspection.
type Scanner struct {
	opts Options
}

// New constructs a scanner and supplies safe defaults for omitted options.
func New(opts Options) *Scanner {
	if len(opts.Rules) == 0 {
		opts.Rules = BuiltinRules()
	}
	if opts.Intelligence == nil {
		opts.Intelligence = intel.Builtin()
	}
	defaults := DefaultLimits()
	limits := &opts.Limits
	limits.MaxFiles = cmp.Or(limits.MaxFiles, defaults.MaxFiles)
	limits.MaxFileBytes = cmp.Or(limits.MaxFileBytes, defaults.MaxFileBytes)
	limits.MaxArchiveFiles = cmp.Or(limits.MaxArchiveFiles, defaults.MaxArchiveFiles)
	limits.MaxArchiveBytes = cmp.Or(limits.MaxArchiveBytes, defaults.MaxArchiveBytes)
	limits.MaxArchiveDepth = cmp.Or(limits.MaxArchiveDepth, defaults.MaxArchiveDepth)
	return &Scanner{opts: opts}
}

var dependencyDirs = map[string]bool{
	"node_modules": true, ".venv": true, "venv": true, ".tox": true,
	"vendor": true, "target": true, ".gradle": true, ".m2": true,
	"__pycache__": true, ".convex": true, ".expo": true,
	".next": true, ".turbo": true, "Pods": true, "DerivedData": true,
}

type findingKey struct {
	ruleID, path, message, context string
	severity                       model.Severity
	confidence                     model.Confidence
}

func keyForFinding(f *model.Finding) findingKey {
	return findingKey{f.RuleID, f.Path, f.Message, f.Context, f.Severity, f.Confidence}
}

// Scan inspects one local repository root without executing its contents.
func (s *Scanner) Scan(ctx context.Context, root string) (model.Coverage, []model.Finding) {
	coverage := model.Coverage{Complete: true}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		coverage.Complete = false
		coverage.Warnings = append(coverage.Warnings, "cannot resolve repository root: "+err.Error())
		return coverage, nil
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		coverage.Complete = false
		coverage.Warnings = append(coverage.Warnings, "repository root is not a readable directory")
		return coverage, nil
	}
	root = resolved
	confined, err := os.OpenRoot(root)
	if err != nil {
		coverage.Complete = false
		coverage.Warnings = append(coverage.Warnings, "cannot confine repository root")
		return coverage, nil
	}
	defer confined.Close()
	cache, err := s.openFileCache(root)
	if err != nil {
		coverage.Complete = false
		coverage.Warnings = append(coverage.Warnings, "cannot use repeat cache: "+err.Error())
		return coverage, nil
	}
	// Each entry describes one fully inspected file. An unrelated skipped file
	// should not invalidate the rest of a finished walk.
	walkFinished := false
	defer func() { cache.finish(ctx, walkFinished) }()
	findings := make([]model.Finding, 0)
	seen := map[findingKey]int{}
	locationTotal := 0
	locationDetailTruncated := false
	cargoBuilds := supplychain.NewCargoBuildInventory()
	var ledger *dependencyLedger
	if s.opts.Registry != nil {
		ledger = newDependencyLedger()
	}

	add := func(f model.Finding) {
		applyPathContext(&f)
		NormalizeFinding(&f)
		key := keyForFinding(&f)
		if f.LocationsOmitted > 0 {
			locationDetailTruncated = true
		}
		if index, ok := seen[key]; ok {
			increment := f.Occurrences
			if increment < 1 {
				increment = 1
			}
			findings[index].Occurrences += increment
			findings[index].LocationsOmitted += f.LocationsOmitted
			for _, location := range f.Locations {
				if hasLocation(findings[index].Locations, location) {
					continue
				}
				if len(findings[index].Locations) >= maxLocationsPerFinding || locationTotal >= maxLocationsPerRepo {
					findings[index].LocationsOmitted++
					locationDetailTruncated = true
					continue
				}
				findings[index].Locations = append(findings[index].Locations, location)
				locationTotal++
			}
			return
		}
		if f.Occurrences == 0 {
			f.Occurrences = 1
		}
		seen[key] = len(findings)
		if len(f.Locations) > maxLocationsPerFinding || locationTotal+len(f.Locations) > maxLocationsPerRepo {
			allowed := maxLocationsPerRepo - locationTotal
			if allowed > maxLocationsPerFinding {
				allowed = maxLocationsPerFinding
			}
			if allowed < 0 {
				allowed = 0
			}
			f.LocationsOmitted += len(f.Locations) - allowed
			f.Locations = f.Locations[:allowed]
			locationDetailTruncated = true
		}
		locationTotal += len(f.Locations)
		findings = append(findings, f)
	}

	err = s.walk(ctx, root, confined, cache, func(step *walkStep) {
		mergeCoverage(&coverage, step.coverage)
		for _, finding := range step.findings {
			add(finding)
		}
		if step.cargoPath != "" {
			cargoBuilds.Observe(step.cargoPath, step.cargoData)
		}
		if step.manifest != nil {
			ledger.observe(step.manifest.path, step.manifest.ownName, step.manifest.dependencies)
		}
		if step.progress {
			s.reportProgress(coverage)
		}
	})
	walkFinished = err == nil
	if err != nil && err != ctx.Err() {
		coverage.Complete = false
		coverage.Warnings = append(coverage.Warnings, err.Error())
	}
	if ctx.Err() != nil {
		coverage.Complete = false
		coverage.Warnings = append(coverage.Warnings, "scan timed out or was cancelled")
	}
	cargoBuilds.Report(s.supplyChainDetector(), add)
	s.reportDependencyReputation(ctx, ledger, add, &coverage)
	s.scanRepositoryHygiene(root, add)
	correlate(findings, add)
	if locationDetailTruncated {
		coverage.Warnings = append(coverage.Warnings, model.LocationLimitWarning)
	}
	// correlate may have appended via add; findings is updated by the closure.
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Disposition.Rank() != findings[j].Disposition.Rank() {
			return findings[i].Disposition.Rank() > findings[j].Disposition.Rank()
		}
		if findings[i].Severity.Rank() != findings[j].Severity.Rank() {
			return findings[i].Severity.Rank() > findings[j].Severity.Rank()
		}
		if findings[i].Confidence.Rank() != findings[j].Confidence.Rank() {
			return findings[i].Confidence.Rank() > findings[j].Confidence.Rank()
		}
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		if findings[i].Message != findings[j].Message {
			return findings[i].Message < findings[j].Message
		}
		return findings[i].Fingerprint < findings[j].Fingerprint
	})
	return coverage, findings
}

func hasLocation(locations []model.Location, candidate model.Location) bool {
	for _, location := range locations {
		if location.Path == candidate.Path && location.StartLine == candidate.StartLine && location.EndLine == candidate.EndLine {
			return true
		}
	}
	return false
}

func (s *Scanner) reportProgress(coverage model.Coverage) {
	if s.opts.Progress != nil {
		s.opts.Progress(coverage.FilesScanned, coverage.BytesScanned)
	}
}

func correlate(findings []model.Finding, add func(model.Finding)) {
	// Keep references until a combination actually fires. Many files have only
	// one kind of signal and need no copies of their evidence.
	type signals struct {
		network, fingerprint, environment, execution, evasion []*model.Finding
	}
	byPath := map[string]*signals{}
	for i := range findings {
		f := &findings[i]
		if f.Confidence == model.ConfidenceLow || f.Context != "executable" || f.Disposition == model.DispositionInformational {
			continue
		}
		sig := byPath[f.Path]
		if sig == nil {
			sig = &signals{}
			byPath[f.Path] = sig
		}
		switch f.Category {
		case "remote-fetch", "exfiltration":
			sig.network = append(sig.network, f)
		case "host-fingerprinting":
			sig.fingerprint = append(sig.fingerprint, f)
		case "credential-harvesting", "environment-access", "secret":
			sig.environment = append(sig.environment, f)
		case "dynamic-execution", "process-execution":
			sig.execution = append(sig.execution, f)
		case "sandbox-evasion":
			sig.evasion = append(sig.evasion, f)
		}
	}
	// The shared location budget is consumed in insertion order.
	for _, path := range slices.Sorted(maps.Keys(byPath)) {
		sig := byPath[path]
		if len(sig.network) > 0 && (len(sig.fingerprint) > 0 || len(sig.environment) > 0) {
			h := sha256.Sum256([]byte("COMBO-001\x00" + path))
			add(correlatedFinding("COMBO-001", "collection-and-exfiltration", path, "Host or credential collection appears alongside network transfer", "Do not run until the data flow and destination are verified.", h, sig.network, sig.fingerprint, sig.environment))
		}
		if len(sig.network) > 0 && len(sig.execution) > 0 {
			h := sha256.Sum256([]byte("COMBO-002\x00" + path))
			finding := correlatedFinding("COMBO-002", "fetch-and-execute", path, "Network retrieval appears alongside command or code execution", "Do not run the repository; verify the fetched content and execution path.", h, sig.network, sig.execution)
			finding.Severity = model.SeverityCritical
			add(finding)
		}
		if len(sig.evasion) > 0 && len(sig.execution) > 0 {
			h := sha256.Sum256([]byte("COMBO-003\x00" + path))
			add(correlatedFinding("COMBO-003", "evasion-and-execution", path, "CI or sandbox evasion appears alongside dynamic execution", "Do not run until the environment checks and execution path are verified.", h, sig.evasion, sig.execution))
		}
	}
}

type locationKey struct {
	path       string
	start, end int
}

func correlatedFinding(id, category, path, message, remediation string, hash [32]byte, sets ...[]*model.Finding) model.Finding {
	rules := map[string]bool{}
	size := 0
	for _, set := range sets {
		count := 0
		for _, f := range set {
			count += max(1, len(f.Locations))
		}
		size = max(size, count)
	}
	seen := make(map[locationKey]bool, size)
	locations := make([]model.Location, 0, size)
	for _, set := range sets {
		for _, f := range set {
			rules[f.RuleID] = true
			source := f.Locations
			if len(source) == 0 {
				source = []model.Location{{Path: f.Path, StartLine: f.Line, Evidence: f.Evidence}}
			}
			for _, location := range source {
				key := locationKey{location.Path, location.StartLine, location.EndLine}
				if !seen[key] {
					seen[key] = true
					locations = append(locations, location)
				}
			}
		}
	}
	contributors := make([]string, 0, len(rules))
	for ruleID := range rules {
		contributors = append(contributors, ruleID)
	}
	sort.Strings(contributors)
	sort.Slice(locations, func(i, j int) bool {
		if locations[i].Path != locations[j].Path {
			return locations[i].Path < locations[j].Path
		}
		return locations[i].StartLine < locations[j].StartLine
	})
	line := 0
	if len(locations) > 0 {
		line = locations[0].StartLine
	}
	return model.Finding{
		RuleID: id, Category: category, Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh,
		Context: "executable", Path: path, Line: line, Occurrences: 1, Message: message,
		Evidence: "correlated behaviors in the same file", Remediation: remediation,
		Fingerprint: "sha256:" + hex.EncodeToString(hash[:]), Locations: locations,
		ContributingRuleIDs: contributors,
	}
}

// scanContent runs every content detector on one file and returns the dependencies
// a supported manifest declares.
func (s *Scanner) scanContent(ctx context.Context, path string, data []byte, mode os.FileMode, add func(model.Finding), coverage *model.Coverage) []manifest.Dependency {
	if strings.EqualFold(filepath.Ext(innerPath(path)), ".vsix") {
		finding := s.finding("IDE-007", "editor-extension-package", model.SeverityMedium, model.ConfidenceHigh, path, 0, "Packaged VSIX editor extension is present", fmt.Sprintf("VSIX archive; %d bytes", len(data)), "Verify the extension publisher, signature, package contents, and hash before installing it.")
		finding.Context = classifyContext(path, nil)
		finding.Disposition = model.DispositionReview
		if isContextualContext(finding.Context) {
			finding.Disposition = model.DispositionInformational
		}
		add(finding)
	}
	if executableMagic(data) {
		add(s.finding("BINARY-001", "compiled-binary", model.SeverityHigh, model.ConfidenceHigh, path, 0, "Compiled executable content is present", "executable file signature", "Verify the binary's provenance and hash before use."))
	} else if mode&0o111 != 0 {
		add(s.finding("EXECBIT-001", "executable-file", model.SeverityLow, model.ConfidenceMedium, path, 0, "File has executable permissions", "executable permission bit", "Review whether this file needs to be executable."))
	}
	if known, ok := s.opts.Intelligence.MatchHash(data); ok {
		finding := s.finding("IOC-HASH-SHA256", "known-malicious-file", model.SeverityCritical, model.ConfidenceHigh, path, 0, "File SHA-256 matches a confirmed "+known.Family+" indicator", "sha256:"+known.SHA256, "Do not execute or distribute this file. Isolate the system and follow incident-response procedures. Source: "+known.Source)
		finding.Context = "confirmed-ioc"
		add(finding)
	}
	media.ScanFont(path, data, func(path string) string { return classifyContext(path, nil) }, isContextualContext, s.finding, add)
	s.scanActiveContent(path, data, add)
	if !looksText(data) {
		if scanRelevantText(path, data, mode) {
			coverage.Complete = false
			coverage.Skipped = append(coverage.Skipped, path+" (undecodable source or configuration)")
		}
		return nil
	}
	// Rule evaluation keeps two line views. Bound their slice metadata before
	// splitting attacker-controlled files with millions of tiny lines.
	if exceedsRuleLineLimit(data) {
		coverage.Complete = false
		coverage.Skipped = append(coverage.Skipped, path+" (line-count limit)")
		return nil
	}
	if ctx.Err() != nil {
		return nil
	}
	media.ScanSVG(path, data, func(path string) string { return classifyContext(path, nil) }, isContextualContext, s.finding, add)
	s.scanHiddenInstructions(path, data, add, coverage)
	if ctx.Err() != nil {
		return nil
	}
	if isJavaScriptPath(path) {
		s.scanJSDecoded(ctx, path, data, add, coverage)
		if ctx.Err() != nil {
			return nil
		}
		s.scanJSAxiosFlow(ctx, path, data, add, coverage)
	}
	if ext := strings.ToLower(filepath.Ext(innerPath(path))); ext == ".py" || ext == ".pyw" {
		s.scanPythonRemoteFlow(path, data, add, coverage)
	}
	if ctx.Err() != nil {
		return nil
	}
	dependencies, supported := manifest.Parse(path, data)
	if supported {
		for _, dependency := range dependencies {
			if ctx.Err() != nil {
				return nil
			}
			confirmed := false
			for _, match := range s.opts.Intelligence.MatchPackage(dependency.Ecosystem, dependency.Name, dependency.Version) {
				if match.ExactOutsideAffected && dependency.Scope == "lockfile" {
					continue
				}
				confirmed = true
				severity, confidence, findingContext := model.SeverityHigh, model.ConfidenceMedium, "manifest-review"
				message := "Package name appears in malware advisory " + match.Indicator.AdvisoryID + "; version exposure is unknown"
				if match.ExactOutsideAffected {
					message = "Declared version is outside the listed affected versions in advisory " + match.Indicator.AdvisoryID + "; verify package identity and resolution"
				}
				if match.VersionMatched && dependency.Scope == "lockfile" {
					severity, confidence, findingContext = model.SeverityCritical, model.ConfidenceHigh, "confirmed-ioc"
					message = "Resolved lockfile version matches malware advisory " + match.Indicator.AdvisoryID
				} else if match.VersionMatched {
					message = "Exact declared version matches malware advisory " + match.Indicator.AdvisoryID + "; no resolved version was established"
				} else if match.RangePotential {
					message = "Declared version range could resolve to a version in malware advisory " + match.Indicator.AdvisoryID
				}
				f := s.finding("IOC-PKG-"+match.Indicator.AdvisoryID, "known-malicious-package", severity, confidence, path, dependency.Line, message, dependency.Name+" "+safeEvidence([]byte(dependency.Version)), "Do not install dependencies. Review the source advisory and resolved lockfile before proceeding: "+match.Indicator.SourceURL)
				f.Context = findingContext
				add(f)
			}
			if !confirmed {
				if expected, ok := knownTyposquat(dependency.Ecosystem, dependency.Name); ok {
					f := s.finding("TYPOSQUAT-001", "typosquatting", model.SeverityHigh, model.ConfidenceMedium, path, dependency.Line, "Dependency resembles "+expected+": "+dependency.Name, dependency.Name+" "+safeEvidence([]byte(dependency.Version)), "Verify the dependency spelling, registry owner, publication history, and resolved artifact before installing.")
					f.Context = "manifest-review"
					add(f)
				}
			}
		}
	}

	lines := splitLines(data)
	codeData := codeProjection(path, data)
	folded := foldText(data)
	codeLines := lines
	foldedCode := folded
	if !bytes.Equal(codeData, data) {
		codeLines = splitLines(codeData)
		foldedCode = nil
	}
	rulePath := strings.ToLower(innerPath(path))
	ruleBase := filepath.Base(rulePath)
	for _, rule := range s.opts.Rules {
		if ctx.Err() != nil {
			return nil
		}
		if rule.MatchScope == "structured" || !rule.appliesTo(rulePath, ruleBase) {
			continue
		}
		matchLines := lines
		matchData := data
		matchFolded := folded
		evidenceData := data
		originalLines := lines
		lineScreen := rule.screen
		if rule.ID == "PY-004" && rule.MatchScope != "code" {
			// Python decodes .pth files with utf-8-sig and uses splitlines.
			text := strings.TrimPrefix(string(data), "\ufeff")
			text = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\v", "\n", "\f", "\n", "\x1c", "\n", "\x1d", "\n", "\x1e", "\n", "\u0085", "\n", "\u2028", "\n", "\u2029", "\n").Replace(text)
			matchData = []byte(text)
			if exceedsRuleLineLimit(matchData) {
				coverage.Complete = false
				coverage.Skipped = append(coverage.Skipped, path+" (line-count limit)")
				continue
			}
			matchFolded = foldText(matchData)
			evidenceData = matchData
			matchLines = splitLines(matchData)
			originalLines = matchLines
			lineScreen = admitEveryLine
		}
		if rule.MatchScope == "code" {
			matchLines = codeLines
			matchData = codeData
			if foldedCode == nil {
				foldedCode = foldText(codeData)
			}
			matchFolded = foldedCode
		}
		// Screen the same text the expression sees. Replacing comments with
		// spaces can create a literal absent in the original bytes.
		if !rule.screen.admitsFile(matchFolded) {
			continue
		}
		emit := func(i, end, offset int, original, evidence []byte, matches [][]int) {
			if rule.ID == "GITHOOK-001" && disabledHooksPath(original) {
				return
			}
			source := original
			if rule.ID == decodingRule {
				// The argument and output encoding may appear on later lines.
				source = evidenceData[offset:]
			}
			matches = qualifyingLineMatches(rule.ID, path, i, source, matches)
			if len(matches) == 0 {
				return
			}
			severity, confidence := rule.Severity, rule.Confidence
			var code []byte
			if rule.ID == "EXEC-002" || rule.ID == "EXFIL-001" {
				if end > i {
					code = codeData[offset : offset+len(original)]
				} else if i < len(codeLines) {
					code = codeLines[i]
				}
			}
			if rule.ID == "EXFIL-001" && commentPrefix(filepath.Ext(ruleBase)) != "" && !rule.re.Match(code) {
				confidence = model.ConfidenceLow
			}
			findingContext := matchContext(rule, path, original)
			if skipContextualRule(rule.ID, findingContext, path) {
				return
			}
			downgraded := downgradeAllowed(rule.allowsContextDowngrade(), rule.ID, rule.Category, findingContext) && isContextualContext(findingContext)
			severity, confidence = contextualize(downgraded, findingContext, severity, confidence)
			severity, disposition := refineMatch(rule, ruleMatch{path: path, line: original, code: code, spans: matches, file: data}, severity)
			finding := s.findingRange(rule.ID, rule.Category, severity, confidence, path, i+1, end+1, rule.Description, safeEvidence(evidence), rule.Remediation)
			finding.Occurrences = len(matches)
			finding.Context = findingContext
			finding.Disposition = disposition
			if downgraded {
				finding.Disposition = model.DispositionInformational
			}
			add(finding)
		}
		// A line hit (even a discarded one) says nothing about matches that
		// span other lines. Merge them in source order before applying limits.
		var extra []fileMatch
		split := len(matchLines) != 1 || len(matchData) != len(matchLines[0])
		if !lineScreen.lineOnly && split {
			if rule.matchesWhole(matchFolded) {
				extra = additionalMatches(rule, matchData)
			} else if lineScreen.unanchored {
				// Every line match would also be a whole-file match.
				continue
			}
		}
		offset := 0
		for i := 0; i < len(matchLines) || len(extra) > 0; i++ {
			if i%1024 == 0 && ctx.Err() != nil {
				return nil
			}
			if i < len(matchLines) && lineScreen.admitsLine(matchFolded, i, matchLines[i]) {
				if matches := rule.re.FindAllIndex(matchLines[i], -1); len(matches) > 0 {
					emit(i, i, offset, originalLines[i], originalLines[i], matches)
				}
			}
			for len(extra) > 0 && extra[0].line == i {
				m := extra[0]
				extra = extra[1:]
				original := evidenceData[m.lineStart:m.end]
				emit(i, m.endLine, m.lineStart, original, evidenceData[m.start:m.end], [][]int{{m.start - m.lineStart, len(original)}})
			}
			if rule.ID == decodingRule && i < len(matchLines) {
				offset += len(matchLines[i])
				if offset < len(matchData) && matchData[offset] == '\r' {
					offset++
				}
				offset++
			}
		}
	}

	if !skipGeneratedLineHeuristics(path) && classifyContext(path, nil) != "generated" {
		dangerousLines := make([]bool, len(lines))
		for index, line := range lines {
			if index%1024 == 0 && ctx.Err() != nil {
				return nil
			}
			dangerousLines[index] = dangerousContext(line)
		}
		for i, line := range lines {
			if i%1024 == 0 && ctx.Err() != nil {
				return nil
			}
			if len(line) > 600 {
				if classifyContext(path, line) == "generated" {
					break
				}
				finding := s.finding("OBFS-004", "minified-or-obfuscated", model.SeverityLow, model.ConfidenceLow, path, i+1, "Very long single line", fmt.Sprintf("line length: %d bytes", len(line)), "Review generated or minified content and its provenance.")
				finding.Context = classifyContext(path, line)
				add(finding)
			}
			lineEntropy := 0.0
			if len(line) >= 80 && nearbyDangerousLine(dangerousLines, i, 3) {
				lineEntropy = entropy(line)
			}
			if lineEntropy >= 4.8 {
				severity, confidence := model.SeverityMedium, model.ConfidenceMedium
				findingContext := classifyContext(path, line)
				if findingContext != "executable" {
					confidence = model.ConfidenceLow
				}
				finding := s.finding("OBFS-005", "high-entropy-code", severity, confidence, path, i+1, "High-entropy content beside an execution primitive", fmt.Sprintf("entropy: %.2f; length: %d", lineEntropy, len(line)), "Decode and inspect the content in an isolated analysis environment.")
				finding.Context = findingContext
				add(finding)
			}
		}
	}
	s.scanStructured(path, data, mode, add)
	s.scanSupplyChain(path, data, add)
	return dependencies
}

func isJavaScriptPath(path string) bool {
	switch strings.ToLower(filepath.Ext(innerPath(path))) {
	case ".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx":
		return true
	}
	return false
}

func (s *Scanner) supplyChainDetector() supplychain.Detector {
	return supplychain.New(s.finding, safeEvidence)
}

func (s *Scanner) scanSupplyChain(path string, data []byte, add func(model.Finding)) {
	s.supplyChainDetector().ScanFile(path, data, add)
}

type fileMatch struct {
	line, endLine, lineStart, start, end int
}

// Keep only spans that splitLines cannot represent. Track offsets incrementally
// so counting newlines stays linear even in files with thousands of matches.
func additionalMatches(rule Rule, data []byte) []fileMatch {
	var extra []fileMatch
	line, prev, lineStart := 0, 0, 0
	for _, loc := range rule.re.FindAllIndex(data, -1) {
		start, end := loc[0], loc[1]
		span := data[start:end]
		breaks := bytes.Count(span, []byte{'\n'})
		// Line views omit CR terminators and the empty line after a final LF.
		trailingEmpty := start == end && end == len(data) && (start == 0 || data[start-1] == '\n')
		endsWithCR := start < end && data[end-1] == '\r' && (end == len(data) || data[end] == '\n')
		if breaks == 0 && !trailingEmpty && !endsWithCR {
			continue
		}
		if sameLineMatch(rule, data, start, end) {
			continue
		}
		before := data[prev:start]
		line += bytes.Count(before, []byte{'\n'})
		if n := bytes.LastIndexByte(before, '\n'); n >= 0 {
			lineStart = prev + n + 1
		}
		extra = append(extra, fileMatch{line, line + breaks, lineStart, start, end})
		prev = start
	}
	return extra
}

// A whole-file regexp can consume a preceding blank line or trailing CR
// around a complete line hit. Drop it only if the line view really matches
// the same non-whitespace span. Rules requiring a delimiter still need it.
func sameLineMatch(rule Rule, data []byte, start, end int) bool {
	span := data[start:end]
	text := bytes.TrimSpace(span)
	if len(text) == 0 || bytes.IndexByte(text, '\n') >= 0 {
		return false
	}
	first := start + bytes.Index(span, text)
	lineStart := bytes.LastIndexByte(data[:first], '\n') + 1
	line, _, _ := bytes.Cut(data[lineStart:], []byte{'\n'})
	line = bytes.TrimSuffix(line, []byte{'\r'})
	for _, loc := range rule.re.FindAllIndex(line, -1) {
		if lineStart+loc[0] <= first && lineStart+loc[1] >= first+len(text) && bytes.Equal(bytes.TrimSpace(line[loc[0]:loc[1]]), text) {
			return true
		}
	}
	return false
}

func qualifyingLineMatches(ruleID, path string, lineIndex int, original []byte, matches [][]int) [][]int {
	qualified := matches[:0]
	for _, match := range matches {
		if match[0] < 0 || match[1] > len(original) || match[0] > match[1] {
			continue
		}
		value := original[match[0]:match[1]]
		if ruleID == "CICD-002" && !workflow.HasUntrustedEventExpression(string(original[match[0]:])) {
			continue
		}
		if ruleID == "EXEC-002" && bytes.HasPrefix(value, []byte("spawn")) &&
			bytes.HasSuffix(original[:match[0]], []byte("std::thread::")) && strings.EqualFold(filepath.Ext(innerPath(path)), ".rs") {
			continue
		}
		if ruleID == decodingRule && encodingBuffer(original, match) {
			continue
		}
		if (ruleID == "NPMRC-002" || ruleID == "LOCK-001") && onlyTrustedRegistry(value) {
			continue
		}
		if ruleID == "IPURL-001" && !containsPublicIPURL(value) {
			continue
		}
		if ruleID == "UNICODE-001" && lineIndex == 0 && match[0] == 0 && string(value) == "\ufeff" {
			continue
		}
		if ruleID == "IMPORT-001" && literalImportCall.Match(value) && !bytes.HasSuffix(bytes.TrimSpace(value), []byte("+")) {
			continue
		}
		if ruleID == "IMPORT-001" {
			// A JS regexp group such as /@import(?:...)/ is not a call.
			if isJavaScriptPath(path) && bytes.HasSuffix(value, []byte("(?")) {
				continue
			}
			if span := pythonFromImport.FindIndex(original); span != nil && match[0] < span[1] {
				continue
			}
		}
		qualified = append(qualified, match)
	}
	return qualified
}

var pythonFromImport = regexp.MustCompile(`^\s*from\s+[\w.]+\s+import\s*\(`)

var literalImportCall = regexp.MustCompile(`(?i)^\s*(?:import|require|__import__|Class\.forName)\s*\(\s*["']`)

func nearbyDangerousLine(lines []bool, index, distance int) bool {
	start, end := index-distance, index+distance
	if start < 0 {
		start = 0
	}
	if end >= len(lines) {
		end = len(lines) - 1
	}
	for i := start; i <= end; i++ {
		if lines[i] {
			return true
		}
	}
	return false
}

func (s *Scanner) scanStructured(path string, data []byte, mode os.FileMode, add func(model.Finding)) {
	s.scanStagedExecution(path, data, mode, add)
	if isGitHubWorkflow(path) {
		s.scanWorkflowActions(path, data, add)
	}
}

func (s *Scanner) scanWorkflowActions(path string, data []byte, add func(model.Finding)) {
	var document yaml.Node
	if yaml.Unmarshal(data, &document) != nil {
		return
	}
	var visit func(*yaml.Node)
	visit = func(node *yaml.Node) {
		if node.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(node.Content); i += 2 {
				key, value := node.Content[i], node.Content[i+1]
				if key.Value == "uses" && value.Kind == yaml.ScalarNode {
					ref := strings.TrimSpace(value.Value)
					if !strings.HasPrefix(ref, "./") && strings.Contains(ref, "@") && !pinnedAction(ref) {
						finding := s.finding("CICD-003", "ci-workflow-integrity", model.SeverityMedium, model.ConfidenceHigh, path, value.Line, "GitHub Action is referenced by a mutable tag or branch", safeEvidence([]byte("uses: "+ref)), "Pin third-party actions to a reviewed full commit SHA.")
						finding.Context = "ci-workflow"
						finding.Disposition = model.DispositionHarden
						add(finding)
					}
				}
				visit(value)
			}
			return
		}
		for _, child := range node.Content {
			visit(child)
		}
	}
	visit(&document)
	if len(document.Content) > 0 {
		workflow.ScanRisks(path, document.Content[0], s.finding, add)
	}
}

func (s *Scanner) finding(id, category string, severity model.Severity, confidence model.Confidence, path string, line int, message, evidence, remediation string) model.Finding {
	return s.findingRange(id, category, severity, confidence, path, line, line, message, evidence, remediation)
}

func (s *Scanner) findingRange(id, category string, severity model.Severity, confidence model.Confidence, path string, startLine, endLine int, message, evidence, remediation string) model.Finding {
	h := sha256.Sum256([]byte(id + "\x00" + path + "\x00" + fmt.Sprint(startLine) + "\x00" + message))
	path = filepath.ToSlash(path)
	finding := model.Finding{RuleID: id, Category: category, Severity: severity, Confidence: confidence, Context: "executable", Path: path, Line: startLine, Occurrences: 1, Message: message, Evidence: evidence, Remediation: remediation, Fingerprint: "sha256:" + hex.EncodeToString(h[:])}
	location := model.Location{Path: path, StartLine: startLine, Evidence: evidence}
	if endLine > startLine {
		location.EndLine = endLine
	}
	finding.Locations = []model.Location{location}
	return finding
}

func looksText(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	const sampleSize = 8192
	limit := min(len(data), sampleSize)
	// Finish a character that straddles the sample boundary. The full
	// sequence still has to pass UTF-8 validation.
	for limit < len(data) && limit < sampleSize+utf8.UTFMax-1 && !utf8.RuneStart(data[limit]) {
		limit++
	}
	sample := data[:limit]
	if !utf8.Valid(sample) {
		return false
	}
	for _, b := range sample {
		if b == 0 {
			return false
		}
	}
	return true
}

// Undecodable source and configuration cannot be silently treated as clean.
// Ordinary binary assets remain outside the text-rule coverage claim.
func scanRelevantText(path string, data []byte, mode os.FileMode) bool {
	if mode&0o111 != 0 || bytes.HasPrefix(data, []byte("#!")) {
		return true
	}
	path = innerPath(path)
	base := strings.ToLower(filepath.Base(path))
	normalized := "/" + strings.ToLower(path)
	if strings.Contains(normalized, "/.git/") || isAgentInstructionPath(normalized, base) {
		return true
	}
	if _, supported := manifest.Parse(path, nil); supported {
		return true
	}
	if supplychain.IsJVMWrapper(path) {
		return true
	}
	if strings.HasSuffix(normalized, "/.bundle/config") || strings.HasSuffix(normalized, "/.cargo/config") ||
		strings.HasPrefix(base, "dockerfile.") || strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt") {
		return true
	}
	switch base {
	case "dockerfile", "makefile", "gnumakefile", "build", "build.bazel", "workspace", "workspace.bazel", "cmakelists.txt", "meson.build", "meson_options.txt", "jenkinsfile",
		".envrc", ".exrc", ".nvimrc", ".gitattributes", "shell.nix", "flake.nix", "build.gradle", "settings.gradle",
		"gemfile", "gemfile.lock", ".npmrc", ".yarnrc", ".yarnrc.yml", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.lock", "go.sum", "go.work", "pipfile", "pipfile.lock", "poetry.lock", "nuget.config":
		return true
	}
	switch filepath.Ext(base) {
	case ".code-workspace", ".vim", ".mdc", ".hook", ".service", ".timer", ".plist", ".mk", ".cmake", ".bzl", ".gemspec":
		return true
	case ".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat", ".cmd", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".pyw", ".pth", ".rb", ".go", ".rs", ".java", ".kt", ".swift", ".cs", ".php", ".c", ".h", ".cc", ".cpp", ".hpp", ".cxx", ".kts", ".lua", ".md", ".mdx", ".markdown", ".html", ".htm", ".css", ".sql", ".yml", ".yaml", ".toml", ".json", ".jsonc", ".ipynb", ".xml", ".ini", ".cfg", ".conf", ".props", ".targets":
		return true
	}
	return false
}

// Like splitLines, count the last line only when it has content or a terminator.
func exceedsRuleLineLimit(data []byte) bool {
	return bytes.Count(bytes.TrimSuffix(data, []byte{'\n'}), []byte{'\n'}) >= maxRuleLines
}

// splitLines returns views into data with bufio.ScanLines semantics: lines end at
// "\n", one trailing "\r" is dropped, and a final empty line is not reported.
func splitLines(data []byte) [][]byte {
	lines := make([][]byte, 0, bytes.Count(data, []byte{'\n'})+1)
	for len(data) > 0 {
		line := data
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			data = nil
		}
		if n := len(line); n > 0 && line[n-1] == '\r' {
			line = line[:n-1]
		}
		lines = append(lines, line[:len(line):len(line)])
	}
	return lines
}

func blankUnlessNewline(out []byte, i int, b byte) {
	if b != '\n' {
		out[i] = ' '
	}
}

func commentPrefix(ext string) string {
	switch ext {
	case ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".cs", ".go", ".java", ".js", ".jsx", ".kt", ".kts", ".mjs", ".cjs", ".rs", ".swift", ".ts", ".tsx":
		return "//"
	case ".py", ".pyw", ".rb", ".sh", ".bash", ".zsh", ".ps1", ".toml", ".yaml", ".yml":
		return "#"
	default:
		return ""
	}
}

// codeProjection preserves byte offsets while replacing definite comments and
// string contents with spaces. Unsupported or ambiguous inputs are returned
// unchanged so precision improvements never silently create a coverage gap.
func codeProjection(path string, data []byte) []byte {
	ext := strings.ToLower(filepath.Ext(innerPath(path)))
	prefix := commentPrefix(ext)
	if prefix == "" {
		return data
	}
	out := append([]byte(nil), data...)
	const (
		stateCode = iota
		stateLineComment
		stateBlockComment
		stateSingle
		stateDouble
		stateBacktick
		stateTripleSingle
		stateTripleDouble
	)
	state := stateCode
	templateDepth := 0
	for i := 0; i < len(data); i++ {
		if data[i] == '\n' {
			if state == stateLineComment || state == stateSingle || state == stateDouble {
				state = stateCode
			}
			continue
		}
		switch state {
		case stateLineComment:
			out[i] = ' '
		case stateBlockComment:
			out[i] = ' '
			if i+1 < len(data) && data[i] == '*' && data[i+1] == '/' {
				out[i+1] = ' '
				i++
				state = stateCode
			}
		case stateSingle, stateDouble, stateBacktick:
			out[i] = ' '
			quote := byte('\'')
			if state == stateDouble {
				quote = '"'
			} else if state == stateBacktick {
				quote = '`'
			}
			if state == stateBacktick && data[i] == '$' && i+1 < len(data) && data[i+1] == '{' {
				out[i+1] = ' '
				i++
				templateDepth = 1
				state = stateCode
			} else if data[i] == '\\' && i+1 < len(data) {
				blankUnlessNewline(out, i+1, data[i+1])
				i++
			} else if data[i] == quote {
				state = stateCode
			}
		case stateTripleSingle, stateTripleDouble:
			out[i] = ' '
			quote := byte('\'')
			if state == stateTripleDouble {
				quote = '"'
			}
			if i+2 < len(data) && data[i] == quote && data[i+1] == quote && data[i+2] == quote {
				out[i+1], out[i+2] = ' ', ' '
				i += 2
				state = stateCode
			}
		case stateCode:
			if templateDepth > 0 {
				if data[i] == '{' {
					templateDepth++
				} else if data[i] == '}' {
					templateDepth--
					if templateDepth == 0 {
						out[i] = ' '
						state = stateBacktick
						continue
					}
				}
			}
			if prefix == "//" && i+1 < len(data) && data[i] == '/' && data[i+1] == '/' {
				out[i], out[i+1] = ' ', ' '
				i++
				state = stateLineComment
				continue
			}
			if prefix == "//" && i+1 < len(data) && data[i] == '/' && data[i+1] == '*' {
				out[i], out[i+1] = ' ', ' '
				i++
				state = stateBlockComment
				continue
			}
			if prefix == "#" && data[i] == '#' {
				out[i] = ' '
				state = stateLineComment
				continue
			}
			if (ext == ".py" || ext == ".pyw") && i+2 < len(data) && (data[i] == '\'' || data[i] == '"') && data[i+1] == data[i] && data[i+2] == data[i] {
				out[i], out[i+1], out[i+2] = ' ', ' ', ' '
				if data[i] == '\'' {
					state = stateTripleSingle
				} else {
					state = stateTripleDouble
				}
				i += 2
				continue
			}
			switch data[i] {
			case '\'':
				out[i] = ' '
				state = stateSingle
			case '"':
				out[i] = ' '
				state = stateDouble
			case '`':
				if prefix == "//" {
					out[i] = ' '
					state = stateBacktick
				}
			}
		}
	}
	return out
}

func entropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	var out float64
	for _, count := range counts {
		if count == 0 {
			continue
		}
		p := float64(count) / float64(len(data))
		out -= p * math.Log2(p)
	}
	return out
}

func dangerousContext(data []byte) bool {
	l := strings.ToLower(string(data))
	for _, needle := range []string{"eval(", "exec(", "execsync(", "spawn(", "b64decode", "fromcharcode", "runinnewcontext"} {
		if strings.Contains(l, needle) {
			return true
		}
	}
	return false
}

func looksLikeSignatureDefinition(line []byte) bool {
	l := strings.TrimSpace(string(line))
	if strings.HasPrefix(l, "#") || strings.Contains(l, `\s`) || strings.Contains(l, `\(`) || strings.Contains(l, `[^\n]`) || strings.Contains(l, "Pattern:") {
		return true
	}
	if strings.Contains(l, "needle := range []string{") || strings.Contains(l, "regexp.MustCompile(") || strings.Contains(l, ".finding(") {
		return true
	}
	if strings.Contains(l, "string(data[:") && (strings.Contains(l, `\x7fELF`) || strings.Contains(l, `\xcf\xfa\xed\xfe`)) {
		return true
	}
	if strings.Count(l, "|") >= 4 && (strings.Contains(l, "curl") || strings.Contains(l, "eval")) {
		return true
	}
	return strings.HasPrefix(l, "{") && strings.Contains(l, "ID:") && strings.Contains(l, "Category:")
}

func contextPath(path string) string {
	// A member's first directory has the same meaning as a top-level directory.
	// Keep the enclosing directories too, including an outer test fixture.
	fullPath := strings.ReplaceAll(strings.ToLower(filepath.ToSlash(path)), "!", "/")
	return "/" + strings.TrimPrefix(fullPath, "/")
}

func classifyContext(path string, line []byte) string {
	slashed := contextPath(path)
	plainPath := strings.ToLower(innerPath(path))
	ext := filepath.Ext(plainPath)
	base := filepath.Base(plainPath)
	if strings.Contains(slashed, "/.local-evidence/") || strings.Contains(slashed, "/evidence/") {
		return "evidence"
	}
	if ext == ".py" && base != "conftest.py" && (strings.HasPrefix(base, "test_") || strings.HasSuffix(base, "_test.py")) {
		return "test-fixture"
	}
	if strings.Contains(slashed, "/testdata/") || strings.Contains(slashed, "/fixtures/") || strings.Contains(slashed, "/fixture/") || strings.Contains(slashed, "/__tests__/") || strings.Contains(slashed, "/snapshots/") || strings.HasSuffix(base, "_test.go") || strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") {
		return "test-fixture"
	}
	if strings.Contains(slashed, "/_generated/") || strings.Contains(slashed, "/generated/") || strings.Contains(slashed, "/build/generated/") || strings.Contains(slashed, "/autolinking/") || ext == ".pbxproj" || strings.Contains(base, ".generated.") || strings.Contains(base, "_generated.") || strings.HasSuffix(base, ".gen.go") || strings.HasSuffix(base, ".g.cs") {
		return "generated"
	}
	if strings.Contains(slashed, "/dist/") || strings.Contains(slashed, "/build/") || strings.Contains(slashed, "/charting_library/bundles/") || strings.HasSuffix(base, ".min.js") || strings.HasSuffix(base, ".bundle.js") || strings.HasSuffix(base, ".min.css") || base == "sw.js" && strings.Contains(slashed, "/public/") && len(line) > 600 {
		return "generated"
	}
	if strings.Contains(slashed, "/node_modules/") || strings.Contains(slashed, "/vendor/") || strings.Contains(slashed, "/pods/") || strings.Contains(slashed, "/.venv/") {
		return "dependency"
	}
	if isAgentInstructionPath(slashed, base) {
		return "agent-instruction"
	}
	if strings.Contains(slashed, "/examples/") || strings.Contains(slashed, "/example/") || strings.Contains(slashed, "/samples/") {
		return "example"
	}
	if strings.Contains(slashed, "/.github/workflows/") {
		return "ci-workflow"
	}
	if strings.Contains(slashed, "/.git/hooks/") {
		return "git-hook"
	}
	if ext == ".md" || ext == ".markdown" || ext == ".rst" || ext == ".adoc" || ext == ".txt" {
		return "documentation"
	}
	if base == "package.json" || base == "pyproject.toml" || base == "setup.py" || base == "composer.json" || base == "cargo.toml" || base == "pom.xml" || strings.HasPrefix(base, "build.gradle") {
		return "manifest"
	}
	if isLocalizationPath(slashed, ext) {
		return "localization"
	}
	if (strings.HasSuffix(base, "_signatures.sh") || base == "scanner.go" || base == "rules.go") && looksLikeSignatureDefinition(line) {
		return "detection-definition"
	}
	return "executable"
}

var localeCode = regexp.MustCompile(`^[a-z]{2,3}(?:[-_][a-z0-9]{2,4})*$`)

// isLocalizationPath reports translation catalogs. Generic data formats count only
// under a locale directory and when the file or its parent is named for a locale.
func isLocalizationPath(slashed, ext string) bool {
	switch ext {
	case ".po", ".pot", ".xliff", ".xlf", ".strings", ".stringsdict", ".arb", ".resx", ".ftl":
		return true
	case ".json", ".yml", ".yaml", ".properties", ".toml":
		inLocaleDir := false
		for _, dir := range []string{"/locale/", "/locales/", "/i18n/", "/l10n/", "/lang/", "/translations/"} {
			inLocaleDir = inLocaleDir || strings.Contains(slashed, dir)
		}
		stem := strings.TrimSuffix(filepath.Base(slashed), ext)
		parent := filepath.Base(filepath.Dir(slashed))
		return inLocaleDir && (localeCode.MatchString(stem) || localeCode.MatchString(parent))
	}
	return false
}

func isAgentInstructionPath(slashed, base string) bool {
	if base == ".cursorrules" || base == ".clinerules" || base == ".windsurfrules" || base == "copilot-instructions.md" {
		return true
	}
	if base == "skill.md" {
		return true
	}
	if strings.Contains(slashed, "/.cursor/rules/") {
		return true
	}
	if strings.Contains(slashed, "/.github/instructions/") && strings.HasSuffix(base, ".instructions.md") {
		return true
	}
	extension := filepath.Ext(base)
	stem := strings.TrimSuffix(base, extension)
	if stem == "agents" || stem == "claude" || stem == "gemini" {
		switch extension {
		case ".md", ".mdc", ".markdown", ".mdx", ".txt", ".yaml", ".yml", ".json", ".toml":
			return true
		}
	}
	return false
}

func matchContext(rule Rule, path string, line []byte) string {
	context := classifyContext(path, line)
	if rule.Category == "prompt-injection" && context == "executable" && strings.EqualFold(filepath.Ext(innerPath(path)), ".mdx") {
		context = "documentation"
	}
	if !definiteCommentLine(path, line, rule.MatchScope == "code") {
		return context
	}
	switch rule.Category {
	case "secret", "known-malicious-file", "known-malicious-package", "social-engineering", "agent-execution", "prompt-injection":
		return context
	default:
		return "example"
	}
}

func definiteCommentLine(path string, line []byte, codeOnly bool) bool {
	trimmed := strings.TrimSpace(string(line))
	if trimmed == "" {
		return false
	}
	ext := strings.ToLower(filepath.Ext(innerPath(path)))
	switch commentPrefix(ext) {
	case "//":
		if strings.HasPrefix(trimmed, "//") {
			return true
		}
		// A code-only match may follow a closing block comment on the same line.
		block := strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*")
		return block && (!codeOnly || !strings.Contains(trimmed, "*/"))
	case "#":
		return strings.HasPrefix(trimmed, "#")
	default:
		return false
	}
}

func innerPath(path string) string {
	return filepath.ToSlash(path[strings.LastIndexByte(path, '!')+1:])
}

func isContextualContext(context string) bool {
	switch context {
	case "documentation", "example", "test-fixture", "evidence", "generated", "dependency", "detection-definition", "metadata", "localization":
		return true
	default:
		return false
	}
}

func contextualize(allow bool, context string, severity model.Severity, confidence model.Confidence) (model.Severity, model.Confidence) {
	if !allow || !isContextualContext(context) {
		return severity, confidence
	}
	if severity.Rank() > model.SeverityMedium.Rank() {
		severity = model.SeverityMedium
	}
	return severity, model.ConfidenceLow
}

// applyPathContext gives a finding that a detector left in executable context the same
// path context, severity cap, and disposition that content rules get. Rules that opt
// out of context downgrades, such as confirmed indicators, keep their severity.
func applyPathContext(f *model.Finding) {
	if f.Context != "executable" {
		return
	}
	context := classifyContext(f.Path, nil)
	if !isContextualContext(context) || !downgradeAllowed(structuredContextDowngrade()[f.RuleID], f.RuleID, f.Category, context) {
		return
	}
	f.Context = context
	f.Severity, f.Confidence = contextualize(true, context, f.Severity, f.Confidence)
	f.Disposition = model.DispositionInformational
}

// outsideRuleDomain lists contexts a rule's subject cannot appear in. Package manifests
// and CI workflows are not agent configurations, and CI files name CI and emulators
// as configuration rather than to detect a sandbox.
var outsideRuleDomain = map[string]map[string]bool{
	"AGENT-001": {"manifest": true, "ci-workflow": true},
	"EVADE-001": {"ci-workflow": true},
}

func skipContextualRule(ruleID, context, path string) bool {
	if outsideRuleDomain[ruleID][context] {
		return true
	}
	if context != "generated" && context != "dependency" {
		return false
	}
	if strings.Contains(contextPath(path), "/charting_library/bundles/") {
		switch ruleID {
		case "EXEC-001", "PROTO-001", "OBFS-001", "OBFS-002", "OBFS-003", "OBFS-004", "OBFS-005", "OBFS-008":
			return true
		}
	}
	switch ruleID {
	case "ENV-001", "EXEC-004", "OBFS-004", "OBFS-005":
		return true
	default:
		return false
	}
}

func safeEvidence(line []byte) string {
	input := redact.Lines(strings.ReplaceAll(string(line), "\r\n", "\n"))
	redacted := make([]string, 0)
	for sourceLine := range strings.SplitSeq(input, "\n") {
		v := strings.TrimSpace(sourceLine)
		words := strings.Fields(v)
		for i, word := range words {
			if strings.Contains(word, "[REDACTED]") {
				continue
			}
			if len(word) > 40 && utf8.RuneCountInString(word) > 40 {
				words[i] = "[REDACTED]"
			} else if strings.Contains(word, "=") {
				lower := strings.ToLower(word)
				if strings.Contains(lower, "token=") || strings.Contains(lower, "password=") {
					words[i] = "[REDACTED]"
				}
			}
		}
		v = strings.Join(words, " ")
		if len(v) > 160 && utf8.RuneCountInString(v) > 160 {
			v = string([]rune(v)[:160]) + "…"
		}
		if v != "" {
			redacted = append(redacted, v)
		}
	}
	return strings.Join(redacted, "\n")
}

func onlyTrustedRegistry(line []byte) bool {
	value := string(line)
	start := strings.Index(strings.ToLower(value), "http://")
	secureStart := strings.Index(strings.ToLower(value), "https://")
	if secureStart < 0 || start >= 0 && start < secureStart {
		return false
	}
	value = strings.TrimRight(value[secureStart:], ",;)")
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || u.Port() != "" && u.Port() != "443" {
		return false
	}
	switch strings.ToLower(u.Hostname()) {
	case "registry.npmjs.org", "registry.yarnpkg.com", "files.pythonhosted.org", "repo1.maven.org", "repo.maven.apache.org":
		return true
	}
	return false
}

func pinnedAction(ref string) bool {
	_, revision, _ := strings.Cut(ref, "@")
	if len(revision) != 40 {
		return false
	}
	_, err := hex.DecodeString(revision)
	return err == nil
}

var ipURL = regexp.MustCompile(`(?i)https?://([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?:[/:]|$)`)

func containsPublicIPURL(line []byte) bool {
	for _, match := range ipURL.FindAllSubmatch(line, -1) {
		ip := net.ParseIP(string(match[1]))
		if ip != nil && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsLinkLocalUnicast() && !ip.IsMulticast() {
			return true
		}
	}
	return false
}

func skipGeneratedLineHeuristics(path string) bool {
	base := strings.ToLower(filepath.Base(innerPath(path)))
	return strings.HasSuffix(base, ".map") || strings.HasSuffix(base, ".lock") || base == "package-lock.json" || base == "npm-shrinkwrap.json" || base == "pnpm-lock.yaml" || base == "yarn.lock"
}

var windowsAbsPath = regexp.MustCompile(`(?i)^[a-z]:[\\/]`)

func isGitHubWorkflow(path string) bool {
	path = "/" + strings.ToLower(innerPath(path))
	return strings.Contains(path, "/.github/workflows/")
}

var typoTargets = map[string]string{
	"lodahs": "lodash", "loadsh": "lodash", "lodsh": "lodash", "lodashs": "lodash",
	"crossenv": "cross-env", "cross-env.js": "cross-env", "cross-environment": "cross-env",
	"expres": "express", "expresss": "express", "express-js": "express",
	"axois": "axios", "axioss": "axios", "axios-js": "axios",
	"web-pack": "webpack", "webpackk": "webpack", "webpck": "webpack",
	"babeljs": "@babel/core", "babel-coree": "@babel/core",
	"type-script": "typescript", "typescriptt": "typescript",
	"momnet": "moment", "momentjs": "moment",
	"chalkk": "chalk", "chalk-js": "chalk",
	"comander": "commander", "commanderr": "commander",
	"es-lint": "eslint", "eslintt": "eslint",
	"eventstream": "event-stream", "event-stream-js": "event-stream",
	"colour": "colors", "colorss": "colors",
	"faker-js": "faker", "facker": "faker",
	"reqeust": "request", "requset": "request", "requsets": "request", "requesrs": "requests",
	"reactt": "react", "react-js": "react", "djago": "django", "flaskk": "flask",
}

func knownTyposquat(ecosystem, name string) (string, bool) {
	if ecosystem != "npm" && ecosystem != "pip" {
		return "", false
	}
	target, ok := typoTargets[strings.ToLower(name)]
	return target, ok
}

func disabledHooksPath(line []byte) bool {
	l := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(string(line)), " ", ""))
	return l == "hookspath=/dev/null" || l == "core.hookspath=/dev/null" || l == "hookspath=nul" || l == "core.hookspath=nul"
}

func executableMagic(data []byte) bool {
	return len(data) >= 4 && (string(data[:4]) == "\x7fELF" || string(data[:2]) == "MZ" || string(data[:4]) == "\xcf\xfa\xed\xfe" || string(data[:4]) == "\xfe\xed\xfa\xcf" || string(data[:4]) == "\xca\xfe\xba\xbe")
}
