package scan

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Kevin-Umali/repyy/internal/model"
)

// Rule defines one declarative, non-executing content matcher.
type Rule struct {
	ID                    string            `yaml:"id" json:"id"`
	Category              string            `yaml:"category" json:"category"`
	Severity              model.Severity    `yaml:"severity" json:"severity"`
	Confidence            model.Confidence  `yaml:"confidence" json:"confidence"`
	Description           string            `yaml:"description" json:"description"`
	Pattern               string            `yaml:"pattern" json:"pattern"`
	Globs                 []string          `yaml:"globs,omitempty" json:"globs,omitempty"`
	Remediation           string            `yaml:"remediation,omitempty" json:"remediation,omitempty"`
	Rationale             string            `yaml:"rationale,omitempty" json:"rationale,omitempty"`
	LegitimateUse         string            `yaml:"legitimate_use,omitempty" json:"legitimate_use,omitempty"`
	Disposition           model.Disposition `yaml:"disposition,omitempty" json:"disposition,omitempty"`
	MatchScope            string            `yaml:"match_scope,omitempty" json:"match_scope,omitempty"`
	AllowContextDowngrade *bool             `yaml:"allow_context_downgrade,omitempty" json:"allow_context_downgrade,omitempty"`
	re                    *regexp.Regexp
	screen                screen
	branches              []ruleBranch
	simpleGlobs           []nameGlob
}

// Compile validates a rule and prepares its regular expression.
func (r *Rule) Compile() error {
	if strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.Category) == "" || strings.TrimSpace(r.Description) == "" {
		return fmt.Errorf("rule id, category, and description are required")
	}
	switch r.Severity {
	case model.SeverityLow, model.SeverityMedium, model.SeverityHigh, model.SeverityCritical:
	default:
		return fmt.Errorf("rule %s has invalid severity %q", r.ID, r.Severity)
	}
	switch r.Confidence {
	case model.ConfidenceLow, model.ConfidenceMedium, model.ConfidenceHigh:
	default:
		return fmt.Errorf("rule %s has invalid confidence %q", r.ID, r.Confidence)
	}
	applyRuleDefaults(r)
	switch r.MatchScope {
	case "raw", "code", "structured":
	default:
		return fmt.Errorf("rule %s has invalid match scope %q", r.ID, r.MatchScope)
	}
	switch r.Disposition {
	case model.DispositionBlock, model.DispositionReview, model.DispositionHarden, model.DispositionInformational:
	default:
		return fmt.Errorf("rule %s has invalid disposition %q", r.ID, r.Disposition)
	}
	if r.Pattern == "" {
		return fmt.Errorf("rule %s requires a pattern", r.ID)
	}
	r.simpleGlobs = make([]nameGlob, len(r.Globs))
	for i, glob := range r.Globs {
		pattern := strings.ToLower(filepath.ToSlash(glob))
		if _, err := filepath.Match(pattern, ""); err != nil {
			return fmt.Errorf("rule %s has invalid glob %q: %w", r.ID, glob, err)
		}
		if !strings.ContainsAny(strings.TrimPrefix(pattern, "*."), `*?[/\`) {
			r.simpleGlobs[i] = nameGlob{glob, pattern}
		}
	}
	re, err := regexp.Compile(r.Pattern)
	if err != nil {
		return fmt.Errorf("rule %s: %w", r.ID, err)
	}
	r.re = re
	r.screen = newScreen(r.Pattern)
	r.branches = newRuleBranches(r.Pattern)
	return nil
}

func (r Rule) allowsContextDowngrade() bool {
	return r.AllowContextDowngrade == nil || *r.AllowContextDowngrade
}

// nameGlob stores a literal or extension that can be compared without filepath.Match.
type nameGlob struct{ original, pattern string }

// Applies reports whether the rule's optional globs include path.
func (r Rule) Applies(path string) bool {
	if len(r.Globs) == 0 {
		return true
	}
	path = strings.ToLower(innerPath(path))
	return r.appliesTo(path, filepath.Base(path))
}

func (r *Rule) appliesTo(path, base string) bool {
	if len(r.Globs) == 0 {
		return true
	}
	for i, glob := range r.Globs {
		// Callers may edit Globs on their own copy of a compiled rule.
		if glob != "" && i < len(r.simpleGlobs) && r.simpleGlobs[i].original == glob {
			pattern := r.simpleGlobs[i].pattern
			if pattern == base || pattern == path || strings.HasPrefix(pattern, "*.") && strings.HasSuffix(base, pattern[1:]) {
				return true
			}
			continue
		}
		glob = strings.ToLower(filepath.ToSlash(glob))
		if ok, _ := filepath.Match(glob, base); ok {
			return true
		}
		if ok, _ := filepath.Match(glob, path); ok {
			return true
		}
		if strings.HasPrefix(glob, "**/") {
			if ok, _ := filepath.Match(strings.TrimPrefix(glob, "**/"), base); ok {
				return true
			}
		}
	}
	return false
}

func (r Rule) matchesWhole(folded *foldedText) bool {
	if folded == nil || len(r.branches) == 0 {
		return true
	}
	for _, branch := range r.branches {
		if branch.admitsFile(folded) {
			// Unicode normalization can change character classes and word
			// boundaries. Keep literal checks, then match the original text.
			if folded.unicodeFold {
				return true
			}
			// Fall back to the original rule if its derived matcher exceeds a
			// regexp compiler limit.
			if re := branch.foldedRE(); re == nil || re.Match(folded.data) {
				return true
			}
		}
	}
	return false
}
