package app

import (
	"slices"

	"github.com/Kevin-Umali/repyy/internal/model"
	"github.com/Kevin-Umali/repyy/internal/redact"
)

// scanSummary is the compact, agent-facing view of one repository result shared
// by `repyy guard` and `repyy mcp`. The full report stays available through
// `repyy scan --format json`.
type scanSummary struct {
	Target           string           `json:"target"`
	Verdict          string           `json:"verdict"`
	CoverageComplete bool             `json:"coverage_complete"`
	FilesScanned     int              `json:"files_scanned"`
	SkippedPaths     int              `json:"skipped_paths,omitempty"`
	Warnings         []string         `json:"warnings,omitempty"`
	Error            string           `json:"error,omitempty"`
	Counts           severityCounts   `json:"counts"`
	FailOn           model.Severity   `json:"fail_on"`
	ExceedsFailOn    bool             `json:"exceeds_fail_on"`
	AtOrAboveFailOn  int              `json:"at_or_above_fail_on"`
	TopFindings      []findingSummary `json:"top_findings"`
	FindingsOmitted  int              `json:"findings_omitted,omitempty"`
}

type severityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

type findingSummary struct {
	RuleID     string           `json:"rule_id"`
	Severity   model.Severity   `json:"severity"`
	Confidence model.Confidence `json:"confidence"`
	Context    string           `json:"context,omitempty"`
	Path       string           `json:"path"`
	Line       int              `json:"line,omitempty"`
	Message    string           `json:"message"`
}

func (s scanSummary) incomplete() bool {
	return !s.CoverageComplete || s.Error != "" || s.Verdict == model.VerdictIncomplete
}

func summarizeResult(result model.RepoResult, failOn model.Severity, limit int) scanSummary {
	summary := scanSummary{
		Target:           redact.Text(result.Target),
		Verdict:          result.Verdict,
		CoverageComplete: result.Coverage.Complete,
		FilesScanned:     result.Coverage.FilesScanned,
		SkippedPaths:     len(result.Coverage.Skipped),
		Error:            redact.Text(result.Error),
		FailOn:           failOn,
	}
	for _, warning := range result.Coverage.Warnings {
		summary.Warnings = append(summary.Warnings, redact.Text(warning))
	}
	top := make([]findingSummary, 0, min(max(limit, 0), len(result.Findings)))
	threshold := failOn.Rank()
	for i := range result.Findings {
		f := &result.Findings[i]
		switch f.Severity {
		case model.SeverityCritical:
			summary.Counts.Critical++
		case model.SeverityHigh:
			summary.Counts.High++
		case model.SeverityMedium:
			summary.Counts.Medium++
		default:
			summary.Counts.Low++
		}
		summary.Counts.Total++
		rank := f.Severity.Rank()
		if rank >= threshold {
			summary.AtOrAboveFailOn++
			summary.ExceedsFailOn = true
		}

		// Guard and MCP request a short prefix. Insert after ties to keep scan order.
		pos := len(top)
		for pos > 0 {
			prev := &top[pos-1]
			prevRank := prev.Severity.Rank()
			if prevRank > rank || prevRank == rank && prev.Confidence.Rank() >= f.Confidence.Rank() {
				break
			}
			pos--
		}
		if pos >= limit {
			continue
		}
		if len(top) == limit {
			top = top[:limit-1]
		}
		top = slices.Insert(top, pos, findingSummary{
			RuleID: f.RuleID, Severity: f.Severity, Confidence: f.Confidence,
			Context: f.Context, Path: f.Path, Line: f.Line, Message: f.Message,
		})
	}
	// Sanitize only the selected findings, leaving the source report untouched.
	for i := range top {
		f := &top[i]
		f.RuleID = redact.Text(f.RuleID)
		f.Context = redact.Text(f.Context)
		f.Path = redact.Text(f.Path)
		f.Message = redact.Text(f.Message)
	}
	summary.TopFindings = top
	summary.FindingsOmitted = len(result.Findings) - len(top)
	return summary
}
