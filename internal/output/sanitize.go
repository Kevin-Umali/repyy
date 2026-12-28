package output

import (
	"github.com/Kevin-Umali/repyy/internal/model"
	"github.com/Kevin-Umali/repyy/internal/redact"
	"github.com/Kevin-Umali/repyy/internal/scan"
)

// SanitizeReport copies and redacts report content before human or machine display.
func SanitizeReport(report model.Report) model.Report {
	report.ToolVersion = redact.Text(report.ToolVersion)
	report.ToolCommit = redact.Text(report.ToolCommit)
	report.Limitation = model.Limitation
	report.RulesVersion = redact.Text(report.RulesVersion)
	report.Intelligence.Version = redact.Text(report.Intelligence.Version)
	report.Intelligence.Date = redact.Text(report.Intelligence.Date)
	report.Intelligence.Source = redact.Text(report.Intelligence.Source)
	report.Results = append([]model.RepoResult(nil), report.Results...)
	for resultIndex := range report.Results {
		result := &report.Results[resultIndex]
		result.ScanMode = model.ScanMode(redact.Text(string(result.ScanMode)))
		result.Target = redact.Text(result.Target)
		result.Resolved = redact.Text(result.Resolved)
		result.Verdict = redact.Text(result.Verdict)
		result.Error = redact.Text(result.Error)
		result.Coverage.Warnings = sanitizeSourceTexts(result.Coverage.Warnings)
		result.Coverage.Skipped = sanitizeSourceTexts(result.Coverage.Skipped)
		if result.Source != nil {
			source := *result.Source
			source.RepositoryURL = redact.Text(source.RepositoryURL)
			source.Revision = redact.Text(source.Revision)
			result.Source = &source
		}
		if result.Isolation != nil {
			isolation := *result.Isolation
			isolation.Backend = redact.Text(isolation.Backend)
			isolation.ImageDigest = redact.Text(isolation.ImageDigest)
			isolation.FetchNetwork = redact.Text(isolation.FetchNetwork)
			isolation.ScanNetwork = redact.Text(isolation.ScanNetwork)
			result.Isolation = &isolation
		}
		result.Findings = append([]model.Finding(nil), result.Findings...)
		for findingIndex := range result.Findings {
			finding := &result.Findings[findingIndex]
			finding.Locations = append([]model.Location(nil), finding.Locations...)
			for locationIndex := range finding.Locations {
				location := &finding.Locations[locationIndex]
				location.Path = redact.Text(location.Path)
				location.Evidence = scan.SanitizeEvidence(location.Evidence)
			}
			if len(finding.Locations) == 0 {
				finding.Path = redact.Text(finding.Path)
				finding.Evidence = scan.SanitizeEvidence(finding.Evidence)
			}
			// Normalization mirrors the first location into the legacy fields.
			scan.NormalizeFinding(finding)
			finding.RuleID = redact.Text(finding.RuleID)
			finding.Category = redact.Text(finding.Category)
			finding.Context = redact.Text(finding.Context)
			finding.Message = redact.Text(finding.Message)
			finding.Remediation = redact.Text(finding.Remediation)
			finding.Fingerprint = redact.Text(finding.Fingerprint)
			finding.ContributingRuleIDs = sanitizeSourceTexts(finding.ContributingRuleIDs)
		}
	}
	return report
}

// SanitizeSourceText masks credentials and display controls in progress and
// other messages outside the report renderer.
func SanitizeSourceText(value string) string {
	return redact.Text(value)
}

func sanitizeSourceTexts(values []string) []string {
	if values == nil {
		return nil
	}
	out := make([]string, len(values))
	for index, value := range values {
		out[index] = redact.Text(value)
	}
	return out
}
