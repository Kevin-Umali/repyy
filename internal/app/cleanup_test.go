package app

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/Kevin-Umali/repyy/internal/model"
	"github.com/Kevin-Umali/repyy/internal/output"
)

func TestCleanupFailurePreservesFindingsAndFailsVisibly(t *testing.T) {
	t.Parallel()
	result := model.RepoResult{
		Target:   "assignment",
		Verdict:  model.VerdictDoNotRun,
		Coverage: model.Coverage{Complete: true},
		Findings: []model.Finding{{
			RuleID: "TEST-001", Severity: model.SeverityCritical, Confidence: model.ConfidenceHigh,
			Context: "executable", Path: "install.sh", Message: "Review the observed behavior",
		}},
	}
	finishCheckout(&result, func() error { return errors.New("private filesystem detail") })
	if result.Coverage.Complete || result.Verdict != model.VerdictIncomplete || len(result.Findings) != 1 {
		t.Fatalf("cleanup failure lost findings or completion state: %+v", result)
	}
	report := model.Report{SchemaVersion: "1", Results: []model.RepoResult{result}}
	if err := normalizeAndValidateReport(&report); err != nil || exitCodeForResults(report.Results, model.SeverityHigh) != 2 {
		t.Fatalf("critical result with failed cleanup should remain renderable as incomplete: %v", err)
	}
	var rendered bytes.Buffer
	if err := output.Write(&rendered, "terminal", report); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rendered.String(), "temporary checkout cleanup failed") || strings.Contains(rendered.String(), "private filesystem detail") {
		t.Fatalf("cleanup failure not safely reported: %s", rendered.String())
	}
}
