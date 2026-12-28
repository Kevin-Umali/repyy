package app

import (
	"strconv"
	"testing"

	"github.com/Kevin-Umali/repyy/internal/model"
)

func TestSummaryRanksFindingsWithoutTruncatingCounts(t *testing.T) {
	t.Parallel()
	result := model.RepoResult{Findings: []model.Finding{
		{RuleID: "low", Severity: model.SeverityLow, Confidence: model.ConfidenceHigh},
		{RuleID: "uncertain", Severity: model.SeverityHigh, Confidence: model.ConfidenceLow},
		{RuleID: "first", Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh},
		{RuleID: "second", Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh},
		{RuleID: "third", Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh},
		{RuleID: "urgent", Severity: model.SeverityCritical, Confidence: model.ConfidenceLow},
	}}
	order := []string{"urgent", "first", "second", "third", "uncertain", "low"}
	for _, limit := range []int{0, 1, 3, 6, 10} {
		got := summarizeResult(result, model.SeverityHigh, limit)
		want := order[:min(limit, len(order))]
		if got.TopFindings == nil || len(got.TopFindings) != len(want) || got.FindingsOmitted != len(order)-len(want) {
			t.Fatalf("limit %d: unexpected findings or omissions: %+v", limit, got)
		}
		for i, id := range want {
			if got.TopFindings[i].RuleID != id {
				t.Fatalf("limit %d: got %v, want %v", limit, got.TopFindings, want)
			}
		}
		if !got.ExceedsFailOn || got.AtOrAboveFailOn != 5 || got.Counts != (severityCounts{Critical: 1, High: 4, Low: 1, Total: 6}) {
			t.Errorf("limit %d changed totals or threshold: %+v", limit, got)
		}
	}
	if result.Findings[0].RuleID != "low" {
		t.Error("building a summary reordered the original report")
	}
}

func BenchmarkSummarizeResult(b *testing.B) {
	severity := []model.Severity{model.SeverityLow, model.SeverityMedium, model.SeverityHigh, model.SeverityCritical}
	confidence := []model.Confidence{model.ConfidenceLow, model.ConfidenceMedium, model.ConfidenceHigh}
	for _, size := range []int{15, 1000, 10000} {
		result := model.RepoResult{Findings: make([]model.Finding, size)}
		for i := range result.Findings {
			result.Findings[i] = model.Finding{Severity: severity[i%len(severity)], Confidence: confidence[i%len(confidence)], Line: i + 1}
		}
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				summarizeResult(result, model.SeverityHigh, 10)
			}
		})
	}
}
