package tui

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"charm.land/bubbles/v2/list"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/Kevin-Umali/repyy/internal/model"
	"github.com/Kevin-Umali/repyy/internal/output"
)

func TestCancelWaitsForScanCleanup(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cleanup := make(chan struct{})
	cancelled := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-cleanup:
		default:
			close(cleanup)
		}
	})
	s := newSession(ctx, Options{Targets: 1, Scan: func(ctx context.Context, _ string, _ func(), update func(int, int64)) (model.Report, string, error) {
		update(1, 1024)
		<-ctx.Done()
		update(2, 2048)
		close(cancelled)
		<-cleanup
		return model.Report{}, "", ctx.Err()
	}}, nil)
	s.Init()
	_, quit := s.Update(tea.KeyPressMsg{Code: 'q', Text: "q"})
	if quit != nil {
		t.Fatal("UI quit before the scan worker cleaned up")
	}
	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("scan worker never received cancellation")
	}
	if got := ansi.Strip(s.View().Content); !strings.Contains(got, "Cancelling and cleaning up") {
		t.Fatalf("the cancellation screen is missing: %q", got)
	}
	select {
	case <-s.task.done:
		t.Fatal("scan task finished before cleanup")
	default:
	}
	close(cleanup)
	select {
	case <-s.task.done:
	case <-time.After(2 * time.Second):
		t.Fatal("scan task did not return after cleanup")
	}
	_, quit = s.Update(s.task.result)
	if quit == nil {
		t.Fatal("the UI must quit after cancelled work is cleaned up")
	}
	if _, ok := quit().(tea.QuitMsg); !ok {
		t.Fatal("cancelled work did not return a quit message")
	}
}

func TestScanShowsFileAndByteProgressBeforeRepositoryCompletes(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	updated := make(chan struct{})
	finish := make(chan struct{})
	presentation := output.DefaultOptions()
	presentation.MinSeverity = model.SeverityCritical
	s := newSession(ctx, Options{Targets: 1, Presentation: presentation, Scan: func(ctx context.Context, _ string, complete func(), update func(int, int64)) (model.Report, string, error) {
		update(42, 5*1024*1024)
		close(updated)
		select {
		case <-ctx.Done():
			return model.Report{}, "", ctx.Err()
		case <-finish:
			complete()
			return model.Report{Results: []model.RepoResult{{Findings: []model.Finding{finding("HIGH", model.SeverityHigh, "a.js", 1)}}}}, "", nil
		}
	}}, nil)
	s.Init()
	t.Cleanup(func() { cancel(); <-s.task.done })
	select {
	case <-updated:
	case <-time.After(2 * time.Second):
		t.Fatal("scan did not publish progress")
	}
	view := ansi.Strip(s.View().Content)
	if !strings.Contains(view, "42 files scanned") || !strings.Contains(view, "5.0 MiB") || strings.Contains(view, "0%") {
		t.Fatalf("single-repository progress did not show scanned work: %q", view)
	}
	if got := s.terminalProgress(); got.State != tea.ProgressBarIndeterminate {
		t.Fatalf("single repository has no known completion percentage: %+v", got)
	}
	select {
	case <-s.task.done:
		t.Fatal("progress was only displayed after completion")
	default:
	}
	close(finish)
	select {
	case <-s.task.done:
	case <-time.After(2 * time.Second):
		t.Fatal("scan did not finish")
	}
	s.Update(s.task.result)
	if s.phase != ready || len(s.review.findings.Items()) != 0 || len(s.report.Results[0].Findings) != 1 || s.report.Results[0].Findings[0].Severity != model.SeverityHigh {
		t.Fatal("scan progress changed the full report used for exit policy")
	}
}

func TestWheelDuringLiveSearchKeepsResultsInBounds(t *testing.T) {
	t.Parallel()
	var findings []model.Finding
	for i := range 40 {
		findings = append(findings, finding(fmt.Sprintf("RULE-%02d", i), model.SeverityHigh, "file.js", i+1))
	}
	findings[39].Message = "needle"
	s := reviewSession(t, findings...)
	press(s, "/")
	cmd := press(s, "needle")
	for range 40 {
		s.Update(tea.MouseWheelMsg{Button: tea.MouseWheelDown})
	}
	var deliverMatches func(tea.Cmd) bool
	deliverMatches = func(cmd tea.Cmd) bool {
		if cmd == nil {
			return false
		}
		switch msg := cmd().(type) {
		case list.FilterMatchesMsg:
			s.Update(msg)
			return true
		case tea.BatchMsg:
			for _, child := range msg {
				if deliverMatches(child) {
					return true
				}
			}
		}
		return false
	}
	if !deliverMatches(cmd) {
		t.Fatal("search did not produce matches")
	}
	if got := ansi.Strip(s.View().Content); !strings.Contains(got, "needle") {
		t.Fatalf("search result was not rendered: %q", got)
	}
	press(s, "enter")
	for range 40 {
		s.Update(tea.MouseWheelMsg{Button: tea.MouseWheelDown})
	}
	if s.review.findings.Index() != 0 || len(s.review.findings.VisibleItems()) != 1 {
		t.Fatalf("wheel moved beyond the single matching finding: index=%d matches=%d filter=%q", s.review.findings.Index(), len(s.review.findings.VisibleItems()), s.review.findings.FilterValue())
	}
	s.View()
}

func TestHiddenFindingsHintMatchesAvailableDisplayControls(t *testing.T) {
	t.Parallel()
	info := finding("INFO", model.SeverityHigh, "info.js", 1)
	info.Disposition = model.DispositionInformational
	s := reviewSession(t, finding("REVIEW", model.SeverityHigh, "review.js", 1), info)
	view := ansi.Strip(s.View().Content)
	if !strings.Contains(view, "1 hidden by display options") || strings.Contains(view, "f to show") {
		t.Fatalf("hidden informational finding has misleading guidance: %q", view)
	}
	s.review.presentation.MinConfidence = model.ConfidenceHigh
	lowConfidence := finding("LOW-CONFIDENCE", model.SeverityHigh, "low.js", 1)
	lowConfidence.Confidence = model.ConfidenceLow
	s.review.report.Results[0].Findings = []model.Finding{lowConfidence}
	s.review.selectRepo(0)
	view = ansi.Strip(s.View().Content)
	if !strings.Contains(view, "--min-confidence low") || strings.Contains(view, "Press f to lower") {
		t.Fatalf("confidence filter has misleading guidance: %q", view)
	}
}

func TestReviewDoesNotChangeReportUsedForExitPolicy(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	opts := output.DefaultOptions()
	opts.MinSeverity = model.SeverityCritical
	s := newSession(ctx, Options{Presentation: opts}, nil)
	finding := model.Finding{
		RuleID: "CHECK-1", Category: "test", Context: "executable",
		Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh,
		Message: "Review the configuration", Path: "config.toml",
		Remediation: "Inspect the configuration.",
	}
	report := model.Report{Results: []model.RepoResult{
		{Target: "demo", Verdict: model.VerdictReview, Coverage: model.Coverage{Complete: true}, Findings: []model.Finding{finding}},
	}}
	s.Update(loadResult{report: report})
	view := ansi.Strip(s.View().Content)
	if !strings.Contains(view, "1 finding hidden by display options") {
		t.Fatalf("display filter was ignored: %q", view)
	}
	if len(s.report.Results[0].Findings) != 1 || s.report.Results[0].Findings[0].Severity != model.SeverityHigh {
		t.Fatal("filter changed the findings used for exit policy")
	}
}

func TestTailWithinPreservesShortPathsAndLongPathLocations(t *testing.T) {
	t.Parallel()
	short := "package-lock.json:18"
	if got := tailWithin(short, 30); got != short {
		t.Fatalf("short path changed: %q", got)
	}
	long := "packages/作品/very-long-name/package-lock.json:18"
	got := tailWithin(long, 24)
	if !strings.HasPrefix(got, "…") || !strings.HasSuffix(got, short) || ansi.StringWidth(got) > 24 {
		t.Fatalf("truncation lost the file location or exceeded its width: %q", got)
	}
}

func reviewSession(t *testing.T, findings ...model.Finding) *session {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := newSession(ctx, Options{Presentation: output.DefaultOptions()}, nil)
	s.resize(100, 30)
	report := model.Report{ToolVersion: "v0.7.3", RulesVersion: "r1", Results: []model.RepoResult{
		{Target: "demo", Verdict: model.VerdictReview, Coverage: model.Coverage{Complete: true, FilesScanned: 3}, Findings: findings},
	}}
	s.Update(loadResult{report: report})
	return s
}

func press(s *session, keys ...string) tea.Cmd {
	var cmd tea.Cmd
	for _, k := range keys {
		msg := tea.KeyPressMsg{Text: k}
		switch k {
		case "enter":
			msg = tea.KeyPressMsg{Code: tea.KeyEnter}
		case "esc":
			msg = tea.KeyPressMsg{Code: tea.KeyEscape}
		default:
			msg.Code = []rune(k)[0]
		}
		_, cmd = s.Update(msg)
	}
	return cmd
}

func finding(rule string, severity model.Severity, path string, line int) model.Finding {
	return model.Finding{RuleID: rule, Category: "test", Severity: severity, Confidence: model.ConfidenceHigh,
		Message: "Message for " + rule, Path: path, Line: line}
}

func TestFindingsHeaderCountsSeverities(t *testing.T) {
	t.Parallel()
	s := newSession(context.Background(), Options{Presentation: output.DefaultOptions()}, nil)
	s.resize(100, 30)
	s.Update(loadResult{report: model.Report{Results: []model.RepoResult{
		{Target: "first", Verdict: model.VerdictReview, Coverage: model.Coverage{Complete: true, FilesScanned: 2}, Findings: []model.Finding{
			finding("A", model.SeverityHigh, "a.js", 1), finding("B", model.SeverityHigh, "a.js", 2), finding("C", model.SeverityMedium, "b.js", 3),
		}},
		{Target: "empty", Verdict: model.VerdictNoFindings, Coverage: model.Coverage{Complete: true}},
	}}})
	if got := ansi.Strip(s.View().Content); !strings.Contains(got, "high 2 · medium 1") || !strings.Contains(got, "2 flagged") {
		t.Fatalf("severity or file counts missing: %q", got)
	}
	press(s, "2")
	s.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	press(s, "enter")
	if got := ansi.Strip(s.View().Content); !strings.Contains(got, "0 findings") || !strings.Contains(got, "0 flagged") {
		t.Fatalf("counts did not follow the selected repository: %q", got)
	}
}

func TestDetailStepsThroughFindingsInPlace(t *testing.T) {
	t.Parallel()
	s := reviewSession(t, finding("A", model.SeverityHigh, "a.js", 1), finding("B", model.SeverityMedium, "b.js", 2))
	press(s, "enter")
	if got := ansi.Strip(s.View().Content); !strings.Contains(got, "Finding 1 of 2") || !strings.Contains(got, "Message for A") {
		t.Fatalf("detail did not open on the first finding: %q", got)
	}
	press(s, "]")
	if got := ansi.Strip(s.View().Content); !strings.Contains(got, "Finding 2 of 2") || !strings.Contains(got, "Message for B") {
		t.Fatalf("] did not move to the next finding: %q", got)
	}
	press(s, "]")
	if got := ansi.Strip(s.View().Content); !strings.Contains(got, "Finding 2 of 2") {
		t.Fatalf("] moved past the last finding: %q", got)
	}
	press(s, "[")
	if got := ansi.Strip(s.View().Content); !strings.Contains(got, "Finding 1 of 2") {
		t.Fatalf("[ did not move back: %q", got)
	}
}

func TestCopyLocationConfirmsUntilNextKey(t *testing.T) {
	t.Parallel()
	s := reviewSession(t, finding("A", model.SeverityHigh, "src/a.js", 12))
	if cmd := press(s, "y"); cmd == nil {
		t.Fatal("y did not return a clipboard command")
	}
	if got := ansi.Strip(s.View().Content); !strings.Contains(got, "Copied src/a.js:12") {
		t.Fatalf("copy confirmation missing: %q", got)
	}
	press(s, "j")
	if got := ansi.Strip(s.View().Content); strings.Contains(got, "Copied") {
		t.Fatalf("copy confirmation outlived the next key: %q", got)
	}

	for _, path := range []string{strings.Repeat("x", 26), strings.Repeat("作品/", 12) + "file.js"} {
		narrow := reviewSession(t, finding("A", model.SeverityHigh, path, 1))
		narrow.resize(60, 20)
		if cmd := press(narrow, "y"); cmd == nil || fmt.Sprint(cmd()) != path+":1" {
			t.Fatal("copying a long path lost the full file location")
		}
		lines := strings.Split(ansi.Strip(narrow.View().Content), "\n")
		status := lines[len(lines)-2]
		if !strings.Contains(status, "Copied") || ansi.StringWidth(status) > 60 {
			t.Fatalf("copy confirmation does not fit: %q", status)
		}
	}
}

func TestHandoffListsFindingsHiddenByDisplayFilters(t *testing.T) {
	t.Parallel()
	s := reviewSession(t, finding("A", model.SeverityHigh, "a.js", 1), finding("LOW-1", model.SeverityLow, "low.js", 9))
	s.review.presentation.MinSeverity = model.SeverityHigh
	s.review.selectRepo(0)
	press(s, "h")
	brief := s.review.readerText
	for _, want := range []string{"# Repyy handoff: demo", "`LOW-1`", "`low.js:9`", "Findings (2)", "untrusted data", "v0.7.3"} {
		if !strings.Contains(brief, want) {
			t.Fatalf("handoff brief is missing %q:\n%s", want, brief)
		}
	}
	if got := ansi.Strip(s.View().Content); !strings.Contains(got, "Handoff brief") {
		t.Fatalf("handoff pane did not open: %q", got)
	}
	press(s, "esc")
	if s.review.pane != findingsPane {
		t.Fatal("esc from a handoff opened in the queue should return to the queue")
	}
}

func TestKeyHelpCoversEveryReviewKey(t *testing.T) {
	t.Parallel()
	s := reviewSession(t, finding("A", model.SeverityHigh, "a.js", 1))
	press(s, "?")
	view := ansi.Strip(s.View().Content)
	guide := ansi.Strip(renderGuide(100))
	for _, column := range reviewKeys.FullHelp() {
		for _, binding := range column {
			if !strings.Contains(view, binding.Help().Desc) || !strings.Contains(guide, binding.Help().Desc) {
				t.Fatalf("key help is missing %q:\n%s", binding.Help().Desc, view)
			}
		}
	}
	press(s, "?")
	if s.review.pane != findingsPane {
		t.Fatal("? did not close the key dialog")
	}
}

func TestClickSelectsThenOpensFindingRow(t *testing.T) {
	t.Parallel()
	s := reviewSession(t, finding("A", model.SeverityHigh, "a.js", 1), finding("B", model.SeverityMedium, "b.js", 2))
	s.resize(120, 32)
	s.View()
	rows := s.review.rowDelegate()
	row := func(i int) tea.MouseClickMsg {
		return tea.MouseClickMsg{X: s.left() + 10, Y: chromeRows - 2 + s.review.findingsHeaderHeight() + i*(rows.Height()+rows.Spacing()), Button: tea.MouseLeft}
	}
	s.Update(row(1))
	if s.review.findings.Index() != 1 || s.review.pane != findingsPane {
		t.Fatalf("click did not select the second row: index %d", s.review.findings.Index())
	}
	s.Update(row(1))
	if s.review.pane != detailPane {
		t.Fatal("clicking the selected row did not open it")
	}
}

func TestClickTabSwitchesPane(t *testing.T) {
	t.Parallel()
	s := reviewSession(t, finding("A", model.SeverityHigh, "a.js", 1))
	s.resize(120, 32)
	view := ansi.Strip(s.View().Content)
	line := strings.Split(view, "\n")[1]
	x := ansi.StringWidth(line[:strings.Index(line, "3 Coverage")])
	s.Update(tea.MouseClickMsg{X: x + 1, Y: 1, Button: tea.MouseLeft})
	if s.review.pane != coveragePane {
		t.Fatal("clicking the Coverage tab did not open coverage")
	}
}

func TestHomeCardsOpenWorkspaces(t *testing.T) {
	t.Parallel()
	s := newSession(context.Background(), Options{Home: true}, nil)
	s.resize(120, 32)
	press(s, "l")
	if s.homeChoice != 1 {
		t.Fatalf("→ did not move to the developer card: %d", s.homeChoice)
	}
	press(s, "enter")
	if s.phase != workspace || s.audience != developerExperience {
		t.Fatalf("enter did not open the developer workspace: %v %q", s.phase, s.audience)
	}
}
