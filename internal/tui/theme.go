package tui

import (
	"fmt"
	"image/color"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/Kevin-Umali/repyy/internal/model"
	"github.com/Kevin-Umali/repyy/internal/output"
)

type palette struct {
	text, muted, subtle, panel, accent color.Color
	critical, high, medium, low, ok    color.Color
	accentHex                          string
}

var theme palette

var (
	accent  lipgloss.Style
	warning lipgloss.Style
	strong  lipgloss.Style
	muted   lipgloss.Style
	divider lipgloss.Style
	bar     lipgloss.Style
)

func init() { setTheme(true) }

func setTheme(dark bool) {
	c := lipgloss.LightDark(dark)
	accentHex := "#f1b199"
	if !dark {
		accentHex = "#b0522c"
	}
	theme = palette{
		text:      c(lipgloss.Color("#26262b"), lipgloss.Color("#eeece6")),
		muted:     c(lipgloss.Color("#62626b"), lipgloss.Color("#9a9892")),
		subtle:    c(lipgloss.Color("#d4d3cd"), lipgloss.Color("#38383d")),
		panel:     c(lipgloss.Color("#efeee9"), lipgloss.Color("#1f1f22")),
		accent:    lipgloss.Color(accentHex),
		accentHex: accentHex,
		critical:  c(lipgloss.Color("#c62828"), lipgloss.Color("#ff7b72")),
		high:      lipgloss.Color(accentHex),
		medium:    c(lipgloss.Color("#8a6a00"), lipgloss.Color("#e6c56b")),
		low:       c(lipgloss.Color("#2f5f8f"), lipgloss.Color("#93b7dc")),
		ok:        c(lipgloss.Color("#2e7d32"), lipgloss.Color("#8fd19e")),
	}
	accent = lipgloss.NewStyle().Foreground(theme.accent)
	warning = accent
	strong = lipgloss.NewStyle().Foreground(theme.text)
	muted = lipgloss.NewStyle().Foreground(theme.muted)
	divider = lipgloss.NewStyle().Foreground(theme.subtle)
	bar = lipgloss.NewStyle().Foreground(theme.text).Background(theme.panel)
}

// label is the section eyebrow: a peach square and an uppercase name.
func label(text string) string {
	return accent.Render("■") + " " + muted.Render(strings.ToUpper(text))
}

func severityColor(s model.Severity) color.Color {
	switch s {
	case model.SeverityCritical:
		return theme.critical
	case model.SeverityHigh:
		return theme.high
	case model.SeverityMedium:
		return theme.medium
	default:
		return theme.low
	}
}

func severityText(s model.Severity) string {
	return lipgloss.NewStyle().Foreground(severityColor(s)).Render(string(s))
}

func severityBadge(s model.Severity) string {
	return lipgloss.NewStyle().Foreground(severityColor(s)).Width(5).Render(map[model.Severity]string{
		model.SeverityCritical: "CRIT", model.SeverityHigh: "HIGH", model.SeverityMedium: "MED", model.SeverityLow: "LOW",
	}[s])
}

func statusColor(status string) color.Color {
	switch status {
	case "SCAN INCOMPLETE":
		return theme.medium
	case "NO RELEVANT FINDINGS DETECTED":
		return theme.ok
	case "FINDINGS DETECTED":
		return theme.critical
	}
	return theme.accent
}

func statusBadge(status string) string {
	text := strings.ToUpper(status[:1]) + strings.ToLower(status[1:])
	return lipgloss.NewStyle().Foreground(statusColor(status)).Render("■ " + text)
}

// rule draws a full-width hairline with cross marks one column outside the body,
// like the rails on the site. Junction columns are body-relative and get join.
func rule(total, left, width int, join string, junctions ...int) string {
	return divider.Render(string(ruleRunes(total, left, width, join, junctions)))
}

// labeledRule writes text into a rule, starting two columns into the body.
func labeledRule(total, left, width int, join string, junctions []int, start, end string) string {
	base := ruleRunes(total, left, width, join, junctions)
	from := left + 1
	start = ansi.Truncate(start, width-4, "…")
	mid := from + lipgloss.Width(start) + 2
	endW := lipgloss.Width(end)
	to := left + width - 1 - endW
	var b strings.Builder
	b.WriteString(divider.Render(string(base[:from])))
	b.WriteString(" " + start + " ")
	if endW > 0 && mid < to {
		b.WriteString(divider.Render(string(base[mid : to-1])))
		b.WriteString(" " + end + " ")
		b.WriteString(divider.Render(string(base[to+endW+1:])))
	} else {
		b.WriteString(divider.Render(string(base[mid:])))
	}
	return b.String()
}

func ruleRunes(total, left, width int, join string, junctions []int) []rune {
	line := []rune(strings.Repeat("─", total))
	if left > 0 {
		line[left-1] = '┼'
	}
	if left+width < total {
		line[left+width] = '┼'
	}
	for _, j := range junctions {
		if j >= 0 && left+j < total {
			line[left+j] = []rune(join)[0]
		}
	}
	return line
}

// ticks draws a scan's coverage strip: read files dim, files with findings in
// the severity colour, skipped areas as gaps.
func ticks(width, read, hits, skipped int, hit color.Color) string {
	var b strings.Builder
	for _, t := range output.CoverageTicks(min(width, 64), read, hits, skipped) {
		switch t {
		case output.TickFlagged:
			b.WriteString(lipgloss.NewStyle().Foreground(hit).Render("▍"))
		case output.TickSkipped:
			b.WriteString(divider.Render("╌"))
		default:
			b.WriteString(muted.Render("▏"))
		}
	}
	return b.String()
}

func tickLegend(read, hits, skipped int, hit color.Color) string {
	return muted.Render(fmt.Sprintf("▏ %d read", read)) + "   " +
		lipgloss.NewStyle().Foreground(hit).Render("▍") + muted.Render(fmt.Sprintf(" %d with findings", hits)) + "   " +
		divider.Render("╌") + muted.Render(fmt.Sprintf(" %d skipped", skipped))
}
