package output

import "github.com/Kevin-Umali/repyy/internal/model"

// Tick is one mark in a coverage strip: a file read, a file with findings, or
// a skipped area.
type Tick uint8

const (
	TickRead Tick = iota
	TickFlagged
	TickSkipped
)

// CoverageTicks draws at most limit ticks, one per file when the scan is
// smaller than that. Flagged files are spread evenly through the read ticks and
// skipped areas trail as gaps, so every non-zero count stays visible.
func CoverageTicks(limit, read, flagged, skipped int) []Tick {
	total := read + skipped
	n := min(limit, total)
	if n <= 0 {
		return nil
	}
	share := func(part int) int {
		if part <= 0 {
			return 0
		}
		return max(1, part*n/total)
	}
	gaps := min(share(skipped), n-1)
	if read == 0 {
		gaps = n
	}
	solid := n - gaps
	marked := min(share(flagged), solid)
	ticks := make([]Tick, n)
	for k := range marked {
		ticks[(2*k+1)*solid/(2*marked)] = TickFlagged
	}
	for i := solid; i < n; i++ {
		ticks[i] = TickSkipped
	}
	return ticks
}

// FlaggedFiles counts distinct files that carry a finding. Repository-level
// findings (path ".") have no file.
func FlaggedFiles(findings []model.Finding) int {
	files := map[string]bool{}
	for _, finding := range findings {
		for _, location := range finding.ReviewLocations() {
			if location.Path != "" && location.Path != "." {
				files[location.Path] = true
			}
		}
	}
	return len(files)
}

// TopSeverity returns the most severe finding's severity.
func TopSeverity(findings []model.Finding) (model.Severity, bool) {
	var top model.Severity
	for _, f := range findings {
		if top == "" || f.Severity.Rank() > top.Rank() {
			top = f.Severity
		}
	}
	return top, top != ""
}
