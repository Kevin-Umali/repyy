package tui

import (
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

var wordmark = []string{
	"█▀█ █▀▀ █▀█ █ █ █ █   /",
	"█▀▄ ██▄ █▀▀ ▀█▀ ▀█▀  / ",
}

var workspaces = []struct {
	audience experience
	key      string
	name     string
	lines    [2]string
}{
	{userExperience, "1", "User", [2]string{"Scan, review findings,", "share an HTML report"}},
	{developerExperience, "2", "Developer", [2]string{"SARIF for code scanning,", "exit codes for CI"}},
	{agentExperience, "3", "Agent", [2]string{"JSON report and a", "Markdown handoff brief"}},
}

const (
	cardGap       = 2
	homeCardsTop  = 5
	homeCardsRows = 6
	cardLines     = 3
)

func (m *session) showHome() {
	m.clearWorkspace()
	m.audience = ""
	m.form = nil
	m.phase = home
}

func (m *session) homeKey(k string) (tea.Cmd, bool) {
	switch k {
	case "left", "h", "shift+tab", "up", "k":
		m.homeChoice = (m.homeChoice + len(workspaces) - 1) % len(workspaces)
	case "right", "l", "tab", "down", "j":
		m.homeChoice = (m.homeChoice + 1) % len(workspaces)
	case "enter", "space":
		return m.showWorkspace(workspaces[m.homeChoice].audience), true
	default:
		return nil, false
	}
	return nil, true
}

func (m *session) cardWidth() int {
	return min(30, (m.bodyWidth()-cardGap*(len(workspaces)-1))/len(workspaces))
}

func (m *session) cardsStacked() bool { return m.cardWidth() < 24 }

func (m *session) homeView() string {
	stops := lipgloss.Blend1D(len([]rune(wordmark[0])), theme.text, theme.muted)
	var mark strings.Builder
	for _, row := range wordmark {
		for i, r := range []rune(row) {
			style := lipgloss.NewStyle().Foreground(stops[i])
			if r == '/' {
				style = accent
			}
			mark.WriteString(style.Render(string(r)))
		}
		mark.WriteString("\n")
	}
	body := mark.String() + "\n" + muted.Render("Scan a repository before you run it. Choose a workspace.") + "\n\n"

	if m.cardsStacked() {
		for i, w := range workspaces {
			marker, name := "  ", strong.Render(w.name)
			if i == m.homeChoice {
				marker, name = accent.Render("› "), accent.Render(w.name)
			}
			body += marker + muted.Render(w.key) + "  " + lipgloss.NewStyle().Width(11).Render(name) + muted.Render(w.lines[0]+" "+w.lines[1]) + "\n"
		}
	} else {
		body += m.homeFrame()
	}
	return body + "\n\n" + muted.Render("Every workspace reads the target as data. Nothing in it is installed or run.")
}

// homeFrame draws the workspaces as cells of one frame that share their borders.
func (m *session) homeFrame() string {
	cw := m.cardWidth()
	edge := func(l, mid, r string) string {
		parts := make([]string, len(workspaces))
		for i := range parts {
			parts[i] = strings.Repeat("─", cw)
		}
		return divider.Render(l + strings.Join(parts, mid) + r)
	}
	cells := make([][]string, len(workspaces))
	for i, w := range workspaces {
		marker, title := " ", muted.Render(w.key)+"  "+strong.Render(w.name)
		if i == m.homeChoice {
			marker, title = accent.Render("▍"), accent.Render(w.key+"  "+w.name)
		}
		text := strings.Split(lipgloss.NewStyle().Width(cw-2).Render(w.lines[0]+" "+w.lines[1]), "\n")
		rows := []string{title}
		for j := range cardLines {
			line := ""
			if j < len(text) {
				line = muted.Render(strings.TrimRight(text[j], " "))
			}
			rows = append(rows, line)
		}
		for j, row := range rows {
			rows[j] = marker + " " + row + strings.Repeat(" ", max(0, cw-2-lipgloss.Width(row)))
		}
		cells[i] = rows
	}
	lines := []string{edge("┌", "┬", "┐")}
	bar := divider.Render("│")
	for j := range cells[0] {
		line := bar
		for i := range cells {
			line += cells[i][j] + bar
		}
		lines = append(lines, line)
	}
	lines = append(lines, edge("└", "┴", "┘"))
	return strings.Join(lines, "\n")
}

func (m *session) homeKeys() []key.Binding {
	return []key.Binding{hint("1–3", "open"), hint("←→", "choose"), hint("enter", "open"), quitKey}
}

func (m *session) homeCardAt(x, y int) int {
	if m.cardsStacked() {
		if row := y - homeCardsTop; row >= 0 && row < len(workspaces) {
			return row
		}
		return -1
	}
	if y < homeCardsTop || y >= homeCardsTop+homeCardsRows {
		return -1
	}
	span := m.cardWidth() + 1
	if x < 1 {
		return -1
	}
	if i := (x - 1) / span; i < len(workspaces) && (x-1)%span < m.cardWidth() {
		return i
	}
	return -1
}

func (m *session) click(mouse tea.Mouse) tea.Cmd {
	if mouse.Button != tea.MouseLeft {
		return nil
	}
	if m.hits != nil {
		if id := m.hits.Hit(mouse.X, mouse.Y).ID(); strings.HasPrefix(id, "tab:") && m.phase == ready && !m.editing() {
			_, cmd := m.review.navigate(strings.TrimPrefix(id, "tab:"))
			return cmd
		}
	}
	x, y := mouse.X-m.left(), mouse.Y-(chromeRows-2)
	switch m.phase {
	case home:
		if i := m.homeCardAt(x, y); i >= 0 {
			if i == m.homeChoice {
				return m.showWorkspace(workspaces[i].audience)
			}
			m.homeChoice = i
		}
	case ready:
		if !m.editing() {
			return m.review.clickRow(x, y)
		}
	}
	return nil
}
