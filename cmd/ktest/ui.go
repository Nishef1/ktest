package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/rivo/uniseg"
	xterm "golang.org/x/term"
)

// term renders ktest's output. On an interactive terminal it uses color,
// box-drawing glyphs and a progress line that redraws in place; anywhere else
// (a pipe, CI, a test, NO_COLOR, TERM=dumb) it degrades to plain ASCII lines
// with no escape sequences, so logs and smoke tests stay readable.
type term struct {
	w            io.Writer
	color        bool
	unicode      bool
	live         bool // may redraw the current line
	columns      int  // explicit width for captured renders; zero uses the terminal
	file         *os.File
	progressLine string
	pinnedBox    string // final boxed frame, without its trailing newline
	pinnedRows   int    // cursor rests at the top of the boxed frame
	rows         int    // optional test terminal height
	menuScreen   bool   // menus use a separate screen; connection history stays intact
	mu           sync.Mutex
}

type tone int

const (
	toneInfo tone = iota
	toneOK
	toneWarn
	toneFail
)

func newTerm(w io.Writer) *term {
	t := &term{w: w}
	f, ok := w.(*os.File)
	if !ok || !xterm.IsTerminal(int(f.Fd())) {
		return t
	}
	t.file = f
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return t
	}
	if !enableVT(f) {
		return t
	}
	t.live, t.color, t.unicode = true, true, true
	if os.Getenv("KTEST_ASCII") != "" {
		t.unicode = false
	}
	return t
}

// plainTerm is for tests and any caller that wants no decoration.
func plainTerm(w io.Writer) *term { return &term{w: w} }

// Menus redraw only inside the terminal's alternate screen. Leaving it restores
// the connection log and scrollback; plain output remains a complete transcript.
func (t *term) menuView() {
	t.menuViewHeight(24)
}

func (t *term) menuViewHeight(requiredRows int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.live {
		return
	}
	rows := 24
	if t.file != nil {
		if _, h, err := xterm.GetSize(int(t.file.Fd())); err == nil && h > 0 {
			rows = h
		}
	}
	if t.width() < 60 || rows < requiredRows {
		// A small alternate screen cannot scroll back to the first options.
		// Preserve an ordinary scrollable transcript in that case.
		if t.menuScreen {
			_, _ = io.WriteString(t.w, "\x1b[0m\x1b[?1049l")
			t.menuScreen = false
		}
		return
	}
	if !t.menuScreen {
		_, _ = io.WriteString(t.w, "\x1b[?1049h")
		t.menuScreen = true
	}
	_, _ = io.WriteString(t.w, "\x1b[H\x1b[2J")
}

func (t *term) leaveMenu() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.menuScreen {
		_, _ = io.WriteString(t.w, "\x1b[0m\x1b[?1049l")
		t.menuScreen = false
	}
}

var ansiPattern = regexp.MustCompile("\x1b\\[[0-9;]*m")

// Use grapheme display cells instead of Unicode code-point counts.
func visibleLen(s string) int { return uniseg.StringWidth(ansiPattern.ReplaceAllString(s, "")) }

func (t *term) width() int {
	if t.columns > 0 {
		return t.columns
	}
	if t.file != nil {
		if w, _, err := xterm.GetSize(int(t.file.Fd())); err == nil && w > 0 {
			return w
		}
	}
	return 80
}

// wrapText preserves SGR colors and explicit newlines, including when an
// unbroken hostname, URL or path is wider than the terminal.
func wrapText(s string, width int) []string {
	width = max(width, 1)
	var lines []string
	for _, paragraph := range strings.Split(s, "\n") {
		if visibleLen(paragraph) <= width {
			lines = append(lines, paragraph)
			continue
		}
		line := ""
		for _, word := range strings.Fields(paragraph) {
			if line != "" && visibleLen(line)+1+visibleLen(word) > width {
				lines = append(lines, line)
				line = ""
			}
			for visibleLen(word) > width {
				head, rest := splitVisible(word, width)
				lines = append(lines, head)
				word = rest
			}
			if line != "" {
				line += " "
			}
			line += word
		}
		if line != "" {
			lines = append(lines, line)
		}
	}
	style := ""
	for i, line := range lines {
		prefix := style
		for _, code := range ansiPattern.FindAllString(line, -1) {
			if code == "\x1b[0m" || code == "\x1b[m" {
				style = ""
			} else {
				style += code
			}
		}
		lines[i] = prefix + line
		if style != "" {
			lines[i] += "\x1b[0m"
		}
	}
	return lines
}

// splitVisible preserves ANSI SGR escapes and whole grapheme clusters.
func splitVisible(s string, width int) (string, string) {
	width = max(width, 1)
	used, offset := 0, 0
	for offset < len(s) {
		if loc := ansiPattern.FindStringIndex(s[offset:]); loc != nil && loc[0] == 0 {
			offset += loc[1]
			continue
		}
		segment := s[offset:]
		if loc := ansiPattern.FindStringIndex(segment); loc != nil {
			segment = segment[:loc[0]]
		}
		clusters := uniseg.NewGraphemes(segment)
		for clusters.Next() {
			cluster, cells := clusters.Str(), clusters.Width()
			if used+cells > width && used > 0 {
				return s[:offset], s[offset:]
			}
			offset += len(cluster)
			used += cells
			if used >= width {
				return s[:offset], s[offset:]
			}
		}
	}
	return s, ""
}

// text keeps wrapped continuations aligned and emits a whole message atomically.
func (t *term) text(prefix, continuation, message string) {
	if !t.unicode {
		message = asciiFallback.Replace(message)
	}
	lines := wrapText(message, max(t.width()-visibleLen(prefix)-1, 1))
	var out strings.Builder
	for i, line := range lines {
		if i > 0 {
			out.WriteString(continuation)
		} else {
			out.WriteString(prefix)
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	t.Printf("%s", out.String())
}

func (t *term) paint(code, s string) string {
	if !t.color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (t *term) Bold(s string) string   { return t.paint("1", s) }
func (t *term) Dim(s string) string    { return t.paint("90", s) }
func (t *term) Green(s string) string  { return t.paint("32", s) }
func (t *term) Red(s string) string    { return t.paint("31", s) }
func (t *term) Yellow(s string) string { return t.paint("33", s) }
func (t *term) Cyan(s string) string   { return t.paint("36", s) }

func (t *term) tinted(k tone, s string) string {
	switch k {
	case toneOK:
		return t.Green(s)
	case toneWarn:
		return t.Yellow(s)
	case toneFail:
		return t.Red(s)
	}
	return t.Cyan(s)
}

func (t *term) glyph(k tone) string {
	if t.unicode {
		return [...]string{"•", "✓", "!", "✗"}[k]
	}
	return [...]string{"-", "+", "!", "x"}[k]
}

func (t *term) rule(n int) string {
	if t.unicode {
		return strings.Repeat("─", n)
	}
	return strings.Repeat("-", n)
}

// cleanTerminalText only allows SGR color styling that the renderer itself
// uses. Other terminal controls (cursor movement, alternate screen, OSC links,
// BEL and CR) become printable text rather than actions on the user's terminal.
func cleanTerminalText(s string, allowSGR bool) string {
	var out strings.Builder
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			if loc := ansiPattern.FindStringIndex(s[i:]); loc != nil && loc[0] == 0 {
				if allowSGR {
					out.WriteString(s[i : i+loc[1]])
				}
				i += loc[1]
				continue
			}
			out.WriteString("[ESC]")
			i++
			continue
		}
		if s[i] == '\n' || s[i] == '\t' {
			out.WriteByte(s[i])
		} else if s[i] < 32 || s[i] == 127 {
			fmt.Fprintf(&out, "[0x%02X]", s[i])
		} else {
			out.WriteByte(s[i])
		}
		i++
	}
	return out.String()
}

// height returns the number of visible rows; pinning a panel larger than the
// viewport would hide logs and leave cursor positioning outside the screen.
func (t *term) height() int {
	if t.rows > 0 {
		return t.rows
	}
	if t.file != nil {
		if _, h, err := xterm.GetSize(int(t.file.Fd())); err == nil && h > 0 {
			return h
		}
	}
	return 24
}

// A pinned dashboard is rendered with the cursor at its top-left corner.
// Logs are inserted above it; repainting removes the previous frame rather
// than appending a new copy to the terminal scrollback.
func (t *term) repaintPinnedLocked() {
	if t.pinnedBox == "" {
		return
	}
	_, _ = io.WriteString(t.w, t.pinnedBox)
	if t.pinnedRows > 1 {
		_, _ = fmt.Fprintf(t.w, "\x1b[%dA", t.pinnedRows-1)
	}
	_, _ = io.WriteString(t.w, "\r")
}

// PinBox draws one fixed in-place box on supported interactive terminals.
// It returns false when a full method inventory cannot fit on screen so
// callers can use ordinary, scrollable box snapshots instead.
func (t *term) PinBox(title string, k tone, lines []string) bool {
	if !t.live || t.width() < 45 {
		return false
	}
	var buf bytes.Buffer
	frame := &term{w: &buf, color: t.color, unicode: t.unicode, columns: t.width()}
	frame.Box(title, k, lines)
	body := strings.TrimSuffix(buf.String(), "\n")
	count := strings.Count(body, "\n") + 1
	t.mu.Lock()
	defer t.mu.Unlock()
	if count > t.height()-1 {
		if t.pinnedBox != "" {
			_, _ = io.WriteString(t.w, "\r\x1b[0J")
			t.pinnedBox, t.pinnedRows = "", 0
		}
		return false
	}
	if t.progressLine != "" {
		_, _ = io.WriteString(t.w, "\r\x1b[2K")
		t.progressLine = ""
	}
	_, _ = io.WriteString(t.w, "\r\x1b[0J")
	t.pinnedBox, t.pinnedRows = body, count
	t.repaintPinnedLocked()
	return true
}

// ClearPinnedBox removes the last in-place panel before printing final
// summaries or returning to the menu, preserving all earlier log lines.
func (t *term) ClearPinnedBox() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.pinnedBox != "" {
		_, _ = io.WriteString(t.w, "\r\x1b[0J")
		t.pinnedBox, t.pinnedRows = "", 0
	}
}

// Printf writes text, fitting long rows and prompts to the current terminal.
func (t *term) Printf(format string, args ...any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	text := cleanTerminalText(fmt.Sprintf(format, args...), t.color)
	if !t.unicode {
		text = asciiFallback.Replace(text)
	}
	rows := strings.Split(text, "\n")
	for i, row := range rows {
		if visibleLen(row) < t.width() {
			continue
		}
		indent := len(row) - len(strings.TrimLeft(row, " "))
		indent = min(indent, max(t.width()/3, 1))
		padding := strings.Repeat(" ", indent)
		wrapped := wrapText(strings.TrimLeft(row, " "), max(t.width()-indent-1, 1))
		rows[i] = padding + strings.Join(wrapped, "\n"+padding)
	}
	text = strings.Join(rows, "\n")
	if t.pinnedBox != "" {
		_, _ = io.WriteString(t.w, "\r\x1b[0J")
		_, _ = io.WriteString(t.w, text)
		if !strings.HasSuffix(text, "\n") {
			_, _ = io.WriteString(t.w, "\n")
		}
		t.repaintPinnedLocked()
		return
	}
	if t.progressLine != "" {
		_, _ = io.WriteString(t.w, "\r\x1b[2K")
	}
	_, _ = io.WriteString(t.w, text)
	if t.progressLine != "" && strings.HasSuffix(text, "\n") {
		_, _ = io.WriteString(t.w, t.progressLine)
	}
}

// asciiFallback replaces the few non-ASCII symbols used in messages when the
// output is not an interactive terminal.
var asciiFallback = strings.NewReplacer("→", "->", "←", "<-", "…", "...", "·", "-")

// Println writes a line.
func (t *term) Println(s string) { t.Printf("%s\n", s) }

// uiSection is one top-level area of the app. The desktop labels and
// grouping mirror the Android tab taxonomy (Phase B2) so both front ends
// name the same things the same way: Connect, Routes, Tools, Settings.
// Route planning/targets and split tunneling belong to Routes, not to
// Settings; diagnostics belong to Tools. Menu call sites in other files
// keep their existing headings; new or regrouped menus should title
// themselves from this list via SectionHeading.
type uiSection struct {
	label  string
	detail string
}

var uiSections = []uiSection{
	{"Connect", "Mode, coverage and connection status"},
	{"Routes", "Route plan tests, route targets and split tunneling"},
	{"Tools", "Network diagnosis, DNS, CDN, fronting and ECH tests"},
	{"Settings", "Core & Protocol, Network & DNS, Identity & Backup, Appearance & App"},
}

// sectionLabels returns the top-level section labels in display order.
func sectionLabels() []string {
	labels := make([]string, len(uiSections))
	for i, section := range uiSections {
		labels[i] = section.label
	}
	return labels
}

// SectionHeading prints the banner for a top-level section, using the
// shared taxonomy detail as the subtitle when none is given. Unknown
// labels fall back to a plain Heading so callers are never blocked.
func (t *term) SectionHeading(label, subtitle string) {
	if subtitle == "" {
		for _, section := range uiSections {
			if section.label == label {
				subtitle = section.detail
				break
			}
		}
	}
	t.Heading(label, subtitle)
}

// Heading prints the program banner for a view.
func (t *term) Heading(title, subtitle string) {
	line := t.Bold(t.Cyan("ktest")) + t.Dim("  ·  ") + t.Bold(title)
	if !t.unicode {
		line = "ktest - " + title
	}
	t.Printf("\n")
	t.text("", "", line)
	if subtitle != "" {
		t.text("", "", t.Dim(subtitle))
	}
	t.Printf("%s\n", t.Dim(t.rule(min(max(visibleLen(title)+10, 44), t.width()-1))))
}

// Line prints a status line with a colored glyph.
func (t *term) Line(k tone, format string, args ...any) {
	t.text("  "+t.tinted(k, t.glyph(k))+" ", "    ", fmt.Sprintf(format, args...))
}

// Note prints a dimmed continuation line under a status line.
func (t *term) Note(format string, args ...any) {
	t.text("    ", "    ", t.Dim(fmt.Sprintf(format, args...)))
}

// Bar renders a fixed-width bar for a fraction in [0,1].
func (t *term) Bar(frac float64, width int, k tone) string {
	if frac < 0 {
		frac = 0
	}
	if frac > 1 {
		frac = 1
	}
	filled := int(frac*float64(width) + 0.5)
	on, off := "#", "."
	if t.unicode {
		on, off = "▰", "▱"
	}
	return t.tinted(k, strings.Repeat(on, filled)) + t.Dim(strings.Repeat(off, width-filled))
}

// Box prints a bordered panel.
func (t *term) Box(title string, k tone, lines []string) {
	title = cleanTerminalText(title, t.color)
	if !t.unicode {
		title = asciiFallback.Replace(title)
	}
	inner := visibleLen(title) + 2
	for _, l := range lines {
		inner = max(inner, visibleLen(cleanTerminalText(l, t.color)))
	}
	inner = min(inner, max(t.width()-5, 1))
	var wrapped []string
	for _, line := range lines {
		line = cleanTerminalText(line, t.color)
		if !t.unicode {
			line = asciiFallback.Replace(line)
		}
		wrapped = append(wrapped, wrapText(line, inner)...)
	}
	tl, tr, bl, br, h, v := "+", "+", "+", "+", "-", "|"
	if t.unicode {
		tl, tr, bl, br, h, v = "╭", "╮", "╰", "╯", "─", "│"
	}
	edge := func(s string) string { return t.tinted(k, s) }
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.progressLine != "" {
		_, _ = io.WriteString(t.w, "\r\x1b[2K")
		t.progressLine = ""
	}
	head := " " + title + " "
	if visibleLen(head)+1 > inner+2 {
		fmt.Fprintf(t.w, "%s\n", edge(tl+strings.Repeat(h, inner+2)+tr))
		wrapped = append(wrapText(t.Bold(t.tinted(k, title)), inner), wrapped...)
	} else {
		fmt.Fprintf(t.w, "%s%s%s\n", edge(tl+h), t.Bold(t.tinted(k, head)), edge(strings.Repeat(h, inner+2-visibleLen(head)-1)+tr))
	}
	for _, l := range wrapped {
		fmt.Fprintf(t.w, "%s %s%s %s\n", edge(v), l, strings.Repeat(" ", inner-visibleLen(l)), edge(v))
	}
	fmt.Fprintf(t.w, "%s\n", edge(bl+strings.Repeat(h, inner+2)+br))
}

// progress is one phase with a known number of units.
type progress struct {
	t       *term
	label   string
	total   int
	start   time.Time
	lastPct int
	drawn   bool
}

func (t *term) Progress(label string, total int) *progress {
	p := &progress{t: t, label: label, total: max(total, 1), start: time.Now(), lastPct: -1}
	p.Set(0, "")
	return p
}

// Set redraws the line in place on a terminal; elsewhere it prints at most
// every 25 percent so logs stay short.
func (p *progress) Set(done int, detail string) {
	detail = cleanTerminalText(detail, p.t.color)
	frac := min(max(float64(done)/float64(p.total), 0), 1)
	pct := int(frac*100 + 0.5)
	t := p.t
	if !t.live {
		if pct/25 == p.lastPct/25 && pct != 100 && p.lastPct >= 0 {
			return
		}
		p.lastPct = pct
		t.text("  .. ", "     ", fmt.Sprintf("%s  %3d%%  %s", p.label, pct, detail))
		return
	}
	p.lastPct = pct
	p.drawn = true
	label := fmt.Sprintf("%s  %3d%%", p.label, pct)
	if t.width() >= 80 {
		label = fmt.Sprintf("%s %s", label, t.Bar(frac, 12, toneInfo))
	}
	if detail != "" {
		label += "  " + t.Dim(detail)
	}
	line, _ := splitVisible("  "+t.Cyan(t.glyph(toneInfo))+" "+label, max(t.width()-1, 1))
	if t.color {
		line += "\x1b[0m"
	}
	t.mu.Lock()
	t.progressLine = line
	fmt.Fprintf(t.w, "\r\x1b[2K%s", line)
	t.mu.Unlock()
}

// Finish replaces the progress line by its final state.
func (p *progress) Finish(k tone, summary string) {
	t := p.t
	if t.live && p.drawn {
		t.mu.Lock()
		t.progressLine = ""
		_, _ = io.WriteString(t.w, "\r\x1b[2K")
		t.mu.Unlock()
	}
	t.Line(k, "%s  %s  %s", p.label, t.Dim(shortDur(time.Since(p.start))), summary)
}

func shortDur(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	return fmt.Sprintf("%.1fs", d.Seconds())
}
