package ui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

type trackGlyphTab int

const (
	trackGlyphTabRails trackGlyphTab = iota
	trackGlyphTabRelatives
	trackGlyphTabProgress
	trackGlyphTabGuidance
	trackGlyphTabCount
)

type trackGlyphPreviewModel struct {
	width, height  int
	tab            trackGlyphTab
	focus          int
	railStates     []trackGlyphState
	relatedStates  []trackGlyphState
	progressStates []trackProgressState
}

type trackGlyphRow struct {
	name     string
	off      string
	on       string
	disabled string
	note     string
}

type trackGlyphState int

const (
	trackGlyphStateOff trackGlyphState = iota
	trackGlyphStateOn
	trackGlyphStateDisabled
)

type trackProgressKind int

const (
	trackProgressKindDeterminate trackProgressKind = iota
	trackProgressKindStatic
	trackProgressKindPhase
)

type trackProgressRenderer int

const (
	trackProgressRendererAsciiHash trackProgressRenderer = iota
	trackProgressRendererAsciiEqualsArrow
	trackProgressRendererUnicodeBlock
	trackProgressRendererUnicodeFraction
	trackProgressRendererCompactCell
	trackProgressRendererInlinePercent
	trackProgressRendererStepCount
	trackProgressRendererThreeSample
	trackProgressRendererCapacityMeter
	trackProgressRendererTaskPhaseBadge
	trackProgressRendererTaskPhaseBar
	trackProgressRendererIndeterminatePulse
	trackProgressRendererSpinnerWithLabel
)

type trackProgressRow struct {
	name     string
	kind     trackProgressKind
	renderer trackProgressRenderer
	note     string
}

type trackProgressState struct {
	percent int
	sample  int
	phase   int
}

// RunTrackGlyphPreview starts an isolated glyph gallery for switch rails and
// related terminal UI marks. It is a visual reference only.
func RunTrackGlyphPreview() error {
	p := tea.NewProgram(newTrackGlyphPreviewModel())
	_, err := p.Run()
	return err
}

func newTrackGlyphPreviewModel() trackGlyphPreviewModel {
	m := trackGlyphPreviewModel{
		width:          defaultWidth,
		height:         defaultHeight,
		railStates:     make([]trackGlyphState, len(trackRailGlyphRows())),
		relatedStates:  make([]trackGlyphState, len(trackRelatedGlyphRows())),
		progressStates: newTrackProgressStates(trackProgressRows()),
	}
	for i := range m.railStates {
		if i%2 == 0 {
			m.railStates[i] = trackGlyphStateOn
		}
	}
	for i := range m.relatedStates {
		if i%2 == 0 {
			m.relatedStates[i] = trackGlyphStateOn
		}
	}
	return m
}

func (m trackGlyphPreviewModel) Init() tea.Cmd { return nil }

func (m trackGlyphPreviewModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, tea.ClearScreen
	case tea.KeyMsg:
		switch shortcut(msg) {
		case "q", "ctrl+c", "esc":
			return m, tea.Quit
		case "1":
			m.tab = trackGlyphTabRails
			m.ensureTrackGlyphFocus()
		case "2":
			m.tab = trackGlyphTabRelatives
			m.ensureTrackGlyphFocus()
		case "3":
			m.tab = trackGlyphTabProgress
			m.ensureTrackGlyphFocus()
		case "4":
			m.tab = trackGlyphTabGuidance
			m.focus = 0
		case "tab", "]":
			m.tab = (m.tab + 1) % trackGlyphTabCount
			m.ensureTrackGlyphFocus()
		case "shift+tab", "[":
			m.tab = (m.tab + trackGlyphTabCount - 1) % trackGlyphTabCount
			m.ensureTrackGlyphFocus()
		case "up", "k":
			m.moveTrackGlyphFocus(-1)
		case "down", "j":
			m.moveTrackGlyphFocus(1)
		case "left", "h":
			m.adjustTrackGlyphValue(-1)
		case "right", "l":
			m.adjustTrackGlyphValue(1)
		case " ", "space":
			m.toggleTrackGlyphValue()
		case "d":
			m.setTrackGlyphState(trackGlyphStateDisabled)
		case "r":
			m.resetTrackGlyphValue()
		}
	}
	return m, nil
}

func (m trackGlyphPreviewModel) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	v.WindowTitle = "singbox-watchdog track glyph preview"
	return v
}

func (m trackGlyphPreviewModel) render() string {
	width := m.width
	if width <= 0 {
		width = defaultWidth
	}
	height := m.height
	if height <= 0 {
		height = defaultHeight
	}
	parts := []string{
		m.renderTrackGlyphHeader(width),
		m.renderTrackGlyphTabs(width),
	}
	switch m.tab {
	case trackGlyphTabRelatives:
		parts = append(parts, m.renderRelatedGlyphs(width))
	case trackGlyphTabProgress:
		parts = append(parts, m.renderProgressGlyphs(width))
	case trackGlyphTabGuidance:
		parts = append(parts, m.renderGlyphGuidance(width))
	default:
		parts = append(parts, m.renderRailGlyphs(width))
	}
	parts = append(parts, dimStyle.Render(" 1-4 tabs  tab/[ ] switch tab  up/down row  left/right value  space cycle  d disabled  r reset  q quit "))
	return fitFrameToWindow(lipgloss.JoinVertical(lipgloss.Left, parts...), width, height)
}

func (m trackGlyphPreviewModel) renderTrackGlyphHeader(width int) string {
	left := lipgloss.NewStyle().Bold(true).Foreground(colOK).Render(" Track glyph preview ")
	mid := dimStyle.Render("terminal symbols for rails, marks, and state hints")
	right := m.currentTrackGlyphStateLabel()
	return placeThree(width, left, mid, right)
}

func (m trackGlyphPreviewModel) renderTrackGlyphTabs(width int) string {
	names := []string{"1 Rail alternatives", "2 Related glyphs", "3 Progress bars", "4 Selection guidance"}
	parts := make([]string, 0, len(names))
	for i, name := range names {
		style := lipgloss.NewStyle().Padding(0, 1).Foreground(colDim)
		if trackGlyphTab(i) == m.tab {
			style = style.Bold(true).Background(colAccent).Foreground(lipgloss.Color("#FFFFFF"))
		}
		parts = append(parts, style.Render(name))
	}
	line := strings.Join(parts, " ")
	return padRight(clampVisibleWidth(line, width), width)
}

func (m *trackGlyphPreviewModel) ensureTrackGlyphFocus() {
	maxRows := m.currentTrackGlyphRowCount()
	if maxRows <= 0 {
		m.focus = 0
		return
	}
	if m.focus >= maxRows {
		m.focus = maxRows - 1
	}
	if m.focus < 0 {
		m.focus = 0
	}
}

func (m *trackGlyphPreviewModel) moveTrackGlyphFocus(delta int) {
	maxRows := m.currentTrackGlyphRowCount()
	if maxRows <= 0 {
		m.focus = 0
		return
	}
	m.focus = wrapIndex(m.focus+delta, maxRows)
}

func (m *trackGlyphPreviewModel) toggleTrackGlyphValue() {
	if m.tab == trackGlyphTabProgress {
		m.cycleTrackProgressValue()
		return
	}
	m.toggleTrackGlyphState()
}

func (m *trackGlyphPreviewModel) adjustTrackGlyphValue(delta int) {
	if m.tab == trackGlyphTabProgress {
		m.adjustTrackProgressValue(delta)
		return
	}
	m.adjustTrackGlyphState(delta)
}

func (m *trackGlyphPreviewModel) resetTrackGlyphValue() {
	if m.tab == trackGlyphTabProgress {
		m.resetTrackProgressValue()
		return
	}
	m.setTrackGlyphState(trackGlyphStateOff)
}

func (m *trackGlyphPreviewModel) toggleTrackGlyphState() {
	state, ok := m.currentTrackGlyphState()
	if !ok {
		return
	}
	if state == trackGlyphStateOn {
		m.setTrackGlyphState(trackGlyphStateOff)
		return
	}
	m.setTrackGlyphState(trackGlyphStateOn)
}

func (m *trackGlyphPreviewModel) adjustTrackGlyphState(delta int) {
	state, ok := m.currentTrackGlyphState()
	if !ok {
		return
	}
	states := []trackGlyphState{trackGlyphStateOff, trackGlyphStateOn, trackGlyphStateDisabled}
	idx := 0
	for i, s := range states {
		if s == state {
			idx = i
			break
		}
	}
	m.setTrackGlyphState(states[wrapIndex(idx+delta, len(states))])
}

func (m *trackGlyphPreviewModel) adjustTrackProgressValue(delta int) {
	rows := trackProgressRows()
	if m.focus < 0 || m.focus >= len(rows) || m.focus >= len(m.progressStates) {
		return
	}
	state := &m.progressStates[m.focus]
	switch rows[m.focus].kind {
	case trackProgressKindDeterminate:
		state.percent = clampTrackProgressPercent(state.percent + delta*5)
	case trackProgressKindStatic:
		state.sample = wrapIndex(state.sample+delta, len(trackProgressSampleLabels()))
	case trackProgressKindPhase:
		state.phase = wrapIndex(state.phase+delta, len(trackProgressPhaseLabels()))
	}
}

func (m *trackGlyphPreviewModel) cycleTrackProgressValue() {
	rows := trackProgressRows()
	if m.focus < 0 || m.focus >= len(rows) || m.focus >= len(m.progressStates) {
		return
	}
	state := &m.progressStates[m.focus]
	switch rows[m.focus].kind {
	case trackProgressKindDeterminate:
		state.percent = (state.percent + 25) % 125
		if state.percent > 100 {
			state.percent = 0
		}
	case trackProgressKindStatic:
		state.sample = wrapIndex(state.sample+1, len(trackProgressSampleLabels()))
	case trackProgressKindPhase:
		state.phase = wrapIndex(state.phase+1, len(trackProgressPhaseLabels()))
	}
}

func (m *trackGlyphPreviewModel) resetTrackProgressValue() {
	rows := trackProgressRows()
	if m.focus < 0 || m.focus >= len(rows) || m.focus >= len(m.progressStates) {
		return
	}
	state := &m.progressStates[m.focus]
	switch rows[m.focus].kind {
	case trackProgressKindDeterminate:
		state.percent = 0
	case trackProgressKindStatic:
		state.sample = 0
	case trackProgressKindPhase:
		state.phase = 0
	}
}

func (m *trackGlyphPreviewModel) setTrackGlyphState(state trackGlyphState) {
	switch m.tab {
	case trackGlyphTabRails:
		if m.focus >= 0 && m.focus < len(m.railStates) {
			m.railStates[m.focus] = state
		}
	case trackGlyphTabRelatives:
		if m.focus >= 0 && m.focus < len(m.relatedStates) {
			m.relatedStates[m.focus] = state
		}
	}
}

func (m trackGlyphPreviewModel) currentTrackGlyphState() (trackGlyphState, bool) {
	switch m.tab {
	case trackGlyphTabRails:
		if m.focus >= 0 && m.focus < len(m.railStates) {
			return m.railStates[m.focus], true
		}
	case trackGlyphTabRelatives:
		if m.focus >= 0 && m.focus < len(m.relatedStates) {
			return m.relatedStates[m.focus], true
		}
	}
	return trackGlyphStateOff, false
}

func (m trackGlyphPreviewModel) currentTrackGlyphRowCount() int {
	switch m.tab {
	case trackGlyphTabRails:
		return len(m.railStates)
	case trackGlyphTabRelatives:
		return len(m.relatedStates)
	case trackGlyphTabProgress:
		return len(m.progressStates)
	default:
		return 0
	}
}

func (m trackGlyphPreviewModel) currentTrackGlyphStateLabel() string {
	if m.tab == trackGlyphTabProgress {
		return m.currentTrackProgressStateLabel()
	}
	state, ok := m.currentTrackGlyphState()
	if !ok {
		return dimStyle.Render("guidance")
	}
	switch state {
	case trackGlyphStateOn:
		return stStyleOK.Render("focused on")
	case trackGlyphStateDisabled:
		return dimStyle.Render("focused disabled")
	default:
		return dimStyle.Render("focused off")
	}
}

func (m trackGlyphPreviewModel) renderRailGlyphs(width int) string {
	rows := trackRailGlyphRows()
	body := renderTrackGlyphTable(rows, width, m.railStates, m.focus)
	return boxed(" TrackGlyphAlternativesGallery ", body, borderOK, width)
}

func (m trackGlyphPreviewModel) renderRelatedGlyphs(width int) string {
	rows := trackRelatedGlyphRows()
	body := renderTrackGlyphTable(rows, width, m.relatedStates, m.focus)
	return boxed(" Related elements ", body, borderWarn, width)
}

func (m trackGlyphPreviewModel) renderProgressGlyphs(width int) string {
	rows := trackProgressRows()
	body := renderTrackProgressTable(rows, width, m.progressStates, m.focus)
	return boxed(" Progress bar variants ", body, borderWarn, width)
}

func (m trackGlyphPreviewModel) renderGlyphGuidance(width int) string {
	lines := []string{
		headerStyle.Render("Use TrackGlyph for boolean rails only"),
		"Good: one compact on/off value where a rail helps scanning.",
		"Avoid: enums, multi-select checklists, progress, or external readonly state.",
		"Progress bars are quantity, phase, or activity indicators; they are not boolean switches.",
		"",
		headerStyle.Render("Prefer semantic glyphs before decorative glyphs"),
		"Single-select enum: " + "(•) auto  ( ) manual",
		"Checklist:          " + "[✓] ac-corp  [ ] ov-work",
		"Disclosure:         " + "> advanced / v advanced",
		"Readonly observed:  " + "[ n/a ] native GUI owns state",
		"",
		headerStyle.Render("Stable width matters"),
		"Each state in the same renderer should occupy the same visible width.",
		"Example: [ OFF ] and [ ON  ] align; [off] and [enabled] do not.",
		"",
		headerStyle.Render("ASCII fallback"),
		"Unicode rails and checkmarks are acceptable only with terminalSafeGlyphs() or an ASCII fallback.",
	}
	for i := range lines {
		lines[i] = truncateTail(lines[i], maxInt(16, width-4))
	}
	return boxed(" Selection guidance ", strings.Join(lines, "\n"), borderDim, width)
}

func trackRailGlyphRows() []trackGlyphRow {
	return []trackGlyphRow{
		{"current spaced", "[ o==== OFF ]", "[ ====o ON  ]", "[ o---- OFF ]", "current rail; readable but visually noisy"},
		{"tight ascii", "[o====]", "[====o]", "[o----]", "same metaphor with less width"},
		{"hyphen rail", "[O----]", "[----O]", "[x----]", "clear in plain terminals; less switch-like"},
		{"angle rail", "<o====>", "<====o>", "<o---->", "good when square brackets already mean buttons"},
		{"dot rail", terminalSafeGlyphs("[○────]"), terminalSafeGlyphs("[────●]"), terminalSafeGlyphs("[○----]"), "clean Unicode rail with ASCII fallback"},
		{"bar fill", terminalSafeGlyphs("[▱▱▱▱]"), terminalSafeGlyphs("[▰▰▰▰]"), terminalSafeGlyphs("[░░░░]"), "reads as capacity/fill more than toggle"},
		{"text pill", "[ OFF ]", "[ ON  ]", "[ n/a ]", "best when clarity beats visual metaphor"},
		{"power mark", "[0] off", "[1] on ", "[-] off", "compact for technical settings"},
		{"radio rail", "(*) off  ( ) on", "( ) off  (*) on", "(x) off  ( ) on", "single-select language instead of track language"},
		{"button pair", "[off]  on ", " off  [on]", " off   on ", "two actions; use when labels are commands"},
		{"word state", "enabled=false", "enabled=true", "blocked=false", "best for logs and dense diagnostics"},
	}
}

func trackRelatedGlyphRows() []trackGlyphRow {
	return []trackGlyphRow{
		{"radio marks", "( ) option", "(•) option", "(-) option", "one-of-many enum selection"},
		{"check marks", "[ ] item", "[✓] item", "[-] item", "multi-select checklist; prefer checkmark over x"},
		{"focus cursor", "  row", "> row", "~ row", "which row receives keyboard input"},
		{"chevrons", "> advanced", "v advanced", ". advanced", "collapsed/expanded disclosure"},
		{"badges", "WARN route", "OK route", "N/A route", "short state token inside a row"},
		{"severity dots", "! issue", "* ok", "- muted", "cheap status mark before text"},
		{"progress bars", "[----]", "[####]", "[....]", "work amount or phase, not a boolean"},
		{"spinners", "... wait", "| wait", "- wait", "temporary activity, not a stored value"},
		{"latches", "[locked]", "[ARMED]", "[blocked]", "two-step or guarded operation state"},
		{"stepper", "< low >", "< high >", "< n/a >", "ordered enum with previous/next controls"},
		{"chips", "[dns] [tun]", "[DNS] [tun]", "[dns] [---]", "compact tag-like multi-select"},
		{"tree scope", "global", "  [✓] office", "  [-] travel", "inheritance and overrides"},
	}
}

func trackProgressRows() []trackProgressRow {
	return []trackProgressRow{
		{"AsciiHashProgressDeterminate", trackProgressKindDeterminate, trackProgressRendererAsciiHash, "fixed-width ASCII determinate bar"},
		{"AsciiEqualsArrowProgress", trackProgressKindDeterminate, trackProgressRendererAsciiEqualsArrow, "ASCII bar with moving pointer"},
		{"UnicodeBlockProgressDeterminate", trackProgressKindDeterminate, trackProgressRendererUnicodeBlock, "dense Unicode fill with ASCII fallback"},
		{"UnicodeFractionProgressDeterminate", trackProgressKindDeterminate, trackProgressRendererUnicodeFraction, "half-cell visual detail for uneven percentages"},
		{"CompactCellMeterProgress", trackProgressKindDeterminate, trackProgressRendererCompactCell, "short meter for tight columns"},
		{"InlinePercentProgressLabel", trackProgressKindDeterminate, trackProgressRendererInlinePercent, "best when the number matters more than the bar"},
		{"StepCountProgress", trackProgressKindDeterminate, trackProgressRendererStepCount, "maps percent onto a small step count"},
		{"ThreeSampleProgressStatic", trackProgressKindStatic, trackProgressRendererThreeSample, "static empty/mid/full comparison row"},
		{"CapacityMeterStatus", trackProgressKindStatic, trackProgressRendererCapacityMeter, "low/medium/high capacity without exact percent"},
		{"TaskPhaseBadgeProgress", trackProgressKindPhase, trackProgressRendererTaskPhaseBadge, "phase token without quantity"},
		{"TaskPhaseBarProgress", trackProgressKindPhase, trackProgressRendererTaskPhaseBar, "phase token paired with a bar"},
		{"IndeterminatePulseProgress", trackProgressKindPhase, trackProgressRendererIndeterminatePulse, "unknown duration; shows activity, not completion"},
		{"SpinnerWithProgressLabel", trackProgressKindDeterminate, trackProgressRendererSpinnerWithLabel, "spinner plus percent label for comparison"},
	}
}

func newTrackProgressStates(rows []trackProgressRow) []trackProgressState {
	states := make([]trackProgressState, len(rows))
	for i, row := range rows {
		states[i] = defaultTrackProgressState(row)
	}
	return states
}

func defaultTrackProgressState(row trackProgressRow) trackProgressState {
	switch row.renderer {
	case trackProgressRendererUnicodeFraction:
		return trackProgressState{percent: 45, sample: 1, phase: 1}
	case trackProgressRendererCompactCell, trackProgressRendererInlinePercent, trackProgressRendererSpinnerWithLabel:
		return trackProgressState{percent: 60, sample: 1, phase: 1}
	case trackProgressRendererThreeSample, trackProgressRendererCapacityMeter:
		return trackProgressState{percent: 50, sample: 1, phase: 1}
	default:
		return trackProgressState{percent: 50, sample: 1, phase: 1}
	}
}

func trackProgressSampleLabels() []string {
	return []string{"empty", "mid", "full"}
}

func trackProgressPhaseLabels() []string {
	return []string{"queued", "running", "done", "failed"}
}

func renderTrackGlyphTable(rows []trackGlyphRow, width int, states []trackGlyphState, focus int) string {
	inner := maxInt(20, width-4)
	nameW := minInt(18, maxInt(12, inner/5))
	liveW := minInt(23, maxInt(14, inner/5))
	offW := minInt(23, maxInt(14, inner/5))
	onW := minInt(23, maxInt(14, inner/5))
	disabledW := minInt(23, maxInt(14, inner/5))
	noteW := maxInt(12, inner-nameW-liveW-offW-onW-disabledW)
	var b strings.Builder
	b.WriteString(headerStyle.Render(
		padRight("FAMILY", nameW)+
			padRight("LIVE", liveW)+
			padRight("OFF", offW)+
			padRight("ON", onW)+
			padRight("DISABLED", disabledW)+
			"NOTE",
	) + "\n")
	for i, r := range rows {
		state := trackGlyphStateOff
		if i >= 0 && i < len(states) {
			state = states[i]
		}
		live := renderTrackGlyphLiveCell(r, state)
		line := padRight(truncateTail(r.name, nameW-1), nameW) +
			padRight(truncateTail(live, liveW-1), liveW) +
			padRight(truncateTail(dimStyle.Render(r.off), offW-1), offW) +
			padRight(truncateTail(stStyleOK.Render(r.on), onW-1), onW) +
			padRight(truncateTail(dimStyle.Render(r.disabled), disabledW-1), disabledW) +
			truncateTail(r.note, noteW)
		if i == focus {
			line = focusStyle.Render(padRight(line, inner))
		}
		b.WriteString(line + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func renderTrackGlyphLiveCell(row trackGlyphRow, state trackGlyphState) string {
	switch state {
	case trackGlyphStateOn:
		return stStyleOK.Render(row.on)
	case trackGlyphStateDisabled:
		return dimStyle.Render(row.disabled)
	default:
		return dimStyle.Render(row.off)
	}
}

func (m trackGlyphPreviewModel) currentTrackProgressStateLabel() string {
	rows := trackProgressRows()
	if m.focus < 0 || m.focus >= len(rows) || m.focus >= len(m.progressStates) {
		return dimStyle.Render("progress")
	}
	row := rows[m.focus]
	state := m.progressStates[m.focus]
	switch row.kind {
	case trackProgressKindDeterminate:
		return stStyleOK.Render(fmt.Sprintf("progress %d%%", clampTrackProgressPercent(state.percent)))
	case trackProgressKindStatic:
		labels := trackProgressSampleLabels()
		return dimStyle.Render(labels[wrapIndex(state.sample, len(labels))])
	case trackProgressKindPhase:
		labels := trackProgressPhaseLabels()
		return dimStyle.Render(labels[wrapIndex(state.phase, len(labels))])
	default:
		return dimStyle.Render("progress")
	}
}

func renderTrackProgressTable(rows []trackProgressRow, width int, states []trackProgressState, focus int) string {
	inner := maxInt(24, width-4)
	nameW := minInt(36, maxInt(22, inner/4))
	liveW := minInt(30, maxInt(20, inner/4))
	samplesW := minInt(42, maxInt(24, inner/3))
	noteW := maxInt(12, inner-nameW-liveW-samplesW)
	var b strings.Builder
	b.WriteString(headerStyle.Render(
		padRight("IMPLEMENTATION", nameW)+
			padRight("LIVE", liveW)+
			padRight("SAMPLES", samplesW)+
			"NOTE",
	) + "\n")
	for i, row := range rows {
		state := defaultTrackProgressState(row)
		if i >= 0 && i < len(states) {
			state = states[i]
		}
		live := styleTrackProgressLive(row, state, renderTrackProgressValue(row, state))
		samples := dimStyle.Render(renderTrackProgressSamples(row))
		line := padRight(truncateTail(row.name, nameW-1), nameW) +
			padRight(truncateTail(live, liveW-1), liveW) +
			padRight(truncateTail(samples, samplesW-1), samplesW) +
			truncateTail(row.note, noteW)
		if i == focus {
			line = focusStyle.Render(padRight(line, inner))
		}
		b.WriteString(line + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func styleTrackProgressLive(row trackProgressRow, state trackProgressState, live string) string {
	switch row.kind {
	case trackProgressKindDeterminate:
		percent := clampTrackProgressPercent(state.percent)
		if percent >= 100 {
			return stStyleOK.Render(live)
		}
		if percent <= 0 {
			return dimStyle.Render(live)
		}
		return live
	case trackProgressKindPhase:
		switch wrapIndex(state.phase, len(trackProgressPhaseLabels())) {
		case 2:
			return stStyleOK.Render(live)
		case 3:
			return stStyleErr.Render(live)
		default:
			return live
		}
	default:
		if wrapIndex(state.sample, len(trackProgressSampleLabels())) == 0 {
			return dimStyle.Render(live)
		}
		return live
	}
}

func renderTrackProgressSamples(row trackProgressRow) string {
	switch row.kind {
	case trackProgressKindDeterminate:
		mid := 50
		if row.renderer == trackProgressRendererUnicodeFraction {
			mid = 45
		}
		if row.renderer == trackProgressRendererCompactCell ||
			row.renderer == trackProgressRendererInlinePercent ||
			row.renderer == trackProgressRendererSpinnerWithLabel {
			mid = 60
		}
		return strings.Join([]string{
			renderTrackProgressValue(row, trackProgressState{percent: 0}),
			renderTrackProgressValue(row, trackProgressState{percent: mid}),
			renderTrackProgressValue(row, trackProgressState{percent: 100}),
		}, " | ")
	case trackProgressKindStatic:
		parts := make([]string, 0, len(trackProgressSampleLabels()))
		for i, label := range trackProgressSampleLabels() {
			parts = append(parts, label+": "+renderTrackProgressValue(row, trackProgressState{sample: i}))
		}
		return strings.Join(parts, " | ")
	case trackProgressKindPhase:
		parts := make([]string, 0, len(trackProgressPhaseLabels()))
		for i, label := range trackProgressPhaseLabels() {
			parts = append(parts, label+": "+renderTrackProgressValue(row, trackProgressState{phase: i}))
		}
		return strings.Join(parts, " | ")
	default:
		return ""
	}
}

func renderTrackProgressValue(row trackProgressRow, state trackProgressState) string {
	percent := clampTrackProgressPercent(state.percent)
	switch row.renderer {
	case trackProgressRendererAsciiHash:
		return fmt.Sprintf("%s %3d%%", asciiHashProgressBar(percent, 10), percent)
	case trackProgressRendererAsciiEqualsArrow:
		return fmt.Sprintf("%s %3d%%", asciiArrowProgressBar(percent, 10), percent)
	case trackProgressRendererUnicodeBlock:
		return fmt.Sprintf("%s %3d%%", unicodeBlockProgressBar(percent, 10), percent)
	case trackProgressRendererUnicodeFraction:
		return fmt.Sprintf("%s %3d%%", unicodeFractionProgressBar(percent, 10), percent)
	case trackProgressRendererCompactCell:
		return fmt.Sprintf("%s %3d%%", compactCellProgressBar(percent, 5), percent)
	case trackProgressRendererInlinePercent:
		return fmt.Sprintf("%3d%% route scan", percent)
	case trackProgressRendererStepCount:
		step := trackProgressStep(percent, 4)
		return fmt.Sprintf("%d/4 %s", step, asciiHashProgressBar(percent, 10))
	case trackProgressRendererThreeSample:
		switch wrapIndex(state.sample, len(trackProgressSampleLabels())) {
		case 0:
			return "[----------] empty"
		case 2:
			return "[##########] full"
		default:
			return "[#####-----] half"
		}
	case trackProgressRendererCapacityMeter:
		switch wrapIndex(state.sample, len(trackProgressSampleLabels())) {
		case 0:
			return "LOW  [##--------]"
		case 2:
			return "HIGH [########--]"
		default:
			return "MED  [#####-----]"
		}
	case trackProgressRendererTaskPhaseBadge:
		return taskPhaseBadge(state.phase)
	case trackProgressRendererTaskPhaseBar:
		return taskPhaseBar(state.phase)
	case trackProgressRendererIndeterminatePulse:
		return indeterminatePulse(state.phase)
	case trackProgressRendererSpinnerWithLabel:
		return fmt.Sprintf("%s %3d%% route scan", spinnerFrame(percent), percent)
	default:
		return ""
	}
}

func clampTrackProgressPercent(percent int) int {
	if percent < 0 {
		return 0
	}
	if percent > 100 {
		return 100
	}
	return percent
}

func asciiHashProgressBar(percent, cells int) string {
	filled := trackProgressCells(percent, cells)
	return "[" + strings.Repeat("#", filled) + strings.Repeat("-", cells-filled) + "]"
}

func asciiArrowProgressBar(percent, cells int) string {
	if cells <= 0 {
		return "[]"
	}
	percent = clampTrackProgressPercent(percent)
	if percent >= 100 {
		return "[" + strings.Repeat("=", cells) + "]"
	}
	pos := percent * (cells - 1) / 100
	return "[" + strings.Repeat("=", pos) + ">" + strings.Repeat("-", cells-pos-1) + "]"
}

func unicodeBlockProgressBar(percent, cells int) string {
	filled := trackProgressCells(percent, cells)
	return terminalSafeGlyphs("[" + strings.Repeat("█", filled) + strings.Repeat("░", cells-filled) + "]")
}

func unicodeFractionProgressBar(percent, cells int) string {
	if cells <= 0 {
		return "[]"
	}
	percent = clampTrackProgressPercent(percent)
	totalHalfCells := percent * cells * 2 / 100
	full := totalHalfCells / 2
	half := totalHalfCells % 2
	if full > cells {
		full = cells
		half = 0
	}
	empty := cells - full - half
	return terminalSafeGlyphs("[" + strings.Repeat("█", full) + strings.Repeat("▌", half) + strings.Repeat("░", empty) + "]")
}

func compactCellProgressBar(percent, cells int) string {
	filled := trackProgressCells(percent, cells)
	return terminalSafeGlyphs(strings.Repeat("▰", filled) + strings.Repeat("▱", cells-filled))
}

func trackProgressCells(percent, cells int) int {
	if cells <= 0 {
		return 0
	}
	filled := (clampTrackProgressPercent(percent)*cells + 50) / 100
	if filled < 0 {
		return 0
	}
	if filled > cells {
		return cells
	}
	return filled
}

func trackProgressStep(percent, steps int) int {
	if steps <= 0 {
		return 0
	}
	return (clampTrackProgressPercent(percent) * steps) / 100
}

func taskPhaseBadge(phase int) string {
	switch wrapIndex(phase, len(trackProgressPhaseLabels())) {
	case 0:
		return "[WAIT] queued"
	case 1:
		return "[RUN ] running"
	case 2:
		return "[DONE] done"
	default:
		return "[FAIL] failed"
	}
}

func taskPhaseBar(phase int) string {
	switch wrapIndex(phase, len(trackProgressPhaseLabels())) {
	case 0:
		return "[----------] WAIT"
	case 1:
		return "[#####-----] RUN"
	case 2:
		return "[##########] DONE"
	default:
		return "[!!!!------] FAIL"
	}
}

func indeterminatePulse(phase int) string {
	switch wrapIndex(phase, len(trackProgressPhaseLabels())) {
	case 0:
		return "[.   ] queued"
	case 1:
		return "[..  ] running"
	case 2:
		return "[....] done"
	default:
		return "[!!!!] failed"
	}
}

func spinnerFrame(percent int) string {
	frames := []string{"|", "/", "-", "\\"}
	return frames[wrapIndex(clampTrackProgressPercent(percent)/25, len(frames))]
}
