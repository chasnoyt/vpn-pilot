package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"charm.land/lipgloss/v2"
)

// Hybrid synthesis previews (F1..F4 + F5 filter) — "Trees as base, Drawer
// embedded". The previewModel is a thin shell around a REAL model populated
// from live read-only snapshots (see liveHybridModel / model.hybridTreeNodes):
// the tree and drawer show the actual machine state, not a fixture. Only the
// LAYOUT differs between F1..F4; the data and the drawer skeleton are shared.

// hybridNodes returns the live tree built from the embedded real model.
func (m previewModel) hybridNodes() []hybridNode {
	return m.live.hybridTreeNodes()
}

func (m previewModel) hybridVS() hybridViewState {
	return hybridViewState{
		focus:        m.flowFocus,
		collapsed:    m.hybridCollapsed,
		problemsOnly: m.problemsOnly,
		lens:         m.hybridLens,
	}
}

func (m previewModel) renderHybridHero(width int, title, summary string) string {
	body := headerStyle.Render(title) + "\n" +
		truncateTail(summary, maxInt(20, width-4)) + "\n" +
		dimStyle.Render("Live data (read-only snapshot). Keys: arrows move · space expand · f problems/all · g lens (F4) · 4-7 switch")
	return boxed(" Hybrid synthesis · live ", body, borderOK, width)
}

func (m previewModel) renderHybridStatus(width int) string {
	nodes := m.hybridNodes()
	problems := 0
	for _, n := range nodes {
		if hybridHasProblem(n) {
			problems++
		}
	}
	owner := "—"
	if alias, _, ok := defaultRouteOwner(m.live.controlSnapshot); ok {
		owner = alias
	}
	filter := "all"
	if m.problemsOnly {
		filter = "problems"
	}
	probStyle := stStyleOK
	if problems > 0 {
		probStyle = lvlErrStyle
	}
	cols := []statusCol{
		{name: "OWNER", value: truncateTail(owner, 18), width: 20},
		{name: "CLIENTS", value: lvlInfoStyle.Render(fmt.Sprintf("%d", len(m.live.clients))), width: 11},
		{name: "PROBLEMS", value: probStyle.Render(fmt.Sprintf("%d", problems)), width: 12},
		{name: "FILTER", value: lvlInfoStyle.Render(filter), width: 12},
	}
	return renderStatusColumns(cols, width, lipgloss.Color("#102019"))
}

func (m previewModel) renderHybridFooterNote(width int) string {
	return dimStyle.Render(truncateTail(" One Enter meaning: engage focus — branch expands, leaf with action runs it. Tab → drawer (F1).", maxInt(10, width-2)))
}

func (m previewModel) renderHybridMasterDetail(width int) string {
	return lipgloss.JoinVertical(lipgloss.Left,
		m.renderHybridHero(width, "F1 — Master-detail (tree | drawer)",
			"Tree is the base: structure + live state. Drawer is the embedded detail of the focused node, always in view."),
		m.renderHybridStatus(width),
		renderHybridMasterDetailCore(m.hybridNodes(), m.hybridVS(), width),
		m.renderHybridFooterNote(width),
	)
}

func (m previewModel) renderHybridAccordion(width int) string {
	return lipgloss.JoinVertical(lipgloss.Left,
		m.renderHybridHero(width, "F2 — Inline accordion (single column)",
			"One column. The focused node opens its drawer in place. Works at any width; only arrows + enter needed."),
		m.renderHybridStatus(width),
		renderHybridAccordionCore(m.hybridNodes(), m.hybridVS(), width),
		m.renderHybridFooterNote(width),
	)
}

func (m previewModel) renderHybridColumns(width int) string {
	return lipgloss.JoinVertical(lipgloss.Left,
		m.renderHybridHero(width, "F3 — Drill columns (Miller / Finder style)",
			"Each Enter steps one column deeper; the rightmost column is the drawer. Backspace/left steps back."),
		m.renderHybridStatus(width),
		renderHybridColumnsCore(m.hybridNodes(), m.hybridVS(), width),
		m.renderHybridFooterNote(width),
	)
}

func (m previewModel) renderHybridLenses(width int) string {
	return lipgloss.JoinVertical(lipgloss.Left,
		m.renderHybridHero(width, "F4 — Lenses + shared drawer strip",
			"Each lens reprojects the SAME live data (Traffic/Owners/DNS/OSI). The drawer strip below stays constant: focus → facts + action."),
		m.renderHybridStatus(width),
		renderHybridLensesCore(m.hybridNodes(), m.hybridVS(), width),
		m.renderHybridFooterNote(width),
	)
}

// ---- navigation (operates on the live nodes) ------------------------------

func (m previewModel) isHybridConcept() bool {
	switch m.concept {
	case conceptHybridMasterDetail, conceptHybridAccordion, conceptHybridColumns, conceptHybridLenses:
		return true
	}
	return false
}

func (m previewModel) focusFirstProblem() previewModel {
	nodes := m.hybridNodes()
	if m.concept == conceptHybridColumns {
		top := hybridTopLevel(nodes, m.problemsOnly)
		for i, n := range top {
			if n.level >= cfgLevelWarn {
				m.flowFocus = i
				return m
			}
		}
		for i, n := range top {
			if hybridHasProblem(n) {
				m.flowFocus = i
				return m
			}
		}
		m.flowFocus = 0
		return m
	}
	rows := hybridVisibleRows(nodes, m.hybridVS())
	for i, r := range rows {
		if r.node.level >= cfgLevelWarn {
			m.flowFocus = i
			return m
		}
	}
	m.flowFocus = 0
	return m
}

func (m previewModel) toggleHybridCollapse() previewModel {
	rows := hybridVisibleRows(m.hybridNodes(), m.hybridVS())
	if len(rows) == 0 {
		return m
	}
	r := rows[clampIndex(m.flowFocus, len(rows))]
	if !r.hasKids {
		return m
	}
	if m.hybridCollapsed == nil {
		m.hybridCollapsed = map[string]bool{}
	}
	m.hybridCollapsed[r.node.id] = !m.hybridCollapsed[r.node.id]
	return m
}

func (m previewModel) hybridFocusCount() int {
	nodes := m.hybridNodes()
	if m.concept == conceptHybridColumns {
		return len(hybridTopLevel(nodes, m.problemsOnly))
	}
	return len(hybridVisibleRows(nodes, m.hybridVS()))
}

// ---- static dump for review ------------------------------------------------

var previewANSIRe = regexp.MustCompile("\x1b\\[[0-9;]*m")

func stripANSIPreview(s string) string { return previewANSIRe.ReplaceAllString(s, "") }

// DumpHybridPreviews renders every hybrid format at each width, in both filter
// states, from ONE live snapshot, ANSI-stripped, into outDir as plain .txt for
// side-by-side review without launching the interactive preview.
func DumpHybridPreviews(outDir string, widths []int) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	live := liveHybridModel()
	specs := []struct {
		name string
		c    previewConcept
	}{
		{"f1-master-detail", conceptHybridMasterDetail},
		{"f2-accordion", conceptHybridAccordion},
		{"f3-columns", conceptHybridColumns},
		{"f4-lenses", conceptHybridLenses},
	}
	for _, w := range widths {
		for _, s := range specs {
			for _, problems := range []bool{false, true} {
				m := newPreviewModel()
				m.live = live
				m.width, m.height = w, 50
				m.concept = s.c
				m.problemsOnly = problems
				m = m.focusFirstProblem()
				suffix := "all"
				if problems {
					suffix = "problems"
				}
				fn := filepath.Join(outDir, fmt.Sprintf("%s.%s.w%d.txt", s.name, suffix, w))
				if err := os.WriteFile(fn, []byte(stripANSIPreview(m.render())), 0o644); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
