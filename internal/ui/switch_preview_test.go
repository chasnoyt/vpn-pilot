package ui

import (
	"strings"
	"testing"
)

func TestSwitchPreviewGrayZoneLevel(t *testing.T) {
	if _, ok := quickSwitchLevel("6"); ok {
		t.Fatal("quickSwitchLevel(6) ok = true, want hidden old gray-zones tab")
	}
	if _, ok := quickSwitchLevel("7"); ok {
		t.Fatal("quickSwitchLevel(7) ok = true, want hidden old enum-length tab")
	}
	level, ok := quickSwitchLevel("8")
	if !ok {
		t.Fatal("quickSwitchLevel(8) ok = false, want true")
	}
	if level != switchLevelHierarchyCases {
		t.Fatalf("quickSwitchLevel(8) = %v, want hierarchy cases", level)
	}
	level, ok = quickSwitchLevel("9")
	if !ok {
		t.Fatal("quickSwitchLevel(9) ok = false, want true")
	}
	if level != switchLevelChoiceScaleCases {
		t.Fatalf("quickSwitchLevel(9) = %v, want choice-scale cases", level)
	}
	level, ok = quickSwitchLevel("0")
	if !ok {
		t.Fatal("quickSwitchLevel(0) ok = false, want true")
	}
	if level != switchLevelGuardedCases {
		t.Fatalf("quickSwitchLevel(0) = %v, want guarded cases", level)
	}
}

func TestSwitchPreviewVisibleLevelTabsSkipOldGrayZones(t *testing.T) {
	m := newSwitchPreviewModel()
	tabs := m.renderSwitchTabs(160)

	for _, want := range []string{"1 all", "5 repo fit", "8 иерархия", "9 масштаб выбора", "0 защита/ожидание"} {
		if !strings.Contains(tabs, want) {
			t.Fatalf("tabs missing %q in:\n%s", want, tabs)
		}
	}
	for _, hidden := range []string{"6 серые зоны", "7 длина enum"} {
		if strings.Contains(tabs, hidden) {
			t.Fatalf("tabs should not contain hidden %q in:\n%s", hidden, tabs)
		}
	}
}

func TestSwitchPreviewBoundaryCaseCatalogs(t *testing.T) {
	cases := []struct {
		level switchPreviewLevel
		want  []string
	}{
		{switchLevelHierarchyCases, []string{"Пограничные случаи иерархии", "Редкие expert details", "Сравнение inheritance"}},
		{switchLevelChoiceScaleCases, []string{"Пограничные случаи масштаба выбора", "Малый ordered enum", "Много/filterable actions"}},
		{switchLevelGuardedCases, []string{"Пограничные случаи protected states", "Нет prerequisite", "External owner"}},
	}
	for _, tc := range cases {
		m := newSwitchPreviewModel()
		m.level = tc.level
		catalog := m.renderSwitchCatalog(130)
		for _, want := range tc.want {
			if !strings.Contains(catalog, want) {
				t.Fatalf("level %v catalog missing %q in:\n%s", tc.level, want, catalog)
			}
		}
	}
}

func TestSwitchPreviewBoundaryRowsToggleIndependently(t *testing.T) {
	m := newSwitchPreviewModel()
	m.level = switchLevelChoiceScaleCases
	m.ensureVisibleFocus()

	if m.boundaryFocus != 0 {
		t.Fatalf("initial boundary focus = %d, want 0", m.boundaryFocus)
	}
	m.moveSwitchFocus(1)
	if m.boundaryFocus != 1 {
		t.Fatalf("boundary focus after down = %d, want 1", m.boundaryFocus)
	}
	if got := m.selectedSwitchVariant(); got != switchVariantRadioList {
		t.Fatalf("selected variant = %v, want radio list", got)
	}

	m.toggleSelectedSwitch()
	if got := m.choiceCaseStates[1]; got != 1 {
		t.Fatalf("row 1 state after toggle = %d, want 1", got)
	}
	if got := m.choiceCaseStates[0]; got != 0 {
		t.Fatalf("row 0 state after row 1 toggle = %d, want unchanged 0", got)
	}

	catalog := m.renderSwitchCatalog(130)
	if !strings.Contains(catalog, "(*) low") {
		t.Fatalf("catalog did not render toggled row example:\n%s", catalog)
	}

	m.moveSwitchFocus(1)
	if m.boundaryFocus != 2 {
		t.Fatalf("boundary focus after second down = %d, want 2", m.boundaryFocus)
	}
	if got := m.choiceCaseStates[1]; got != 1 {
		t.Fatalf("row 1 state after moving focus = %d, want preserved 1", got)
	}
}

func containsSwitchVariant(indexes []int, variant switchVariant) bool {
	for _, idx := range indexes {
		if switchVariant(idx) == variant {
			return true
		}
	}
	return false
}
