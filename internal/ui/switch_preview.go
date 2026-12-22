package ui

import (
	"fmt"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

type switchVariant int

const (
	switchVariantBoolTrack switchVariant = iota
	switchVariantSegmentedEnum
	switchVariantTriStateCycle
	switchVariantDraftCommit
	switchVariantArmedConfirm
	switchVariantDependencyGate
	switchVariantDisclosure
	switchVariantWizardRadioCycle
	switchVariantWizardBracketCycle
	switchVariantWizardChecklistOrder
	switchVariantRadioList
	switchVariantDropdownMenu
	switchVariantButtonPair
	switchVariantToggleChips
	switchVariantRowWithDescription
	switchVariantTrafficLight
	switchVariantStepperEnum
	switchVariantCommandPalette
	switchVariantHotkeyLegend
	switchVariantReadonlyMirror
	switchVariantProgressGate
	switchVariantNestedScopeTree
)

type switchVariantSpec struct {
	name           string
	short          string
	principle      string
	implementation string
	visual         string
	interaction    string
	reproduce      string
	use            string
}

type switchPreviewLevel int

const (
	switchLevelAll switchPreviewLevel = iota
	switchLevelStateModel
	switchLevelRendererShape
	switchLevelInteraction
	switchLevelRepoFit
	switchLevelGrayZones
	switchLevelEnumLengthCases
	switchLevelHierarchyCases
	switchLevelChoiceScaleCases
	switchLevelGuardedCases
	switchLevelCount
)

type switchDecision int

const (
	switchDecisionCandidate switchDecision = iota
	switchDecisionKeep
	switchDecisionExclude
)

type switchCheckRow struct {
	label   string
	detail  string
	checked bool
}

type switchGrayZoneSpec struct {
	title    string
	question string
	variants []switchVariant
	bias     string
	resolve  string
}

type switchBoundaryCase struct {
	name        string
	variant     switchVariant
	examples    []string
	prefer      string
	countercase string
}

type switchPreviewModel struct {
	width, height int
	focus         int
	boundaryFocus int
	level         switchPreviewLevel
	decisions     []switchDecision

	boolOn          bool
	enumIndex       int
	triIndex        int
	draftApplied    bool
	draftValue      bool
	armed           bool
	dependencyReady bool
	gatedOn         bool
	disclosureOpen  bool
	disclosureOn    bool

	wizardRadioIndex    int
	wizardBracketIndex  int
	wizardFocus         int
	wizardRows          []switchCheckRow
	radioListIndex      int
	dropdownIndex       int
	dropdownOpen        bool
	chipFocus           int
	chips               []bool
	trafficIndex        int
	stepperIndex        int
	commandIndex        int
	enumCaseStates      []int
	hierarchyCaseStates []int
	choiceCaseStates    []int
	guardedCaseStates   []int

	lastAction string
}

var switchVariantSpecs = []switchVariantSpec{
	{
		name:           "BoolTrackSwitchImmediate",
		short:          "single bool, immediate commit",
		principle:      "One boolean field is the source of truth. Input flips the value immediately.",
		implementation: "state bool; render text pill from state; on space call onChange(!state).",
		visual:         "Compact [ ON ] / [ OFF ] text pill without o==== rail glyphs.",
		interaction:    "space toggles; left/right also set off/on.",
		reproduce:      "Use when the setting is reversible and does not need validation or Apply.",
		use:            "Simple visibility, compact mode, show logs, no-doctor preview.",
	},
	{
		name:           "SegmentedEnumSwitchExclusive",
		short:          "enum index, exactly one option",
		principle:      "A small enum behaves like a switch when only one mode can be active.",
		implementation: "state int index; options []string; arrows change index; render selected segment.",
		visual:         "Inline segmented control with colored selected segment.",
		interaction:    "left/right moves selection; space cycles forward.",
		reproduce:      "Use for direct/via/block, auto/manual, compact/full, or profile policy modes.",
		use:            "Mutually exclusive routing modes where hidden menu choices would slow the user.",
	},
	{
		name:           "TriStateCycleSwitchFiniteEnum",
		short:          "finite enum cycle: off/auto/on",
		principle:      "Three known states fit a switch when the middle state has a precise meaning.",
		implementation: "state enum; order []state; next/prev functions wrap around the finite list.",
		visual:         "Three stops with the active stop highlighted and all other stops dimmed.",
		interaction:    "space cycles; left/right moves previous/next.",
		reproduce:      "Use only when each state label is short and self-explanatory.",
		use:            "Policy inherited/disabled/enforced, doctor level, startup behavior.",
	},
	{
		name:           "DraftCommitSwitchAppliedAndDraft",
		short:          "draft value separate from applied value",
		principle:      "The UI edits a draft first, then commits it with an explicit Apply action.",
		implementation: "state applied bool + draft bool; dirty = applied != draft; Apply copies draft.",
		visual:         "Shows applied -> draft, plus a dirty marker when the values diverge.",
		interaction:    "space edits draft; a applies; r resets draft back to applied.",
		reproduce:      "Use when toggling affects generated config, routes, or another expensive boundary.",
		use:            "Config changes, profile policy changes, actions that need validation before save.",
	},
	{
		name:           "ArmedConfirmSwitchTwoStepLatch",
		short:          "двухшаговая защёлка для рискованных действий",
		principle:      "Первый ввод взводит контрол; второй явный confirm выполняет действие.",
		implementation: "state value bool + armed bool; space взводит; enter подтверждает; c/esc отменяет.",
		visual:         "Обычное состояние locked. Armed-состояние меняет цвет и показывает confirm key.",
		interaction:    "space взводит; enter подтверждает; c или esc отменяет.",
		reproduce:      "Использовать для destructive/disruptive one-shot операций, не для обычных настроек.",
		use:            "Отключение адаптера, очистка generated artifact, сброс discovery cache.",
	},
	{
		name:           "DependencyGateSwitchDisabledReason",
		short:          "disabled child с явной зависимостью",
		principle:      "Дочерний switch видим, но disabled, пока prerequisite не выполнен.",
		implementation: "state enabled bool + dependency bool; guard onChange и render reason.",
		visual:         "Disabled-стиль держит стабильный layout, причина показана в той же строке.",
		interaction:    "d переключает dependency в preview; space toggles child только когда ready.",
		reproduce:      "Использовать, когда скрытие контрола сделает непонятным требуемое исправление.",
		use:            "Client route включается только при существующем target; port route ждёт proxy ready.",
	},
	{
		name:           "DisclosureSwitchParentControlsChildren",
		short:          "parent switch раскрывает управляемые children",
		principle:      "Верхний switch включает advanced section и управляет видимостью children.",
		implementation: "state parent bool + open bool; render children только когда open или enabled.",
		visual:         "Chevron open/closed label плюс вложенные child switches.",
		interaction:    "space toggles parent; enter открывает/закрывает details.",
		reproduce:      "Использовать, когда details имеют смысл только после high-level выбора.",
		use:            "Advanced DNS override, экспертные routing rules, optional conflict diagnostics.",
	},
	{
		name:           "WizardRadioCyclePickerInline",
		short:          "wizard inline radio picker: (o) option",
		principle:      "A focused form row cycles through mutually exclusive options.",
		implementation: "wizard sbField/options or editOutbounds; idx int; left/space/right wraps idx.",
		visual:         "Exact wizard style: (•) auto  ( ) manual, aligned inside a form row.",
		interaction:    "space/right next; left previous; enter commits the whole form step.",
		reproduce:      "Use for wizard fields where a small enum sits next to text inputs.",
		use:            "config_mode, tun_strict_route, cleanup, routing outbound picker.",
	},
	{
		name:           "WizardBracketCycleSelectInline",
		short:          "wizard bracket picker: [user] master cli",
		principle:      "The selected enum value is bracketed while alternatives remain plain text.",
		implementation: "customField.options []string + optIdx; render selected as [value].",
		visual:         "Dense and text-native; cheaper than radio marks when rows are already form-like.",
		interaction:    "right/space cycles forward; left cycles back.",
		reproduce:      "Use for custom wizard fields where there are many rows and little horizontal room.",
		use:            "run_by user/master/cli and type tunnel/proxy in the custom client form.",
	},
	{
		name:           "WizardChecklistWithOrder",
		short:          "checkbox list with reorderable rows",
		principle:      "The selection is a checklist, but row order is also part of the saved value.",
		implementation: "[]row{name, checked}; space flips checked; shift+up/down swaps row positions.",
		visual:         "Wizard profile editor style: [✓] client with the focused row prefixed.",
		interaction:    "space toggles; left/right changes focus in preview; shift+up/down reorders.",
		reproduce:      "Use when users choose members and the order has runtime meaning.",
		use:            "Profile member list where generated outbound order follows user order.",
	},
	{
		name:           "RadioListSingleSelectVertical",
		short:          "вертикальный radio list для читаемых вариантов",
		principle:      "Выбран один вариант, но каждому варианту нужно место под описание.",
		implementation: "state selected int; rows []option; up/down или left/right меняет selected.",
		visual:         "Один вариант на строку: (*) label плюс dim explanation.",
		interaction:    "left/right меняет selected в preview; enter принимает выбор.",
		reproduce:      "Использовать, когда enum values требуют пояснения или warnings.",
		use:            "Default profile picker, пояснения cleanup policy, выбор conflict mode.",
	},
	{
		name:           "DropdownMenuPickerCollapsedOpen",
		short:          "collapsed value, открывающее короткое menu",
		principle:      "Экран держит одну compact row, пока пользователь не откроет picker.",
		implementation: "state selected int + open bool; enter toggles menu; arrows меняют selected.",
		visual:         "Closed row показывает value; open state рисует небольшой stacked option menu.",
		interaction:    "enter открывает/закрывает; left/right меняет option; space циклит.",
		reproduce:      "Использовать, когда choices вторичны и не должны занимать horizontal space по умолчанию.",
		use:            "Theme, log level, profile, route target при длинном списке.",
	},
	{
		name:           "ToggleButtonPairBinary",
		short:          "two buttons as one binary control",
		principle:      "Binary state is represented as two adjacent commands.",
		implementation: "state bool; render [ ON ] [ off ]; pressing either side sets a value.",
		visual:         "More command-like than a rail; useful when labels are verbs.",
		interaction:    "space toggles; left/right sets off/on.",
		reproduce:      "Use when each side reads like a command rather than a property.",
		use:            "Enable/disable, allow/block, include/exclude.",
	},
	{
		name:           "ToggleChipMultiSelectWrap",
		short:          "multi-select chips with wrap-friendly labels",
		principle:      "Several independent flags are shown as compact chips.",
		implementation: "[]bool + focus index; selected chips use stronger background.",
		visual:         "Small bracketed chips that can wrap across terminal width.",
		interaction:    "left/right chooses chip; space toggles focused chip.",
		reproduce:      "Use for short independent tags where checkbox rows are too tall.",
		use:            "Columns visible, route match sources, diagnostics layers.",
	},
	{
		name:           "RowSwitchWithDescription",
		short:          "full row switch with title and explanation",
		principle:      "A boolean needs a human-readable title, current state, and consequence.",
		implementation: "state bool; render a row with title, switch, detail, optional warning.",
		visual:         "Form/settings row: label left, switch right, explanation below.",
		interaction:    "space toggles; left/right sets off/on.",
		reproduce:      "Use in settings screens where a compact rail would hide meaning.",
		use:            "strict_route, cleanup, auto_bootstrap, ownership alerts.",
	},
	{
		name:           "TrafficLightEnumSwitch",
		short:          "three-state status selector: red/yellow/green",
		principle:      "Enum values map to severity or health colors.",
		implementation: "state enum index; render colored badge set; arrows move between levels.",
		visual:         "OK/WARN/FAIL choices with semantic colors instead of neutral segments.",
		interaction:    "space cycles; left/right moves level.",
		reproduce:      "Use only when color meaning is stable and text labels remain visible.",
		use:            "Alert level filters, diagnostic severity thresholds, route health overrides.",
	},
	{
		name:           "StepperEnumSwitchCounter",
		short:          "enum как previous/value/next stepper",
		principle:      "Выбранное value стоит между decrement и increment controls.",
		implementation: "state int; left decrement; right increment; render < value >.",
		visual:         "Компактный формат для ordered enums и numeric-like modes.",
		interaction:    "left/right делает step; space шагает вперёд.",
		reproduce:      "Использовать, когда порядок важнее, чем видеть все choices сразу.",
		use:            "Retry level, log retention tier, polling interval preset.",
	},
	{
		name:           "CommandPaletteSwitchFilteredList",
		short:          "single-select command palette row",
		principle:      "Switch может быть выбранной командой из filterable list.",
		implementation: "query string + selected index; enter принимает selected command.",
		visual:         "Filter prompt над focused list; selected command подсвечена.",
		interaction:    "space/right двигает selection в preview; enter принимает.",
		reproduce:      "Использовать, когда choices многочисленны или пользователь мыслит action name.",
		use:            "Выбор route target, command actions, profile switcher.",
	},
	{
		name:           "HotkeyToggleLegendSwitch",
		short:          "switch exposed as a stable keyboard legend",
		principle:      "The visible control is the shortcut plus its current state.",
		implementation: "state bool; key handler owns toggling; legend re-renders from state.",
		visual:         "Looks like [f12] perf ON, optimized for power-user surfaces.",
		interaction:    "space toggles in preview; real component would bind its named shortcut.",
		reproduce:      "Use for global dashboard toggles that must remain discoverable.",
		use:            "Perf overlay, log follow mode, diagnostics overlay.",
	},
	{
		name:           "ReadonlyMirrorSwitchStatusOnly",
		short:          "switch shape для зеркала external state",
		principle:      "Контрол выглядит как switch, но не меняет state, потому что owner внешний.",
		implementation: "state observed bool + readonly reason; key handler отказывает в mutation.",
		visual:         "Dim locked switch с source text; affordance сохранён, action заблокирован.",
		interaction:    "space сообщает readonly в preview.",
		reproduce:      "Использовать, когда UI наблюдает state, но не должен спорить с external owners.",
		use:            "OS route/DNS ownership monitors, native VPN GUI state, service-managed flags.",
	},
	{
		name:           "ProgressGateSwitchAsync",
		short:          "switch с pending/working visual state",
		principle:      "Toggle запускает async work, поэтому контрол показывает pending до committed state.",
		implementation: "state bool + pending bool; повторный input disabled до result event.",
		visual:         "State pill плюс pending marker и короткий operation label.",
		interaction:    "space toggles preview state; реальный UI ждёт event.",
		reproduce:      "Использовать, когда background command должен завершиться до true-value.",
		use:            "Refresh discovery, run doctor, apply one-shot control action.",
	},
	{
		name:           "NestedScopeTreeSwitch",
		short:          "tree из parent и child scoped toggles",
		principle:      "Parent scope и child overrides видны вместе.",
		implementation: "parent bool + expanded bool + child []bool; child state может override parent.",
		visual:         "Indented tree с parent row и child checkboxes.",
		interaction:    "enter expands/collapses; space toggles parent.",
		reproduce:      "Использовать, когда пользователю нужно понять inheritance и local overrides.",
		use:            "Global/profile/route-scope settings, per-profile diagnostics.",
	},
}

var switchGrayZones = []switchGrayZoneSpec{
	{
		title:    "Длина enum-значений",
		question: "Для 3-4 enum values когда inline radio лучше segmented control?",
		variants: []switchVariant{
			switchVariantWizardRadioCycle,
			switchVariantSegmentedEnum,
		},
		bias:    "2 значения уже закреплены за inline radio; 5+ значений закреплены за stepper.",
		resolve: "Сравнить short/medium/long labels и выбрать порог длины строки для segmented.",
	},
	{
		title:    "Иерархия vs disclosure",
		question: "Когда parent/child UI показывать disclosure-строкой, а когда видимым scope tree?",
		variants: []switchVariant{
			switchVariantDisclosure,
			switchVariantNestedScopeTree,
		},
		bias:    "Уже выбранный вкус: chevrons и tree scope; граница между hidden details и visible inheritance открыта.",
		resolve: "Disclosure для optional details; tree scope когда нужно сравнивать inheritance/overrides.",
	},
	{
		title:    "Масштаб выбора",
		question: "Где граница между stepper, radio list, dropdown и command palette?",
		variants: []switchVariant{
			switchVariantStepperEnum,
			switchVariantRadioList,
			switchVariantDropdownMenu,
			switchVariantCommandPalette,
		},
		bias:    "Уже выбранный вкус: stepper для small ordered enum, command palette для длинных filtered choices.",
		resolve: "Решить, остаются ли у dropdown и vertical radio list свои предпочтительные ниши.",
	},
	{
		title:    "Защищённые или отложенные действия",
		question: "Когда показывать disabled dependency, armed confirm, readonly mirror или async progress gate?",
		variants: []switchVariant{
			switchVariantDependencyGate,
			switchVariantReadonlyMirror,
			switchVariantProgressGate,
		},
		bias:    "Armed confirm уже закреплён для risky user action.",
		resolve: "Для оставшихся выбирать по ownership: unavailable dependency, external owner или background command.",
	},
}

// RunSwitchPreview starts an isolated switch-component gallery. It is a UX
// preview only: no config is read, generated, or saved.
func RunSwitchPreview() error {
	p := tea.NewProgram(newSwitchPreviewModel())
	_, err := p.Run()
	return err
}

func newSwitchPreviewModel() switchPreviewModel {
	m := switchPreviewModel{
		width:              defaultWidth,
		height:             defaultHeight,
		boolOn:             true,
		enumIndex:          1,
		triIndex:           1,
		draftApplied:       true,
		draftValue:         false,
		dependencyReady:    false,
		gatedOn:            false,
		disclosureOpen:     true,
		disclosureOn:       true,
		wizardRadioIndex:   0,
		wizardBracketIndex: 0,
		wizardRows: []switchCheckRow{
			{label: "ac-corp", detail: "Cisco adapter", checked: true},
			{label: "ov-work", detail: "OpenVPN adapter", checked: false},
			{label: "karing-sg", detail: "SOCKS proxy", checked: true},
			{label: "v2rayn-local", detail: "local proxy", checked: false},
		},
		radioListIndex:      1,
		dropdownIndex:       0,
		chips:               []bool{true, false, true, false},
		trafficIndex:        1,
		stepperIndex:        2,
		commandIndex:        1,
		enumCaseStates:      make([]int, len(enumLengthBoundaryCases())),
		hierarchyCaseStates: make([]int, len(hierarchyBoundaryCases())),
		choiceCaseStates:    make([]int, len(choiceScaleBoundaryCases())),
		guardedCaseStates:   make([]int, len(guardedBoundaryCases())),
		lastAction:          "Select a variant, then use the keys below.",
	}
	m.decisions = make([]switchDecision, len(switchVariantSpecs))
	return m
}

func (m switchPreviewModel) Init() tea.Cmd { return nil }

func (m switchPreviewModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, tea.ClearScreen
	case tea.KeyMsg:
		key := shortcut(msg)
		if lvl, ok := quickSwitchLevel(key); ok {
			m.level = lvl
			m.ensureVisibleFocus()
			m.lastAction = "Level: " + switchLevelName(m.level) + "."
			return m, nil
		}
		switch key {
		case "q", "ctrl+c":
			return m, tea.Quit
		case "esc":
			if m.armed {
				m.armed = false
				m.lastAction = "ArmedConfirmSwitchTwoStepLatch canceled."
				return m, nil
			}
			return m, tea.Quit
		case "home":
			m.focusFirstVisible()
			m.lastAction = "Focused " + m.selectedSwitchName() + "."
		case "end":
			m.focusLastVisible()
			m.lastAction = "Focused " + m.selectedSwitchName() + "."
		case "pgup":
			m.moveSwitchFocus(-8)
		case "pgdown", "pgdn":
			m.moveSwitchFocus(8)
		case "tab", "down", "j", "]":
			m.moveSwitchFocus(1)
		case "shift+tab", "up", "k", "[":
			m.moveSwitchFocus(-1)
		case "shift+up":
			m.reorderSelectedSwitch(-1)
		case "shift+down":
			m.reorderSelectedSwitch(1)
		case "+", "=":
			m.setFocusedDecision(switchDecisionKeep)
		case "x":
			m.setFocusedDecision(switchDecisionExclude)
		case "u":
			m.setFocusedDecision(switchDecisionCandidate)
		case " ", "space":
			m.toggleSelectedSwitch()
		case "left", "h":
			m.adjustSelectedSwitch(-1)
		case "right", "l":
			m.adjustSelectedSwitch(1)
		case "enter":
			m.enterSelectedSwitch()
		case "a":
			m.applyDraftSwitch()
		case "r":
			m.resetDraftSwitch()
		case "d":
			m.dependencyReady = !m.dependencyReady
			if !m.dependencyReady {
				m.gatedOn = false
			}
			m.lastAction = "Dependency in DependencyGateSwitchDisabledReason is now " + boolWord(m.dependencyReady) + "."
		case "c":
			if m.armed {
				m.armed = false
				m.lastAction = "ArmedConfirmSwitchTwoStepLatch canceled."
			}
		}
	}
	return m, nil
}

func (m switchPreviewModel) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	v.WindowTitle = "singbox-watchdog switch component preview"
	return v
}

func (m switchPreviewModel) render() string {
	width := m.width
	if width <= 0 {
		width = defaultWidth
	}
	height := m.height
	if height <= 0 {
		height = defaultHeight
	}
	body := lipgloss.JoinVertical(lipgloss.Left,
		m.renderSwitchHeader(width),
		m.renderSwitchTabs(width),
		m.renderSwitchBody(width),
		m.renderSwitchHelp(width),
	)
	return fitFrameToWindow(body, width, height)
}

func (m switchPreviewModel) renderSwitchHeader(width int) string {
	left := lipgloss.NewStyle().Bold(true).Foreground(colOK).Render(" Switch component preview ")
	mid := dimStyle.Render("visual families + reproducible state model")
	right := lvlWarnStyle.Render("mock only")
	return placeThree(width, left, mid, right)
}

func (m switchPreviewModel) renderSwitchTabs(width int) string {
	idx := clampIndex(m.focus, len(switchVariantSpecs))
	spec := switchVariantSpecs[idx]
	levels := switchVisibleLevels()
	levelParts := make([]string, 0, len(levels))
	for _, i := range levels {
		label := fmt.Sprintf("%s %s", switchLevelKey(i), switchLevelName(i))
		style := lipgloss.NewStyle().Padding(0, 1).Foreground(colDim)
		if i == m.level {
			style = style.Bold(true).Background(colAccent).Foreground(lipgloss.Color("#FFFFFF"))
		}
		levelParts = append(levelParts, style.Render(label))
	}
	levelLine := strings.Join(levelParts, " ")
	current := fmt.Sprintf(" level %s  variant %02d/%02d  %s  |  %s",
		switchLevelName(m.level), idx+1, len(switchVariantSpecs), spec.name, spec.short)
	return lipgloss.JoinVertical(lipgloss.Left,
		padRight(clampVisibleWidth(levelLine, maxInt(1, width)), width),
		lipgloss.NewStyle().
			Width(width).
			Background(lipgloss.Color("#101820")).
			Render(padRight(clampVisibleWidth(current, maxInt(1, width)), width)),
	)
}

func (m switchPreviewModel) renderSwitchBody(width int) string {
	if width >= 126 {
		leftW := (width * 62) / 100
		rightW := width - leftW - 2
		detail := lipgloss.JoinHorizontal(lipgloss.Top,
			lipgloss.NewStyle().Width(leftW).Render(m.renderSwitchDetail(leftW)),
			"  ",
			lipgloss.NewStyle().Width(rightW).Render(m.renderSwitchStatePanel(rightW)),
		)
		return lipgloss.JoinVertical(lipgloss.Left,
			m.renderSwitchCatalog(width),
			detail,
		)
	}
	return lipgloss.JoinVertical(lipgloss.Left,
		m.renderSwitchCatalog(width),
		m.renderSwitchDetail(width),
		m.renderSwitchStatePanel(width),
	)
}

func (m switchPreviewModel) renderSwitchCatalog(width int) string {
	switch m.level {
	case switchLevelGrayZones:
		return m.renderSwitchGrayZoneCatalog(width)
	case switchLevelEnumLengthCases:
		return m.renderEnumLengthCaseCatalog(width)
	case switchLevelHierarchyCases:
		return m.renderHierarchyCaseCatalog(width)
	case switchLevelChoiceScaleCases:
		return m.renderChoiceScaleCaseCatalog(width)
	case switchLevelGuardedCases:
		return m.renderGuardedCaseCatalog(width)
	}

	inner := maxInt(20, width-4)
	var b strings.Builder

	nameW := minInt(38, maxInt(22, inner/3))
	viewW := minInt(38, maxInt(20, inner/4))
	stateW := minInt(25, maxInt(15, inner/5))
	decisionW := 10
	principleW := maxInt(12, inner-4-decisionW-nameW-viewW-stateW)
	if inner < 92 {
		nameW = minInt(36, maxInt(18, inner/2))
		viewW = maxInt(16, inner-8-nameW)
		stateW = 0
		decisionW = 0
		principleW = 0
	}

	if inner >= 92 {
		b.WriteString(headerStyle.Render(
			padRight("#", 4)+
				padRight("DECISION", decisionW)+
				padRight("COMPONENT", nameW)+
				padRight("LIVE VIEW", viewW)+
				padRight("STATE", stateW)+
				"PRINCIPLE",
		) + "\n")
	} else {
		b.WriteString(headerStyle.Render(padRight("#", 4)+padRight("COMPONENT", nameW)+"LIVE VIEW") + "\n")
	}

	visible := m.visibleSwitchIndexes()
	for row, idx := range visible {
		spec := switchVariantSpecs[idx]
		line := padRight(strconv.Itoa(row+1), 4)
		if inner >= 92 {
			line += padRight(m.renderDecisionLabel(idx), decisionW)
		}
		line +=
			padRight(truncateTail(spec.name, nameW-1), nameW) +
				padRight(truncateTail(firstLine(m.renderSwitchVisual(switchVariant(idx), false)), viewW-1), viewW)
		if inner >= 92 {
			line += padRight(truncateTail(m.switchStateSummary(switchVariant(idx)), stateW-1), stateW) +
				truncateTail(spec.short, principleW)
		}
		if idx == m.focus {
			line = focusStyle.Render(padRight(line, inner))
		}
		b.WriteString(line + "\n")
	}
	title := " Switch variants: " + switchLevelName(m.level) + " "
	return boxed(title, strings.TrimRight(b.String(), "\n"), borderOK, width)
}

func (m switchPreviewModel) renderSwitchGrayZoneCatalog(width int) string {
	inner := maxInt(20, width-4)
	var b strings.Builder

	nameW := minInt(36, maxInt(22, inner/3))
	viewW := minInt(34, maxInt(18, inner/4))
	stateW := minInt(24, maxInt(14, inner/5))
	decisionW := 10
	labelW := 7
	noteW := maxInt(12, inner-labelW-decisionW-nameW-viewW-stateW)
	if inner < 100 {
		nameW = minInt(34, maxInt(18, inner/2))
		viewW = maxInt(16, inner-labelW-nameW-2)
		stateW = 0
		decisionW = 0
		noteW = 0
	}

	for zoneIdx, zone := range switchGrayZones {
		if zoneIdx > 0 {
			b.WriteString("\n")
		}
		title := fmt.Sprintf("%d. %s", zoneIdx+1, zone.title)
		b.WriteString(headerStyle.Render(title) + "\n")
		b.WriteString(dimStyle.Render(truncateTail(zone.question, inner)) + "\n")
		b.WriteString(dimStyle.Render(truncateTail(zone.resolve, inner)) + "\n")
		if inner >= 100 {
			b.WriteString(headerStyle.Render(
				padRight("#", labelW)+
					padRight("РЕШЕНИЕ", decisionW)+
					padRight("КОМПОНЕНТ", nameW)+
					padRight("ЖИВОЙ ВИД", viewW)+
					padRight("СОСТОЯНИЕ", stateW)+
					"КОГДА ВЫБИРАТЬ",
			) + "\n")
		} else {
			b.WriteString(headerStyle.Render(padRight("#", labelW)+padRight("COMPONENT", nameW)+"LIVE VIEW") + "\n")
		}
		for candidateIdx, variant := range zone.variants {
			idx := int(variant)
			if idx < 0 || idx >= len(switchVariantSpecs) {
				continue
			}
			spec := switchVariantSpecs[idx]
			label := fmt.Sprintf("%d.%d", zoneIdx+1, candidateIdx+1)
			line := padRight(label, labelW)
			if inner >= 100 {
				line += padRight(m.renderDecisionLabel(idx), decisionW)
			}
			line += padRight(truncateTail(spec.name, nameW-1), nameW) +
				padRight(truncateTail(firstLine(m.renderSwitchVisual(variant, false)), viewW-1), viewW)
			if inner >= 100 {
				line += padRight(truncateTail(m.switchStateSummary(variant), stateW-1), stateW) +
					truncateTail(spec.use, noteW)
			}
			if idx == m.focus {
				line = focusStyle.Render(padRight(line, inner))
			}
			b.WriteString(line + "\n")
		}
	}

	return boxed(" Switch variants: серые зоны по группам ", strings.TrimRight(b.String(), "\n"), borderOK, width)
}

func (m switchPreviewModel) renderEnumLengthCaseCatalog(width int) string {
	return renderSwitchBoundaryTable(" Пограничные случаи длины enum ", enumLengthBoundaryCases(), m.boundaryStatesForLevel(switchLevelEnumLengthCases), m.boundaryFocus, width)
}

func enumLengthBoundaryCases() []switchBoundaryCase {
	return []switchBoundaryCase{
		{
			name:    "3 коротких values",
			variant: switchVariantWizardRadioCycle,
			examples: []string{
				renderWizardRadioSwitch([]string{"direct", "via", "block"}, 1),
				renderWizardRadioSwitch([]string{"direct", "via", "block"}, 2),
			},
			prefer:      "radio",
			countercase: "тот же short enum; сравнить scan speed с segmented",
		},
		{
			name:    "3 коротких values",
			variant: switchVariantSegmentedEnum,
			examples: []string{
				renderSegmentSwitch([]string{"direct", "via", "block"}, 1),
				renderSegmentSwitch([]string{"direct", "via", "block"}, 2),
			},
			prefer:      "segmented",
			countercase: "тот же short enum; сравнить вес выбранного сегмента",
		},
		{
			name:    "3 средних values",
			variant: switchVariantWizardRadioCycle,
			examples: []string{
				renderWizardRadioSwitch([]string{"proxy-only", "route-all", "bypass-lan"}, 1),
				renderWizardRadioSwitch([]string{"proxy-only", "route-all", "bypass-lan"}, 2),
			},
			prefer:      "radio",
			countercase: "тот же medium enum; проверить переносы и читаемость",
		},
		{
			name:    "3 средних values",
			variant: switchVariantSegmentedEnum,
			examples: []string{
				renderSegmentSwitch([]string{"proxy-only", "route-all", "bypass-lan"}, 1),
				renderSegmentSwitch([]string{"proxy-only", "route-all", "bypass-lan"}, 2),
			},
			prefer:      "segmented",
			countercase: "тот же medium enum; проверить ширину selected segment",
		},
		{
			name:    "4 длинных values",
			variant: switchVariantWizardRadioCycle,
			examples: []string{
				renderWizardRadioSwitch([]string{"native-gui-owner", "generated-policy", "manual-json", "import-json"}, 1),
				renderWizardRadioSwitch([]string{"native-gui-owner", "generated-policy", "manual-json", "import-json"}, 2),
			},
			prefer:      "radio",
			countercase: "тот же long enum; проверить, где строка ломается",
		},
		{
			name:    "4 длинных values",
			variant: switchVariantSegmentedEnum,
			examples: []string{
				renderSegmentSwitch([]string{"native-gui-owner", "generated-policy", "manual-json", "import-json"}, 1),
				renderSegmentSwitch([]string{"native-gui-owner", "generated-policy", "manual-json", "import-json"}, 2),
			},
			prefer:      "segmented",
			countercase: "тот же long enum; проверить, не слишком ли тяжёлый control",
		},
	}
}

func (m switchPreviewModel) renderHierarchyCaseCatalog(width int) string {
	return renderSwitchBoundaryTable(" Пограничные случаи иерархии ", hierarchyBoundaryCases(), m.boundaryStatesForLevel(switchLevelHierarchyCases), m.boundaryFocus, width)
}

func hierarchyBoundaryCases() []switchBoundaryCase {
	return []switchBoundaryCase{
		{
			name:    "Редкие expert details",
			variant: switchVariantDisclosure,
			examples: []string{
				"> advanced [ OFF ]",
				"v advanced [ ON  ]",
			},
			prefer:      "disclosure",
			countercase: "candidate: компактно прячет optional details",
		},
		{
			name:    "Редкие expert details",
			variant: switchVariantNestedScopeTree,
			examples: []string{
				"advanced: [✓] exact rule  [ ] raw matcher",
				"advanced: [ ] exact rule  [✓] raw matcher",
			},
			prefer:      "tree scope",
			countercase: "контрпример: может добавить шум ради редких children",
		},
		{
			name:    "Сравнение inheritance",
			variant: switchVariantNestedScopeTree,
			examples: []string{
				"global [✓]  profile [-]  route [ ]",
				"global -> profile -> route",
			},
			prefer:      "tree scope",
			countercase: "candidate: все scopes видны одновременно",
		},
		{
			name:    "Сравнение inheritance",
			variant: switchVariantDisclosure,
			examples: []string{
				"> profile overrides",
				"v profile overrides  [✓] office  [-] travel",
			},
			prefer:      "disclosure",
			countercase: "контрпример: collapsed state скрывает overrides",
		},
		{
			name:    "Parent включает children",
			variant: switchVariantDisclosure,
			examples: []string{
				"> dns override [ OFF ]",
				"v dns override [ ON  ]",
			},
			prefer:      "disclosure",
			countercase: "candidate: children существуют только при parent=on",
		},
		{
			name:    "Parent включает children",
			variant: switchVariantNestedScopeTree,
			examples: []string{
				"dns override: [ ] include raw matcher",
				"dns override: [✓] include raw matcher",
			},
			prefer:      "tree scope",
			countercase: "контрпример: дерево выглядит как always-valid children",
		},
		{
			name:    "Всегда видимый ownership",
			variant: switchVariantNestedScopeTree,
			examples: []string{
				"global [✓] office [-] travel",
				"global [ ] office [✓] travel",
			},
			prefer:      "tree scope",
			countercase: "candidate: ownership/override видны без раскрытия",
		},
		{
			name:    "Всегда видимый ownership",
			variant: switchVariantDisclosure,
			examples: []string{
				"> ownership scopes",
				"v ownership scopes  global [✓] office [-]",
			},
			prefer:      "disclosure",
			countercase: "контрпример: прячет ownership, который надо сравнить",
		},
	}
}

func (m switchPreviewModel) renderChoiceScaleCaseCatalog(width int) string {
	return renderSwitchBoundaryTable(" Пограничные случаи масштаба выбора ", choiceScaleBoundaryCases(), m.boundaryStatesForLevel(switchLevelChoiceScaleCases), m.boundaryFocus, width)
}

func choiceScaleBoundaryCases() []switchBoundaryCase {
	return []switchBoundaryCase{
		{
			name:    "Малый ordered enum",
			variant: switchVariantStepperEnum,
			examples: []string{
				renderStepperValue("low"),
				renderStepperValue("normal"),
				renderStepperValue("high"),
			},
			prefer:      "stepper",
			countercase: "candidate: порядок важнее полного списка",
		},
		{
			name:    "Малый ordered enum",
			variant: switchVariantRadioList,
			examples: []string{
				"( ) low  (*) normal  ( ) high",
				"(*) low  ( ) normal  ( ) high",
			},
			prefer:      "radio list",
			countercase: "контрпример: занимает место, если пояснений нет",
		},
		{
			name:    "Мало values с warnings",
			variant: switchVariantRadioList,
			examples: []string{
				"( ) manual  (*) auto  ( ) import",
				"(*) manual  ( ) auto  ( ) import",
			},
			prefer:      "radio list",
			countercase: "candidate: можно дать пояснение каждому value",
		},
		{
			name:    "Мало values с warnings",
			variant: switchVariantStepperEnum,
			examples: []string{
				renderStepperValue("manual"),
				renderStepperValue("auto"),
				renderStepperValue("import"),
			},
			prefer:      "stepper",
			countercase: "контрпример: скрывает warning/explanation",
		},
		{
			name:    "Вторичный compact choice",
			variant: switchVariantDropdownMenu,
			examples: []string{
				"profile: [office] >",
				"profile: [travel] v",
			},
			prefer:      "dropdown",
			countercase: "candidate: экономит место для secondary choice",
		},
		{
			name:    "Вторичный compact choice",
			variant: switchVariantCommandPalette,
			examples: []string{
				"profile> office",
				"profile> travel",
			},
			prefer:      "command palette",
			countercase: "контрпример: слишком тяжёл для короткого secondary list",
		},
		{
			name:    "Много/filterable actions",
			variant: switchVariantCommandPalette,
			examples: []string{
				"route> via:ac-corp",
				"route> via:karing-sg",
				"route> block",
			},
			prefer:      "command palette",
			countercase: "candidate: filterable list для action names",
		},
		{
			name:    "Много/filterable actions",
			variant: switchVariantDropdownMenu,
			examples: []string{
				"route: [via:ac-corp] v",
				"route: [block] v",
			},
			prefer:      "dropdown",
			countercase: "контрпример: длинный список становится медленным",
		},
	}
}

func (m switchPreviewModel) renderGuardedCaseCatalog(width int) string {
	return renderSwitchBoundaryTable(" Пограничные случаи protected states ", guardedBoundaryCases(), m.boundaryStatesForLevel(switchLevelGuardedCases), m.boundaryFocus, width)
}

func guardedBoundaryCases() []switchBoundaryCase {
	return []switchBoundaryCase{
		{
			name:    "Нет prerequisite",
			variant: switchVariantDependencyGate,
			examples: []string{
				"[ n/a ] disabled: dependency down",
				"[ OFF ] dependency ready",
			},
			prefer:      "disabled dependency",
			countercase: "candidate: показывает, что именно надо починить",
		},
		{
			name:    "Нет prerequisite",
			variant: switchVariantArmedConfirm,
			examples: []string{
				"[ locked ] space to arm",
				"[ ARMED ] enter confirms",
			},
			prefer:      "armed confirm",
			countercase: "контрпример: просит confirm, но не объясняет missing dependency",
		},
		{
			name:    "External owner",
			variant: switchVariantReadonlyMirror,
			examples: []string{
				"[ ON  ] readonly: native GUI owns state",
				"[ OFF ] readonly: service owns state",
			},
			prefer:      "readonly mirror",
			countercase: "candidate: честно показывает external owner",
		},
		{
			name:    "External owner",
			variant: switchVariantDependencyGate,
			examples: []string{
				"[ n/a ] disabled: native GUI owns state",
				"[ OFF ] disabled: service owns state",
			},
			prefer:      "disabled dependency",
			countercase: "контрпример: похоже на fixable dependency, хотя owner внешний",
		},
		{
			name:    "Background command",
			variant: switchVariantProgressGate,
			examples: []string{
				"[ wait ] refresh discovery",
				"[ done ] refresh discovery",
			},
			prefer:      "async progress gate",
			countercase: "candidate: показывает pending до result event",
		},
		{
			name:    "Background command",
			variant: switchVariantBoolTrack,
			examples: []string{
				"[ OFF ] refresh discovery",
				"[ ON  ] refresh discovery",
			},
			prefer:      "immediate bool",
			countercase: "контрпример: выглядит committed до завершения command",
		},
	}
}

func renderSwitchBoundaryTable(title string, rows []switchBoundaryCase, states []int, focus int, width int) string {
	inner := maxInt(20, width-4)
	caseW := minInt(28, maxInt(18, inner/5))
	exampleW := minInt(42, maxInt(22, inner/3))
	preferW := minInt(24, maxInt(14, inner/5))
	counterW := maxInt(12, inner-caseW-exampleW-preferW)
	if inner < 86 {
		caseW = minInt(26, maxInt(14, inner/3))
		exampleW = maxInt(16, inner-caseW-2)
		preferW = 0
		counterW = 0
	}
	var b strings.Builder
	if inner >= 86 {
		b.WriteString(headerStyle.Render(
			padRight("СЛУЧАЙ", caseW)+
				padRight("ПРИМЕР", exampleW)+
				padRight("ВАРИАНТ", preferW)+
				"КОНТРПРИМЕР",
		) + "\n")
	} else {
		b.WriteString(headerStyle.Render(padRight("СЛУЧАЙ", caseW)+"ПРИМЕР") + "\n")
	}
	for i, row := range rows {
		example := row.boundaryExample(boundaryStateAt(states, i))
		line := padRight(truncateTail(row.name, caseW-1), caseW) +
			padRight(truncateTail(example, exampleW-1), exampleW)
		if inner >= 86 {
			line += padRight(truncateTail(row.prefer, preferW-1), preferW) +
				truncateTail(row.countercase, counterW)
		}
		if i == focus {
			line = focusStyle.Render(padRight(line, inner))
		}
		b.WriteString(line + "\n")
	}
	return boxed(title, strings.TrimRight(b.String(), "\n"), borderOK, width)
}

func (row switchBoundaryCase) boundaryExample(state int) string {
	if len(row.examples) == 0 {
		return ""
	}
	return row.examples[wrapIndex(state, len(row.examples))]
}

func boundaryStateAt(states []int, idx int) int {
	if idx < 0 || idx >= len(states) {
		return 0
	}
	return states[idx]
}

func boundaryCasesForLevel(level switchPreviewLevel) []switchBoundaryCase {
	switch level {
	case switchLevelEnumLengthCases:
		return enumLengthBoundaryCases()
	case switchLevelHierarchyCases:
		return hierarchyBoundaryCases()
	case switchLevelChoiceScaleCases:
		return choiceScaleBoundaryCases()
	case switchLevelGuardedCases:
		return guardedBoundaryCases()
	default:
		return nil
	}
}

func (m switchPreviewModel) boundaryStatesForLevel(level switchPreviewLevel) []int {
	switch level {
	case switchLevelEnumLengthCases:
		return m.enumCaseStates
	case switchLevelHierarchyCases:
		return m.hierarchyCaseStates
	case switchLevelChoiceScaleCases:
		return m.choiceCaseStates
	case switchLevelGuardedCases:
		return m.guardedCaseStates
	default:
		return nil
	}
}

func (m *switchPreviewModel) setBoundaryState(level switchPreviewLevel, idx, state int) {
	switch level {
	case switchLevelEnumLengthCases:
		if idx >= 0 && idx < len(m.enumCaseStates) {
			m.enumCaseStates[idx] = state
		}
	case switchLevelHierarchyCases:
		if idx >= 0 && idx < len(m.hierarchyCaseStates) {
			m.hierarchyCaseStates[idx] = state
		}
	case switchLevelChoiceScaleCases:
		if idx >= 0 && idx < len(m.choiceCaseStates) {
			m.choiceCaseStates[idx] = state
		}
	case switchLevelGuardedCases:
		if idx >= 0 && idx < len(m.guardedCaseStates) {
			m.guardedCaseStates[idx] = state
		}
	}
}

func renderStepperValue(value string) string {
	return "< " + popupSelectedStyle.Render(" "+value+" ") + " >"
}

func (m switchPreviewModel) renderSwitchDetail(width int) string {
	idx := clampIndex(m.focus, len(switchVariantSpecs))
	spec := switchVariantSpecs[idx]
	lines := []string{
		clientColStyle.Render(spec.name),
		dimStyle.Render(spec.short),
		fieldLine("решение", m.renderDecisionLabel(idx), 10),
		fieldLine("уровни", strings.Join(switchLevelNamesForVariant(switchVariant(idx)), ", "), 10),
		"",
		headerStyle.Render("Принцип"),
		truncateTail(spec.principle, maxInt(12, width-4)),
		"",
		headerStyle.Render("Реализация"),
		truncateTail(spec.implementation, maxInt(12, width-4)),
		"",
		headerStyle.Render("Вид"),
		truncateTail(spec.visual, maxInt(12, width-4)),
		"",
		headerStyle.Render("Взаимодействие"),
		truncateTail(spec.interaction, maxInt(12, width-4)),
		"",
		headerStyle.Render("Как воспроизвести"),
		truncateTail(spec.reproduce, maxInt(12, width-4)),
		"",
		headerStyle.Render("Когда выбирать"),
		truncateTail(spec.use, maxInt(12, width-4)),
	}
	if zones := switchGrayZonesForVariant(switchVariant(idx)); len(zones) > 0 {
		lines = append(lines, "", headerStyle.Render("Серая зона"))
		for _, zone := range zones {
			lines = append(lines,
				truncateTail(zone.title+": "+zone.question, maxInt(12, width-4)),
				dimStyle.Render(truncateTail(zone.resolve, maxInt(12, width-4))),
			)
		}
	}
	return boxed(" Контракт выбранного компонента ", strings.Join(lines, "\n"), borderWarn, width)
}

func (m switchPreviewModel) renderSwitchStatePanel(width int) string {
	if m.level == switchLevelGrayZones {
		return m.renderSwitchGrayZonePanel(width)
	}
	if switchLevelHasBoundaryCases(m.level) {
		return m.renderSwitchBoundaryCasePanel(width)
	}
	var lines []string
	keep, exclude := m.decisionCounts()
	lines = append(lines, headerStyle.Render("Live state"))
	lines = append(lines, m.switchStateLines(m.selectedSwitchVariant())...)
	lines = append(lines,
		"",
		headerStyle.Render("Triage"),
		fmt.Sprintf("keep=%d  exclude=%d  candidate=%d", keep, exclude, len(switchVariantSpecs)-keep-exclude),
		"+ keep   x exclude   u candidate",
		"",
		headerStyle.Render("Last action"),
		truncateTail(m.lastAction, maxInt(12, width-4)),
	)
	return boxed(" Runtime behavior ", strings.Join(lines, "\n"), borderDim, width)
}

func (m switchPreviewModel) renderSwitchBoundaryCasePanel(width int) string {
	rows := boundaryCasesForLevel(m.level)
	focusedRow := switchBoundaryCase{name: "нет строки"}
	focusedState := 0
	if len(rows) > 0 {
		focus := clampIndex(m.boundaryFocus, len(rows))
		focusedRow = rows[focus]
		focusedState = boundaryStateAt(m.boundaryStatesForLevel(m.level), focus)
	}
	lines := []string{
		headerStyle.Render(switchLevelName(m.level)),
	}
	switch m.level {
	case switchLevelEnumLengthCases:
		lines = append(lines,
			"Цель: сравнить конкурирующие renderers только для 3-4 enum values.",
			"2 values и 5+ values уже закреплены в UI.md и здесь не показываются.",
			"Каждый сценарий показан несколькими строками с одинаковыми values.",
		)
	case switchLevelHierarchyCases:
		lines = append(lines,
			"Цель: увидеть, когда disclosure становится плохим выбором.",
			"Disclosure плох, когда пользователь должен сравнивать inheritance/overrides.",
			"Tree scope плох, когда children редкие optional details.",
		)
	case switchLevelChoiceScaleCases:
		lines = append(lines,
			"Цель: отделить ordered enum, readable choices, compact secondary choice и filterable actions.",
			"Stepper скрывает пояснения; radio list занимает высоту; dropdown прячет варианты; palette требует query/list mental model.",
		)
	case switchLevelGuardedCases:
		lines = append(lines,
			"Цель: выбрать renderer по ownership и времени исполнения.",
			"Risky user action -> armed confirm уже закреплён.",
			"Осталось различать unavailable dependency, external owner и background command.",
		)
	default:
		lines = append(lines, "Нет boundary cases для этого уровня.")
	}
	lines = append(lines,
		"",
		headerStyle.Render("Текущая строка"),
		clientColStyle.Render(focusedRow.name),
		"пример = "+focusedRow.boundaryExample(focusedState),
		"space/left/right меняют live sample выбранной строки.",
	)
	return boxed(" Пограничные случаи ", strings.Join(lines, "\n"), borderWarn, width)
}

func (m switchPreviewModel) renderSwitchGrayZonePanel(width int) string {
	idx := clampIndex(m.focus, len(switchVariantSpecs))
	spec := switchVariantSpecs[idx]
	zones := switchGrayZonesForVariant(switchVariant(idx))
	lines := []string{
		headerStyle.Render("Текущий компонент"),
		clientColStyle.Render(spec.name),
		dimStyle.Render(spec.short),
		fieldLine("решение", m.renderDecisionLabel(idx), 10),
		"",
		headerStyle.Render("Связанные серые зоны"),
	}
	if len(zones) == 0 {
		lines = append(lines, "Для этого компонента нет вопроса из серых зон.")
	} else {
		for i, zone := range zones {
			if i > 0 {
				lines = append(lines, "")
			}
			lines = append(lines,
				headerStyle.Render(zone.title),
				truncateTail(zone.question, maxInt(12, width-4)),
				dimStyle.Render(truncateTail("уклон: "+zone.bias, maxInt(12, width-4))),
				dimStyle.Render(truncateTail("решить: "+zone.resolve, maxInt(12, width-4))),
			)
		}
	}
	lines = append(lines,
		"",
		headerStyle.Render("Все группы"),
	)
	for i, zone := range switchGrayZones {
		lines = append(lines,
			dimStyle.Render(truncateTail(fmt.Sprintf("%d. %s", i+1, zone.title), maxInt(12, width-4))),
		)
	}
	return boxed(" Серые зоны ", strings.Join(lines, "\n"), borderWarn, width)
}

func (m switchPreviewModel) renderSwitchHelp(width int) string {
	line := " 1-5,8,9,0 levels  tab/up/down select row  + keep  x exclude  u candidate  space toggle sample  left/right adjust  enter confirm/open  q quit "
	return dimStyle.Render(truncateTail(line, maxInt(1, width)))
}

func (m *switchPreviewModel) moveSwitchFocus(delta int) {
	if switchLevelHasBoundaryCases(m.level) {
		m.moveBoundaryFocus(delta)
		return
	}
	visible := m.visibleSwitchIndexes()
	if len(visible) == 0 {
		m.focus = 0
		return
	}
	pos := 0
	for i, idx := range visible {
		if idx == m.focus {
			pos = i
			break
		}
	}
	m.focus = visible[wrapIndex(pos+delta, len(visible))]
	m.lastAction = "Focused " + m.selectedSwitchName() + "."
}

func (m *switchPreviewModel) focusFirstVisible() {
	if switchLevelHasBoundaryCases(m.level) {
		m.boundaryFocus = 0
		m.syncBoundaryFocusVariant()
		return
	}
	visible := m.visibleSwitchIndexes()
	if len(visible) == 0 {
		m.focus = 0
		return
	}
	m.focus = visible[0]
}

func (m *switchPreviewModel) focusLastVisible() {
	if switchLevelHasBoundaryCases(m.level) {
		rows := boundaryCasesForLevel(m.level)
		if len(rows) == 0 {
			m.boundaryFocus = 0
			return
		}
		m.boundaryFocus = len(rows) - 1
		m.syncBoundaryFocusVariant()
		return
	}
	visible := m.visibleSwitchIndexes()
	if len(visible) == 0 {
		m.focus = 0
		return
	}
	m.focus = visible[len(visible)-1]
}

func (m *switchPreviewModel) ensureVisibleFocus() {
	if switchLevelHasBoundaryCases(m.level) {
		m.ensureBoundaryFocus()
		m.syncBoundaryFocusVariant()
		return
	}
	if m.switchVisible(m.focus) {
		return
	}
	m.focusFirstVisible()
}

func (m *switchPreviewModel) moveBoundaryFocus(delta int) {
	rows := boundaryCasesForLevel(m.level)
	if len(rows) == 0 {
		m.boundaryFocus = 0
		return
	}
	m.boundaryFocus = wrapIndex(m.boundaryFocus+delta, len(rows))
	m.syncBoundaryFocusVariant()
	m.lastAction = "Focused boundary row " + rows[m.boundaryFocus].name + "."
}

func (m *switchPreviewModel) ensureBoundaryFocus() {
	rows := boundaryCasesForLevel(m.level)
	if len(rows) == 0 {
		m.boundaryFocus = 0
		return
	}
	if m.boundaryFocus < 0 {
		m.boundaryFocus = 0
	}
	if m.boundaryFocus >= len(rows) {
		m.boundaryFocus = len(rows) - 1
	}
}

func (m *switchPreviewModel) syncBoundaryFocusVariant() {
	rows := boundaryCasesForLevel(m.level)
	if len(rows) == 0 {
		return
	}
	m.ensureBoundaryFocus()
	m.focus = int(rows[m.boundaryFocus].variant)
}

func (m *switchPreviewModel) adjustBoundaryCaseState(delta int) {
	rows := boundaryCasesForLevel(m.level)
	if len(rows) == 0 {
		return
	}
	m.ensureBoundaryFocus()
	row := rows[m.boundaryFocus]
	next := wrapIndex(boundaryStateAt(m.boundaryStatesForLevel(m.level), m.boundaryFocus)+delta, len(row.examples))
	m.setBoundaryState(m.level, m.boundaryFocus, next)
	m.syncBoundaryFocusVariant()
	m.lastAction = "Boundary row " + row.name + " sample " + strconv.Itoa(next+1) + "/" + strconv.Itoa(maxInt(1, len(row.examples))) + "."
}

func (m switchPreviewModel) visibleSwitchIndexes() []int {
	if indexes, ok := switchLevelVariantIndexes(m.level); ok {
		return indexes
	}
	out := make([]int, 0, len(switchVariantSpecs))
	for i := range switchVariantSpecs {
		if m.switchVisible(i) {
			out = append(out, i)
		}
	}
	return out
}

func (m switchPreviewModel) switchVisible(idx int) bool {
	if idx < 0 || idx >= len(switchVariantSpecs) {
		return false
	}
	if m.level == switchLevelAll {
		return true
	}
	if indexes, ok := switchLevelVariantIndexes(m.level); ok {
		for _, visibleIdx := range indexes {
			if visibleIdx == idx {
				return true
			}
		}
		return false
	}
	for _, level := range switchLevelsForVariant(switchVariant(idx)) {
		if level == m.level {
			return true
		}
	}
	return false
}

func (m *switchPreviewModel) setFocusedDecision(decision switchDecision) {
	if m.focus < 0 || m.focus >= len(switchVariantSpecs) {
		return
	}
	if len(m.decisions) != len(switchVariantSpecs) {
		m.decisions = make([]switchDecision, len(switchVariantSpecs))
	}
	m.decisions[m.focus] = decision
	m.lastAction = m.selectedSwitchName() + " marked " + switchDecisionName(decision) + "."
}

func (m *switchPreviewModel) toggleSelectedSwitch() {
	if switchLevelHasBoundaryCases(m.level) {
		m.adjustBoundaryCaseState(1)
		return
	}
	v := m.selectedSwitchVariant()
	name := m.selectedSwitchName()
	switch v {
	case switchVariantBoolTrack, switchVariantButtonPair,
		switchVariantRowWithDescription, switchVariantHotkeyLegend,
		switchVariantProgressGate:
		m.boolOn = !m.boolOn
		m.lastAction = name + " toggled " + boolWord(m.boolOn) + "."
	case switchVariantSegmentedEnum:
		m.enumIndex = wrapIndex(m.enumIndex+1, len(switchEnumOptions))
		m.lastAction = name + " selected " + switchEnumOptions[m.enumIndex] + "."
	case switchVariantTriStateCycle:
		m.triIndex = wrapIndex(m.triIndex+1, len(switchTriOptions))
		m.lastAction = name + " selected " + switchTriOptions[m.triIndex] + "."
	case switchVariantDraftCommit:
		m.draftValue = !m.draftValue
		m.lastAction = name + " edited draft to " + boolWord(m.draftValue) + "."
	case switchVariantArmedConfirm:
		m.armed = true
		m.lastAction = name + " armed. Press enter to confirm."
	case switchVariantDependencyGate:
		if !m.dependencyReady {
			m.lastAction = name + " blocked toggle: dependency is not ready."
			return
		}
		m.gatedOn = !m.gatedOn
		m.lastAction = name + " toggled child " + boolWord(m.gatedOn) + "."
	case switchVariantDisclosure, switchVariantNestedScopeTree:
		m.disclosureOn = !m.disclosureOn
		if m.disclosureOn {
			m.disclosureOpen = true
		}
		m.lastAction = name + " set parent " + boolWord(m.disclosureOn) + "."
	case switchVariantWizardRadioCycle:
		m.wizardRadioIndex = wrapIndex(m.wizardRadioIndex+1, len(wizardRadioOptions))
		m.lastAction = name + " selected " + wizardRadioOptions[m.wizardRadioIndex] + "."
	case switchVariantWizardBracketCycle:
		m.wizardBracketIndex = wrapIndex(m.wizardBracketIndex+1, len(wizardBracketOptions))
		m.lastAction = name + " selected " + wizardBracketOptions[m.wizardBracketIndex] + "."
	case switchVariantWizardChecklistOrder:
		toggleCheckRow(m.wizardRows, m.wizardFocus)
		m.lastAction = name + " toggled " + m.wizardRows[m.wizardFocus].label + "."
	case switchVariantRadioList:
		m.radioListIndex = wrapIndex(m.radioListIndex+1, len(radioListOptions))
		m.lastAction = name + " selected " + radioListOptions[m.radioListIndex].label + "."
	case switchVariantDropdownMenu:
		if !m.dropdownOpen {
			m.dropdownOpen = true
			m.lastAction = name + " opened."
			return
		}
		m.dropdownIndex = wrapIndex(m.dropdownIndex+1, len(dropdownOptions))
		m.lastAction = name + " highlighted " + dropdownOptions[m.dropdownIndex] + "."
	case switchVariantToggleChips:
		m.chips[m.chipFocus] = !m.chips[m.chipFocus]
		m.lastAction = name + " toggled " + chipLabels[m.chipFocus] + "."
	case switchVariantTrafficLight:
		m.trafficIndex = wrapIndex(m.trafficIndex+1, len(trafficOptions))
		m.lastAction = name + " selected " + trafficOptions[m.trafficIndex] + "."
	case switchVariantStepperEnum:
		m.stepperIndex = wrapIndex(m.stepperIndex+1, len(stepperOptions))
		m.lastAction = name + " selected " + stepperOptions[m.stepperIndex] + "."
	case switchVariantCommandPalette:
		m.commandIndex = wrapIndex(m.commandIndex+1, len(commandPaletteOptions))
		m.lastAction = name + " highlighted " + commandPaletteOptions[m.commandIndex] + "."
	case switchVariantReadonlyMirror:
		m.lastAction = name + " is readonly: observed state cannot be changed here."
	}
}

func (m *switchPreviewModel) adjustSelectedSwitch(delta int) {
	if switchLevelHasBoundaryCases(m.level) {
		m.adjustBoundaryCaseState(delta)
		return
	}
	v := m.selectedSwitchVariant()
	name := m.selectedSwitchName()
	switch v {
	case switchVariantBoolTrack, switchVariantButtonPair,
		switchVariantRowWithDescription, switchVariantHotkeyLegend,
		switchVariantProgressGate:
		m.boolOn = delta > 0
		m.lastAction = name + " set " + boolWord(m.boolOn) + "."
	case switchVariantSegmentedEnum:
		m.enumIndex = wrapIndex(m.enumIndex+delta, len(switchEnumOptions))
		m.lastAction = name + " selected " + switchEnumOptions[m.enumIndex] + "."
	case switchVariantTriStateCycle:
		m.triIndex = wrapIndex(m.triIndex+delta, len(switchTriOptions))
		m.lastAction = name + " selected " + switchTriOptions[m.triIndex] + "."
	case switchVariantDisclosure, switchVariantNestedScopeTree:
		m.disclosureOpen = delta > 0
		m.lastAction = name + " details open " + boolWord(m.disclosureOpen) + "."
	case switchVariantWizardRadioCycle:
		m.wizardRadioIndex = wrapIndex(m.wizardRadioIndex+delta, len(wizardRadioOptions))
		m.lastAction = name + " selected " + wizardRadioOptions[m.wizardRadioIndex] + "."
	case switchVariantWizardBracketCycle:
		m.wizardBracketIndex = wrapIndex(m.wizardBracketIndex+delta, len(wizardBracketOptions))
		m.lastAction = name + " selected " + wizardBracketOptions[m.wizardBracketIndex] + "."
	case switchVariantWizardChecklistOrder:
		m.wizardFocus = wrapIndex(m.wizardFocus+delta, len(m.wizardRows))
		m.lastAction = name + " focused " + m.wizardRows[m.wizardFocus].label + "."
	case switchVariantRadioList:
		m.radioListIndex = wrapIndex(m.radioListIndex+delta, len(radioListOptions))
		m.lastAction = name + " selected " + radioListOptions[m.radioListIndex].label + "."
	case switchVariantDropdownMenu:
		m.dropdownOpen = true
		m.dropdownIndex = wrapIndex(m.dropdownIndex+delta, len(dropdownOptions))
		m.lastAction = name + " highlighted " + dropdownOptions[m.dropdownIndex] + "."
	case switchVariantToggleChips:
		m.chipFocus = wrapIndex(m.chipFocus+delta, len(chipLabels))
		m.lastAction = name + " focused " + chipLabels[m.chipFocus] + "."
	case switchVariantTrafficLight:
		m.trafficIndex = wrapIndex(m.trafficIndex+delta, len(trafficOptions))
		m.lastAction = name + " selected " + trafficOptions[m.trafficIndex] + "."
	case switchVariantStepperEnum:
		m.stepperIndex = wrapIndex(m.stepperIndex+delta, len(stepperOptions))
		m.lastAction = name + " selected " + stepperOptions[m.stepperIndex] + "."
	case switchVariantCommandPalette:
		m.commandIndex = wrapIndex(m.commandIndex+delta, len(commandPaletteOptions))
		m.lastAction = name + " highlighted " + commandPaletteOptions[m.commandIndex] + "."
	default:
		m.lastAction = name + " does not use left/right adjustment."
	}
}

func (m *switchPreviewModel) enterSelectedSwitch() {
	v := m.selectedSwitchVariant()
	name := m.selectedSwitchName()
	switch v {
	case switchVariantArmedConfirm:
		if !m.armed {
			m.lastAction = name + " is not armed. Press space first."
			return
		}
		m.armed = false
		m.lastAction = name + " confirmed one-shot action."
	case switchVariantDisclosure, switchVariantNestedScopeTree:
		m.disclosureOpen = !m.disclosureOpen
		m.lastAction = name + " details open " + boolWord(m.disclosureOpen) + "."
	case switchVariantDropdownMenu:
		m.dropdownOpen = !m.dropdownOpen
		m.lastAction = name + " open " + boolWord(m.dropdownOpen) + "."
	case switchVariantCommandPalette:
		m.lastAction = name + " accepted " + commandPaletteOptions[m.commandIndex] + "."
	case switchVariantReadonlyMirror:
		m.lastAction = name + " is readonly: use the owning external app or service."
	default:
		m.toggleSelectedSwitch()
	}
}

func (m *switchPreviewModel) reorderSelectedSwitch(delta int) {
	if m.selectedSwitchVariant() != switchVariantWizardChecklistOrder {
		m.lastAction = "Reorder applies to WizardChecklistWithOrder."
		return
	}
	next := m.wizardFocus + delta
	if next < 0 || next >= len(m.wizardRows) {
		m.lastAction = "WizardChecklistWithOrder row cannot move further."
		return
	}
	m.wizardRows[m.wizardFocus], m.wizardRows[next] = m.wizardRows[next], m.wizardRows[m.wizardFocus]
	m.wizardFocus = next
	m.lastAction = "WizardChecklistWithOrder moved focused row."
}

func (m *switchPreviewModel) applyDraftSwitch() {
	if m.selectedSwitchVariant() != switchVariantDraftCommit {
		m.lastAction = "Apply belongs to DraftCommitSwitchAppliedAndDraft."
		return
	}
	m.draftApplied = m.draftValue
	m.lastAction = "DraftCommitSwitchAppliedAndDraft applied draft " + boolWord(m.draftApplied) + "."
}

func (m *switchPreviewModel) resetDraftSwitch() {
	if m.selectedSwitchVariant() != switchVariantDraftCommit {
		m.lastAction = "Reset belongs to DraftCommitSwitchAppliedAndDraft."
		return
	}
	m.draftValue = m.draftApplied
	m.lastAction = "DraftCommitSwitchAppliedAndDraft reset draft to applied value."
}

func (m switchPreviewModel) selectedSwitchVariant() switchVariant {
	return switchVariant(clampIndex(m.focus, len(switchVariantSpecs)))
}

func (m switchPreviewModel) selectedSwitchName() string {
	if len(switchVariantSpecs) == 0 {
		return "switch"
	}
	return switchVariantSpecs[clampIndex(m.focus, len(switchVariantSpecs))].name
}

func (m switchPreviewModel) renderDecisionLabel(idx int) string {
	decision := switchDecisionCandidate
	if idx >= 0 && idx < len(m.decisions) {
		decision = m.decisions[idx]
	}
	switch decision {
	case switchDecisionKeep:
		return stStyleOK.Render("KEEP")
	case switchDecisionExclude:
		return lvlErrStyle.Render("EXCLUDE")
	default:
		return dimStyle.Render("candidate")
	}
}

func (m switchPreviewModel) decisionCounts() (keep, exclude int) {
	for _, d := range m.decisions {
		switch d {
		case switchDecisionKeep:
			keep++
		case switchDecisionExclude:
			exclude++
		}
	}
	return keep, exclude
}

func switchDecisionName(decision switchDecision) string {
	switch decision {
	case switchDecisionKeep:
		return "keep"
	case switchDecisionExclude:
		return "exclude"
	default:
		return "candidate"
	}
}

func quickSwitchLevel(key string) (switchPreviewLevel, bool) {
	for _, level := range switchVisibleLevels() {
		if key == switchLevelKey(level) {
			return level, true
		}
	}
	return switchLevelAll, false
}

func switchVisibleLevels() []switchPreviewLevel {
	return []switchPreviewLevel{
		switchLevelAll,
		switchLevelStateModel,
		switchLevelRendererShape,
		switchLevelInteraction,
		switchLevelRepoFit,
		switchLevelHierarchyCases,
		switchLevelChoiceScaleCases,
		switchLevelGuardedCases,
	}
}

func switchLevelKey(level switchPreviewLevel) string {
	n := int(level) + 1
	if n == 10 {
		return "0"
	}
	return strconv.Itoa(n)
}

func switchLevelName(level switchPreviewLevel) string {
	switch level {
	case switchLevelStateModel:
		return "state model"
	case switchLevelRendererShape:
		return "renderer shape"
	case switchLevelInteraction:
		return "interaction"
	case switchLevelRepoFit:
		return "repo fit"
	case switchLevelGrayZones:
		return "серые зоны"
	case switchLevelEnumLengthCases:
		return "длина enum"
	case switchLevelHierarchyCases:
		return "иерархия"
	case switchLevelChoiceScaleCases:
		return "масштаб выбора"
	case switchLevelGuardedCases:
		return "защита/ожидание"
	default:
		return "all"
	}
}

func switchLevelNamesForVariant(v switchVariant) []string {
	levels := switchLevelsForVariant(v)
	names := make([]string, 0, len(levels))
	for _, level := range levels {
		names = append(names, switchLevelName(level))
	}
	return names
}

func switchLevelsForVariant(v switchVariant) []switchPreviewLevel {
	levels := switchCoreLevelsForVariant(v)
	for _, level := range []switchPreviewLevel{
		switchLevelHierarchyCases,
		switchLevelChoiceScaleCases,
		switchLevelGuardedCases,
	} {
		if switchVariantInLevel(v, level) {
			levels = append(levels, level)
		}
	}
	return levels
}

func switchCoreLevelsForVariant(v switchVariant) []switchPreviewLevel {
	switch v {
	case switchVariantBoolTrack:
		return []switchPreviewLevel{switchLevelStateModel, switchLevelRendererShape}
	case switchVariantSegmentedEnum, switchVariantTriStateCycle, switchVariantTrafficLight, switchVariantStepperEnum:
		return []switchPreviewLevel{switchLevelStateModel, switchLevelRendererShape}
	case switchVariantDraftCommit, switchVariantArmedConfirm, switchVariantDependencyGate,
		switchVariantReadonlyMirror, switchVariantProgressGate:
		return []switchPreviewLevel{switchLevelStateModel, switchLevelInteraction}
	case switchVariantDisclosure, switchVariantNestedScopeTree:
		return []switchPreviewLevel{switchLevelInteraction, switchLevelRendererShape, switchLevelRepoFit}
	case switchVariantWizardRadioCycle, switchVariantWizardBracketCycle, switchVariantWizardChecklistOrder:
		return []switchPreviewLevel{switchLevelRendererShape, switchLevelInteraction, switchLevelRepoFit}
	case switchVariantRadioList, switchVariantDropdownMenu, switchVariantButtonPair,
		switchVariantToggleChips, switchVariantRowWithDescription:
		return []switchPreviewLevel{switchLevelRendererShape}
	case switchVariantCommandPalette, switchVariantHotkeyLegend:
		return []switchPreviewLevel{switchLevelRendererShape, switchLevelInteraction}
	default:
		return []switchPreviewLevel{switchLevelRendererShape}
	}
}

func switchVariantInGrayZone(v switchVariant) bool {
	return len(switchGrayZonesForVariant(v)) > 0
}

func switchLevelHasBoundaryCases(level switchPreviewLevel) bool {
	switch level {
	case switchLevelEnumLengthCases, switchLevelHierarchyCases, switchLevelChoiceScaleCases, switchLevelGuardedCases:
		return true
	default:
		return false
	}
}

func switchLevelVariantIndexes(level switchPreviewLevel) ([]int, bool) {
	switch level {
	case switchLevelGrayZones:
		return switchGrayZoneVariantIndexes(), true
	case switchLevelEnumLengthCases:
		return switchVariantIndexes([]switchVariant{
			switchVariantWizardRadioCycle,
			switchVariantSegmentedEnum,
		}), true
	case switchLevelHierarchyCases:
		return switchVariantIndexes([]switchVariant{
			switchVariantDisclosure,
			switchVariantNestedScopeTree,
		}), true
	case switchLevelChoiceScaleCases:
		return switchVariantIndexes([]switchVariant{
			switchVariantStepperEnum,
			switchVariantRadioList,
			switchVariantDropdownMenu,
			switchVariantCommandPalette,
		}), true
	case switchLevelGuardedCases:
		return switchVariantIndexes([]switchVariant{
			switchVariantDependencyGate,
			switchVariantArmedConfirm,
			switchVariantReadonlyMirror,
			switchVariantProgressGate,
			switchVariantBoolTrack,
		}), true
	default:
		return nil, false
	}
}

func switchVariantInLevel(v switchVariant, level switchPreviewLevel) bool {
	indexes, ok := switchLevelVariantIndexes(level)
	if !ok {
		return false
	}
	for _, idx := range indexes {
		if switchVariant(idx) == v {
			return true
		}
	}
	return false
}

func switchVariantIndexes(variants []switchVariant) []int {
	indexes := make([]int, 0, len(variants))
	seen := make(map[switchVariant]bool, len(variants))
	for _, variant := range variants {
		idx := int(variant)
		if idx < 0 || idx >= len(switchVariantSpecs) || seen[variant] {
			continue
		}
		seen[variant] = true
		indexes = append(indexes, idx)
	}
	return indexes
}

func switchGrayZoneVariantIndexes() []int {
	seen := make(map[switchVariant]bool, len(switchVariantSpecs))
	indexes := make([]int, 0, len(switchVariantSpecs))
	for _, zone := range switchGrayZones {
		for _, variant := range zone.variants {
			idx := int(variant)
			if idx < 0 || idx >= len(switchVariantSpecs) || seen[variant] {
				continue
			}
			seen[variant] = true
			indexes = append(indexes, idx)
		}
	}
	return indexes
}

func switchGrayZonesForVariant(v switchVariant) []switchGrayZoneSpec {
	matches := make([]switchGrayZoneSpec, 0, 2)
	for _, zone := range switchGrayZones {
		for _, candidate := range zone.variants {
			if candidate == v {
				matches = append(matches, zone)
				break
			}
		}
	}
	return matches
}

func (m switchPreviewModel) renderSwitchVisual(v switchVariant, detail bool) string {
	switch v {
	case switchVariantBoolTrack:
		return renderTrackSwitch(m.boolOn, true)
	case switchVariantSegmentedEnum:
		return renderSegmentSwitch(switchEnumOptions, m.enumIndex)
	case switchVariantTriStateCycle:
		return renderTriSwitch(m.triIndex)
	case switchVariantDraftCommit:
		return renderDraftSwitch(m.draftApplied, m.draftValue)
	case switchVariantArmedConfirm:
		return renderArmedSwitch(m.armed)
	case switchVariantDependencyGate:
		return renderGateSwitch(m.dependencyReady, m.gatedOn)
	case switchVariantDisclosure:
		return renderDisclosureSwitch(m.disclosureOpen, m.disclosureOn, detail)
	case switchVariantWizardRadioCycle:
		return renderWizardRadioSwitch(wizardRadioOptions, m.wizardRadioIndex)
	case switchVariantWizardBracketCycle:
		return renderWizardBracketSwitch(wizardBracketOptions, m.wizardBracketIndex)
	case switchVariantWizardChecklistOrder:
		return renderWizardChecklistSwitch(m.wizardRows, m.wizardFocus, detail)
	case switchVariantRadioList:
		return renderRadioListSwitch(m.radioListIndex, detail)
	case switchVariantDropdownMenu:
		return renderDropdownSwitch(m.dropdownIndex, m.dropdownOpen, detail)
	case switchVariantButtonPair:
		return renderButtonPairSwitch(m.boolOn)
	case switchVariantToggleChips:
		return renderChipSwitch(m.chips, m.chipFocus)
	case switchVariantRowWithDescription:
		return renderRowSwitch(m.boolOn, detail)
	case switchVariantTrafficLight:
		return renderTrafficLightSwitch(m.trafficIndex)
	case switchVariantStepperEnum:
		return renderStepperSwitch(m.stepperIndex)
	case switchVariantCommandPalette:
		return renderCommandPaletteSwitch(m.commandIndex, detail)
	case switchVariantHotkeyLegend:
		return renderHotkeyLegendSwitch(m.boolOn)
	case switchVariantReadonlyMirror:
		return renderReadonlyMirrorSwitch(true)
	case switchVariantProgressGate:
		return renderProgressGateSwitch(m.boolOn)
	case switchVariantNestedScopeTree:
		return renderNestedScopeTreeSwitch(m.disclosureOpen, m.disclosureOn, detail)
	default:
		return ""
	}
}

func (m switchPreviewModel) switchStateSummary(v switchVariant) string {
	switch v {
	case switchVariantBoolTrack, switchVariantButtonPair,
		switchVariantRowWithDescription, switchVariantHotkeyLegend,
		switchVariantProgressGate:
		return "value=" + boolWord(m.boolOn)
	case switchVariantSegmentedEnum:
		return "mode=" + switchEnumOptions[m.enumIndex]
	case switchVariantTriStateCycle:
		return "state=" + switchTriOptions[m.triIndex]
	case switchVariantDraftCommit:
		if m.draftApplied == m.draftValue {
			return "clean " + boolWord(m.draftApplied)
		}
		return "dirty " + boolWord(m.draftApplied) + "->" + boolWord(m.draftValue)
	case switchVariantArmedConfirm:
		if m.armed {
			return "armed"
		}
		return "locked"
	case switchVariantDependencyGate:
		if !m.dependencyReady {
			return "disabled: dependency"
		}
		return "child=" + boolWord(m.gatedOn)
	case switchVariantDisclosure:
		return "parent=" + boolWord(m.disclosureOn) + " open=" + boolWord(m.disclosureOpen)
	case switchVariantWizardRadioCycle:
		return "idx=" + strconv.Itoa(m.wizardRadioIndex) + " " + wizardRadioOptions[m.wizardRadioIndex]
	case switchVariantWizardBracketCycle:
		return "idx=" + strconv.Itoa(m.wizardBracketIndex) + " " + wizardBracketOptions[m.wizardBracketIndex]
	case switchVariantWizardChecklistOrder:
		return strconv.Itoa(countCheckedRows(m.wizardRows)) + "/" + strconv.Itoa(len(m.wizardRows)) + " checked"
	case switchVariantRadioList:
		return "selected=" + radioListOptions[m.radioListIndex].label
	case switchVariantDropdownMenu:
		return "selected=" + dropdownOptions[m.dropdownIndex]
	case switchVariantToggleChips:
		return strconv.Itoa(countTrue(m.chips)) + "/" + strconv.Itoa(len(m.chips)) + " chips"
	case switchVariantTrafficLight:
		return "level=" + trafficOptions[m.trafficIndex]
	case switchVariantStepperEnum:
		return "value=" + stepperOptions[m.stepperIndex]
	case switchVariantCommandPalette:
		return "command=" + commandPaletteOptions[m.commandIndex]
	case switchVariantReadonlyMirror:
		return "readonly observed=on"
	case switchVariantNestedScopeTree:
		return "scope=" + boolWord(m.disclosureOn) + " open=" + boolWord(m.disclosureOpen)
	default:
		return ""
	}
}

func (m switchPreviewModel) switchStateLines(v switchVariant) []string {
	switch v {
	case switchVariantDraftCommit:
		return []string{
			"applied = " + boolWord(m.draftApplied),
			"draft = " + boolWord(m.draftValue),
			"dirty = " + boolWord(m.draftApplied != m.draftValue),
			"view = " + firstLine(m.renderSwitchVisual(v, true)),
		}
	case switchVariantArmedConfirm:
		return []string{
			"armed = " + boolWord(m.armed),
			"confirm key = enter",
			"view = " + firstLine(m.renderSwitchVisual(v, true)),
		}
	case switchVariantDependencyGate:
		return []string{
			"dependencyReady = " + boolWord(m.dependencyReady),
			"childValue = " + boolWord(m.gatedOn),
			"guard = if !dependencyReady return disabledReason",
			"view = " + firstLine(m.renderSwitchVisual(v, true)),
		}
	case switchVariantWizardChecklistOrder:
		return []string{
			"focusedRow = " + m.wizardRows[m.wizardFocus].label,
			"selectedCount = " + strconv.Itoa(countCheckedRows(m.wizardRows)),
			"order is part of saved value",
			"view:",
			m.renderSwitchVisual(v, true),
		}
	default:
		return []string{
			"state = " + m.switchStateSummary(v),
			"view:",
			m.renderSwitchVisual(v, true),
		}
	}
}

var switchEnumOptions = []string{"direct", "via", "block"}
var switchTriOptions = []string{"off", "auto", "on"}
var wizardRadioOptions = []string{"auto", "manual"}
var wizardBracketOptions = []string{"user", "master", "cli"}
var chipLabels = []string{"dns", "tun", "routes", "logs"}
var trafficOptions = []string{"fail", "warn", "ok"}
var stepperOptions = []string{"low", "normal", "high", "max"}
var dropdownOptions = []string{"office", "home", "lab", "travel"}
var commandPaletteOptions = []string{"via:ac-corp", "via:karing-sg", "direct", "block"}

type radioListOption struct {
	label  string
	detail string
}

var radioListOptions = []radioListOption{
	{label: "manual", detail: "user-owned JSON, no generated routing"},
	{label: "auto", detail: "YAML policy generates effective JSON"},
	{label: "import", detail: "convert JSON into auto policy best-effort"},
}

func renderTrackSwitch(on, enabled bool) string {
	if !enabled {
		return dimStyle.Render("[ n/a ]")
	}
	if on {
		return stStyleOK.Render("[ ON  ]")
	}
	return dimStyle.Render("[ OFF ]")
}

func renderSegmentSwitch(options []string, selected int) string {
	parts := make([]string, 0, len(options))
	for i, opt := range options {
		label := " " + opt + " "
		if i == selected {
			parts = append(parts, popupSelectedStyle.Render(label))
			continue
		}
		parts = append(parts, dimStyle.Render(label))
	}
	return "[" + strings.Join(parts, "|") + "]"
}

func renderTriSwitch(selected int) string {
	parts := make([]string, 0, len(switchTriOptions))
	for i, opt := range switchTriOptions {
		if i == selected {
			parts = append(parts, stStyleWarn.Render("["+opt+"]"))
			continue
		}
		parts = append(parts, dimStyle.Render(" "+opt+" "))
	}
	return strings.Join(parts, " - ")
}

func renderDraftSwitch(applied, draft bool) string {
	left := dimStyle.Render("applied " + boolWord(applied))
	right := renderTrackSwitch(draft, true)
	if applied != draft {
		return left + " -> " + right + " " + lvlWarnStyle.Render("dirty")
	}
	return left + " -> " + right + " " + stStyleOK.Render("clean")
}

func renderArmedSwitch(armed bool) string {
	if armed {
		return lvlWarnStyle.Render("[ ARMED ]") + " " + dimStyle.Render("enter confirms")
	}
	return dimStyle.Render("[ locked ]") + " " + stStyleErr.Render("space to arm")
}

func renderGateSwitch(ready, on bool) string {
	if !ready {
		return renderTrackSwitch(false, false) + " " + dimStyle.Render("disabled: dependency down")
	}
	return renderTrackSwitch(on, true) + " " + stStyleOK.Render("dependency ready")
}

func renderDisclosureSwitch(open, on, detail bool) string {
	caret := ">"
	if open {
		caret = "v"
	}
	head := caret + " advanced " + renderTrackSwitch(on, true)
	if !detail || !open {
		return head
	}
	children := []string{
		"  [x] explain exact rule",
		"  [ ] include raw matcher",
		"  [x] warn on target health",
	}
	return head + "\n" + strings.Join(children, "\n")
}

func renderWizardRadioSwitch(options []string, selected int) string {
	parts := make([]string, 0, len(options))
	for i, opt := range options {
		if i == selected {
			parts = append(parts, "(•) "+opt)
			continue
		}
		parts = append(parts, "( ) "+opt)
	}
	return strings.Join(parts, "  ")
}

func renderWizardBracketSwitch(options []string, selected int) string {
	parts := make([]string, 0, len(options))
	for i, opt := range options {
		if i == selected {
			parts = append(parts, "["+opt+"]")
			continue
		}
		parts = append(parts, opt)
	}
	return strings.Join(parts, "  ")
}

func renderWizardChecklistSwitch(rows []switchCheckRow, focus int, detail bool) string {
	lines := make([]string, 0, len(rows))
	for i, row := range rows {
		check := "[ ]"
		if row.checked {
			check = "[✓]"
		}
		line := "  " + check + " " + row.label
		if i == focus {
			line = "> " + check + " " + row.label
		}
		if detail && row.detail != "" {
			line += dimStyle.Render("  " + row.detail)
		}
		lines = append(lines, line)
	}
	if detail {
		return strings.Join(lines, "\n")
	}
	return strings.Join(lines, "  ")
}

func renderRadioListSwitch(selected int, detail bool) string {
	lines := make([]string, 0, len(radioListOptions))
	for i, opt := range radioListOptions {
		mark := "( )"
		if i == selected {
			mark = "(*)"
		}
		line := mark + " " + opt.label
		if detail {
			line += dimStyle.Render("  " + opt.detail)
		}
		lines = append(lines, line)
	}
	if detail {
		return strings.Join(lines, "\n")
	}
	return strings.Join(lines, "  ")
}

func renderDropdownSwitch(selected int, open bool, detail bool) string {
	head := "profile: [" + dropdownOptions[selected] + "]"
	if !open || !detail {
		if open {
			return head + " v"
		}
		return head + " >"
	}
	lines := []string{head + " v"}
	for i, opt := range dropdownOptions {
		marker := "  "
		if i == selected {
			marker = "> "
		}
		lines = append(lines, marker+opt)
	}
	return strings.Join(lines, "\n")
}

func renderButtonPairSwitch(on bool) string {
	if on {
		return popupSelectedStyle.Render(" ON ") + " " + dimStyle.Render(" off ")
	}
	return dimStyle.Render(" on ") + " " + popupSelectedStyle.Render(" OFF ")
}

func renderChipSwitch(values []bool, focus int) string {
	parts := make([]string, 0, len(values))
	for i, label := range chipLabels {
		chip := "[" + label + "]"
		if values[i] {
			chip = popupSelectedStyle.Render(chip)
		} else {
			chip = dimStyle.Render(chip)
		}
		if i == focus {
			chip = ">" + chip
		}
		parts = append(parts, chip)
	}
	return strings.Join(parts, " ")
}

func renderRowSwitch(on bool, detail bool) string {
	row := padRight("strict_route", 16) + renderTrackSwitch(on, true)
	if !detail {
		return row
	}
	return row + "\n" + dimStyle.Render("  true: sing-box wins default-route races with split routes")
}

func renderTrafficLightSwitch(selected int) string {
	parts := make([]string, 0, len(trafficOptions))
	for i, opt := range trafficOptions {
		label := strings.ToUpper(opt)
		switch opt {
		case "ok":
			label = stStyleOK.Render(label)
		case "warn":
			label = lvlWarnStyle.Render(label)
		default:
			label = lvlErrStyle.Render(label)
		}
		if i == selected {
			label = "[" + label + "]"
		} else {
			label = " " + label + " "
		}
		parts = append(parts, label)
	}
	return strings.Join(parts, " ")
}

func renderStepperSwitch(selected int) string {
	return "< " + popupSelectedStyle.Render(" "+stepperOptions[selected]+" ") + " >"
}

func renderCommandPaletteSwitch(selected int, detail bool) string {
	if !detail {
		return "route> " + commandPaletteOptions[selected]
	}
	lines := []string{"route> via"}
	for i, opt := range commandPaletteOptions {
		marker := "  "
		if i == selected {
			marker = "> "
		}
		lines = append(lines, marker+opt)
	}
	return strings.Join(lines, "\n")
}

func renderHotkeyLegendSwitch(on bool) string {
	state := lvlErrStyle.Render("OFF")
	if on {
		state = stStyleOK.Render("ON")
	}
	return "[f12] perf " + state
}

func renderReadonlyMirrorSwitch(observed bool) string {
	state := renderTrackSwitch(observed, false)
	return state + " " + dimStyle.Render("readonly: native GUI owns state")
}

func renderProgressGateSwitch(on bool) string {
	if on {
		return stStyleOK.Render("[ done ]") + " " + renderTrackSwitch(true, true)
	}
	return lvlWarnStyle.Render("[ wait ]") + " " + renderTrackSwitch(false, true)
}

func renderNestedScopeTreeSwitch(open, on, detail bool) string {
	head := "global " + renderTrackSwitch(on, true)
	if !detail || !open {
		return head
	}
	lines := []string{
		head,
		"  [x] office profile override",
		"  [ ] travel profile override",
		"  [x] route group override",
	}
	return strings.Join(lines, "\n")
}

func quickSwitchIndex(key string) (int, bool) {
	if len(key) != 1 {
		return 0, false
	}
	if key == "0" {
		return 9, true
	}
	if key[0] >= '1' && key[0] <= '9' {
		return int(key[0] - '1'), true
	}
	return 0, false
}

func firstLine(s string) string {
	if before, _, ok := strings.Cut(s, "\n"); ok {
		return before
	}
	return s
}

func boolWord(v bool) string {
	if v {
		return "on"
	}
	return "off"
}

func countTrue(values []bool) int {
	count := 0
	for _, v := range values {
		if v {
			count++
		}
	}
	return count
}

func countCheckedRows(rows []switchCheckRow) int {
	count := 0
	for _, row := range rows {
		if row.checked {
			count++
		}
	}
	return count
}

func toggleCheckRow(rows []switchCheckRow, idx int) {
	if idx < 0 || idx >= len(rows) {
		return
	}
	rows[idx].checked = !rows[idx].checked
}

func wrapIndex(idx, length int) int {
	if length <= 0 {
		return 0
	}
	for idx < 0 {
		idx += length
	}
	return idx % length
}
