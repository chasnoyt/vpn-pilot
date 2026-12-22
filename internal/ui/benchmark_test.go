package ui

import (
	"fmt"
	"testing"
	"time"

	"singbox-watchdog/internal/events"
)

func BenchmarkDashboardRapidNavigation(b *testing.B) {
	m := newModelWithProfiles(10, "corp-full", profileClientsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.width, m.height = 180, 50
	for i := 0; i < logRingCap; i++ {
		m.appendLog(events.LogEntry{At: time.Now(), Level: events.LvlInfo, Source: events.SrcSingBox, Msg: fmt.Sprintf("line %d", i)})
	}
	keys := []string{"down", "up", "1", "2", "3", "tab"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		next, _ := m.Update(keyMsgFor(keys[i%len(keys)]))
		m = next.(model)
		_ = m.View()
	}
}

func BenchmarkDashboardLogBatch(b *testing.B) {
	m := newModelWithProfiles(10, "corp-full", profileClientsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.width, m.height = 180, 50
	batch := make([]events.LogEntry, 0, logSendBatchCap)
	for i := 0; i < logSendBatchCap; i++ {
		batch = append(batch, events.LogEntry{At: time.Now(), Level: events.LvlInfo, Source: events.SrcSingBox, Msg: fmt.Sprintf("line %d", i)})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		next, _ := m.Update(logBatchMsg(batch))
		m = next.(model)
		_ = m.View()
	}
}
