package main

import (
	"context"
	"testing"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/hostpin"
)

type recordingHostpin struct {
	acquired []hostpin.Settings
	watched  chan hostpin.Settings
}

func (r *recordingHostpin) Acquire(_ context.Context, s hostpin.Settings) {
	r.acquired = append(r.acquired, s)
}

func (r *recordingHostpin) Watch(ctx context.Context, s hostpin.Settings) {
	r.watched <- s
	<-ctx.Done()
}

// The startup pass runs without host_fallback too (it removes a block left by
// a crash); adding a name in a running pilot reaches the guard.
func TestHostpinBinding_PrimesAlwaysAndFollowsTheConfig(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := func(names ...string) *config.Config {
		return &config.Config{
			SingBox:      config.SingBox{ConfigMode: config.SingBoxConfigModeAuto, EffectivePath: "out.json"},
			HostFallback: config.HostFallback{Names: names},
		}
	}
	rec := &recordingHostpin{watched: make(chan hostpin.Settings, 4)}
	b := hostpinBinding(rec, "172.19.0.1/30")
	b.prime(ctx, cfg(), "p")
	b.start(ctx)
	defer b.stop()
	if len(rec.acquired) != 1 || len(rec.acquired[0].Names) != 0 {
		t.Fatalf("prime: acquired %+v, want one empty settings", rec.acquired)
	}
	<-rec.watched
	if changed, _ := b.rebind(ctx, cfg(), "q"); changed {
		t.Fatal("a profile switch with the same names must not rebind")
	}
	if changed, _ := b.rebind(ctx, cfg("wiki.corp.example"), "p"); !changed || len(rec.acquired) != 2 {
		t.Fatalf("new name: changed=%v acquired=%+v", changed, rec.acquired)
	}
	if s := <-rec.watched; len(s.Names) != 1 || s.DNSServer != "172.19.0.2:53" {
		t.Fatalf("watching %+v", s)
	}
}
