package discover

import (
	"context"
	"errors"
	"testing"
)

func TestSystemProxyInfo_HasAny(t *testing.T) {
	cases := map[string]struct {
		s    SystemProxyInfo
		want bool
	}{
		"all zero": {SystemProxyInfo{
			WinHTTP: WinHTTPProxy{Direct: true},
		}, false},
		"winhttp configured": {SystemProxyInfo{
			WinHTTP: WinHTTPProxy{Direct: false, Server: "p:80"},
		}, true},
		"wininet user enabled": {SystemProxyInfo{
			WinHTTP:     WinHTTPProxy{Direct: true},
			WinINETUser: WinINETProxy{Enable: true, Server: "p:80"},
		}, true},
		"env http set": {SystemProxyInfo{
			WinHTTP:  WinHTTPProxy{Direct: true},
			EnvProxy: EnvProxy{HTTPProxy: "http://p:3128"},
		}, true},
		"env https set": {SystemProxyInfo{
			WinHTTP:  WinHTTPProxy{Direct: true},
			EnvProxy: EnvProxy{HTTPSProxy: "http://p:3128"},
		}, true},
		"only no_proxy set": {SystemProxyInfo{
			WinHTTP:  WinHTTPProxy{Direct: true},
			EnvProxy: EnvProxy{NoProxy: "localhost"},
		}, false},
	}
	for name, tc := range cases {
		if got := tc.s.HasAny(); got != tc.want {
			t.Errorf("%s: got %v want %v", name, got, tc.want)
		}
	}
}

func TestCurrentEnvProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://up:3128")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "http://lp:3128")
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	got := currentEnvProxy()
	if got.HTTPProxy != "http://up:3128" {
		t.Errorf("HTTP: %q", got.HTTPProxy)
	}
	if got.HTTPSProxy != "http://lp:3128" {
		t.Errorf("HTTPS: %q", got.HTTPSProxy)
	}
	if got.NoProxy != "" {
		t.Errorf("NoProxy should be empty, got %q", got.NoProxy)
	}
}

func TestSystemProxyContext_AggregatesLayers(t *testing.T) {
	origWinhttp := winhttpFn
	origWinINET := winINETFn
	origMach := machineEnvProxyFn
	t.Cleanup(func() {
		winhttpFn = origWinhttp
		winINETFn = origWinINET
		machineEnvProxyFn = origMach
	})

	winhttpFn = func(_ context.Context) (WinHTTPProxy, error) {
		return WinHTTPProxy{Server: "proxy:8080"}, nil
	}
	winINETFn = func(_ context.Context, hive string) (WinINETProxy, error) {
		switch hive {
		case winINETHKCU:
			return WinINETProxy{Enable: true, Server: "127.0.0.1:7890"}, nil
		case winINETHKLM:
			return WinINETProxy{}, nil
		}
		return WinINETProxy{}, nil
	}
	machineEnvProxyFn = func(_ context.Context) (EnvProxy, error) {
		return EnvProxy{HTTPProxy: "http://machine:3128"}, nil
	}
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("http_proxy", "")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "")
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	got := SystemProxyContext(context.Background())
	if got.WinHTTP.Server != "proxy:8080" {
		t.Errorf("WinHTTP.Server: %q", got.WinHTTP.Server)
	}
	if !got.WinINETUser.Enable || got.WinINETUser.Server != "127.0.0.1:7890" {
		t.Errorf("WinINETUser: %+v", got.WinINETUser)
	}
	if got.EnvProxy.HTTPProxy != "http://machine:3128" {
		t.Errorf("env http should be filled from machine: %q", got.EnvProxy.HTTPProxy)
	}
	if !got.HasAny() {
		t.Errorf("HasAny should be true: %+v", got)
	}
	if got.At.IsZero() {
		t.Errorf("At should be set")
	}
	if len(got.Errors) != 0 {
		t.Errorf("expected no errors, got %v", got.Errors)
	}
}

func TestSystemProxyContext_PartialFailure(t *testing.T) {
	origWinhttp := winhttpFn
	origWinINET := winINETFn
	origMach := machineEnvProxyFn
	t.Cleanup(func() {
		winhttpFn = origWinhttp
		winINETFn = origWinINET
		machineEnvProxyFn = origMach
	})

	winhttpFn = func(_ context.Context) (WinHTTPProxy, error) {
		return WinHTTPProxy{}, errors.New("winhttp denied")
	}
	winINETFn = func(_ context.Context, hive string) (WinINETProxy, error) {
		return WinINETProxy{}, errors.New("registry denied")
	}
	machineEnvProxyFn = func(_ context.Context) (EnvProxy, error) {
		return EnvProxy{}, errors.New("env denied")
	}

	got := SystemProxyContext(context.Background())
	if !got.WinHTTP.Direct {
		t.Errorf("WinHTTP failure should fall back to Direct=true: %+v", got.WinHTTP)
	}
	if len(got.Errors) != 4 {
		t.Errorf("expected 4 errors (winhttp+wininet user+wininet machine+env machine), got %d: %v",
			len(got.Errors), got.Errors)
	}
}
