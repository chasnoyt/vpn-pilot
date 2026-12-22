package activator

import (
	"reflect"
	"testing"

	"singbox-watchdog/internal/portconflict"
)

func TestClassifyFastFail(t *testing.T) {
	tests := []struct {
		name     string
		reason   string
		wantCat  FastFailCategory
		wantDet  FastFailDetail
		wantMap  map[string]string // optional: explicit ToStringMap projection
		mapCheck bool
	}{
		{
			name: "empty input is Unknown",
		},
		{
			name:   "whitespace-only input is Unknown",
			reason: "  \n\t\n",
		},

		// ---- BindConflict: live regression from 2026-06-01 debug
		{
			name: "windows bind: Only one usage with full address",
			reason: `[31mFATAL[0m[0002] start service: start inbound/http[http-bridge]: ` +
				`listen tcp 127.0.0.1:18080: bind: Only one usage of each socket address ` +
				`(protocol/network address/port) is normally permitted.`,
			wantCat: FastFailBindConflict,
			wantDet: FastFailDetail{Host: "127.0.0.1", Port: 18080},
			wantMap: map[string]string{"host": "127.0.0.1", "port": "18080"},
			mapCheck: true,
		},
		{
			name: "linux bind: address already in use",
			reason: `FATAL[0002] start service: start inbound/socks[socks-in]: ` +
				`listen tcp 0.0.0.0:1080: bind: address already in use`,
			wantCat: FastFailBindConflict,
			wantDet: FastFailDetail{Host: "0.0.0.0", Port: 1080},
		},
		{
			name:    "udp bind conflict",
			reason:  `listen udp 127.0.0.1:53: bind: address already in use`,
			wantCat: FastFailBindConflict,
			wantDet: FastFailDetail{Host: "127.0.0.1", Port: 53},
		},
		{
			name:    "ipv6 bind conflict",
			reason:  `listen tcp [::1]:8080: bind: address already in use`,
			wantCat: FastFailBindConflict,
			wantDet: FastFailDetail{Host: "::1", Port: 8080},
		},
		{
			name:    "bind conflict without parseable address falls back to category-only",
			reason:  `bind: address already in use`,
			wantCat: FastFailBindConflict,
		},

		// ---- Permission
		{
			name:    "english permission denied",
			reason:  `open /etc/resolv.conf: permission denied`,
			wantCat: FastFailPermission,
		},
		{
			name:    "windows access is denied",
			reason:  `CreateFile \\.\\Global\\Wintun: Access is denied.`,
			wantCat: FastFailPermission,
		},
		{
			name:    "russian access denied",
			reason:  `Отказано в доступе.`,
			wantCat: FastFailPermission,
		},

		// ---- MissingDep: files
		{
			name:    "windows cannot find file",
			reason:  `read config: open ./bin/sing-box.json: The system cannot find the file specified.`,
			wantCat: FastFailMissingDep,
			wantDet: FastFailDetail{Resource: "./bin/sing-box.json"},
		},
		{
			name:    "unix no such file",
			reason:  `open /tmp/missing.yaml: no such file or directory`,
			wantCat: FastFailMissingDep,
			wantDet: FastFailDetail{Resource: "/tmp/missing.yaml"},
		},

		// ---- MissingDep: adapters/interfaces
		{
			name:    "missing interface by name",
			reason:  `start inbound/tun[tun-in]: interface "singbox-master-tun" not found`,
			wantCat: FastFailMissingDep,
			wantDet: FastFailDetail{Resource: "singbox-master-tun"},
		},
		{
			name:    "adapter not visible (wintunguard wording)",
			reason:  `adapter "Karing TUN Network Adapter" not visible`,
			wantCat: FastFailMissingDep,
			wantDet: FastFailDetail{Resource: "Karing TUN Network Adapter"},
		},

		// ---- ConfigParse
		{
			name:    "yaml line error",
			reason:  `decode config: yaml: line 23: cannot unmarshal !!seq into struct`,
			wantCat: FastFailConfigParse,
		},
		{
			name:    "unknown field",
			reason:  `parse config: json: unknown field "tun_strict_routes"`,
			wantCat: FastFailConfigParse,
		},
		{
			name:    "invalid type",
			reason:  `validate config: invalid type for field "log.level"`,
			wantCat: FastFailConfigParse,
		},

		// ---- Unknown / fallback
		{
			name:    "completely opaque FATAL stays Unknown",
			reason:  `FATAL[0002] internal: gophers ate the routing table`,
			wantCat: FastFailUnknown,
		},

		// ---- First match wins across multi-line tails
		{
			name: "bind conflict wins over generic config-error wrapper later in tail",
			reason: "FATAL[0002] start service: start inbound/http[http-bridge]: " +
				"listen tcp 127.0.0.1:18080: bind: address already in use\n" +
				"hint: fix config.yaml — unknown field somewhere",
			wantCat: FastFailBindConflict,
			wantDet: FastFailDetail{Host: "127.0.0.1", Port: 18080},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotCat, gotDet := ClassifyFastFail(tt.reason)
			if gotCat != tt.wantCat {
				t.Errorf("category = %q, want %q", gotCat, tt.wantCat)
			}
			if !reflect.DeepEqual(gotDet, tt.wantDet) {
				t.Errorf("detail = %+v, want %+v", gotDet, tt.wantDet)
			}
			if tt.mapCheck {
				gotMap := gotDet.ToStringMap()
				if !reflect.DeepEqual(gotMap, tt.wantMap) {
					t.Errorf("ToStringMap() = %+v, want %+v", gotMap, tt.wantMap)
				}
			}
		})
	}
}

// TestFastFailDetail_ToStringMap_Empty pins down that an all-zero detail
// returns nil (not an empty map) — important because events.Event consumers
// distinguish "no metadata" (nil) from "empty metadata" (allocated map).
func TestFastFailDetail_ToStringMap_Empty(t *testing.T) {
	d := FastFailDetail{}
	if got := d.ToStringMap(); got != nil {
		t.Errorf("ToStringMap() = %+v, want nil", got)
	}
}

func TestClassifyAndEnrich(t *testing.T) {
	tests := []struct {
		name     string
		reason   string
		stubLookup func(port int) (lookupResult, error)
		wantCat  FastFailCategory
		wantMap  map[string]string
	}{
		{
			name: "bind-conflict enriched with PID + process",
			reason: `FATAL[0002] start service: start inbound/http[http-bridge]: ` +
				`listen tcp 127.0.0.1:18080: bind: Only one usage of each socket address`,
			stubLookup: func(port int) (lookupResult, error) {
				if port != 18080 {
					t.Fatalf("Lookup called with port=%d, want 18080", port)
				}
				return lookupResult{PID: 71384, Name: "node"}, nil
			},
			wantCat: FastFailBindConflict,
			wantMap: map[string]string{
				"host":    "127.0.0.1",
				"port":    "18080",
				"pid":     "71384",
				"process": "node",
			},
		},
		{
			name: "bind-conflict with failed lookup falls back to classifier-only detail",
			reason: `listen tcp 0.0.0.0:1080: bind: address already in use`,
			stubLookup: func(port int) (lookupResult, error) {
				return lookupResult{}, errStub
			},
			wantCat: FastFailBindConflict,
			wantMap: map[string]string{"host": "0.0.0.0", "port": "1080"},
		},
		{
			name: "bind-conflict without port (classifier could not extract) skips lookup entirely",
			reason: `bind: address already in use`,
			stubLookup: func(port int) (lookupResult, error) {
				t.Fatalf("Lookup must NOT be called when port unknown, got port=%d", port)
				return lookupResult{}, nil
			},
			wantCat: FastFailBindConflict,
			wantMap: nil,
		},
		{
			name: "non-bind category skips lookup",
			reason: `permission denied`,
			stubLookup: func(port int) (lookupResult, error) {
				t.Fatalf("Lookup must NOT be called for non-bind category, got port=%d", port)
				return lookupResult{}, nil
			},
			wantCat: FastFailPermission,
			wantMap: nil,
		},
		{
			name: "lookup returns PID but no name — only pid key is populated",
			reason: `listen tcp 127.0.0.1:18080: bind: Only one usage of each socket address`,
			stubLookup: func(port int) (lookupResult, error) {
				return lookupResult{PID: 4242, Name: ""}, nil
			},
			wantCat: FastFailBindConflict,
			wantMap: map[string]string{
				"host": "127.0.0.1",
				"port": "18080",
				"pid":  "4242",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Swap the seam, restore on exit.
			orig := lookupPortConflictFn
			lookupPortConflictFn = func(port int) (portconflict.Listener, error) {
				r, err := tt.stubLookup(port)
				return portconflict.Listener{PID: r.PID, ProcessName: r.Name}, err
			}
			defer func() { lookupPortConflictFn = orig }()

			cat, gotMap := classifyAndEnrich(tt.reason)
			if cat != tt.wantCat {
				t.Errorf("category = %q, want %q", cat, tt.wantCat)
			}
			if !reflect.DeepEqual(gotMap, tt.wantMap) {
				t.Errorf("detail map = %+v, want %+v", gotMap, tt.wantMap)
			}
		})
	}
}

// lookupResult is a tiny test alias so tests don't import internal/portconflict
// just to construct stub return values. The seam wrapper above maps it to the
// real portconflict.Listener.
type lookupResult struct {
	PID  int
	Name string
}

var errStub = errStubT("stub portconflict lookup error")

type errStubT string

func (e errStubT) Error() string { return string(e) }
