//go:build windows

package winnet

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Network List Manager (netlistmgr.h) over raw COM vtables — no cgo, no go-ole.
// This is the API Get-NetConnectionProfile sits on (through WMI); calling it
// directly keeps WmiPrvSE off the read path (AGENTS.md hot-path rule) and it
// works unelevated. MIB_IF_ROW2.NetworkGuid is NOT usable for this: on this box
// every interface reports the same compartment GUID ({...-806E6F6E6963}),
// which names no NetworkList profile — verified 2026-09-02 before this
// implementation replaced a registry lookup keyed on it.
var (
	ole32                = windows.NewLazySystemDLL("ole32.dll")
	procCoCreateInstance = ole32.NewProc("CoCreateInstance")

	clsidNetworkListManager = windows.GUID{Data1: 0xDCB00C01, Data2: 0x570F, Data3: 0x4A9B, Data4: [8]byte{0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B}}
	iidINetworkListManager  = windows.GUID{Data1: 0xDCB00000, Data2: 0x570F, Data3: 0x4A9B, Data4: [8]byte{0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B}}
)

const (
	clsctxAll       = 0x17       // CLSCTX_INPROC_SERVER | INPROC_HANDLER | LOCAL_SERVER | REMOTE_SERVER
	hrSFalse        = 0x1        // S_FALSE: CoInitializeEx already done on this thread / enumeration exhausted
	hrChangedMode   = 0x80010106 // RPC_E_CHANGED_MODE: thread already initialized with another model
	comSlotRelease  = 2          // IUnknown::Release
	comDispatchBase = 7          // IUnknown (3) + IDispatch (4) precede every dual interface's own methods

	// Vtable slots in IDL order (netlistmgr.idl).
	slotNLMGetNetworkConnections = comDispatchBase + 2  // INetworkListManager::GetNetworkConnections
	slotEnumConnectionsNext      = comDispatchBase + 1  // IEnumNetworkConnections::Next
	slotConnectionGetNetwork     = comDispatchBase + 0  // INetworkConnection::GetNetwork
	slotConnectionGetAdapterID   = comDispatchBase + 5  // INetworkConnection::GetAdapterId
	slotNetworkGetCategory       = comDispatchBase + 11 // INetwork::GetCategory
)

// comObject is the memory layout every COM interface pointer points at: the
// first word is the vtable. Keeping references as typed pointers (instead of
// uintptr) means no uintptr->unsafe.Pointer conversion is ever needed, which is
// what `go vet` flags as a possible misuse.
type comObject struct {
	vtbl *comVtable
}

// comVtable is sized for the deepest slot used here (INetwork::GetCategory,
// 18); the real tables are at least that long for every interface we touch.
type comVtable [24]uintptr

// ErrNoNetwork means the interface exists but NLM has no network connection
// for it — the normal state of a down adapter.
var ErrNoNetwork = errors.New("winnet: interface has no NLA network attached")

// comCall invokes vtable slot `slot` of `obj` with `args` and returns the raw
// HRESULT; a negative HRESULT is also returned as an error.
func comCall(obj *comObject, slot int, args ...uintptr) (uint32, error) {
	hr, _, _ := syscall.SyscallN(obj.vtbl[slot], append([]uintptr{uintptr(unsafe.Pointer(obj))}, args...)...)
	if int32(hr) < 0 {
		return uint32(hr), fmt.Errorf("HRESULT 0x%08X", uint32(hr))
	}
	return uint32(hr), nil
}

// comRelease drops one reference. Release returns the new refcount, not an
// HRESULT, so its result is deliberately ignored.
func comRelease(obj *comObject) {
	if obj == nil {
		return
	}
	syscall.SyscallN(obj.vtbl[comSlotRelease], uintptr(unsafe.Pointer(obj)))
}

// nlmAdapterCategories is the NLM seam: adapter (interface) GUID, upper-case
// "{...}" form, -> category of the network that connection belongs to. Tests
// substitute it.
var nlmAdapterCategories = func() (map[string]NetworkCategory, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	switch initErr := windows.CoInitializeEx(0, windows.COINIT_MULTITHREADED); {
	case initErr == nil, initErr == syscall.Errno(hrSFalse):
		defer windows.CoUninitialize()
	case initErr == syscall.Errno(hrChangedMode):
		// Already initialized on this thread with another model: usable as is,
		// and not ours to uninitialize.
	default:
		return nil, fmt.Errorf("CoInitializeEx: %w", initErr)
	}

	var mgr *comObject
	hr, _, _ := procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidNetworkListManager)), 0, clsctxAll,
		uintptr(unsafe.Pointer(&iidINetworkListManager)), uintptr(unsafe.Pointer(&mgr)))
	if int32(hr) < 0 || mgr == nil {
		return nil, fmt.Errorf("CoCreateInstance(NetworkListManager): HRESULT 0x%08X", uint32(hr))
	}
	defer comRelease(mgr)

	var enum *comObject
	if _, err := comCall(mgr, slotNLMGetNetworkConnections, uintptr(unsafe.Pointer(&enum))); err != nil || enum == nil {
		return nil, fmt.Errorf("INetworkListManager.GetNetworkConnections: %w", err)
	}
	defer comRelease(enum)

	out := make(map[string]NetworkCategory)
	for {
		var (
			conn    *comObject
			fetched uint32
		)
		hr, err := comCall(enum, slotEnumConnectionsNext, 1, uintptr(unsafe.Pointer(&conn)), uintptr(unsafe.Pointer(&fetched)))
		if err != nil {
			return out, fmt.Errorf("IEnumNetworkConnections.Next: %w", err)
		}
		if fetched == 0 || conn == nil {
			break
		}
		var adapter windows.GUID
		if _, err := comCall(conn, slotConnectionGetAdapterID, uintptr(unsafe.Pointer(&adapter))); err == nil {
			var network *comObject
			if _, err := comCall(conn, slotConnectionGetNetwork, uintptr(unsafe.Pointer(&network))); err == nil && network != nil {
				var cat uint32
				if _, err := comCall(network, slotNetworkGetCategory, uintptr(unsafe.Pointer(&cat))); err == nil {
					out[strings.ToUpper(adapter.String())] = NetworkCategory(cat)
				}
				comRelease(network)
			}
		}
		comRelease(conn)
		if hr == hrSFalse {
			break
		}
	}
	return out, nil
}

// AdapterNetworkCategory resolves which firewall profile the named adapter's
// network currently sits in: IfTable2 (alias -> interface GUID) followed by
// one NLM enumeration. Errors: unknown alias, no network attached
// (ErrNoNetwork), or COM refusing the call.
func AdapterNetworkCategory(alias string) (NetworkCategory, error) {
	rows, err := IfTable2()
	if err != nil {
		return 0, err
	}
	row, ok := findIfRowByAlias(rows, alias)
	if !ok {
		return 0, fmt.Errorf("winnet: no interface with alias %q", alias)
	}
	if row.InterfaceGuid == "" {
		return 0, fmt.Errorf("winnet: interface %q has no GUID", alias)
	}
	cats, err := nlmAdapterCategories()
	if err != nil && len(cats) == 0 {
		return 0, err
	}
	cat, ok := cats[strings.ToUpper(row.InterfaceGuid)]
	if !ok {
		return 0, ErrNoNetwork
	}
	return cat, nil
}
