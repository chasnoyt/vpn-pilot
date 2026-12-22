package dnsprobe

import (
	"encoding/binary"

	"golang.org/x/sys/windows"
)

// ipUnicastIF is IP_UNICAST_IF. Not exported by x/sys/windows, so it is spelled
// out here (ws2ipdef.h).
const ipUnicastIF = 31

// setUnicastIF forces every packet on this socket out through ifIndex, ignoring
// the routing table. Without it the packet follows the default route into
// sing-box's TUN and gets its DNS hijacked (see Query).
//
// The byte-order dance is not a mistake and not removable: for IPv4,
// IP_UNICAST_IF takes the interface index in NETWORK byte order, while
// setsockopt takes an int in host byte order. So the index is written big-endian
// into four bytes and those same bytes are then read back as a little-endian int
// — the option value is a byte pattern, not a number. (IPv6 would take the index
// in host order; this probe is IPv4-only, hence "udp4" in Query.)
func setUnicastIF(fd uintptr, ifIndex uint32) error {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], ifIndex)
	value := int(binary.LittleEndian.Uint32(b[:]))
	return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIF, value)
}
