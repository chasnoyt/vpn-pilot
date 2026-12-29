package winnet

import (
	"errors"

	"golang.org/x/sys/windows"
)

var procDnsFlushResolverCache = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

// FlushDNSCache empties the Windows resolver cache (what `ipconfig /flushdns`
// does), so a cached "no such name" does not outlive its cause.
func FlushDNSCache() error {
	if err := procDnsFlushResolverCache.Find(); err != nil {
		return err
	}
	if ok, _, _ := procDnsFlushResolverCache.Call(); ok == 0 {
		return errors.New("DnsFlushResolverCache failed")
	}
	return nil
}
