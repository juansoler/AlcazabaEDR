//go:build windows

package collectors

import (
	"context"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"sentinel/pkg/common"
)

var (
	dnsapi                 = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsGetCacheDataTbl = dnsapi.NewProc("DnsGetCacheDataTable")
	procDnsFree            = dnsapi.NewProc("DnsFree")
)

const dnsFreeFlat = 0

type dnsCacheEntry struct {
	Next    *dnsCacheEntry
	Name    *uint16
	Type    uint16
	DataLen uint16
	Flags   uint32
}

func (m *URLMonitor) pollOnce(ctx context.Context, eventCh chan<- interface{}) {
	domains := readWindowsDNSCache()
	now := time.Now()
	for _, d := range domains {
		if !isExternalDomainCandidate(d) {
			continue
		}
		if !m.shouldEmit("dns:"+d, now) {
			continue
		}
		select {
		case eventCh <- &DNSQueryData{
			QueryName: d,
			Timestamp: now.Unix(),
		}:
		case <-ctx.Done():
			return
		}
	}
}

func readWindowsDNSCache() []string {
	var dummy dnsCacheEntry
	r1, _, _ := procDnsGetCacheDataTbl.Call(uintptr(unsafe.Pointer(&dummy)))
	if r1 == 0 || dummy.Next == nil {
		return nil
	}

	var out []string
	seen := make(map[string]bool)
	for cur := dummy.Next; cur != nil; {
		next := cur.Next
		if cur.Name != nil {
			if len(out) < 2048 {
				name := common.NormalizeDomain(windows.UTF16PtrToString(cur.Name))
				if name != "" && !seen[name] {
					seen[name] = true
					out = append(out, name)
				}
			}
			_, _, _ = procDnsFree.Call(uintptr(unsafe.Pointer(cur.Name)), uintptr(dnsFreeFlat))
		}
		_, _, _ = procDnsFree.Call(uintptr(unsafe.Pointer(cur)), uintptr(dnsFreeFlat))
		cur = next
	}
	return out
}
