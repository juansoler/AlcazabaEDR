//go:build linux

package sysmgmt

import (
	"testing"
	"time"
)

func TestLinuxDiskstatsParserAndDelta(t *testing.T) {
	raw1 := `   8       0 sda 100 0 2000 100 50 0 1000 50 0 500 150 0 0 0 0
   7       0 loop0 10 0 100 10 0 0 0 0 0 10 10 0 0 0 0
`
	raw2 := `   8       0 sda 200 0 22480 200 150 0 11240 150 0 1000 350 0 0 0 0
   7       0 loop0 99 0 999 99 0 0 0 0 0 99 99 0 0 0 0
`
	allowed := map[string]bool{"sda": true}
	s1 := parseProcDiskstats(raw1, allowed)
	s2 := parseProcDiskstats(raw2, allowed)

	if _, hasLoop := s1["loop0"]; hasLoop {
		t.Fatalf("expected loop0 to be filtered out")
	}
	ioPct, readMBps, writeMBps := computeLinuxDiskIODelta(s1, s2, time.Second)
	// sda read delta = 20480 sectors * 512 = 10 MiB/s
	// sda write delta = 10240 sectors * 512 = 5 MiB/s
	// sda io_ticks delta = 500 ms over 1000 ms = 50%
	if ioPct != 50.0 {
		t.Fatalf("ioPct = %v, want 50.0", ioPct)
	}
	if readMBps != 10.0 {
		t.Fatalf("readMBps = %v, want 10.0", readMBps)
	}
	if writeMBps != 5.0 {
		t.Fatalf("writeMBps = %v, want 5.0", writeMBps)
	}
}
