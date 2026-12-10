//go:build windows

package collectors

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetProcessIoCounters = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessIoCounters")

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

// ReadProcessWriteBytes returns cumulative bytes written by pid, or false if unavailable.
func ReadProcessWriteBytes(pid uint32) (uint64, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)

	var counters ioCounters
	r1, _, _ := procGetProcessIoCounters.Call(uintptr(h), uintptr(unsafe.Pointer(&counters)))
	if r1 == 0 {
		return 0, false
	}
	return counters.WriteTransferCount, true
}

// ReadProcessCPUTimeNS returns cumulative kernel+user CPU time in nanoseconds for pid.
func ReadProcessCPUTimeNS(pid uint32) (uint64, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)

	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exited, &kernel, &user); err != nil {
		return 0, false
	}
	k := uint64(kernel.HighDateTime)<<32 | uint64(kernel.LowDateTime)
	u := uint64(user.HighDateTime)<<32 | uint64(user.LowDateTime)
	// FILETIME is in 100-nanosecond intervals.
	return (k + u) * 100, true
}

// ReadProcessNetOutBytes returns per-process outbound bytes when supported.
func ReadProcessNetOutBytes(uint32) (uint64, bool) {
	return 0, false
}
