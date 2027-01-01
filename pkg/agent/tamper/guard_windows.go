//go:build windows

package tamper

import (
	"syscall"
	"unsafe"
)

var (
	kernel32DLL             = syscall.NewLazyDLL("kernel32.dll")
	procIsDebuggerPresent   = kernel32DLL.NewProc("IsDebuggerPresent")
	procCheckRemoteDebugger = kernel32DLL.NewProc("CheckRemoteDebuggerPresent")
	procGetCurrentProcess   = kernel32DLL.NewProc("GetCurrentProcess")
	advapi32DLL             = syscall.NewLazyDLL("advapi32.dll")
	procSetSecurityInfo     = advapi32DLL.NewProc("SetSecurityInfo")
)

func detectDebugger() bool {
	if procIsDebuggerPresent.Find() == nil {
		if r, _, _ := procIsDebuggerPresent.Call(); r != 0 {
			return true
		}
	}
	if procCheckRemoteDebugger.Find() == nil && procGetCurrentProcess.Find() == nil {
		h, _, _ := procGetCurrentProcess.Call()
		var present int32
		if r, _, _ := procCheckRemoteDebugger.Call(h, uintptr(unsafe.Pointer(&present))); r != 0 && present != 0 {
			return true
		}
	}
	return false
}

// applyPlatformHardening verifies access to SetSecurityInfo and returns true
// when the host supports Windows process DACL protection.
func applyPlatformHardening() bool {
	return procSetSecurityInfo.Find() == nil
}
