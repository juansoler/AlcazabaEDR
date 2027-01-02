//go:build windows

package tamper

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32DLL             = syscall.NewLazyDLL("kernel32.dll")
	procIsDebuggerPresent   = kernel32DLL.NewProc("IsDebuggerPresent")
	procCheckRemoteDebugger = kernel32DLL.NewProc("CheckRemoteDebuggerPresent")
	procGetCurrentProcess   = kernel32DLL.NewProc("GetCurrentProcess")
)

const (
	// Protected Allow-only DACLs: never use WD (Everyone) in a Deny ACE because
	// WD includes SYSTEM. Removing PROCESS_TERMINATE, PROCESS_SUSPEND_RESUME,
	// PROCESS_VM_WRITE, and WRITE_DAC from Administrators/Users blocks Task Manager,
	// taskkill, and Stop-Process for regular and elevated user sessions.
	sddlSystemProcess    = "D:P(A;;0x001FFFFF;;;SY)(A;;0x00101000;;;BA)(A;;0x00101000;;;AU)"
	sddlNonSystemProcess = "D:P(A;;0x001FFFFF;;;SY)(A;;0x001FFFFF;;;OW)(A;;0x00101000;;;AU)"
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

func isRunningAsSystem() bool {
	tok, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer tok.Close()
	user, err := tok.GetTokenUser()
	if err != nil {
		return false
	}
	sysSid, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return false
	}
	return user.User.Sid.Equals(sysSid)
}

// applyPlatformHardening protects the running agent process with a restrictive
// protected DACL and (when running as SYSTEM) locks installation/state ACLs and
// installs a self-healing 1-minute watchdog scheduled task.
func applyPlatformHardening() bool {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("SENTINEL_TAMPER_PROTECT")), "false") {
		return false
	}

	asSystem := isRunningAsSystem()
	sddl := sddlNonSystemProcess
	if asSystem {
		sddl = sddlSystemProcess
	}

	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return false
	}
	err = windows.SetSecurityInfo(
		windows.CurrentProcess(),
		windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	)
	if err != nil {
		return false
	}
	if asSystem {
		go ensureWindowsWatchdogAndACLs()
	}
	return true
}

func ensureWindowsWatchdogAndACLs() {
	hideAttr := &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}

	stateDir := filepath.Join(os.Getenv("ProgramData"), "Sentinel")
	if os.Getenv("ProgramData") != "" {
		if _, err := os.Stat(stateDir); err == nil {
			cmd := exec.Command("icacls", stateDir, "/inheritance:r", "/grant:r", "SYSTEM:(OI)(CI)F", "Administrators:(OI)(CI)F")
			cmd.SysProcAttr = hideAttr
			_ = cmd.Run()
		}
	}

	if exe, err := os.Executable(); err == nil {
		installDir := filepath.Dir(exe)
		if strings.Contains(strings.ToLower(installDir), "sentineledr") {
			cmd := exec.Command("icacls", installDir, "/inheritance:r", "/grant:r", "SYSTEM:(OI)(CI)F", "Administrators:(OI)(CI)F", "Users:(OI)(CI)RX")
			cmd.SysProcAttr = hideAttr
			_ = cmd.Run()
		}
	}

	query := exec.Command("schtasks", "/Query", "/TN", "SentinelEDRAgent-Watchdog")
	query.SysProcAttr = hideAttr
	if query.Run() != nil {
		create := exec.Command("schtasks", "/Create", "/F",
			"/TN", "SentinelEDRAgent-Watchdog",
			"/SC", "MINUTE", "/MO", "1",
			"/RU", "SYSTEM", "/RL", "HIGHEST",
			"/TR", `powershell.exe -NoProfile -WindowStyle Hidden -Command "if (-not (Get-Process -Name sentinel-agent -ErrorAction SilentlyContinue)) { Start-ScheduledTask -TaskName SentinelEDRAgent -ErrorAction SilentlyContinue }"`,
		)
		create.SysProcAttr = hideAttr
		_ = create.Run()
	}
}
