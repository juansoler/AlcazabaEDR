//go:build windows

package main

import (
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modWtsapi32                 = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQueryUserToken       = modWtsapi32.NewProc("WTSQueryUserToken")
	modUserenv                  = windows.NewLazySystemDLL("userenv.dll")
	procCreateEnvironmentBlock  = modUserenv.NewProc("CreateEnvironmentBlock")
	procDestroyEnvironmentBlock = modUserenv.NewProc("DestroyEnvironmentBlock")
)

const (
	createUnicodeEnvironment = 0x00000400
	createNoWindow           = 0x08000000
	detachedProcess          = 0x00000008
)

// startSession0TrayLauncher ensures that when the main agent runs as SYSTEM
// in Windows Session 0 (including after an in-place auto-update without
// re-running the installer), the lightweight `--tray` helper is launched into
// the active interactive user session so the taskbar icon appears automatically.
func startSession0TrayLauncher() {
	go func() {
		launched := make(map[uint32]bool)
		// Give the local UI HTTP server a moment to bind before launching --tray.
		time.Sleep(2 * time.Second)
		for {
			sid, _, _ := procWTSGetActiveConsoleSession.Call()
			sessionID := uint32(sid)
			if sessionID != 0 && sessionID != 0xFFFFFFFF && !launched[sessionID] {
				if isAgentRunningInSession(sessionID) {
					launched[sessionID] = true
				} else if err := launchTrayInSession(sessionID); err != nil {
					log.Printf("tray-launcher: session %d launch failed: %v", sessionID, err)
				} else {
					log.Printf("tray-launcher: started --tray helper in user session %d", sessionID)
					launched[sessionID] = true
				}
			}
			time.Sleep(15 * time.Second)
		}
	}()
}

func isAgentRunningInSession(targetSession uint32) bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	wantName := strings.ToLower(filepath.Base(exe))
	selfPID := windows.GetCurrentProcessId()

	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return false
	}
	for {
		if entry.ProcessID != selfPID {
			name := strings.ToLower(windows.UTF16ToString(entry.ExeFile[:]))
			if name == wantName {
				var sid uint32
				if err := windows.ProcessIdToSessionId(entry.ProcessID, &sid); err == nil && sid == targetSession {
					return true
				}
			}
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return false
}

func launchTrayInSession(sessionID uint32) error {
	var userToken windows.Token
	r1, _, err := procWTSQueryUserToken.Call(
		uintptr(sessionID),
		uintptr(unsafe.Pointer(&userToken)),
	)
	if r1 == 0 {
		return err
	}
	defer userToken.Close()

	var primaryToken windows.Token
	if err := windows.DuplicateTokenEx(
		userToken,
		windows.MAXIMUM_ALLOWED,
		nil,
		windows.SecurityIdentification,
		windows.TokenPrimary,
		&primaryToken,
	); err != nil {
		return err
	}
	defer primaryToken.Close()

	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	cmdLine, err := windows.UTF16PtrFromString(`"` + exePath + `" --tray`)
	if err != nil {
		return err
	}
	workDir, err := windows.UTF16PtrFromString(filepath.Dir(exePath))
	if err != nil {
		return err
	}
	desktop, _ := windows.UTF16PtrFromString(`winsta0\default`)

	var env uintptr
	var flags uint32 = createNoWindow | detachedProcess
	if ok, _, _ := procCreateEnvironmentBlock.Call(uintptr(unsafe.Pointer(&env)), uintptr(primaryToken), 0); ok != 0 {
		flags |= createUnicodeEnvironment
		defer procDestroyEnvironmentBlock.Call(env)
	}

	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Desktop = desktop
	var pi windows.ProcessInformation

	if err := windows.CreateProcessAsUser(
		primaryToken,
		nil,
		cmdLine,
		nil,
		nil,
		false,
		flags,
		(*uint16)(unsafe.Pointer(env)),
		workDir,
		&si,
		&pi,
	); err != nil {
		return err
	}
	_ = windows.CloseHandle(pi.Thread)
	_ = windows.CloseHandle(pi.Process)
	return nil
}
