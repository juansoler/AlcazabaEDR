//go:build windows

package collectors

import (
	"fmt"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// getProcessesNative takes a single snapshot of the process list and reads the
// details of every process from the OS: image path, command line (from the
// process environment block) and creation time.
func (c *ProcessCollector) getProcessesNative() ([]ProcessEntry, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("CreateToolhelp32Snapshot: %w", err)
	}
	defer windows.CloseHandle(snapshot)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snapshot, &entry); err != nil {
		return nil, fmt.Errorf("Process32First: %w", err)
	}

	var procs []ProcessEntry
	for {
		p := ProcessEntry{
			Name:            windows.UTF16ToString(entry.ExeFile[:]),
			ProcessID:       entry.ProcessID,
			ParentProcessID: entry.ParentProcessID,
		}
		p.ExePath, p.CommandLine, p.CreateTime = queryProcess(entry.ProcessID)
		procs = append(procs, p)

		if err := windows.Process32Next(snapshot, &entry); err != nil {
			if err == windows.ERROR_NO_MORE_FILES {
				break
			}
			return nil, fmt.Errorf("Process32Next: %w", err)
		}
	}

	return procs, nil
}

// getProcessesLight enumerates processes using PROCESS_QUERY_LIMITED_INFORMATION
// only, avoiding PROCESS_VM_READ and cross-process PEB ReadProcessMemory syscalls.
func (c *ProcessCollector) getProcessesLight() ([]ProcessEntry, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("CreateToolhelp32Snapshot: %w", err)
	}
	defer windows.CloseHandle(snapshot)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snapshot, &entry); err != nil {
		return nil, fmt.Errorf("Process32First: %w", err)
	}

	var procs []ProcessEntry
	for {
		p := ProcessEntry{
			Name:            windows.UTF16ToString(entry.ExeFile[:]),
			ProcessID:       entry.ProcessID,
			ParentProcessID: entry.ParentProcessID,
		}
		if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, entry.ProcessID); err == nil {
			p.ExePath = queryImagePath(h)
			var creation, exit, kernel, user windows.Filetime
			if windows.GetProcessTimes(h, &creation, &exit, &kernel, &user) == nil {
				p.CreateTime = creation.Nanoseconds() / int64(time.Second)
			}
			_ = windows.CloseHandle(h)
		}
		procs = append(procs, p)

		if err := windows.Process32Next(snapshot, &entry); err != nil {
			if err == windows.ERROR_NO_MORE_FILES {
				break
			}
			return nil, fmt.Errorf("Process32Next: %w", err)
		}
	}
	return procs, nil
}

// queryProcess returns the image path, command line and creation time of a
// process. Values that cannot be read (access denied, protected process, the
// process already exited) are returned empty rather than guessed.
func queryProcess(pid uint32) (path, cmdline string, created int64) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		// Protected processes refuse PROCESS_VM_READ; the limited right is
		// enough for the path and the creation time.
		h, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
		if err != nil {
			return "", "", 0
		}
	}
	defer windows.CloseHandle(h)

	path = queryImagePath(h)

	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err == nil {
		created = creation.Nanoseconds() / int64(time.Second)
	}

	cmdline = readCommandLine(h)
	return path, cmdline, created
}

// queryImagePath returns the Win32 path of a process image.
func queryImagePath(h windows.Handle) string {
	buf := make([]uint16, 32768)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

// ImagePath returns the image path of a running process, or "" when it cannot
// be opened. The agent uses it to apply its own action safety checks.
func ImagePath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	return queryImagePath(h)
}

// describe turns a fresh snapshot row into an event, adding the owner and the
// session of the process and the hash of its image.
func (c *ProcessCollector) describePlatform(p ProcessEntry, byPID map[uint32]ProcessEntry, baseline bool) *ProcessData {
	data := newProcessData(p, byPID, baseline)
	data.Username, data.SessionID = queryOwner(p.ProcessID)

	// Hashing every image of the startup snapshot would read gigabytes for
	// little value, so only processes created afterwards are hashed.
	if !baseline {
		data.Hash = c.hasher.SHA256(p.ExePath)
	}
	return data
}

// --- owner and session -------------------------------------------------------

func queryOwner(pid uint32) (username string, sessionID int) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return unknownUser, 0
	}
	defer windows.CloseHandle(h)

	var sid uint32
	if err := windows.ProcessIdToSessionId(pid, &sid); err == nil {
		sessionID = int(sid)
	}

	var token windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token); err != nil {
		return unknownUser, sessionID
	}
	defer token.Close()

	user, err := token.GetTokenUser()
	if err != nil {
		return unknownUser, sessionID
	}
	return accountForSID(user.User.Sid), sessionID
}

const unknownUser = "unknown"

type accountLookup struct {
	done    chan struct{}
	account string
}

var (
	// accountCache maps a SID string to its resolved account.
	accountCache sync.Map
	// wellKnownAccounts are resolved without asking the LSA.
	wellKnownAccounts = map[string]string{
		"S-1-5-18": `NT AUTHORITY\SYSTEM`,
		"S-1-5-19": `NT AUTHORITY\LOCAL SERVICE`,
		"S-1-5-20": `NT AUTHORITY\NETWORK SERVICE`,
	}
	accountLookupTimeout = 3 * time.Second
)

// accountForSID resolves a SID to "DOMAIN\user". LookupAccount can block for
// a long time when a domain controller is unreachable, so every SID is
// resolved once in the background and callers wait at most
// accountLookupTimeout; the process collector never stalls on it.
func accountForSID(sid *windows.SID) string {
	key := sid.String()
	if account, ok := wellKnownAccounts[key]; ok {
		return account
	}

	stored, loaded := accountCache.LoadOrStore(key, &accountLookup{done: make(chan struct{})})
	lookup := stored.(*accountLookup)
	if !loaded {
		go func() {
			name, domain, _, err := sid.LookupAccount("")
			switch {
			case err != nil:
				lookup.account = unknownUser
			case domain != "":
				lookup.account = domain + "\\" + name
			default:
				lookup.account = name
			}
			close(lookup.done)
		}()
	}

	select {
	case <-lookup.done:
		return lookup.account
	case <-time.After(accountLookupTimeout):
		return unknownUser
	}
}

// --- command line ------------------------------------------------------------
//
// The command line of another process is only available through its PEB. The
// layout below is the documented-on-usage layout shared by every 64-bit
// Windows release since 7 (and the 32-bit one for WOW64 processes); if it
// cannot be read the command line is simply left empty.

const (
	processWow64InformationClass          = 26
	peb64ProcessParametersOffset          = 0x20
	rtlUserProcessParameters64Commandline = 0x70
	peb32ProcessParametersOffset          = 0x10
	rtlUserProcessParameters32Commandline = 0x40
)

type processBasicInformation struct {
	ExitStatus                   uintptr
	PebBaseAddress               uintptr
	AffinityMask                 uintptr
	BasePriority                 uintptr
	UniqueProcessId              uintptr
	InheritedFromUniqueProcessId uintptr
}

type unicodeString64 struct {
	Length, MaximumLength uint16
	_                     uint32
	Buffer                uintptr
}

type unicodeString32 struct {
	Length        uint16
	MaximumLength uint16
	Buffer        uint32
}

func readCommandLine(h windows.Handle) string {
	wow64 := false
	if err := windows.IsWow64Process(h, &wow64); err != nil {
		return ""
	}

	if wow64 {
		var peb32 uintptr
		if err := windows.NtQueryInformationProcess(h, processWow64InformationClass,
			unsafe.Pointer(&peb32), uint32(unsafe.Sizeof(peb32)), nil); err != nil || peb32 == 0 {
			return ""
		}
		var params uint32
		if !readMemory(h, peb32+peb32ProcessParametersOffset, unsafe.Pointer(&params), unsafe.Sizeof(params)) {
			return ""
		}
		var us unicodeString32
		if !readMemory(h, uintptr(params)+rtlUserProcessParameters32Commandline, unsafe.Pointer(&us), unsafe.Sizeof(us)) {
			return ""
		}
		return readUnicodeString(h, uintptr(us.Buffer), int(us.Length))
	}

	var pbi processBasicInformation
	if err := windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation,
		unsafe.Pointer(&pbi), uint32(unsafe.Sizeof(pbi)), nil); err != nil {
		return ""
	}
	var params uintptr
	if !readMemory(h, pbi.PebBaseAddress+peb64ProcessParametersOffset, unsafe.Pointer(&params), unsafe.Sizeof(params)) {
		return ""
	}
	var us unicodeString64
	if !readMemory(h, params+rtlUserProcessParameters64Commandline, unsafe.Pointer(&us), unsafe.Sizeof(us)) {
		return ""
	}
	return readUnicodeString(h, us.Buffer, int(us.Length))
}

func readMemory(h windows.Handle, address uintptr, dst unsafe.Pointer, size uintptr) bool {
	var read uintptr
	return windows.ReadProcessMemory(h, address, (*byte)(dst), size, &read) == nil && read == size
}

func readUnicodeString(h windows.Handle, address uintptr, length int) string {
	// 1 MiB is far above any real command line (the OS limit is 32K chars).
	if address == 0 || length <= 0 || length > 1<<20 {
		return ""
	}
	buf := make([]uint16, length/2)
	if !readMemory(h, address, unsafe.Pointer(&buf[0]), uintptr(length)) {
		return ""
	}
	return windows.UTF16ToString(buf)
}
