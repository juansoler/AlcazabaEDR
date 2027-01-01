package collectors

import (
	"encoding/binary"
	"testing"
	"time"
	"unicode/utf16"
)

func encodeUTF16LE(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	buf := make([]byte, (len(u16)+1)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(buf[i*2:i*2+2], v)
	}
	return buf
}

func TestParseDNSClientUserData(t *testing.T) {
	tests := []struct {
		name     string
		payload  []byte
		wantName string
		wantOK   bool
	}{
		{
			name:     "valid domain",
			payload:  append(encodeUTF16LE("evil.example.com."), 0x01, 0x00, 0x00, 0x00),
			wantName: "evil.example.com",
			wantOK:   true,
		},
		{
			name:     "uppercase domain normalized",
			payload:  encodeUTF16LE("C2.Example.ORG"),
			wantName: "c2.example.org",
			wantOK:   true,
		},
		{
			name:    "localhost ignored",
			payload: encodeUTF16LE("localhost"),
			wantOK:  false,
		},
		{
			name:    "too short",
			payload: []byte{0x01, 0x02},
			wantOK:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := ParseDNSClientUserData(tt.payload)
			if ok != tt.wantOK || got != tt.wantName {
				t.Fatalf("ParseDNSClientUserData() = (%q, %v), want (%q, %v)", got, ok, tt.wantName, tt.wantOK)
			}
		})
	}
}

func TestParseKernelRegistryUserDataAndClassify(t *testing.T) {
	header := make([]byte, 24)
	path := `\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater`
	payload := append(header, encodeUTF16LE(path)...)

	got, ok := ParseKernelRegistryUserData(payload)
	if !ok || got != path {
		t.Fatalf("ParseKernelRegistryUserData() = (%q, %v), want (%q, true)", got, ok, path)
	}

	interesting, sev := ClassifyRegistryPersistencePath(got)
	if !interesting || sev != "high" {
		t.Fatalf("ClassifyRegistryPersistencePath(%q) = (%v, %q), want (true, high)", got, interesting, sev)
	}

	if ok, _ := ClassifyRegistryPersistencePath(`HKLM\SOFTWARE\Classes\.txt`); ok {
		t.Fatal("benign registry key should not be classified as persistence")
	}
	if ok, sev := ClassifyRegistryPersistencePath(`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe`); !ok || sev != "critical" {
		t.Fatalf("IFEO should be critical, got (%v, %q)", ok, sev)
	}
}

func TestParseKernelProcessStartUserData_Win10V3AndV1(t *testing.T) {
	// Build a realistic Windows 10/11 ProcessStart Version 3 payload:
	// PID(4) + Seq(8) + CreateTime(8) + PPID(4) + SessionID(4) + Flags(4) + SID(12) + UTF16 ImageName
	v3 := make([]byte, 32)
	binary.LittleEndian.PutUint32(v3[0:4], 9024)                 // PID
	binary.LittleEndian.PutUint64(v3[4:12], 0x1122334455667788)  // ProcessSequenceNumber
	binary.LittleEndian.PutUint64(v3[12:20], 0x01db40a012345678) // CreateTime (previously misread as PPID!)
	binary.LittleEndian.PutUint32(v3[20:24], 4120)               // True ParentProcessID
	binary.LittleEndian.PutUint32(v3[24:28], 1)                  // SessionID
	binary.LittleEndian.PutUint32(v3[28:32], 0)                  // Flags

	// Minimal valid SID (Revision=1, SubAuthorityCount=1 => 12 bytes: S-1-5-18)
	sid := []byte{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0}
	wantImg := `\Device\HarddiskVolume3\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	v3 = append(v3, sid...)
	v3 = append(v3, encodeUTF16LE(wantImg)...)

	pid, ppid, img, ok := ParseKernelProcessStartUserData(3, v3)
	if !ok {
		t.Fatal("expected ok=true for v3 payload")
	}
	if pid != 9024 || ppid != 4120 {
		t.Fatalf("v3 pid/ppid = %d/%d, want 9024/4120", pid, ppid)
	}
	if img != wantImg {
		t.Fatalf("v3 image = %q, want %q", img, wantImg)
	}
}

func TestParseKernelProcessStartUserData_V2AndRealWin10V4(t *testing.T) {
	// v2: PID(4) + CreateTime(8) + PPID(4) + SessionID(4) + Flags(4) + ImageName
	v2 := make([]byte, 24)
	binary.LittleEndian.PutUint32(v2[0:4], 5555)
	binary.LittleEndian.PutUint64(v2[4:12], 0x01db40a0abcdef00)
	binary.LittleEndian.PutUint32(v2[12:16], 1111)
	binary.LittleEndian.PutUint32(v2[16:20], 1)
	binary.LittleEndian.PutUint32(v2[20:24], 0)
	wantV2Img := `\Device\HarddiskVolume3\Windows\System32\cmd.exe`
	v2 = append(v2, encodeUTF16LE(wantV2Img)...)

	pid, ppid, img, ok := ParseKernelProcessStartUserData(2, v2)
	if !ok || pid != 5555 || ppid != 1111 || img != wantV2Img {
		t.Fatalf("v2 got (%d, %d, %q, %v), want (5555, 1111, %q, true)", pid, ppid, img, ok, wantV2Img)
	}

	// Real Windows 10/11 v4 (Session 1): 48-byte fixed header + MandatoryLabel SID + ImageName
	for _, sessID := range []uint32{0, 1} {
		v4 := make([]byte, 48)
		binary.LittleEndian.PutUint32(v4[0:4], 7777)
		binary.LittleEndian.PutUint64(v4[4:12], 0x1122334455667788)
		binary.LittleEndian.PutUint64(v4[12:20], 0x01db40a012345678)
		binary.LittleEndian.PutUint32(v4[20:24], 2222) // ParentProcessID
		binary.LittleEndian.PutUint64(v4[24:32], 0x9988776655443322)
		binary.LittleEndian.PutUint32(v4[32:36], sessID)      // SessionID
		binary.LittleEndian.PutUint32(v4[36:40], 0)           // Flags
		binary.LittleEndian.PutUint32(v4[40:44], 2)           // ElevationType
		binary.LittleEndian.PutUint32(v4[44:48], 0)           // IsElevated
		sid := []byte{1, 1, 0, 0, 0, 0, 0, 16, 0, 0x20, 0, 0} // S-1-16-8192 Medium Mandatory Level
		wantV4Img := `\Device\HarddiskVolume3\Windows\System32\whoami.exe`
		v4 = append(v4, sid...)
		v4 = append(v4, encodeUTF16LE(wantV4Img)...)

		pid, ppid, img, ok := ParseKernelProcessStartUserData(4, v4)
		if !ok || pid != 7777 || ppid != 2222 || img != wantV4Img {
			t.Fatalf("v4 (session=%d) got (%d, %d, %q, %v), want (7777, 2222, %q, true)", sessID, pid, ppid, img, ok, wantV4Img)
		}
	}
}

func TestRegistryKeyTracker_OpenSetDeleteClose(t *testing.T) {
	tracker := NewRegistryKeyTracker(16)
	const keyObj uint64 = 0xffffc18012345678
	keyPath := `\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`

	// Event 2 (OpenKey): BaseObj(8) + KeyObj(8) + Status(4) + Disposition(4) + BaseName + RelativeName
	openBuf := make([]byte, 24)
	binary.LittleEndian.PutUint64(openBuf[0:8], 0)
	binary.LittleEndian.PutUint64(openBuf[8:16], keyObj)
	openBuf = append(openBuf, encodeUTF16LE(keyPath)...)
	openBuf = append(openBuf, encodeUTF16LE("")...)

	if _, _, emit := ParseKernelRegistryEvent(2, 8, openBuf, tracker); emit {
		t.Fatal("OpenKey must not emit alert event")
	}

	// Event 5 (SetValueKey): KeyObj(8) + Status(4) + Type(4) + DataSize(4) + ValueName
	setBuf := make([]byte, 20)
	binary.LittleEndian.PutUint64(setBuf[0:8], keyObj)
	setBuf = append(setBuf, encodeUTF16LE("EvilUpdater")...)
	op, target, emit := ParseKernelRegistryEvent(5, 8, setBuf, tracker)
	want := keyPath + `\EvilUpdater`
	if !emit || op != "set" || target != want {
		t.Fatalf("SetValueKey got (%q, %q, %v), want (set, %q, true)", op, target, emit, want)
	}
	if interesting, sev := ClassifyRegistryPersistencePath(target); !interesting || sev != "high" {
		t.Fatalf("ClassifyRegistryPersistencePath(%q) = (%v, %q), want (true, high)", target, interesting, sev)
	}

	// Event 6 (DeleteValueKey): KeyObj(8) + Status(4) + ValueName
	delBuf := make([]byte, 12)
	binary.LittleEndian.PutUint64(delBuf[0:8], keyObj)
	delBuf = append(delBuf, encodeUTF16LE("EvilUpdater")...)
	op, target, emit = ParseKernelRegistryEvent(6, 8, delBuf, tracker)
	if !emit || op != "delete" || target != want {
		t.Fatalf("DeleteValueKey got (%q, %q, %v), want (delete, %q, true)", op, target, emit, want)
	}

	// Event 7 (CloseKey): removes KeyObj from tracker
	closeBuf := make([]byte, 8)
	binary.LittleEndian.PutUint64(closeBuf[0:8], keyObj)
	if _, _, emit := ParseKernelRegistryEvent(7, 8, closeBuf, tracker); emit {
		t.Fatal("CloseKey must not emit alert event")
	}
	if _, _, emit := ParseKernelRegistryEvent(5, 8, setBuf, tracker); emit {
		t.Fatal("SetValueKey after CloseKey should not resolve stale handle")
	}
}

func TestParseKernelRegistryEvent_StatusAndDisposition(t *testing.T) {
	tracker := NewRegistryKeyTracker(16)
	const existingObj uint64 = 0xffffc18000000010
	const newObj uint64 = 0xffffc18000000020
	const deniedObj uint64 = 0xffffc18000000030
	keyPath := `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\EvilSvc`

	makeCreate := func(obj uint64, status, disposition uint32) []byte {
		buf := make([]byte, 24)
		binary.LittleEndian.PutUint64(buf[0:8], 0)
		binary.LittleEndian.PutUint64(buf[8:16], obj)
		binary.LittleEndian.PutUint32(buf[16:20], status)
		binary.LittleEndian.PutUint32(buf[20:24], disposition)
		buf = append(buf, encodeUTF16LE(keyPath)...)
		buf = append(buf, encodeUTF16LE("")...)
		return buf
	}

	// Disposition = 2 (REG_OPENED_EXISTING_KEY): must NOT emit, but MUST track handle.
	if _, _, emit := ParseKernelRegistryEvent(1, 8, makeCreate(existingObj, 0, 2), tracker); emit {
		t.Fatal("CreateKey with REG_OPENED_EXISTING_KEY must not emit")
	}
	if got, ok := tracker.Get(existingObj); !ok || got != keyPath {
		t.Fatalf("expected existingObj to be tracked, got (%q, %v)", got, ok)
	}

	// Status != 0 (ACCESS_DENIED): must NOT emit and must NOT track.
	if _, _, emit := ParseKernelRegistryEvent(1, 8, makeCreate(deniedObj, 0xC0000022, 1), tracker); emit {
		t.Fatal("CreateKey with non-zero Status must not emit")
	}
	if _, ok := tracker.Get(deniedObj); ok {
		t.Fatal("failed CreateKey must not be tracked")
	}

	// Status = 0, Disposition = 1 (REG_CREATED_NEW_KEY): MUST emit.
	op, target, emit := ParseKernelRegistryEvent(1, 8, makeCreate(newObj, 0, 1), tracker)
	if !emit || op != "create" || target != keyPath {
		t.Fatalf("CreateKey(new) got (%q, %q, %v), want (create, %q, true)", op, target, emit, keyPath)
	}

	// SetValueKey with non-zero Status must NOT emit.
	setDenied := make([]byte, 20)
	binary.LittleEndian.PutUint64(setDenied[0:8], newObj)
	binary.LittleEndian.PutUint32(setDenied[8:12], 0xC0000022)
	setDenied = append(setDenied, encodeUTF16LE("ImagePath")...)
	if _, _, emit := ParseKernelRegistryEvent(5, 8, setDenied, tracker); emit {
		t.Fatal("SetValueKey with non-zero Status must not emit")
	}

	// DeleteValueKey with non-zero Status must NOT emit.
	delDenied := make([]byte, 12)
	binary.LittleEndian.PutUint64(delDenied[0:8], newObj)
	binary.LittleEndian.PutUint32(delDenied[8:12], 0xC0000022)
	delDenied = append(delDenied, encodeUTF16LE("ImagePath")...)
	if _, _, emit := ParseKernelRegistryEvent(6, 8, delDenied, tracker); emit {
		t.Fatal("DeleteValueKey with non-zero Status must not emit")
	}
}

func TestShouldEmitRegistryEvent_FiltersServiceNoise(t *testing.T) {
	tests := []struct {
		name    string
		op      string
		path    string
		want    bool
		wantSev string
	}{
		{
			name: "SharedAccess Epoch noise ignored",
			op:   "create",
			path: `REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\SharedAccess\Epoch`,
			want: false,
		},
		{
			name: "SharedAccess Epoch set ignored",
			op:   "set",
			path: `REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\SharedAccess\Epoch\Epoch`,
			want: false,
		},
		{
			name: "Service Performance counter ignored",
			op:   "set",
			path: `REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Performance\Last Counter`,
			want: false,
		},
		{
			name: "Service State key ignored",
			op:   "set",
			path: `REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\EventLog\State\Status`,
			want: false,
		},
		{
			name:    "Firewall policy change kept",
			op:      "set",
			path:    `REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\EnableFirewall`,
			want:    true,
			wantSev: "high",
		},
		{
			name:    "Service ImagePath modification kept",
			op:      "set",
			path:    `REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\EvilSvc\ImagePath`,
			want:    true,
			wantSev: "high",
		},
		{
			name:    "ServiceDll modification kept",
			op:      "set",
			path:    `REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\EvilSvc\Parameters\ServiceDll`,
			want:    true,
			wantSev: "high",
		},
		{
			name:    "Direct new service creation kept",
			op:      "create",
			path:    `REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\EvilSvc`,
			want:    true,
			wantSev: "high",
		},
		{
			name: "Random nested service subkey create ignored",
			op:   "create",
			path: `REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\WinDefend\Arbitrary\Subkey`,
			want: false,
		},
		{
			name:    "IFEO remains critical",
			op:      "set",
			path:    `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe\Debugger`,
			want:    true,
			wantSev: "critical",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, sev := ShouldEmitRegistryEvent(tt.op, tt.path)
			if got != tt.want || sev != tt.wantSev {
				t.Fatalf("ShouldEmitRegistryEvent(%q, %q) = (%v, %q), want (%v, %q)", tt.op, tt.path, got, sev, tt.want, tt.wantSev)
			}
		})
	}
}

func TestRegistryEventDeduper(t *testing.T) {
	d := NewRegistryEventDeduper(60*time.Second, 2)
	base := time.Unix(1000, 0)
	path := `REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\EvilSvc\ImagePath`

	if !d.Allow("set", 1234, path, base) {
		t.Fatal("first event should be allowed")
	}
	if d.Allow("set", 1234, path, base.Add(10*time.Second)) {
		t.Fatal("duplicate event within window should be suppressed")
	}
	if !d.Allow("delete", 1234, path, base.Add(10*time.Second)) {
		t.Fatal("different operation should be allowed")
	}
	if !d.Allow("set", 1234, path, base.Add(61*time.Second)) {
		t.Fatal("event after cooldown window should be allowed")
	}
}

func TestJoinRegistryPath_NoDuplicateRoot(t *testing.T) {
	got := joinRegistryPath(`REGISTRY\MACHINE`, `REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Tcpip\Parameters`)
	want := `REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Tcpip\Parameters`
	if got != want {
		t.Fatalf("joinRegistryPath() = %q, want %q", got, want)
	}
	got2 := joinRegistryPath(`REGISTRY\MACHINE\SYSTEM`, `ControlSet001\Services\Tcpip`)
	want2 := `REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Tcpip`
	if got2 != want2 {
		t.Fatalf("joinRegistryPath() = %q, want %q", got2, want2)
	}
}

func TestRegistryKeyTracker_ClearAndProcessAwareFilter(t *testing.T) {
	tr := NewRegistryKeyTracker(16)
	tr.Set(0x100, `REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\Foo`)
	if _, ok := tr.Get(0x100); !ok {
		t.Fatal("expected handle to be present")
	}
	tr.Clear()
	if _, ok := tr.Get(0x100); ok {
		t.Fatal("expected handle to be removed after Clear()")
	}

	if emit, _ := ShouldEmitRegistryEventForProcess("set", `SOFTWARE\Microsoft\Windows Defender\SpyNet`, "MsMpEng.exe", `C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe`); emit {
		t.Fatal("MsMpEng.exe self-write should be filtered on agent")
	}
	if emit, _ := ShouldEmitRegistryEventForProcess("delete", `REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`, "svchost.exe", `C:\Windows\System32\svchost.exe`); emit {
		t.Fatal("svchost.exe FirewallRules sync should be filtered on agent")
	}
	if emit, _ := ShouldEmitRegistryEventForProcess("set", `SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Temp`, "powershell.exe", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`); !emit {
		t.Fatal("powershell.exe Defender exclusion write must NOT be filtered")
	}
}
