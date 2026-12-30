package collectors

import (
	"encoding/binary"
	"testing"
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
