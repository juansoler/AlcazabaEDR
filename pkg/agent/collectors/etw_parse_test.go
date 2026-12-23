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
