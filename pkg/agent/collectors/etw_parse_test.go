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
