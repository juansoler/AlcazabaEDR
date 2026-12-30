//go:build windows

package collectors

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

func TestParseProcessStartUserData(t *testing.T) {
	// Layout: PID(4) + CreateTime(8) + PPID(4) + SessionID(4) + ImageName
	buf := make([]byte, 20)
	binary.LittleEndian.PutUint32(buf[0:4], 4321)
	binary.LittleEndian.PutUint32(buf[12:16], 1234)
	buf = append(buf, []byte("C:\\Windows\\System32\\cmd.exe\x00")...)

	pid, ppid, image, ok := parseProcessStartUserData(unsafe.Pointer(&buf[0]), uint16(len(buf)))
	if !ok {
		t.Fatal("expected ok=true")
	}
	if pid != 4321 || ppid != 1234 {
		t.Fatalf("got pid=%d ppid=%d, want 4321/1234", pid, ppid)
	}
	if image != `C:\Windows\System32\cmd.exe` {
		t.Fatalf("got image=%q", image)
	}
}

func TestEventTraceLogfileW_X64ABILayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("x64 ABI layout test")
	}
	if got := unsafe.Sizeof(eventTraceHeader{}); got != 48 {
		t.Fatalf("sizeof(eventTraceHeader) = %d, want 48", got)
	}
	if got := unsafe.Sizeof(eventTrace{}); got != 88 {
		t.Fatalf("sizeof(eventTrace) = %d, want 88", got)
	}
	if got := unsafe.Sizeof(timeZoneInformation{}); got != 172 {
		t.Fatalf("sizeof(timeZoneInformation) = %d, want 172", got)
	}
	if got := unsafe.Sizeof(traceLogfileHeader{}); got != 280 {
		t.Fatalf("sizeof(traceLogfileHeader) = %d, want 280", got)
	}
	if got := unsafe.Offsetof(eventTraceLogfileW{}.EventRecordCallback); got != 424 {
		t.Fatalf("offsetof(eventTraceLogfileW.EventRecordCallback) = %d, want 424", got)
	}
	if got := unsafe.Sizeof(eventTraceLogfileW{}); got != 448 {
		t.Fatalf("sizeof(eventTraceLogfileW) = %d, want 448", got)
	}
}
