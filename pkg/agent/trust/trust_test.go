package trust

import (
	"encoding/binary"
	"os"
	"runtime"
	"testing"
	"unicode/utf16"
)

const oneDriveTaskXML = `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Microsoft Corporation</Author>
    <URI>\OneDrive Per-Machine Standalone Update Task</URI>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Actions>
    <Exec>
      <Command>C:\Program Files\Microsoft OneDrive\OneDriveStandaloneUpdater.exe</Command>
    </Exec>
  </Actions>
</Task>`

func encodeUTF16LEWithBOM(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	out := make([]byte, 2+len(u16)*2)
	out[0] = 0xFF
	out[1] = 0xFE
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(out[2+i*2:], v)
	}
	return out
}

func TestParseTaskXML_OneDriveUTF16(t *testing.T) {
	raw := encodeUTF16LEWithBOM(oneDriveTaskXML)
	info, err := ParseTaskXML(raw)
	if err != nil {
		t.Fatalf("ParseTaskXML failed: %v", err)
	}
	if info.Author != "Microsoft Corporation" {
		t.Errorf("Author = %q", info.Author)
	}
	if info.TaskURI != `\OneDrive Per-Machine Standalone Update Task` {
		t.Errorf("TaskURI = %q", info.TaskURI)
	}
	if info.SuspiciousAction {
		t.Errorf("OneDrive updater should not be marked suspicious: %s", info.SuspiciousReason)
	}
	if len(info.ExecCommands) != 1 || info.ExecCommands[0] != `C:\Program Files\Microsoft OneDrive\OneDriveStandaloneUpdater.exe` {
		t.Errorf("unexpected ExecCommands: %#v", info.ExecCommands)
	}
}

func TestEvaluateTaskXML_VetoesSuspiciousActions(t *testing.T) {
	evilXML := `<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>Microsoft Corporation</Author><URI>\EvilTask</URI></RegistrationInfo>
  <Actions><Exec><Command>C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Command><Arguments>-NoP -Enc SQBFAFgA</Arguments></Exec></Actions>
</Task>`

	ctx := EvaluateTaskXMLBytes(`C:\Windows\System32\Tasks\EvilTask`, []byte(evilXML))
	if ctx == nil || ctx.TrustVerdict != "suspicious" || !ctx.Task.SuspiciousAction {
		t.Fatalf("expected suspicious veto, got %+v", ctx)
	}
}

func TestVerifyFileSignature_WindowsSystemBinary(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only WinVerifyTrust test")
	}
	notepad := `C:\Windows\System32\notepad.exe`
	if _, err := os.Stat(notepad); err != nil {
		t.Skip("notepad.exe not present")
	}
	sig := VerifyFileSignature(notepad)
	if !sig.Valid {
		t.Fatalf("expected notepad.exe to have valid signature, got %+v", sig)
	}
	if sig.Publisher == "" {
		t.Fatalf("expected non-empty publisher on notepad.exe, got %+v", sig)
	}
}

func TestPathHelpers(t *testing.T) {
	if !IsWindowsTaskPath(`C:\Windows\System32\Tasks\OneDrive Per-Machine Standalone Update Task`) {
		t.Errorf("expected task path to match")
	}
	if !IsCoherentWindowsProgramPath(`C:\Program Files\Microsoft OneDrive\OneDriveStandaloneUpdater.exe`) {
		t.Errorf("expected Program Files path to be coherent")
	}
	if IsCoherentWindowsProgramPath(`C:\Users\Public\updater.exe`) {
		t.Errorf("Public dir should not be coherent")
	}
}
