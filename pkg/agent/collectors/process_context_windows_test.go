//go:build windows

package collectors

import (
	"os"
	"testing"
)

func TestInspectPID_WindowsSelf(t *testing.T) {
	insp, err := InspectPID(os.Getpid())
	if err != nil {
		t.Fatalf("InspectPID(self) failed: %v", err)
	}
	if !insp.Alive || insp.PID != os.Getpid() {
		t.Fatalf("expected alive self inspection, got %+v", insp)
	}
	if insp.Exe == "" || insp.SHA256 == "" || !insp.SignedChecked {
		t.Fatalf("expected Exe, SHA256 and SignedChecked populated, got %+v", insp)
	}
}
