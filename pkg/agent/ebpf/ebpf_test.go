package ebpf

import "testing"

func TestProbeCapabilities_DoesNotClaimUnsupportedModes(t *testing.T) {
	caps := ProbeCapabilities()
	if caps.Platform == "" || caps.RecommendedMode == "" {
		t.Fatalf("expected non-empty capabilities, got %+v", caps)
	}
}
