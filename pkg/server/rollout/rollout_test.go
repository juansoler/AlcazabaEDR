package rollout

import "testing"

func TestRollout_CanaryProgressionAndAutoHalt(t *testing.T) {
	m := NewManager()
	_ = m.AssignRing("host-c1", RingCanary)
	_ = m.AssignRing("host-p1", RingPilot)
	_ = m.AssignRing("host-b1", RingBroad)
	_ = m.AssignRing("host-pin", RingPinned)

	if _, err := m.StartCampaign("2.0.0", 0.10); err != nil {
		t.Fatal(err)
	}

	if ok, _ := m.ShouldHostUpdate("host-c1", "1.53.0"); !ok {
		t.Fatalf("expected canary host to update")
	}
	if ok, _ := m.ShouldHostUpdate("host-p1", "1.53.0"); ok {
		t.Fatalf("expected pilot host to wait for canary")
	}
	if ok, _ := m.ShouldHostUpdate("host-pin", "1.53.0"); ok {
		t.Fatalf("expected pinned host never to update")
	}

	// Simulate canary failure -> auto-halt.
	snap := m.ReportHostHealth("host-c1", "2.0.0", false, "boot check failed")
	if snap.Campaign == nil || snap.Campaign.Status != "halted_auto_rollback" {
		t.Fatalf("expected halted_auto_rollback on canary failure, got %+v", snap.Campaign)
	}
	if ok, reason := m.ShouldHostUpdate("host-b1", "1.53.0"); ok || reason != "halted_auto_rollback" {
		t.Fatalf("expected broad rollout blocked after auto-halt, got ok=%v reason=%s", ok, reason)
	}
}
