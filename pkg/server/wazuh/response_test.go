package wazuh

import (
	"context"
	"testing"
)

func TestResponseCoordinator_DryRunDedupAndAudit(t *testing.T) {
	rc := NewResponseCoordinator()
	var execCount int
	rc.SetAlcazabaExecutor(func(ctx context.Context, req CoordinatedActionRequest) (string, string) {
		execCount++
		return "completed", "ok"
	})

	cfg := DefaultConfig()
	req := CoordinatedActionRequest{
		HostID:         "host-1",
		TargetPlatform: "alcazaba",
		Action:         "isolate",
		TargetID:       "host-1",
		TargetType:     "host",
		Reason:         "test containment",
		Confirmed:      false,
	}

	r1 := rc.Execute(context.Background(), cfg, nil, req)
	if r1.Status != "dry_run" || !r1.DryRun || execCount != 0 {
		t.Fatalf("expected dry_run without execution, got %+v execCount=%d", r1, execCount)
	}

	req.Confirmed = true
	r2 := rc.Execute(context.Background(), cfg, nil, req)
	if r2.Status != "completed" || execCount != 1 {
		t.Fatalf("expected completed execution, got %+v execCount=%d", r2, execCount)
	}

	r3 := rc.Execute(context.Background(), cfg, nil, req)
	if r3.Status != "duplicate" || execCount != 1 {
		t.Fatalf("expected duplicate suppression, got %+v execCount=%d", r3, execCount)
	}

	if len(rc.ListAudit()) != 3 {
		t.Fatalf("expected 3 audit records, got %d", len(rc.ListAudit()))
	}
}
