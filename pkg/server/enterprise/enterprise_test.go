package enterprise

import (
	"errors"
	"strings"
	"testing"
)

func TestApprovalManager_EnforcesFourEyes(t *testing.T) {
	mgr := NewApprovalManager()
	req := mgr.Request("isolate_host", "web-01", "Active exploit attempt", "analyst1")
	if _, err := mgr.Decide(req.ID, "analyst1", true); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("expected ErrSelfApproval, got %v", err)
	}
	res, err := mgr.Decide(req.ID, "admin2", true)
	if err != nil || res.Status != "approved" {
		t.Fatalf("expected approved, got err=%v res=%+v", err, res)
	}
	prom := RenderPrometheusMetrics(3, 2, 1, 1, 4, 2)
	if !strings.Contains(prom, "alcazaba_vuln_exposures_total 3") {
		t.Fatalf("unexpected prometheus output:\n%s", prom)
	}
}
