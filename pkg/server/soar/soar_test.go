package soar

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"sentinel/pkg/server/enterprise"
)

type fakeExecutor struct {
	calls []string
}

func (f *fakeExecutor) ExecuteAction(_ context.Context, action string, _ map[string]string, ev EventContext) (string, error) {
	f.calls = append(f.calls, action+":"+ev.HostID)
	return "ok", nil
}

func TestSOAR_FourEyesApprovalPauseAndResume(t *testing.T) {
	exec := &fakeExecutor{}
	apr := enterprise.NewApprovalManager()
	eng := NewEngine(exec, apr, nil)

	ev := EventContext{
		AlertID:  "alt-1",
		RuleID:   "sigma/lsass-dump",
		Title:    "LSASS Credential Access",
		Severity: "critical",
		HostID:   "WKSTN-99",
	}
	matched := eng.MatchPlaybooks(ev)
	if len(matched) == 0 {
		t.Fatalf("expected credential-theft playbook to match")
	}

	run, err := eng.Execute(context.Background(), "credential-theft-lsass-response", ev, false)
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != "awaiting_approval" || run.PendingApprovalID == "" {
		t.Fatalf("expected awaiting_approval with approval ID, got %+v", run)
	}
	if len(exec.calls) != 2 {
		t.Fatalf("expected memory_scan and terminate before approval gate, got %v", exec.calls)
	}

	resumed, err := eng.ResumeAfterApproval(context.Background(), run.RunID, true)
	if err != nil {
		t.Fatal(err)
	}
	if resumed.Status != "completed" || len(exec.calls) != 3 {
		t.Fatalf("expected completed run with isolate executed, got status=%s calls=%v", resumed.Status, exec.calls)
	}
}

func TestSOAR_WebhookSSRFGuard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Sentinel-Signature") == "" {
			t.Errorf("missing HMAC signature header")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Default connector blocks loopback SSRF.
	strict := NewWebhookConnector("secret")
	if err := strict.Send(context.Background(), srv.URL, map[string]string{"ok": "1"}); err == nil {
		t.Fatalf("expected SSRF guard to block loopback URL")
	}

	// Explicitly allowed private connector sends signed webhook cleanly.
	allowed := NewWebhookConnector("secret")
	allowed.AllowPrivate = true
	if err := allowed.Send(context.Background(), srv.URL, map[string]string{"ok": "1"}); err != nil {
		t.Fatalf("expected allowed webhook send to succeed, got %v", err)
	}
}
