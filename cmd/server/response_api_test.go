package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"google.golang.org/grpc"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/actions"
)

// fakeAgentStream is a minimal gRPC bidirectional stream that records the
// actions sent to the agent. Send can be called from the handler goroutine
// while the test goroutine reads the slice, so access is mutex-guarded.
type fakeAgentStream struct {
	grpc.ServerStream
	mu   sync.Mutex
	sent []*pb.Action
}

func (f *fakeAgentStream) Send(action *pb.Action) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, action)
	return nil
}

// sentActions returns a copy of the actions recorded so far.
func (f *fakeAgentStream) sentActions() []*pb.Action {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*pb.Action(nil), f.sent...)
}

func (f *fakeAgentStream) Recv() (*pb.Event, error) {
	return nil, nil
}

func newTestResponseServer(t *testing.T) (*ResponseServer, *actions.ActionManager) {
	t.Helper()
	actionManager := actions.NewActionManager()
	return NewResponseServer(nil, t.TempDir(), &AgentStreamManager{}, actionManager), actionManager
}

// postAction invokes the ExecuteAction gin handler with a synthetic request.
func postAction(t *testing.T, rs *ResponseServer, body string) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	req := httptest.NewRequest("POST", "/api/v1/alerts/alert-1/action?host_id=host-1", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = req
	c.Params = gin.Params{{Key: "alertId", Value: "alert-1"}}
	rs.ExecuteAction(c)
	return c, w
}

func TestExecuteAction_DefaultIsDryRun(t *testing.T) {
	rs, _ := newTestResponseServer(t)

	_, w := postAction(t, rs, `{"action_type":"terminate","target_id":"1234","target_type":"process"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"dry_run"`) {
		t.Errorf("expected a dry_run status, got %s", w.Body.String())
	}
}

func TestExecuteAction_Disabled(t *testing.T) {
	rs, actionManager := newTestResponseServer(t)
	actionManager.Disable()

	_, w := postAction(t, rs, `{"action_type":"terminate","target_id":"1234"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"disabled"`) {
		t.Errorf("expected status disabled, got %s", w.Body.String())
	}
}

func TestExecuteAction_RequiresApprovalForDestructiveActions(t *testing.T) {
	rs, actionManager := newTestResponseServer(t)
	actionManager.SetDryRun(false)
	actionManager.SetRequireApproval(true)

	_, w := postAction(t, rs, `{"action_type":"terminate","target_id":"1234"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"pending_approval"`) {
		t.Errorf("expected pending_approval, got %s", w.Body.String())
	}
}

func TestExecuteAction_SendsAllowedActionToAgent(t *testing.T) {
	rs, actionManager := newTestResponseServer(t)
	actionManager.SetDryRun(false)
	actionManager.SetRequireApproval(false)

	stream := &fakeAgentStream{}
	rs.streamManager = NewAgentStreamManager()
	rs.streamManager.RegisterStream("host-1", stream)

	_, w := postAction(t, rs, `{"action_type":"allow","target_id":"1.2.3.4"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"sent"`) {
		t.Errorf("expected status sent, got %s", w.Body.String())
	}
	sent := stream.sentActions()
	if len(sent) != 1 {
		t.Fatalf("agent received %d actions, want 1", len(sent))
	}
	if sent[0].ActionType != "allow" {
		t.Errorf("action type = %q, want allow", sent[0].ActionType)
	}
}

func TestExecuteAction_RejectsUnsupportedAction(t *testing.T) {
	rs, _ := newTestResponseServer(t)

	_, w := postAction(t, rs, `{"action_type":"reboot","target_id":"host-1"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
}

func TestExecuteAction_AcceptsIsolateAndUnisolate(t *testing.T) {
	rs, _ := newTestResponseServer(t)
	stream := &fakeAgentStream{}
	rs.streamManager = NewAgentStreamManager()
	rs.streamManager.RegisterStream("host-1", stream)

	_, w := postAction(t, rs, `{"action_type":"isolate","target_id":"host-1","target_type":"host"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"dry_run"`) {
		t.Errorf("expected dry_run status for unconfirmed isolate, got %s", w.Body.String())
	}
}

func TestExecuteAction_ConfirmedBypassesDryRunAndWaitsForAgentResult(t *testing.T) {
	rs, _ := newTestResponseServer(t)
	stream := &fakeAgentStream{}
	rs.streamManager = NewAgentStreamManager()
	rs.streamManager.RegisterStream("host-1", stream)

	handled := make(chan struct{})
	go func() {
		defer close(handled)
		for len(stream.sentActions()) == 0 {
			// wait briefly for SendAction
		}
		sent := stream.sentActions()
		rs.HandleActionResult(&pb.ActionResult{
			ActionId: sent[0].ActionId,
			Success:  true,
			Result:   []byte("terminated 1 process(es): malware.exe(1234)"),
		})
	}()

	_, w := postAction(t, rs, `{"action_type":"terminate","target_id":"1234","target_type":"process","confirmed":true}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"completed"`) {
		t.Errorf("expected status completed, got %s", w.Body.String())
	}
	sent := stream.sentActions()
	if len(sent) != 1 || sent[0].DryRun {
		t.Fatalf("expected non-dry-run action sent to agent, got %+v", sent)
	}
	// Espera a que la goroutine termine: HandleActionResult escribe en el
	// directorio temporal y el cleanup de t.TempDir no debe competir con ello.
	<-handled
}

// A request that is not about an alert carries the moment its target was
// observed. Without it the endpoint would terminate whoever holds the PID now.
func TestExecuteAction_ForwardsNotAfterForANonAlertRequest(t *testing.T) {
	rs, _ := newTestResponseServer(t)
	stream := &fakeAgentStream{}
	rs.streamManager = NewAgentStreamManager()
	rs.streamManager.RegisterStream("host-1", stream)

	var sent *pb.Action
	done := make(chan struct{})
	go func() {
		defer close(done)
		for deadline := time.Now().Add(3 * time.Second); len(stream.sentActions()) == 0; {
			if time.Now().After(deadline) {
				return
			}
		}
		sent = stream.sentActions()[0]
		rs.HandleActionResult(&pb.ActionResult{ActionId: sent.ActionId, Success: true})
	}()

	const observedAt = 1767225600 // 2026-01-01T00:00:00Z
	_, w := postAction(t, rs, `{"action_type":"terminate","target_id":"1234","target_type":"process","confirmed":true,"not_after":1767225600}`)
	<-done

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if sent == nil {
		t.Fatal("no action reached the agent")
	}
	var params actionDispatchParams
	if err := json.Unmarshal(sent.Parameters, &params); err != nil {
		t.Fatalf("the action parameters are not JSON: %v", err)
	}
	// The same tolerance the alert path applies is added to what the client sent.
	const want = observedAt + 10
	if params.NotAfter != want {
		t.Fatalf("not_after = %d, want %d", params.NotAfter, want)
	}
}
