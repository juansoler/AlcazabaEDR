package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"google.golang.org/grpc"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/actions"
)

// fakeAgentStream is a minimal gRPC bidirectional stream that records the
// actions sent to the agent.
type fakeAgentStream struct {
	grpc.ServerStream
	sent []*pb.Action
}

func (f *fakeAgentStream) Send(action *pb.Action) error {
	f.sent = append(f.sent, action)
	return nil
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
	if len(stream.sent) != 1 {
		t.Fatalf("agent received %d actions, want 1", len(stream.sent))
	}
	if stream.sent[0].ActionType != "allow" {
		t.Errorf("action type = %q, want allow", stream.sent[0].ActionType)
	}
}

func TestExecuteAction_RejectsUnsupportedAction(t *testing.T) {
	rs, _ := newTestResponseServer(t)

	_, w := postAction(t, rs, `{"action_type":"isolate","target_id":"host-1"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
}

func TestExecuteAction_ConfirmedBypassesDryRunAndWaitsForAgentResult(t *testing.T) {
	rs, _ := newTestResponseServer(t)
	stream := &fakeAgentStream{}
	rs.streamManager = NewAgentStreamManager()
	rs.streamManager.RegisterStream("host-1", stream)

	go func() {
		for len(stream.sent) == 0 {
			// wait briefly for SendAction
		}
		rs.HandleActionResult(&pb.ActionResult{
			ActionId: stream.sent[0].ActionId,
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
	if len(stream.sent) != 1 || stream.sent[0].DryRun {
		t.Fatalf("expected non-dry-run action sent to agent, got %+v", stream.sent)
	}
}
