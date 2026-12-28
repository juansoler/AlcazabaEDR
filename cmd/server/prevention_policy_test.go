package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/actions"
	"sentinel/pkg/server/detection"
)

func TestAutoPrevention_SmartQuarantineQuarantinesYARAAndSkipsSystemBinaries(t *testing.T) {
	dir := t.TempDir()
	sm := NewAgentStreamManager()
	stream := &fakeAgentStream{}
	sm.RegisterStream("host-1", stream)

	rs := NewResponseServer(nil, dir, sm, actions.NewActionManager())
	if got := rs.prevention.Mode(); got != PreventionSmartQuarantine {
		t.Fatalf("default mode = %q, want %q", got, PreventionSmartQuarantine)
	}

	// 1. YARA match in user Downloads -> must auto-quarantine
	yaraAlert := detection.Alert{
		ID:              "alert-yara-1",
		RuleID:          "yara/Multi_EICAR_ac8f42d6",
		RuleTitle:       "YARA Match: EICAR",
		Severity:        "high",
		HostID:          "host-1",
		DetectionMethod: "yara",
		Source:          "agent_yara",
		Timestamp:       time.Now(),
		EventData: map[string]interface{}{
			"file_path": `C:\Users\Admin\Downloads\eicar_com.zip`,
			"sha256":    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
		},
	}
	if !rs.EvaluateAutoPrevention(yaraAlert) {
		t.Fatal("expected smart_quarantine to auto-quarantine YARA match in Downloads")
	}
	if len(stream.sent) != 1 || stream.sent[0].ActionType != "quarantine" {
		t.Fatalf("sent actions = %+v, want 1 quarantine action", stream.sent)
	}

	// 2. Duplicate engine alert on same file within 60s -> deduplicated
	circlAlert := yaraAlert
	circlAlert.ID = "alert-circl-1"
	circlAlert.RuleID = "reputation/circl_hashlookup"
	circlAlert.DetectionMethod = "file_reputation"
	if rs.EvaluateAutoPrevention(circlAlert) {
		t.Fatal("expected duplicate auto-quarantine on same file within 60s to be suppressed")
	}

	// 3. Protected Windows System32 binary -> NEVER auto-quarantined
	sysAlert := yaraAlert
	sysAlert.ID = "alert-sys-1"
	sysAlert.EventData = map[string]interface{}{
		"file_path": `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
	}
	if rs.EvaluateAutoPrevention(sysAlert) {
		t.Fatal("must NEVER auto-quarantine a file inside C:\\Windows\\System32")
	}

	// 4. Sigma behavioral rule in smart_quarantine -> NOT auto-quarantined
	sigmaAlert := detection.Alert{
		ID:              "alert-sigma-1",
		RuleID:          "edr-001",
		Severity:        "critical",
		HostID:          "host-1",
		DetectionMethod: "signature",
		Source:          "builtin",
		Timestamp:       time.Now(),
		EventData: map[string]interface{}{
			"file_path": `C:\Temp\suspect.exe`,
			"pid":       4444,
			"name":      "suspect.exe",
		},
	}
	if rs.EvaluateAutoPrevention(sigmaAlert) {
		t.Fatal("smart_quarantine must not auto-contain Sigma alerts")
	}

	// 5. Switch to strict_containment -> critical non-protected process IS terminated + quarantined
	if err := rs.prevention.SetMode(PreventionStrictContainment); err != nil {
		t.Fatal(err)
	}
	if !rs.EvaluateAutoPrevention(sigmaAlert) {
		t.Fatal("strict_containment should auto-terminate critical non-protected process")
	}
	last := stream.sent[len(stream.sent)-1]
	if last.ActionType != "terminate" {
		t.Fatalf("last action = %q, want terminate", last.ActionType)
	}

	// 6. Update policy via HTTP PUT endpoint and verify persistence
	gin.SetMode(gin.TestMode)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/policy/prevention", strings.NewReader(`{"mode":"detect_only"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = req
	rs.UpdatePreventionPolicy(c)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT status = %d, body = %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["mode"] != PreventionDetectOnly {
		t.Fatalf("mode = %v, want detect_only", resp["mode"])
	}
}

func TestEvaluateAutoPrevention_TieredBehaviorContainment(t *testing.T) {
	sm := NewAgentStreamManager()
	stream := &fakeAgentStream{}
	sm.RegisterStream("host-1", stream)
	rs := NewResponseServer(nil, t.TempDir(), sm, actions.NewActionManager())
	if err := rs.prevention.SetMode(PreventionSmartQuarantine); err != nil {
		t.Fatal(err)
	}

	// Score 70 -> suspend
	suspAlert := detection.Alert{
		ID:       "al-beh-susp",
		HostID:   "host-1",
		RuleID:   "behavior/cpu_anomaly",
		Severity: "high",
		Score:    70,
		EventData: map[string]interface{}{
			"pid":          "4001",
			"process_name": "cryptor.exe",
			"path":         `C:\Temp\cryptor.exe`,
		},
		Timestamp: time.Now(),
	}
	if !rs.EvaluateAutoPrevention(suspAlert) {
		t.Fatal("expected score 70 behavior alert to auto-suspend")
	}
	if len(stream.sent) != 1 || stream.sent[0].ActionType != "suspend" {
		t.Fatalf("expected suspend action, got %+v", stream.sent)
	}

	// Score 95 in strict_containment -> terminate + isolate
	if err := rs.prevention.SetMode(PreventionStrictContainment); err != nil {
		t.Fatal(err)
	}
	canaryAlert := detection.Alert{
		ID:       "al-beh-canary",
		HostID:   "host-1",
		RuleID:   "behavior/canary_hit",
		Severity: "critical",
		Score:    95,
		EventData: map[string]interface{}{
			"pid":          "4002",
			"process_name": "locker.exe",
			"path":         `C:\Temp\locker.exe`,
		},
		Timestamp: time.Now(),
	}
	if !rs.EvaluateAutoPrevention(canaryAlert) {
		t.Fatal("expected canary hit in strict_containment to trigger terminate + isolate")
	}
	if len(stream.sent) < 3 {
		t.Fatalf("expected suspend + terminate + isolate, got %+v", stream.sent)
	}
	if stream.sent[1].ActionType != "terminate" || stream.sent[2].ActionType != "isolate" {
		t.Fatalf("expected terminate then isolate, got %s, %s", stream.sent[1].ActionType, stream.sent[2].ActionType)
	}
}

func TestEvaluateAutoPrevention_BlocksMaliciousURLAndEmail(t *testing.T) {
	dir := t.TempDir()
	sm := NewAgentStreamManager()
	stream := &fakeAgentStream{}
	sm.RegisterStream("host-1", stream)

	rs := NewResponseServer(nil, dir, sm, actions.NewActionManager())

	// 1. Malicious URL alert -> dispatches block_domain
	urlAlert := detection.Alert{
		ID:              "al-url-1",
		HostID:          "host-1",
		RuleID:          "url_intel/urlhaus",
		Severity:        "critical",
		Score:           95,
		DetectionMethod: "url_reputation",
		IOCType:         "domain",
		IOCValue:        "evil-c2.example",
		EventData: map[string]interface{}{
			"url":    "https://evil-c2.example/drop.exe",
			"domain": "evil-c2.example",
		},
		Timestamp: time.Now(),
	}
	if !rs.EvaluateAutoPrevention(urlAlert) {
		t.Fatal("expected smart_quarantine to auto-block malicious domain")
	}
	if len(stream.sent) != 1 || stream.sent[0].ActionType != "block_domain" {
		t.Fatalf("expected 1 block_domain action, got %+v", stream.sent)
	}

	// 2. Shared hosting domain must NOT be sinkholed via block_domain,
	// instead it dispatches block_url with the exact URL
	sharedAlert := urlAlert
	sharedAlert.ID = "al-url-shared"
	sharedAlert.EventData = map[string]interface{}{
		"url":    "https://drive.google.com/uc?id=bad",
		"domain": "drive.google.com",
	}
	if !rs.EvaluateAutoPrevention(sharedAlert) {
		t.Fatal("shared hosting exact URL should dispatch block_url")
	}
	if len(stream.sent) != 2 || stream.sent[1].ActionType != "block_url" {
		t.Fatalf("expected block_url for shared host exact URL, got %+v", stream.sent)
	}

	// 3. Malicious Email alert -> quarantines .eml and blocks malicious_domains
	emailAlert := detection.Alert{
		ID:              "al-email-1",
		HostID:          "host-1",
		RuleID:          "email/malicious_email",
		Severity:        "critical",
		Score:           90,
		DetectionMethod: "email_inspection",
		EventData: map[string]interface{}{
			"file_path":         `C:\Users\Admin\Downloads\phish.eml`,
			"malicious_domains": []string{"phish-drop.example"},
		},
		Timestamp: time.Now(),
	}
	if !rs.EvaluateAutoPrevention(emailAlert) {
		t.Fatal("expected smart_quarantine to contain malicious email")
	}
	if len(stream.sent) != 4 || stream.sent[2].ActionType != "quarantine" || stream.sent[3].ActionType != "block_domain" {
		t.Fatalf("expected quarantine + block_domain, got %+v", stream.sent)
	}

	stats := rs.prevention.Stats()
	if stats["auto_blocked_urls"].(int64) != 3 {
		t.Fatalf("expected auto_blocked_urls=3, got %v", stats["auto_blocked_urls"])
	}
	if stats["auto_blocked_emails"].(int64) != 1 {
		t.Fatalf("expected auto_blocked_emails=1, got %v", stats["auto_blocked_emails"])
	}
}

func TestEvaluateAutoPrevention_VPatchRuntimeGuardTerminatesShells(t *testing.T) {
	sm := NewAgentStreamManager()
	stream := &fakeAgentStream{}
	sm.RegisterStream("debian13-1", stream)

	rs := NewResponseServer(nil, t.TempDir(), sm, actions.NewActionManager())

	// 1. Forbidden shell /bin/sh spawned by python3 under runtime_guard with auto_contain=true -> MUST terminate.
	shAlert := detection.Alert{
		ID:              "vpatch-rt-1",
		HostID:          "debian13-1",
		RuleID:          "vpatch/vp-auto-debian13-shared-libs",
		Severity:        "high",
		Score:           90,
		DetectionMethod: "virtual_patch",
		Timestamp:       time.Now(),
		EventData: map[string]interface{}{
			"layer":        "runtime_guard",
			"action_taken": "contained",
			"auto_contain": true,
			"pid":          uint32(12345),
			"process_name": "sh",
			"parent_name":  "python3",
		},
	}
	if !rs.EvaluateAutoPrevention(shAlert) {
		t.Fatal("expected runtime_guard with auto_contain=true to terminate forbidden child shell sh")
	}
	if len(stream.sent) != 1 || stream.sent[0].ActionType != "terminate" {
		t.Fatalf("expected terminate action, got %+v", stream.sent)
	}

	// 2. Core daemon (sshd) must STILL never be terminated automatically.
	sshdAlert := shAlert
	sshdAlert.ID = "vpatch-rt-2"
	sshdAlert.EventData = map[string]interface{}{
		"layer":        "runtime_guard",
		"action_taken": "contained",
		"auto_contain": true,
		"pid":          uint32(999),
		"process_name": "sshd",
		"parent_name":  "python3",
	}
	if rs.EvaluateAutoPrevention(sshdAlert) {
		t.Fatal("must NEVER auto-terminate core daemon sshd even under runtime_guard")
	}

	// 3. detect-only runtime_guard (auto_contain=false) must NOT terminate.
	detectAlert := shAlert
	detectAlert.ID = "vpatch-rt-3"
	detectAlert.EventData = map[string]interface{}{
		"layer":        "runtime_guard",
		"action_taken": "detected",
		"auto_contain": false,
		"pid":          uint32(23456),
		"process_name": "sh",
		"parent_name":  "python3",
	}
	if rs.EvaluateAutoPrevention(detectAlert) {
		t.Fatal("expected auto_contain=false runtime_guard not to terminate process")
	}

	// 4. compensating_guard with activity_class="legitimate" must NOT auto-terminate.
	legitCompAlert := shAlert
	legitCompAlert.ID = "vpatch-rt-4"
	legitCompAlert.EventData = map[string]interface{}{
		"layer":          "runtime_guard",
		"shield_kind":    "compensating_guard",
		"activity_class": "legitimate",
		"action_taken":   "contained",
		"auto_contain":   true,
		"pid":            uint32(53671),
		"process_name":   "curl",
		"parent_name":    "nginx",
	}
	if rs.EvaluateAutoPrevention(legitCompAlert) {
		t.Fatal("expected compensating_guard with activity_class=legitimate not to auto-terminate")
	}

	// 5. Legacy vp-auto-* rule with POSIX shell parent (dash) must NOT auto-terminate.
	legacyDashAlert := shAlert
	legacyDashAlert.ID = "vpatch-rt-5"
	legacyDashAlert.RuleID = "vpatch/vp-auto-debian13-127215c-dash"
	legacyDashAlert.EventData = map[string]interface{}{
		"layer":        "runtime_guard",
		"action_taken": "contained",
		"auto_contain": true,
		"pid":          uint32(53672),
		"process_name": "curl",
		"parent_name":  "dash",
	}
	if rs.EvaluateAutoPrevention(legacyDashAlert) {
		t.Fatal("expected legacy vp-auto-* rule with dash parent not to auto-terminate")
	}
}
