package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentinel/pkg/agent/collectors"
	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
)

func setupAgentWebEmailTestEnv(t *testing.T) (stateDir string, hostsPath string, blockedIPs *[]string) {
	t.Helper()
	tmpDir := t.TempDir()
	hosts := filepath.Join(tmpDir, "hosts")
	if err := os.WriteFile(hosts, []byte("# existing\n127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	origStateDir := stateDirectory
	origHostsFn := hostsFilePathFn
	origFlushFn := flushDNSCacheFn
	origBrowserFn := syncBrowserPolicyFn
	origLookupFn := lookupIPFn
	origBlockIPFn := blockIPFn
	origNotifyFn := notifyThreatFn
	origGlobalState := globalState

	var ips []string
	stateDirectory = func() string { return tmpDir }
	hostsFilePathFn = func() string { return hosts }
	flushDNSCacheFn = func() {}
	syncBrowserPolicyFn = func([]string, []string) {}
	lookupIPFn = func(host string) ([]net.IP, error) { return nil, nil }
	blockIPFn = func(target string) actionResult {
		ips = append(ips, target)
		return actionOK("mock blocked %s", target)
	}
	notifyThreatFn = func(string, string, string, string, string) {}
	initAgentState("test-host-web-email")

	t.Cleanup(func() {
		stateDirectory = origStateDir
		hostsFilePathFn = origHostsFn
		flushDNSCacheFn = origFlushFn
		syncBrowserPolicyFn = origBrowserFn
		lookupIPFn = origLookupFn
		blockIPFn = origBlockIPFn
		notifyThreatFn = origNotifyFn
		globalState = origGlobalState
		blocklistMu.Lock()
		localBlockedDomains = make(map[string]bool)
		localBlockedURLs = make(map[string]bool)
		blocklistMu.Unlock()
	})

	return tmpDir, hosts, &ips
}

func TestAgentWebEmail_BuildEventAutoQuarantineAndModes(t *testing.T) {
	tmpDir, _, _ := setupAgentWebEmailTestEnv(t)

	// 1. smart_quarantine mode quarantines malicious .eml on disk
	globalState.SetPreventionMode("smart_quarantine")
	eml1 := filepath.Join(tmpDir, "phish1.eml")
	if err := os.WriteFile(eml1, []byte("malicious eml content"), 0o600); err != nil {
		t.Fatal(err)
	}
	ev1, ok := buildEvent("test-host-web-email", &collectors.EmailEventData{
		FilePath:  eml1,
		Timestamp: time.Now().Unix(),
		Result: &common.EmailAnalysisResult{
			FilePath:  eml1,
			Subject:   "Factura",
			RiskScore: 95,
			Severity:  "critical",
			Verdict:   "block",
			Reasons:   []string{"PE disguised as PDF"},
			Attachments: []common.AttachmentFinding{
				{Filename: "f.pdf", SHA256: strings.Repeat("a", 64), Size: 21, RiskScore: 95},
			},
			Timestamp: time.Now().Unix(),
		},
	})
	if !ok || ev1.GetHash() == nil {
		t.Fatal("expected valid HashEvent for EmailEventData")
	}
	if _, err := os.Stat(eml1); !os.IsNotExist(err) {
		t.Fatal("expected malicious .eml to be moved to quarantine in smart_quarantine mode")
	}
	decoded1, decOK := common.DecodeEmailPayload(ev1.GetHash().ProcessName)
	if !decOK || decoded1.ActionTaken != "quarantined" {
		t.Fatalf("expected ActionTaken=quarantined, got decOK=%v payload=%+v", decOK, decoded1)
	}

	// 2. detect_only mode leaves file intact
	globalState.SetPreventionMode("detect_only")
	eml2 := filepath.Join(tmpDir, "phish2.eml")
	if err := os.WriteFile(eml2, []byte("malicious eml 2"), 0o600); err != nil {
		t.Fatal(err)
	}
	ev2, ok2 := buildEvent("test-host-web-email", &collectors.EmailEventData{
		FilePath:  eml2,
		Timestamp: time.Now().Unix(),
		Result: &common.EmailAnalysisResult{
			FilePath:  eml2,
			Subject:   "Factura 2",
			RiskScore: 95,
			Severity:  "critical",
			Verdict:   "block",
			Reasons:   []string{"PE disguised as PDF"},
			Timestamp: time.Now().Unix(),
		},
	})
	if !ok2 {
		t.Fatal("expected event emitted in detect_only mode")
	}
	if _, err := os.Stat(eml2); err != nil {
		t.Fatalf("expected file intact in detect_only mode, got %v", err)
	}
	decoded2, _ := common.DecodeEmailPayload(ev2.GetHash().ProcessName)
	if decoded2.ActionTaken == "quarantined" {
		t.Fatal("file must not be quarantined in detect_only mode")
	}

	// 3. Allowlisted path is NOT quarantined even in smart_quarantine mode
	globalState.SetPreventionMode("smart_quarantine")
	eml3 := filepath.Join(tmpDir, "allowed.eml")
	if err := os.WriteFile(eml3, []byte("allowed eml"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := addToAllowlist(eml3); !res.Success {
		t.Fatalf("addToAllowlist failed: %s", res.Message)
	}
	_, _ = buildEvent("test-host-web-email", &collectors.EmailEventData{
		FilePath:  eml3,
		Timestamp: time.Now().Unix(),
		Result: &common.EmailAnalysisResult{
			FilePath:  eml3,
			RiskScore: 95,
			Severity:  "critical",
			Verdict:   "block",
			Timestamp: time.Now().Unix(),
		},
	})
	if _, err := os.Stat(eml3); err != nil {
		t.Fatalf("allowlisted file must not be quarantined, got %v", err)
	}
}

func TestAgentWebEmail_LocalBlockedURLAndDNSEnforcement(t *testing.T) {
	_, hostsPath, _ := setupAgentWebEmailTestEnv(t)
	globalState.SetPreventionMode("smart_quarantine")

	syncPayload, _ := json.Marshal(ActionParameters{
		TargetID: "test-host-web-email",
		URLBlocklistSync: &common.URLBlocklistSyncPayload{
			Domains:      []string{"evil-sync.example"},
			URLs:         []string{"https://drive.google.com/uc?id=evil-sync"},
			EnforceHosts: true,
		},
	})
	res := executeAction(&pb.Action{
		ActionId:   "sync-1",
		ActionType: "sync_url_blocklist",
		Parameters: syncPayload,
	})
	if !res.Success {
		t.Fatalf("sync_url_blocklist failed: %s", res.Message)
	}

	// DNS query for subdomain of evil-sync.example triggers detection + hosts sinkhole
	dnsEv, ok := buildEvent("test-host-web-email", &collectors.DNSQueryData{
		QueryName:   "sub.evil-sync.example",
		PID:         2201,
		ProcessName: "chrome.exe",
		Timestamp:   time.Now().Unix(),
	})
	if !ok || dnsEv.GetNetwork() == nil {
		t.Fatal("expected NetworkEvent for DNSQueryData")
	}
	rawHosts, _ := os.ReadFile(hostsPath)
	if !strings.Contains(string(rawHosts), "0.0.0.0 sub.evil-sync.example") {
		t.Fatalf("expected sub.evil-sync.example sinkholed in hosts, got:\n%s", string(rawHosts))
	}

	// URLAccessData matching exact shared-host URL records blocked=true
	urlEv, ok := buildEvent("test-host-web-email", &collectors.URLAccessData{
		URL:         "https://drive.google.com/uc?id=evil-sync",
		Domain:      "drive.google.com",
		PID:         2202,
		ProcessName: "curl.exe",
		Timestamp:   time.Now().Unix(),
	})
	if !ok || urlEv.GetHash() == nil {
		t.Fatal("expected HashEvent for URLAccessData")
	}
	uDec, uOK := common.DecodeURLPayload(urlEv.GetHash().ProcessName)
	if !uOK || !uDec.Blocked {
		t.Fatalf("expected Blocked=true in URLTelemetryPayload, got uOK=%v payload=%+v", uOK, uDec)
	}
}

func TestAgentWebEmail_ExecuteActionDryRunAndIdempotency(t *testing.T) {
	_, hostsPath, blockedIPs := setupAgentWebEmailTestEnv(t)

	lookupIPFn = func(host string) ([]net.IP, error) {
		return []net.IP{
			net.ParseIP("127.0.0.1"),
			net.ParseIP("192.168.1.10"),
			net.ParseIP("203.0.113.44"),
		}, nil
	}

	// 1. Dry-run block_domain must not touch hosts file
	dryParams, _ := json.Marshal(ActionParameters{TargetID: "dry-evil.example"})
	dryRes := executeAction(&pb.Action{
		ActionId:   "dry-1",
		ActionType: "block_domain",
		Parameters: dryParams,
		DryRun:     true,
	})
	if !dryRes.Success || !strings.Contains(dryRes.Message, "dry run") {
		t.Fatalf("expected dry run success, got %+v", dryRes)
	}
	rawDry, _ := os.ReadFile(hostsPath)
	if strings.Contains(string(rawDry), "dry-evil.example") {
		t.Fatal("dry_run must not modify hosts file")
	}

	// 2. Real block_domain blocks public IP only (skips loopback & RFC1918) and is idempotent
	blkParams, _ := json.Marshal(ActionParameters{TargetID: "idempotent-evil.example"})
	for i := 0; i < 2; i++ {
		res := executeAction(&pb.Action{
			ActionId:   "blk",
			ActionType: "block_domain",
			Parameters: blkParams,
		})
		if !res.Success {
			t.Fatalf("block_domain #%d failed: %s", i+1, res.Message)
		}
	}
	if len(*blockedIPs) != 2 || (*blockedIPs)[0] != "203.0.113.44" {
		t.Fatalf("expected only public IP 203.0.113.44 passed to blockIPFn, got %v", *blockedIPs)
	}
	rawBlk, _ := os.ReadFile(hostsPath)
	if count := strings.Count(string(rawBlk), "0.0.0.0 idempotent-evil.example"); count != 1 {
		t.Fatalf("expected idempotent single entry in hosts, got count=%d:\n%s", count, string(rawBlk))
	}

	// 3. Unblock restores clean hosts file preserving existing lines
	unblkRes := executeAction(&pb.Action{
		ActionId:   "unblk",
		ActionType: "unblock_domain",
		Parameters: blkParams,
	})
	if !unblkRes.Success {
		t.Fatalf("unblock_domain failed: %s", unblkRes.Message)
	}
	rawFinal, _ := os.ReadFile(hostsPath)
	if strings.Contains(string(rawFinal), "idempotent-evil.example") || !strings.Contains(string(rawFinal), "127.0.0.1 localhost") {
		t.Fatalf("unexpected hosts content after unblock:\n%s", string(rawFinal))
	}
}
