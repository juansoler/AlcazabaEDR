package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sentinel/pkg/common"
)

func TestBlockAndUnblockDomainInHostsFile(t *testing.T) {
	tmpDir := t.TempDir()
	origStateDir := stateDirectory
	origHostsFn := hostsFilePathFn
	origFlushFn := flushDNSCacheFn
	origBrowserFn := syncBrowserPolicyFn
	origLookupFn := lookupIPFn
	origBlockIPFn := blockIPFn
	t.Cleanup(func() {
		stateDirectory = origStateDir
		hostsFilePathFn = origHostsFn
		flushDNSCacheFn = origFlushFn
		syncBrowserPolicyFn = origBrowserFn
		lookupIPFn = origLookupFn
		blockIPFn = origBlockIPFn
		blocklistMu.Lock()
		localBlockedDomains = make(map[string]bool)
		localBlockedURLs = make(map[string]bool)
		blocklistMu.Unlock()
	})

	stateDirectory = func() string { return tmpDir }
	hostsPath := filepath.Join(tmpDir, "hosts")
	if err := os.WriteFile(hostsPath, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hostsFilePathFn = func() string { return hostsPath }
	flushDNSCacheFn = func() {}
	syncBrowserPolicyFn = func([]string, []string) {}
	lookupIPFn = func(host string) ([]net.IP, error) { return nil, nil }
	blockIPFn = func(target string) actionResult { return actionOK("mock blocked %s", target) }

	res := blockDomainOrURL("https://evil-phish.example/login")
	if !res.Success {
		t.Fatalf("blockDomainOrURL failed: %s", res.Message)
	}

	raw, err := os.ReadFile(hostsPath)
	if err != nil {
		t.Fatal(err)
	}
	content := string(raw)
	if !strings.Contains(content, "127.0.0.1 localhost") {
		t.Fatal("existing hosts entries must be preserved")
	}
	if !strings.Contains(content, "0.0.0.0 evil-phish.example") {
		t.Fatalf("expected sinkhole entry in hosts, got:\n%s", content)
	}
	if _, ok := isLocallyBlockedURLOrDomain("", "sub.evil-phish.example"); !ok {
		t.Fatal("expected subdomain to match local blocklist")
	}

	// Shared hosting domain must NOT be sinkholed in hosts
	resShared := blockDomainOrURL("https://drive.google.com/uc?id=bad")
	if !resShared.Success {
		t.Fatalf("expected URL-level block success for shared host: %s", resShared.Message)
	}
	raw2, _ := os.ReadFile(hostsPath)
	if strings.Contains(string(raw2), "drive.google.com") {
		t.Fatal("shared hosting domain must not be added to hosts file")
	}

	// Protected host must be refused
	if resLocal := blockDomainOrURL("localhost"); resLocal.Success {
		t.Fatal("blocking localhost must be refused")
	}

	// Unblock removes from hosts
	if resUn := unblockDomainOrURL("evil-phish.example"); !resUn.Success {
		t.Fatalf("unblock failed: %s", resUn.Message)
	}
	raw3, _ := os.ReadFile(hostsPath)
	if strings.Contains(string(raw3), "evil-phish.example") {
		t.Fatalf("expected evil-phish.example removed from hosts, got:\n%s", string(raw3))
	}

	// Sync payload
	syncRes := syncURLBlocklistAction(&common.URLBlocklistSyncPayload{
		Domains:      []string{"sync-bad.example"},
		URLs:         []string{"https://drive.google.com/bad"},
		EnforceHosts: true,
	})
	if !syncRes.Success {
		t.Fatalf("sync failed: %s", syncRes.Message)
	}
	raw4, _ := os.ReadFile(hostsPath)
	if !strings.Contains(string(raw4), "0.0.0.0 sync-bad.example") {
		t.Fatalf("expected synced domain in hosts, got:\n%s", string(raw4))
	}

	// Sync payload with AllowedDomains removes previously blocked domain and protects it
	syncAllowRes := syncURLBlocklistAction(&common.URLBlocklistSyncPayload{
		Domains:        []string{"sync-bad.example", "www.google.com"},
		AllowedDomains: []string{"sync-bad.example"},
		EnforceHosts:   true,
	})
	if !syncAllowRes.Success {
		t.Fatalf("sync allowlist failed: %s", syncAllowRes.Message)
	}
	raw5, _ := os.ReadFile(hostsPath)
	if strings.Contains(string(raw5), "sync-bad.example") || strings.Contains(string(raw5), "www.google.com") {
		t.Fatalf("expected allowlisted and shared domains removed from hosts, got:\n%s", string(raw5))
	}
	if !isAllowlistedLocally("sync-bad.example", "") {
		t.Fatal("expected sync-bad.example persisted in local allowlist")
	}

	// loadLocalBlockedDomains prunes shared hosting domains from persisted JSON
	_ = os.WriteFile(blockedDomainsFilePath(), []byte(`{"domains":["www.google.com","real-evil.example"],"urls":[]}`), 0o600)
	blocklistMu.Lock()
	localBlockedDomains = make(map[string]bool)
	localBlockedURLs = make(map[string]bool)
	blocklistMu.Unlock()
	loadLocalBlockedDomains()
	blocklistMu.RLock()
	hasGoogle := localBlockedDomains["www.google.com"]
	hasEvil := localBlockedDomains["real-evil.example"]
	blocklistMu.RUnlock()
	if hasGoogle || !hasEvil {
		t.Fatalf("expected www.google.com pruned and real-evil.example kept, got google=%v evil=%v", hasGoogle, hasEvil)
	}
}
