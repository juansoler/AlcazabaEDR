package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentinel/pkg/agent/collectors"
	"sentinel/pkg/common"
)

func TestComplementIPv4BlockRanges_PreservesServerAndBlocksAllOthers(t *testing.T) {
	srvIP := net.ParseIP("10.20.30.40").To4()
	ranges := complementIPv4BlockRanges(srvIP)
	if len(ranges) != 2 {
		t.Fatalf("expected 2 complement ranges, got %v", ranges)
	}
	if ranges[0] != "0.0.0.0-10.20.30.39" || ranges[1] != "10.20.30.41-255.255.255.255" {
		t.Fatalf("unexpected ranges: %v", ranges)
	}

	srvUint := binary.BigEndian.Uint32(srvIP)
	for _, r := range ranges {
		parts := strings.Split(r, "-")
		lo := binary.BigEndian.Uint32(net.ParseIP(parts[0]).To4())
		hi := binary.BigEndian.Uint32(net.ParseIP(parts[1]).To4())
		if srvUint >= lo && srvUint <= hi {
			t.Fatalf("server IP %s fell inside block range %s!", srvIP, r)
		}
	}
}

func TestValidateBlockableIP_RefusesServerAndLoopback(t *testing.T) {
	for _, bad := range []string{"127.0.0.1", "::1", "0.0.0.0", "169.254.1.1", "203.0.113.5", "not-an-ip"} {
		if ip, reason := validateBlockableIP(bad, "203.0.113.5:50051"); ip != nil || reason == "" {
			t.Fatalf("validateBlockableIP(%q) = (%v, %q), expected rejection", bad, ip, reason)
		}
	}
	if ip, reason := validateBlockableIP("198.51.100.77", "203.0.113.5:50051"); ip == nil || reason != "" {
		t.Fatalf("expected public non-server IP allowed, got (%v, %q)", ip, reason)
	}
}

func TestCanaryGuessedPID_NeverAutoSuspendsInnocentProcess(t *testing.T) {
	redirectState(t)
	globalState.SetPreventionMode("smart_quarantine")

	origSuspend := suspendPID
	suspendedCount := 0
	suspendPID = func(pid uint32) error {
		suspendedCount++
		return nil
	}
	t.Cleanup(func() { suspendPID = origSuspend })

	// Unattributed writer guess (PIDAttributed=false) MUST NOT suspend PID 4444.
	ev, ok := buildEvent("host-1", &collectors.CanaryHitData{
		FilePath:      `C:\Users\alice\Documents\!00_abc_report.docx`,
		Operation:     "modified",
		PID:           4444,
		PIDAttributed: false,
		ProcessName:   "postgres.exe",
		Timestamp:     time.Now().Unix(),
	})
	if !ok {
		t.Fatal("expected event built")
	}
	payload, decOK := common.DecodeBehaviorPayload(ev.GetHash().ProcessName)
	if !decOK || payload.PIDAttributed || payload.AutoSuspended {
		t.Fatalf("expected PIDAttributed=false and AutoSuspended=false, got %+v", payload)
	}
	if suspendedCount != 0 {
		t.Fatalf("expected 0 suspend calls on guessed PID, got %d", suspendedCount)
	}
}

func TestRestoreQuarantine_RefusesProtectedSystemDir(t *testing.T) {
	redirectState(t)
	src := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(src, []byte("test-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	qRes := quarantineFile(src)
	if !qRes.Success {
		t.Fatalf("quarantineFile failed: %s", qRes.Message)
	}
	items := globalState.GetQuarantine()
	if len(items) != 1 {
		t.Fatalf("expected 1 quarantine item, got %d", len(items))
	}

	// Attempt to restore into the protected Sentinel state directory itself
	evilDest := filepath.Join(defaultStateDirectory(), "planted.dll")
	rRes := restoreQuarantineLocal(items[0].ID, "", evilDest)
	if rRes.Success {
		t.Fatalf("restoreQuarantineLocal into protected path %s must be refused!", evilDest)
	}
}

func TestLocalSecurityMiddleware_EnforcesConstantTimeToken(t *testing.T) {
	h := localSecurityMiddleware("secret-local-token", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Mutating POST without token -> 403
	req1 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18443/local/api/allowlist", nil)
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusForbidden {
		t.Fatalf("POST without token = %d, want 403", rec1.Code)
	}

	// Non-localhost Host header -> 403
	req2 := httptest.NewRequest(http.MethodGet, "http://evil.com:18443/local/api/status", nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("non-local Host = %d, want 403", rec2.Code)
	}

	// Valid token + localhost -> 200
	req3 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18443/local/api/allowlist", nil)
	req3.Header.Set("X-Sentinel-Local-Token", "secret-local-token")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("valid local POST = %d, want 200", rec3.Code)
	}
}

func TestUnblockDomain_ReversesRecordedFirewallIPs(t *testing.T) {
	_, _, blockedIPs := setupAgentWebEmailTestEnv(t)
	var unblockedIPs []string
	origUnblock := unblockIPFn
	unblockIPFn = func(target string) actionResult {
		unblockedIPs = append(unblockedIPs, target)
		return actionOK("unblocked %s", target)
	}
	t.Cleanup(func() { unblockIPFn = origUnblock })

	lookupIPFn = func(host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("198.51.100.88")}, nil
	}

	if res := blockDomainOrURL("c2-reversible.example"); !res.Success {
		t.Fatalf("blockDomainOrURL failed: %s", res.Message)
	}
	if len(*blockedIPs) != 1 || (*blockedIPs)[0] != "198.51.100.88" {
		t.Fatalf("blockedIPs = %v", *blockedIPs)
	}

	if res := unblockDomainOrURL("c2-reversible.example"); !res.Success {
		t.Fatalf("unblockDomainOrURL failed: %s", res.Message)
	}
	if len(unblockedIPs) != 1 || unblockedIPs[0] != "198.51.100.88" {
		t.Fatalf("expected firewall IP 198.51.100.88 unblocked, got %v", unblockedIPs)
	}
}

func TestQuarantine_RejectsOutsideQuarantineDir(t *testing.T) {
	redirectState(t)
	outside := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(outside, []byte("important"), 0o600); err != nil {
		t.Fatal(err)
	}

	if res := restoreQuarantineLocal("missing-id", outside, filepath.Join(t.TempDir(), "moved.txt")); res.Success {
		t.Fatalf("restoreQuarantineLocal must reject qPath outside quarantine dir")
	}
	if res := deleteQuarantineLocal("missing-id", outside); res.Success {
		t.Fatalf("deleteQuarantineLocal must reject qPath outside quarantine dir")
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("outside file was touched/deleted: %v", err)
	}
}

func TestLocalSecurityMiddleware_ScanRequiresAuth(t *testing.T) {
	h := localSecurityMiddleware("secret-local-token", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18443/local/api/scan", nil)
	req.Header.Set("X-Sentinel-Local-UI", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated /local/api/scan status = %d, want 403", rec.Code)
	}
}

func TestDownloadAndVerify_EnforcesEd25519WhenConfigured(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("signed-agent-binary-bytes")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])
	goodSig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))

	var sendSig string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sendSig != "" {
			w.Header().Set("X-Binary-Signature", sendSig)
		}
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	t.Setenv("SENTINEL_VERIFY_PUBKEY", hex.EncodeToString(pub))
	dest := filepath.Join(t.TempDir(), "agent.bin")

	// Missing signature -> rejected
	sendSig = ""
	if err := downloadAndVerify(context.Background(), srv.Client(), srv.URL, "k", dest, hexSum); err == nil {
		t.Fatal("expected missing X-Binary-Signature to fail")
	}
	// Invalid signature -> rejected
	sendSig = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := downloadAndVerify(context.Background(), srv.Client(), srv.URL, "k", dest, hexSum); err == nil {
		t.Fatal("expected invalid X-Binary-Signature to fail")
	}
	// Valid signature -> accepted
	sendSig = goodSig
	if err := downloadAndVerify(context.Background(), srv.Client(), srv.URL, "k", dest, hexSum); err != nil {
		t.Fatalf("expected valid Ed25519 signature to pass, got %v", err)
	}
}
