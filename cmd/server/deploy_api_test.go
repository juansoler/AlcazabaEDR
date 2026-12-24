package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"text/template"

	"github.com/gin-gonic/gin"
)

func renderToString(t *testing.T, scriptText string, tlsEnabled bool) string {
	t.Helper()

	gin.SetMode(gin.TestMode)
	d := NewDeployServer("deploy", "certs", "50051", tlsEnabled)

	req := httptest.NewRequest("GET", "/api/v1/deploy/agent.sh?api_key=test-key-123", nil)
	req.Host = "192.168.1.5:8080"
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = req

	data := d.buildScriptData(c)

	tmpl, err := template.New("script").Parse(scriptText)
	if err != nil {
		t.Fatalf("template parse failed: %v", err)
	}

	var sb strings.Builder
	if err := tmpl.Execute(&sb, data); err != nil {
		t.Fatalf("template execution failed: %v", err)
	}
	return sb.String()
}

func TestWindowsScriptRenders(t *testing.T) {
	out := renderToString(t, windowsInstallScript, true)

	checks := []string{
		`$Server    = "http://192.168.1.5:8080"`,
		`$ApiKey    = "test-key-123"`,
		`$GrpcAddr  = "192.168.1.5:50051"`,
		`$TlsOn     = $true`,
		`sentinel-agent.exe`,
		`/api/v1/deploy/download/windows`,
		`Register-ScheduledTask`,
	}
	for _, want := range checks {
		if !strings.Contains(out, want) {
			t.Errorf("windows script missing %q", want)
		}
	}
}

func TestWindowsScriptNoTLS(t *testing.T) {
	out := renderToString(t, windowsInstallScript, false)
	if !strings.Contains(out, `$TlsOn     = $false`) {
		t.Error("expected $TlsOn = $false when TLS disabled")
	}
}

func TestLinuxScriptRenders(t *testing.T) {
	out := renderToString(t, linuxInstallScript, true)

	checks := []string{
		`SERVER="http://192.168.1.5:8080"`,
		`API_KEY="test-key-123"`,
		`GRPC_ADDR="192.168.1.5:50051"`,
		`TLS_ON=true`,
		`/api/v1/deploy/download/linux`,
		`mktemp "$INSTALL_DIR/sentinel-agent.XXXXXX"`,
		`chmod 0755 "$TMP_BIN"`,
		`mv -f "$TMP_BIN" "$INSTALL_DIR/sentinel-agent"`,
		`sentinel-agent.service`,
		`systemctl enable sentinel-agent`,
		`systemctl restart sentinel-agent`,
	}
	for _, want := range checks {
		if !strings.Contains(out, want) {
			t.Errorf("linux script missing %q", want)
		}
	}
	if strings.Contains(out, `-o "$INSTALL_DIR/sentinel-agent"`) {
		t.Error(`linux script must not download directly to "$INSTALL_DIR/sentinel-agent" (causes ETXTBSY on upgrade)`)
	}
}

func TestLinuxScriptNoTLS(t *testing.T) {
	out := renderToString(t, linuxInstallScript, false)
	if !strings.Contains(out, `TLS_ON=false`) {
		t.Error("expected TLS_ON=false when TLS disabled")
	}
}

func TestWindowsScriptVerifiesChecksum(t *testing.T) {
	out := renderToString(t, windowsInstallScript, true)
	for _, want := range []string{
		`$ExpectedSHA256 = "`,
		`# 2b. Verify the downloaded binary against the SHA256 published by the server`,
		`if ($downloaded.Hash.ToLower() -ne $expected.ToLower()) {`,
		`Write-Error "Agent binary checksum mismatch for windows. Expected $expected, got $($downloaded.Hash). Aborting installation."`,
		`exit 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("windows script missing checksum verification: %q", want)
		}
	}
}

func TestLinuxScriptVerifiesChecksum(t *testing.T) {
	out := renderToString(t, linuxInstallScript, true)
	for _, want := range []string{
		`EXPECTED_SHA256="` + strings.Repeat("0", 64) + `"`,
		`ACTUAL_SHA256=$(sha256sum "$TMP_BIN" | awk '{print $1}')`,
		`if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then`,
		`exit 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("linux script missing checksum verification: %q", want)
		}
	}
	sumIdx := strings.Index(out, `sha256sum "$TMP_BIN"`)
	mvIdx := strings.Index(out, `mv -f "$TMP_BIN" "$INSTALL_DIR/sentinel-agent"`)
	if sumIdx == -1 || mvIdx == -1 || sumIdx >= mvIdx {
		t.Errorf("linux script must verify checksum of $TMP_BIN before moving it into place (sumIdx=%d, mvIdx=%d)", sumIdx, mvIdx)
	}
}

func TestComputeChecksumsHashesBinaries(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sentinel-agent-linux-amd64"), []byte("not-a-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	d := NewDeployServer(dir, "certs", "50051", true)
	checksums := d.computeChecksums()

	wantSum := sha256.Sum256([]byte("not-a-binary"))
	if got := checksums.Binaries.Linux.SHA256; got != hex.EncodeToString(wantSum[:]) {
		t.Errorf("linux checksum = %q, want %q", got, hex.EncodeToString(wantSum[:]))
	}
	if checksums.Binaries.Windows.File == "" || checksums.Binaries.Windows.SHA256 != strings.Repeat("0", 64) {
		t.Errorf("missing windows binary must report a zero checksum: %+v", checksums.Binaries.Windows)
	}
}

func TestBuildScriptDataStripsPort(t *testing.T) {
	gin.SetMode(gin.TestMode)
	d := NewDeployServer("deploy", "certs", "50051", true)

	req := httptest.NewRequest("GET", "/api/v1/deploy/agent.sh", nil)
	req.Host = "server.local:8080"
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = req
	c.Request.Header.Set("X-API-Key", "header-key")

	data := d.buildScriptData(c)

	if data.GRPCAddr != "server.local:50051" {
		t.Errorf("GRPCAddr = %q, want server.local:50051", data.GRPCAddr)
	}
	if data.APIKey != "header-key" {
		t.Errorf("APIKey = %q, want header-key", data.APIKey)
	}
	if data.ServerURL != "http://server.local:8080" {
		t.Errorf("ServerURL = %q, want http://server.local:8080", data.ServerURL)
	}
}

func TestDownloadYaraXLibAndScriptBlock(t *testing.T) {
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	d := NewDeployServer(dir, "certs", "50051", true)

	// Missing DLL -> 404
	r := gin.New()
	api := r.Group("/api/v1")
	d.SetupRoutes(api)

	reqMissing := httptest.NewRequest("GET", "/api/v1/deploy/lib/windows", nil)
	wMissing := httptest.NewRecorder()
	r.ServeHTTP(wMissing, reqMissing)
	if wMissing.Code != 404 {
		t.Fatalf("missing DLL status = %d, want 404", wMissing.Code)
	}

	// Present DLL -> 200 with X-File-SHA256 and script includes download block
	payload := []byte("fake-dll-bytes")
	if err := os.WriteFile(filepath.Join(dir, "yara_x_capi.dll"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	reqOK := httptest.NewRequest("GET", "/api/v1/deploy/lib/windows", nil)
	wOK := httptest.NewRecorder()
	r.ServeHTTP(wOK, reqOK)
	if wOK.Code != 200 {
		t.Fatalf("present DLL status = %d, want 200", wOK.Code)
	}
	wantSum := sha256.Sum256(payload)
	if got := wOK.Header().Get("X-File-SHA256"); got != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("X-File-SHA256 = %q, want %q", got, hex.EncodeToString(wantSum[:]))
	}

	reqScript := httptest.NewRequest("GET", "/api/v1/deploy/agent.ps1?api_key=k", nil)
	reqScript.Host = "192.168.1.5:8080"
	wScript := httptest.NewRecorder()
	r.ServeHTTP(wScript, reqScript)
	if wScript.Code != 200 {
		t.Fatalf("script status = %d, want 200", wScript.Code)
	}
	body := wScript.Body.String()
	if !strings.Contains(body, `$YaraXSHA256    = "`+hex.EncodeToString(wantSum[:])+`"`) {
		t.Errorf("windows install script missing populated $YaraXSHA256")
	}
	if !strings.Contains(body, `/api/v1/deploy/lib/windows`) {
		t.Errorf("windows install script missing /api/v1/deploy/lib/windows")
	}
}
