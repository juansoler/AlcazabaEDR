package main

import (
	"net/http/httptest"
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
		`sentinel-agent.service`,
		`systemctl enable --now sentinel-agent`,
	}
	for _, want := range checks {
		if !strings.Contains(out, want) {
			t.Errorf("linux script missing %q", want)
		}
	}
}

func TestLinuxScriptNoTLS(t *testing.T) {
	out := renderToString(t, linuxInstallScript, false)
	if !strings.Contains(out, `TLS_ON=false`) {
		t.Error("expected TLS_ON=false when TLS disabled")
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
