package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"text/template"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/common"
)

// DeployServer serves agent binaries, certificates and install scripts so
// agents can be deployed with a one-liner (irm|iex / curl|bash).
type DeployServer struct {
	deployDir     string // directory with agent binaries
	certsDir      string // mTLS certs dir (serves ca.crt, agent.crt, agent.key)
	grpcPort      string // gRPC port agents should connect to
	tlsEnabled    bool   // whether gRPC uses mTLS
	agentAPIKey   string // optional least-privilege key baked into installed agents
	signingKeyHex string // optional Ed25519 private key (hex) for binary/DLL signing
}

func NewDeployServer(deployDir, certsDir, grpcPort string, tlsEnabled bool) *DeployServer {
	return &DeployServer{
		deployDir:  deployDir,
		certsDir:   certsDir,
		grpcPort:   grpcPort,
		tlsEnabled: tlsEnabled,
	}
}

// SetAgentAPIKey configures a least-privilege token to embed in rendered
// installer scripts so endpoints never store the master administrator API key.
func (d *DeployServer) SetAgentAPIKey(key string) {
	d.agentAPIKey = strings.TrimSpace(key)
}

// SetSigningKey configures an optional hex-encoded Ed25519 private key used
// to emit X-Binary-Signature / X-File-Signature headers on downloads.
func (d *DeployServer) SetSigningKey(privHex string) {
	d.signingKeyHex = strings.TrimSpace(privHex)
}

// agentBinaries maps platform -> binary file name inside deployDir.
var agentBinaries = map[string]string{
	"windows": "sentinel-agent-windows-amd64.exe",
	"linux":   "sentinel-agent-linux-amd64",
}

// binaryChecksum describes one downloadable agent binary.
type binaryChecksum struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

// Binaries groups the checksums of the downloadable agent binaries.
type Binaries struct {
	Windows binaryChecksum `json:"windows"`
	Linux   binaryChecksum `json:"linux"`
}

// Checksums is the payload of GET /api/v1/deploy/checksums.
type Checksums struct {
	Version  string   `json:"version"`
	Binaries Binaries `json:"binaries"`
}

// computeChecksums hashes the agent binaries of the deploy directory.
// Missing binaries get a zero checksum so the installer fails loudly instead
// of silently installing an empty file.
func (d *DeployServer) computeChecksums() Checksums {
	checksums := Checksums{Version: version, Binaries: Binaries{}}
	for platform, file := range agentBinaries {
		data, err := os.ReadFile(filepath.Join(d.deployDir, file))
		sum := binaryChecksum{File: file, SHA256: strings.Repeat("0", 64)}
		if err == nil {
			digest := sha256.Sum256(data)
			sum.SHA256 = hex.EncodeToString(digest[:])
		}
		switch platform {
		case "windows":
			checksums.Binaries.Windows = sum
		case "linux":
			checksums.Binaries.Linux = sum
		}
	}
	return checksums
}

// GetChecksums returns the SHA256 of every downloadable agent binary.
func (d *DeployServer) GetChecksums(c *gin.Context) {
	checksums := d.computeChecksums()
	c.JSON(http.StatusOK, checksums)
}

// deployableCerts is the whitelist of certificate files agents may download.
var deployableCerts = map[string]bool{
	"ca.crt":    true,
	"agent.crt": true,
	"agent.key": true,
}

func (d *DeployServer) SetupRoutes(router *gin.RouterGroup) {
	router.GET("/deploy/info", d.GetDeployInfo)
	router.GET("/deploy/checksums", d.GetChecksums)
	router.GET("/deploy/agent.ps1", d.GetWindowsScript)
	router.GET("/deploy/agent.sh", d.GetLinuxScript)
	router.GET("/deploy/download/:platform", d.DownloadBinary)
	router.GET("/deploy/lib/windows", d.DownloadYaraXLib)
	router.GET("/deploy/certs/:name", d.DownloadCert)
}

// scriptData is the template context for install scripts.
type scriptData struct {
	ServerURL          string // e.g. http://192.168.1.5:8080
	APIKey             string // key used by the installer for downloads
	GRPCAddr           string // host:port agents connect to
	TLSEnabled         bool
	Version            string
	Checksums          Checksums
	YaraXWindowsSHA256 string
}

// buildScriptData derives the script context from the incoming request so
// the generated one-liners work as-is from any network position.
func (d *DeployServer) buildScriptData(c *gin.Context) scriptData {
	scheme := "http"
	if c.Request.TLS != nil {
		scheme = "https"
	}
	host := c.Request.Host
	hostname := host
	if idx := strings.LastIndex(host, ":"); idx > 0 {
		hostname = host[:idx]
	}

	apiKey := d.agentAPIKey
	if apiKey == "" {
		apiKey = c.GetHeader("X-API-Key")
		if apiKey == "" {
			apiKey = c.Query("api_key")
		}
	}

	var yaraXSHA string
	if dllData, err := os.ReadFile(filepath.Join(d.deployDir, "yara_x_capi.dll")); err == nil {
		digest := sha256.Sum256(dllData)
		yaraXSHA = hex.EncodeToString(digest[:])
	}

	return scriptData{
		ServerURL:          fmt.Sprintf("%s://%s", scheme, host),
		APIKey:             apiKey,
		GRPCAddr:           fmt.Sprintf("%s:%s", hostname, d.grpcPort),
		TLSEnabled:         d.tlsEnabled,
		Version:            version,
		Checksums:          d.computeChecksums(),
		YaraXWindowsSHA256: yaraXSHA,
	}
}

// GetDeployInfo returns which agent binaries are available for download.
func (d *DeployServer) GetDeployInfo(c *gin.Context) {
	available := map[string]bool{}
	for platform, file := range agentBinaries {
		if _, err := os.Stat(filepath.Join(d.deployDir, file)); err == nil {
			available[platform] = true
		}
	}

	resp := gin.H{
		"available":   available,
		"tls_enabled": d.tlsEnabled,
		"grpc_port":   d.grpcPort,
		"version":     version,
		"checksums":   d.computeChecksums(),
	}
	if c.GetString("auth_role") != RoleViewer {
		resp["agent_api_key"] = d.agentAPIKey
	}
	c.JSON(http.StatusOK, resp)
}

// DownloadBinary serves the agent binary for the requested platform.
func (d *DeployServer) DownloadBinary(c *gin.Context) {
	platform := strings.ToLower(c.Param("platform"))
	file, ok := agentBinaries[platform]
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "platform must be 'windows' or 'linux'"})
		return
	}

	path := filepath.Join(d.deployDir, file)
	if _, err := os.Stat(path); err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"error": fmt.Sprintf("agent binary for %s not available on this server", platform),
		})
		return
	}

	if d.signingKeyHex != "" {
		if data, err := os.ReadFile(path); err == nil {
			if sig, sErr := common.SignEd25519(d.signingKeyHex, data); sErr == nil {
				c.Header("X-Binary-Signature", sig)
			}
		}
	}

	log.Printf("DEPLOY: agent binary (%s) downloaded by %s", platform, c.ClientIP())
	c.FileAttachment(path, file)
}

// DownloadYaraXLib serves the precompiled YARA-X C-API DLL for Windows agents.
func (d *DeployServer) DownloadYaraXLib(c *gin.Context) {
	const file = "yara_x_capi.dll"
	path := filepath.Join(d.deployDir, file)
	data, err := os.ReadFile(path)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"error": "yara_x_capi.dll not available on this server",
		})
		return
	}
	digest := sha256.Sum256(data)
	c.Header("X-File-SHA256", hex.EncodeToString(digest[:]))
	if d.signingKeyHex != "" {
		if sig, sErr := common.SignEd25519(d.signingKeyHex, data); sErr == nil {
			c.Header("X-File-Signature", sig)
		}
	}
	log.Printf("DEPLOY: YARA-X runtime (%s) downloaded by %s", file, c.ClientIP())
	c.FileAttachment(path, file)
}

// DownloadCert serves one of the whitelisted agent certificate files.
func (d *DeployServer) DownloadCert(c *gin.Context) {
	name := filepath.Base(c.Param("name")) // prevent path traversal
	if !deployableCerts[name] {
		c.JSON(http.StatusForbidden, gin.H{"error": "certificate not available for deployment"})
		return
	}
	if name == "agent.key" && c.GetString("auth_role") == RoleViewer {
		c.JSON(http.StatusForbidden, gin.H{"error": "viewer role cannot download mTLS private keys"})
		return
	}

	path := filepath.Join(d.certsDir, name)
	if _, err := os.Stat(path); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": fmt.Sprintf("%s not found on server", name)})
		return
	}

	log.Printf("DEPLOY: certificate %s downloaded by %s", name, c.ClientIP())
	c.FileAttachment(path, name)
}

// GetWindowsScript renders the PowerShell installer.
func (d *DeployServer) GetWindowsScript(c *gin.Context) {
	d.renderScript(c, windowsInstallScript, "text/plain; charset=utf-8")
}

// GetLinuxScript renders the bash installer.
func (d *DeployServer) GetLinuxScript(c *gin.Context) {
	d.renderScript(c, linuxInstallScript, "text/plain; charset=utf-8")
}

func (d *DeployServer) renderScript(c *gin.Context, scriptText string, contentType string) {
	tmpl, err := template.New("script").Parse(scriptText)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "template error"})
		return
	}

	c.Header("Content-Type", contentType)
	c.Status(http.StatusOK)
	if err := tmpl.Execute(c.Writer, d.buildScriptData(c)); err != nil {
		log.Printf("Failed to render install script: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Install script templates
// ---------------------------------------------------------------------------

const windowsInstallScript = `# Sentinel EDR Agent Installer (Windows)
# Generated by Sentinel Server {{.Version}}
# Usage: irm "{{.ServerURL}}/api/v1/deploy/agent.ps1?api_key=<KEY>" | iex

$ErrorActionPreference = "Stop"
$Server    = "{{.ServerURL}}"
$ApiKey    = "{{.APIKey}}"
$GrpcAddr  = "{{.GRPCAddr}}"
$TlsOn     = {{if .TLSEnabled}}$true{{else}}$false{{end}}
$ExpectedSHA256 = "{{.Checksums.Binaries.Windows.SHA256}}"
$YaraXSHA256    = "{{.YaraXWindowsSHA256}}"
$InstallDir = "$env:ProgramFiles\SentinelEDR"
$CertDir    = "$InstallDir\certs"
$Headers    = @{ "X-API-Key" = $ApiKey }
$TaskName   = "SentinelEDRAgent"

Write-Host "=== Sentinel EDR Agent Installer ===" -ForegroundColor Cyan
Write-Host "Server: $Server"
Write-Host "gRPC:   $GrpcAddr"

# Require admin
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "This installer requires Administrator privileges. Re-run in an elevated PowerShell."
    exit 1
}

# 0. Stop existing service/agent if running (allows in-place upgrade)
Write-Host "[0/6] Stopping existing agent if running..."
try {
    # Stop the scheduled task
    $existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existingTask) {
        Write-Host "  Stopping scheduled task '$TaskName'..."
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }
    # Kill any remaining agent processes
    $procs = Get-Process -Name "sentinel-agent" -ErrorAction SilentlyContinue
    if ($procs) {
        Write-Host "  Stopping $($procs.Count) sentinel-agent process(es)..."
        $procs | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
    }
} catch {
    Write-Warning "Could not stop existing agent cleanly: $_"
}

# 1. Create directories
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $CertDir | Out-Null
Write-Host "[1/6] Install directory: $InstallDir"

# 2. Download agent binary
Write-Host "[2/6] Downloading agent..."
Invoke-WebRequest -Uri "$Server/api/v1/deploy/download/windows" -Headers $Headers -OutFile "$InstallDir\sentinel-agent.exe"

# 2b. Verify the downloaded binary against the SHA256 published by the server
Write-Host "[2b/6] Verifying agent binary checksum..."
$downloaded = Get-FileHash -Path "$InstallDir\sentinel-agent.exe" -Algorithm SHA256
$expected  = $ExpectedSHA256
if ($downloaded.Hash.ToLower() -ne $expected.ToLower()) {
    Write-Error "Agent binary checksum mismatch for windows. Expected $expected, got $($downloaded.Hash). Aborting installation."
    exit 1
}
Write-Host "[2b/6] Checksum OK"

# 2c. Download YARA-X native runtime DLL when available on server
if ($YaraXSHA256 -ne "") {
    Write-Host "[2c/6] Downloading YARA-X runtime (yara_x_capi.dll)..."
    Invoke-WebRequest -Uri "$Server/api/v1/deploy/lib/windows" -Headers $Headers -OutFile "$InstallDir\yara_x_capi.dll"
    $dllHash = (Get-FileHash -Path "$InstallDir\yara_x_capi.dll" -Algorithm SHA256).Hash.ToLower()
    if ($dllHash -ne $YaraXSHA256.ToLower()) {
        Remove-Item -Force "$InstallDir\yara_x_capi.dll" -ErrorAction SilentlyContinue
        Write-Error "yara_x_capi.dll checksum mismatch. Expected $YaraXSHA256, got $dllHash. Aborting installation."
        exit 1
    }
    Write-Host "[2c/6] YARA-X runtime OK"
}

# 3. Download certificates (mTLS)
if ($TlsOn) {
    Write-Host "[3/6] Downloading mTLS certificates..."
    foreach ($cert in @("ca.crt", "agent.crt", "agent.key")) {
        Invoke-WebRequest -Uri "$Server/api/v1/deploy/certs/$cert" -Headers $Headers -OutFile "$CertDir\$cert"
    }
} else {
    Write-Host "[3/6] Server runs without mTLS (GRPC_INSECURE), skipping certificates"
}

# 4. Persist configuration as machine environment variables
Write-Host "[4/6] Configuring environment..."
[Environment]::SetEnvironmentVariable("SENTINEL_SERVER", $GrpcAddr, "Machine")
[Environment]::SetEnvironmentVariable("SENTINEL_CERT_DIR", $CertDir, "Machine")
[Environment]::SetEnvironmentVariable("SENTINEL_HTTP_URL", $Server, "Machine")
[Environment]::SetEnvironmentVariable("SENTINEL_API_KEY", $ApiKey, "Machine")
[Environment]::SetEnvironmentVariable("SENTINEL_AUTO_UPDATE", "true", "Machine")

# 5. Register scheduled task (runs as SYSTEM at startup) and start it now
Write-Host "[5/6] Creating/updating scheduled task..."
$action = New-ScheduledTaskAction -Execute "$InstallDir\sentinel-agent.exe" -WorkingDirectory $InstallDir
$trigger = New-ScheduledTaskTrigger -AtStartup
$principalTask = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principalTask -Settings $settings | Out-Null
Start-ScheduledTask -TaskName $TaskName

# 5b. Register interactive desktop tray task (runs as logged-on user in Session 1+)
# Because the main agent runs as SYSTEM in Session 0, Windows isolates it from
# the taskbar notification area; this lightweight --tray helper bridges the UI.
$TrayTaskName = "$TaskName-Tray"
$trayAction = New-ScheduledTaskAction -Execute "$InstallDir\sentinel-agent.exe" -Argument "--tray" -WorkingDirectory $InstallDir
$trayTrigger = New-ScheduledTaskTrigger -AtLogOn
$trayPrincipal = New-ScheduledTaskPrincipal -GroupId "S-1-5-32-545" -RunLevel Limited
$traySettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
Unregister-ScheduledTask -TaskName $TrayTaskName -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName $TrayTaskName -Action $trayAction -Trigger $trayTrigger -Principal $trayPrincipal -Settings $traySettings | Out-Null
try {
    Start-ScheduledTask -TaskName $TrayTaskName -ErrorAction SilentlyContinue
} catch {}

# 6. Verify the agent is running
Start-Sleep -Seconds 3
$proc = Get-Process -Name "sentinel-agent" -ErrorAction SilentlyContinue
if ($proc) {
    Write-Host ""
    Write-Host "=== Installation complete ===" -ForegroundColor Green
    Write-Host "Agent running (PID $($proc.Id)). It will enroll automatically."
    Write-Host "Logs: check Task Scheduler > $TaskName"
} else {
    Write-Host "Agent installed but not running yet. It will start with the scheduled task." -ForegroundColor Yellow
}
`

const linuxInstallScript = `#!/bin/bash
# Sentinel EDR Agent Installer (Linux)
# Generated by Sentinel Server {{.Version}}
# Usage: curl -fsSL "{{.ServerURL}}/api/v1/deploy/agent.sh?api_key=<KEY>" | sudo bash

set -euo pipefail

SERVER="{{.ServerURL}}"
API_KEY="{{.APIKey}}"
GRPC_ADDR="{{.GRPCAddr}}"
TLS_ON={{.TLSEnabled}}
INSTALL_DIR="/opt/sentinel"
CERT_DIR="$INSTALL_DIR/certs"

echo "=== Sentinel EDR Agent Installer ==="
echo "Server: $SERVER"
echo "gRPC:   $GRPC_ADDR"

if [ "$EUID" -ne 0 ]; then
    echo "ERROR: this installer must run as root (use sudo)." >&2
    exit 1
fi

# 1. Create directories
mkdir -p "$INSTALL_DIR" "$CERT_DIR"
echo "[1/5] Install directory: $INSTALL_DIR"

# 2. Download agent binary to a temporary file (avoids ETXTBSY on in-place upgrades)
echo "[2/5] Downloading agent..."
TMP_BIN=$(mktemp "$INSTALL_DIR/sentinel-agent.XXXXXX")
trap 'rm -f "$TMP_BIN"' EXIT
curl -fsSL -H "X-API-Key: $API_KEY" "$SERVER/api/v1/deploy/download/linux" -o "$TMP_BIN"

# 2b. Verify the downloaded binary against the SHA256 published by the server
echo "[2b/5] Verifying agent binary checksum..."
EXPECTED_SHA256="{{.Checksums.Binaries.Linux.SHA256}}"
ACTUAL_SHA256=$(sha256sum "$TMP_BIN" | awk '{print $1}')
if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
    echo "ERROR: agent binary checksum mismatch for linux. Expected $EXPECTED_SHA256, got $ACTUAL_SHA256." >&2
    exit 1
fi
chmod 0755 "$TMP_BIN"
mv -f "$TMP_BIN" "$INSTALL_DIR/sentinel-agent"
echo "[2b/5] Checksum OK"

# 3. Download certificates (mTLS)
if [ "$TLS_ON" = "true" ]; then
    echo "[3/5] Downloading mTLS certificates..."
    for cert in ca.crt agent.crt agent.key; do
        curl -fsSL -H "X-API-Key: $API_KEY" "$SERVER/api/v1/deploy/certs/$cert" -o "$CERT_DIR/$cert"
    done
    chmod 600 "$CERT_DIR/agent.key"
else
    echo "[3/5] Server runs without mTLS (GRPC_INSECURE), skipping certificates"
fi

# 4. Create systemd unit
echo "[4/5] Creating systemd service..."
cat > /etc/systemd/system/sentinel-agent.service <<EOF
[Unit]
Description=Sentinel EDR Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=SENTINEL_SERVER=$GRPC_ADDR
Environment=SENTINEL_CERT_DIR=$CERT_DIR
Environment=SENTINEL_HTTP_URL=$SERVER
Environment=SENTINEL_API_KEY=$API_KEY
Environment=SENTINEL_AUTO_UPDATE=true
WorkingDirectory=$INSTALL_DIR
ExecStart=$INSTALL_DIR/sentinel-agent
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
chmod 600 /etc/systemd/system/sentinel-agent.service

# 5. Enable and start (or restart on upgrade)
echo "[5/5] Starting service..."
systemctl daemon-reload
systemctl enable sentinel-agent
systemctl restart sentinel-agent

# 5b. Desktop autostart entry for the interactive tray helper (non-root)
if [ -d /etc/xdg/autostart ]; then
    cat > /etc/xdg/autostart/sentinel-tray.desktop <<EOF
[Desktop Entry]
Type=Application
Name=Sentinel EDR
Comment=Icono de estado de Sentinel EDR
Exec=$INSTALL_DIR/sentinel-agent --tray
Terminal=false
X-GNOME-Autostart-enabled=true
EOF
    chmod 644 /etc/xdg/autostart/sentinel-tray.desktop
fi

sleep 2
if systemctl is-active --quiet sentinel-agent; then
    echo ""
    echo "=== Installation complete ==="
    echo "Agent running and enabled. It will enroll automatically."
    echo "Logs: journalctl -u sentinel-agent -f"
else
    echo "Agent installed but failed to start. Check: journalctl -u sentinel-agent" >&2
    exit 1
fi
`
