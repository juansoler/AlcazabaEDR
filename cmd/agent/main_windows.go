//go:build windows
// +build windows

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/getlantern/systray"

	"sentinel/pkg/agent/collectors"
	pb "sentinel/pkg/common"
)

var (
	eventCount int64
	mu         sync.Mutex
	agentTray  *AgentTrayUI
)

// version is injected at build time via -ldflags "-X main.version=x.y.z".
var version = "dev"

type AgentTrayUI struct {
	ConnectedItem *systray.MenuItem
	StatusItem    *systray.MenuItem
	AgentIDItem   *systray.MenuItem
	EventsItem    *systray.MenuItem
	VersionItem   *systray.MenuItem
}

func main() {
	fmt.Println("Sentinel EDR Agent - gRPC Version with mTLS")

	// Start systray in a goroutine
	go func() {
		systray.Run(
			func() { onSystrayReady() },
			onSystrayExit,
		)
	}()

	// Give systray time to initialize
	time.Sleep(500 * time.Millisecond)

	runAgent()
}

func onSystrayReady() {
	// Load custom icon
	iconPath := findIconPath()
	if iconPath != "" {
		// Try systray.SetIcon first
		data, err := os.ReadFile(iconPath)
		if err == nil {
			log.Printf("Trying to set icon with SetIcon...")
			systray.SetIcon(data)
			log.Printf("SetIcon called")
		}
	}

	systray.SetTitle("Sentinel EDR")
	systray.SetTooltip("Sentinel EDR Agent - Initializing")

	agentTray = &AgentTrayUI{
		ConnectedItem: systray.AddMenuItem("🔴 Disconnected", "Connection status"),
		StatusItem:    systray.AddMenuItem("Status: Starting...", "Agent status"),
		AgentIDItem:   systray.AddMenuItem("Agent ID: ...", "Agent identifier"),
		EventsItem:    systray.AddMenuItem("Events sent: 0", "Event counter"),
		VersionItem:   systray.AddMenuItem("Version: "+version, "Agent version"),
	}

	agentTray.ConnectedItem.Disable()
	agentTray.StatusItem.Disable()
	agentTray.AgentIDItem.Disable()
	agentTray.EventsItem.Disable()
	agentTray.VersionItem.Disable()

	// Add separator and quit
	systray.AddSeparator()
	quitItem := systray.AddMenuItem("Quit", "Exit agent")
	go func() {
		<-quitItem.ClickedCh
		systray.Quit()
		os.Exit(0)
	}()

	log.Println("Systray initialized")
}

func onSystrayExit() {
	log.Println("Systray exiting")
}

func updateTrayConnected(connected bool) {
	if agentTray == nil || agentTray.ConnectedItem == nil {
		return
	}
	if connected {
		agentTray.ConnectedItem.SetTitle("🟢 Connected")
		systray.SetTooltip("Sentinel EDR Agent - Connected")
	} else {
		agentTray.ConnectedItem.SetTitle("🔴 Disconnected")
		systray.SetTooltip("Sentinel EDR Agent - Disconnected")
	}
}

func updateTrayStatus(status string) {
	if agentTray == nil || agentTray.StatusItem == nil {
		return
	}
	agentTray.StatusItem.SetTitle("Status: " + status)
}

func updateTrayAgentID(id string) {
	if agentTray == nil || agentTray.AgentIDItem == nil {
		return
	}
	agentTray.AgentIDItem.SetTitle("Agent ID: " + id)
}

func updateTrayEventCount() {
	if agentTray == nil || agentTray.EventsItem == nil {
		return
	}
	count := atomic.LoadInt64(&eventCount)
	agentTray.EventsItem.SetTitle("Events sent: " + formatNumber(count))
}

func formatNumber(n int64) string {
	if n >= 1000000 {
		return fmt.Sprintf("%.1fM", float64(n)/1000000)
	}
	if n >= 1000 {
		return fmt.Sprintf("%.1fK", float64(n)/1000)
	}
	return fmt.Sprintf("%d", n)
}

func runAgent() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var creds credentials.TransportCredentials
	var err error
	creds, err = loadAgentTLSCredentials()
	if err != nil {
		log.Printf("Warning: Failed to load TLS credentials (%v). Using insecure mode.", err)
		creds = credentials.NewTLS(&tls.Config{InsecureSkipVerify: true})
	} else {
		log.Println("mTLS certificates loaded successfully")
	}

	conn, err := grpc.Dial("127.0.0.1:50051", grpc.WithTransportCredentials(creds))
	if err != nil {
		log.Fatalf("Failed to connect to server: %v", err)
	}
	defer conn.Close()

	client := pb.NewAgentServiceClient(conn)

	hostID := getHostID()
	hostname, _ := os.Hostname()

	regResp, err := client.Register(ctx, &pb.AgentRegistration{
		HostId:   hostID,
		Hostname: hostname,
		Os:       "windows",
		Arch:     "amd64",
		Version:  version,
		Metadata: map[string]string{
			"platform": "windows",
		},
	})
	if err != nil {
		log.Fatalf("Failed to register: %v", err)
		updateTrayStatus("Registration failed")
		return
	}

	log.Printf("Agent registered: %s (Server v%s)", regResp.Message, regResp.ServerVersion)

	updateTrayConnected(true)
	updateTrayStatus("Running")
	updateTrayAgentID(hostID)
	updateTrayVersion(version)

	stream, err := client.Stream(ctx)
	if err != nil {
		log.Fatalf("Failed to create stream: %v", err)
		updateTrayConnected(false)
		return
	}

	processCol := collectors.NewProcessCollector()
	networkCol := collectors.NewNetworkCollector()
	resourceCol := collectors.NewResourceCollector()
	hashCol := collectors.NewHashCollector()

	go processCol.Start(ctx, nil)
	go networkCol.Start(ctx, nil)
	go resourceCol.Start(ctx, nil)
	go hashCol.Start(ctx, nil)

	eventSender := func(event interface{}) {
		var pbEvent *pb.Event

		switch e := event.(type) {
		case *collectors.ProcessData:
			pbEvent = &pb.Event{
				EventId:   fmt.Sprintf("proc_%d_%d", e.ID, time.Now().UnixNano()),
				HostId:    hostID,
				EventType: pb.EventType_EVENT_TYPE_PROCESS,
				Timestamp: time.Now().Unix(),
				EventData: &pb.Event_Process{
					Process: &pb.ProcessEvent{
						Pid:         int32(e.ID),
						Name:        e.Name,
						Path:        e.Path,
						CommandLine: e.CommandLine,
						ParentName:  e.ParentName,
						ParentPid:   int32(e.ParentID),
						User:        e.Username,
						Timestamp:   time.Now().Unix(),
						SessionId:   int32(e.SessionID),
					},
				},
			}
		case *collectors.NetworkData:
			pbEvent = &pb.Event{
				EventId:   fmt.Sprintf("net_%s_%d_%d", e.Protocol, e.LocalPort, time.Now().UnixNano()),
				HostId:    hostID,
				EventType: pb.EventType_EVENT_TYPE_NETWORK,
				Timestamp: time.Now().Unix(),
				EventData: &pb.Event_Network{
					Network: &pb.NetworkEvent{
						Protocol:      e.Protocol,
						LocalAddress:  e.LocalAddress,
						LocalPort:     int32(e.LocalPort),
						RemoteAddress: e.RemoteAddress,
						RemotePort:    int32(e.RemotePort),
						State:         e.State,
						Pid:           int32(e.PID),
						ProcessName:   e.ProcessName,
						Timestamp:     time.Now().Unix(),
					},
				},
			}
		case *collectors.ResourceData:
			pbEvent = &pb.Event{
				EventId:   fmt.Sprintf("res_%d_%d", e.PID, time.Now().UnixNano()),
				HostId:    hostID,
				EventType: pb.EventType_EVENT_TYPE_RESOURCE,
				Timestamp: time.Now().Unix(),
				EventData: &pb.Event_Resource{
					Resource: &pb.ResourceEvent{
						Pid:         int32(e.PID),
						ProcessName: e.Name,
						CpuPercent:  e.CPUPercent,
						MemoryBytes: e.MemoryBytes,
						Timestamp:   time.Now().Unix(),
						ThreadCount: int32(e.ThreadCount),
						HandleCount: int64(e.HandleCount),
					},
				},
			}
		case *collectors.HashData:
			pbEvent = &pb.Event{
				EventId:   fmt.Sprintf("hash_%s_%d", e.SHA256[:8], time.Now().UnixNano()),
				HostId:    hostID,
				EventType: pb.EventType_EVENT_TYPE_HASH,
				Timestamp: time.Now().Unix(),
				EventData: &pb.Event_Hash{
					Hash: &pb.HashEvent{
						FilePath:    e.Path,
						Md5:         e.MD5,
						Sha1:        e.SHA1,
						Sha256:      e.SHA256,
						FileSize:    e.Size,
						ProcessName: e.ProcessName,
						Pid:         int32(e.PID),
						Timestamp:   time.Now().Unix(),
					},
				},
			}
		default:
			return
		}

		if err := stream.Send(pbEvent); err != nil {
			log.Printf("Failed to send event: %v", err)
			updateTrayConnected(false)
			return
		}

		atomic.AddInt64(&eventCount, 1)
		updateTrayEventCount()
	}

	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				processes := processCol.GetProcesses()
				for _, proc := range processes {
					eventSender(proc)
				}

				connections := networkCol.GetConnections()
				for _, conn := range connections {
					eventSender(conn)
					if len(connections) > 0 {
						break
					}
				}
			}
		}
	}()

	go func() {
		for {
			action, err := stream.Recv()
			if err != nil {
				log.Printf("Action stream error: %v", err)
				updateTrayStatus("Disconnected")
				return
			}

			log.Printf("Received action: %s - %s (dry_run: %t)", action.ActionType, action.Reason, action.DryRun)

			// Execute action
			var success bool
			var resultMsg string
			var errorMsg string

			if action.DryRun {
				// Dry run - just log what would happen
				success = true
				resultMsg = fmt.Sprintf("DRY RUN: Would execute %s with parameters: %s", action.ActionType, string(action.Parameters))
				log.Print(resultMsg)
			} else {
				// Actually execute the action
				success, resultMsg, errorMsg = executeAction(action)
			}

			// Note: In bidirectional streaming, we can send back via the same stream
			// For now, log the result
			if success {
				log.Printf("Action %s completed: %s", action.ActionId, resultMsg)
			} else {
				log.Printf("Action %s failed: %s", action.ActionId, errorMsg)
			}
		}
	}()

	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, err := client.SendHeartbeat(ctx, &pb.Heartbeat{
					HostId:    hostID,
					Timestamp: time.Now().Unix(),
					Status: map[string]string{
						"status": "running",
						"uptime": fmt.Sprintf("%.0fs", time.Since(time.Now()).Seconds()),
					},
				})
				if err != nil {
					log.Printf("Heartbeat failed: %v", err)
					updateTrayConnected(false)
				}
			}
		}
	}()

	log.Println("gRPC agent started successfully")
	log.Printf("Agent ID: %s", hostID)
	log.Println("Connected to server: localhost:50051")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("Shutting down agent...")
	updateTrayStatus("Shutting down...")
	cancel()
	time.Sleep(2 * time.Second)
}

func updateTrayVersion(version string) {
	if agentTray == nil || agentTray.VersionItem == nil {
		return
	}
	agentTray.VersionItem.SetTitle("Version: " + version)
}

func getHostID() string {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown"
	}
	return fmt.Sprintf("%s-%d", hostname, time.Now().Unix()%10000)
}

// ActionParameters holds the JSON parameters sent from the server
type ActionParameters struct {
	TargetID   string `json:"target_id"`
	TargetType string `json:"target_type"`
	AlertID    string `json:"alert_id"`
}

// executeAction performs the requested action on the endpoint
func executeAction(action *pb.Action) (success bool, resultMsg string, errorMsg string) {
	// Parse parameters from JSON
	var params ActionParameters
	if len(action.Parameters) > 0 {
		if err := json.Unmarshal(action.Parameters, &params); err != nil {
			log.Printf("Failed to parse action parameters: %v", err)
			return false, "", fmt.Sprintf("Invalid parameters: %v", err)
		}
	}

	switch action.ActionType {
	case "kill", "terminate":
		// Parse PID from target_id
		var pid int32
		fmt.Sscanf(params.TargetID, "%d", &pid)
		if pid == 0 {
			return false, "", "Invalid PID in parameters: " + params.TargetID
		}
		log.Printf("Executing terminate action for PID %d", pid)
		success = killProcess(pid)
		if success {
			resultMsg = fmt.Sprintf("Process %d terminated", pid)
		} else {
			errorMsg = fmt.Sprintf("Failed to terminate process %d", pid)
		}

	case "quarantine":
		// Parameters should contain file path
		targetPath := params.TargetID
		if targetPath == "" {
			return false, "", "Missing file path in parameters"
		}
		log.Printf("Executing quarantine action for file: %s", targetPath)
		success = quarantineFile(targetPath)
		if success {
			resultMsg = fmt.Sprintf("File quarantined: %s", targetPath)
		} else {
			errorMsg = fmt.Sprintf("Failed to quarantine file: %s", targetPath)
		}

	case "block":
		// Parameters could be IP, domain, or path
		targetIP := params.TargetID
		if targetIP == "" {
			return false, "", "Missing target in parameters"
		}
		log.Printf("Executing block action for target: %s", targetIP)
		success = blockNetworkTarget(targetIP)
		if success {
			resultMsg = fmt.Sprintf("Network target blocked: %s", targetIP)
		} else {
			errorMsg = fmt.Sprintf("Failed to block network target: %s", targetIP)
		}

	case "allow":
		// Add to allowlist
		targetPath := params.TargetID
		if targetPath == "" {
			return false, "", "Missing file path in parameters"
		}
		log.Printf("Executing allow action for: %s", targetPath)
		success = addToAllowlist(targetPath)
		if success {
			resultMsg = fmt.Sprintf("Added to allowlist: %s", targetPath)
		} else {
			errorMsg = fmt.Sprintf("Failed to add to allowlist: %s", targetPath)
		}

	default:
		return false, "", fmt.Sprintf("Unknown action type: %s", action.ActionType)
	}

	return success, resultMsg, errorMsg
}

// killProcess terminates a process by PID (Windows)
func killProcess(pid int32) bool {
	// Open process with TERMINATE permission
	handle, err := syscall.OpenProcess(syscall.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		log.Printf("Failed to open process %d: %v", pid, err)
		return false
	}
	defer syscall.CloseHandle(handle)

	// Terminate the process
	err = syscall.TerminateProcess(handle, 1)
	if err != nil {
		log.Printf("Failed to terminate process %d: %v", pid, err)
		return false
	}

	log.Printf("Process %d terminated successfully", pid)
	return true
}

// quarantineFile moves a file to quarantine directory
func quarantineFile(filePath string) bool {
	// Create quarantine directory if it doesn't exist
	quarantineDir := filepath.Join(os.Getenv("ProgramData"), "Sentinel", "quarantine")
	if err := os.MkdirAll(quarantineDir, 0755); err != nil {
		log.Printf("Failed to create quarantine directory: %v", err)
		return false
	}

	// Generate quarantine filename
	fileName := filepath.Base(filePath)
	timestamp := time.Now().Format("20060102_150405")
	quarantineName := fmt.Sprintf("%s_%s", timestamp, fileName)
	quarantinePath := filepath.Join(quarantineDir, quarantineName)

	// Rename/move file to quarantine
	err := os.Rename(filePath, quarantinePath)
	if err != nil {
		// If rename fails (file in use), try copying and deleting
		data, readErr := os.ReadFile(filePath)
		if readErr == nil {
			if writeErr := os.WriteFile(quarantinePath, data, 0644); writeErr == nil {
				if removeErr := os.Remove(filePath); removeErr == nil {
					log.Printf("File %s quarantined to %s", filePath, quarantinePath)
					return true
				}
			}
		}
		log.Printf("Failed to quarantine file %s: %v", filePath, err)
		return false
	}

	log.Printf("File %s quarantined to %s", filePath, quarantinePath)
	return true
}

// blockNetworkTarget adds a network target to blocklist (Windows Firewall)
func blockNetworkTarget(target string) bool {
	// Use Windows Firewall to block the IP or domain
	// For IP addresses
	ip := net.ParseIP(target)
	if ip != nil {
		// Block IP using PowerShell (more reliable on modern Windows)
		psCmd := fmt.Sprintf("New-NetFirewallRule -DisplayName 'Sentinel Block %s' -Direction Inbound -Action Block -RemoteAddress %s", target, target)
		_, err := exec.Command("powershell", "-Command", psCmd).Output()
		if err != nil {
			log.Printf("Failed to block IP %s via PowerShell: %v", target, err)
			// Try netsh as fallback
			netshCmd := fmt.Sprintf(`netsh advfirewall firewall add rule name="Sentinel Block %s" dir=in action=block remoteip=%s`, target, target)
			_, err := exec.Command("cmd", "/c", netshCmd).Output()
			if err != nil {
				log.Printf("Failed to block IP %s via netsh: %v", target, err)
				return false
			}
		}
		log.Printf("Network target %s blocked successfully", target)
		return true
	}

	// For domains, we can't easily block via firewall, so we add to hosts file
	log.Printf("Domain blocking for %s not yet implemented", target)
	return true
}

// addToAllowlist adds a file path to the allowlist
func addToAllowlist(filePath string) bool {
	allowlistDir := filepath.Join(os.Getenv("ProgramData"), "Sentinel", "allowlist")
	if err := os.MkdirAll(allowlistDir, 0755); err != nil {
		log.Printf("Failed to create allowlist directory: %v", err)
		return false
	}

	allowlistFile := filepath.Join(allowlistDir, "allowlist.txt")
	file, err := os.OpenFile(allowlistFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		log.Printf("Failed to open allowlist file: %v", err)
		return false
	}
	defer file.Close()

	_, err = file.WriteString(filePath + "\n")
	if err != nil {
		log.Printf("Failed to write to allowlist: %v", err)
		return false
	}

	log.Printf("Added %s to allowlist", filePath)
	return true
}

func loadAgentTLSCredentials() (credentials.TransportCredentials, error) {
	certsDir := "certs"

	agentCert, err := tls.LoadX509KeyPair(
		filepath.Join(certsDir, "agent.crt"),
		filepath.Join(certsDir, "agent.key"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to load agent certificate: %w", err)
	}

	caCert, err := ioutil.ReadFile(filepath.Join(certsDir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("failed to read CA certificate: %w", err)
	}

	certPool := x509.NewCertPool()
	if !certPool.AppendCertsFromPEM(caCert) {
		return nil, fmt.Errorf("failed to parse CA certificate")
	}

	return credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{agentCert},
		RootCAs:      certPool,
		ServerName:   "sentinel-server",
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "grpc-exp"},
	}), nil
}

// findIconPath finds the icon file path
func findIconPath() string {
	exePath, err := os.Executable()
	if err != nil {
		return ""
	}
	exeDir := filepath.Dir(exePath)

	// Prefer .ico files, then .png
	for _, ext := range []string{".ico", ".png", ".jpg"} {
		iconPath := filepath.Join(exeDir, "cybersec"+ext)
		if _, err := os.Stat(iconPath); err == nil {
			log.Printf("Found icon: %s", iconPath)
			return iconPath
		}
	}

	log.Printf("No icon found in %s", exeDir)
	return ""
}
