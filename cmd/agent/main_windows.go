//go:build windows
// +build windows

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io/ioutil"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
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
	systray.SetTitle("Sentinel EDR")
	systray.SetTooltip("Sentinel EDR Agent - Initializing")

	agentTray = &AgentTrayUI{
		ConnectedItem: systray.AddMenuItem("🔴 Disconnected", "Connection status"),
		StatusItem:    systray.AddMenuItem("Status: Starting...", "Agent status"),
		AgentIDItem:   systray.AddMenuItem("Agent ID: ...", "Agent identifier"),
		EventsItem:    systray.AddMenuItem("Events sent: 0", "Event counter"),
		VersionItem:   systray.AddMenuItem("Version: 1.0.0", "Agent version"),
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
		Version:  "1.0.0",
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
	updateTrayVersion("1.0.0")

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
				EventId:   fmt.Sprintf("proc_%d_%d", e.ID, time.Now().Unix()),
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
				EventId:   fmt.Sprintf("net_%s_%d_%d", e.Protocol, e.LocalPort, time.Now().Unix()),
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
				EventId:   fmt.Sprintf("res_%d_%d", e.PID, time.Now().Unix()),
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
				EventId:   fmt.Sprintf("hash_%s_%d", e.SHA256[:8], time.Now().Unix()),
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
					if len(processes) > 0 {
						break
					}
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

			log.Printf("Received action: %+v", action)

			switch action.ActionType {
			case "kill":
				log.Printf("KILL action (dry_run=%t): %s", action.DryRun, action.Reason)
			case "quarantine":
				log.Printf("QUARANTINE action (dry_run=%t): %s", action.DryRun, action.Reason)
			case "isolate":
				log.Printf("ISOLATE action (dry_run=%t): %s", action.DryRun, action.Reason)
			default:
				log.Printf("UNKNOWN action: %s", action.ActionType)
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
