//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"sentinel/pkg/agent/collectors"
	pb "sentinel/pkg/common"
)

var eventCount int64

func main() {
	log.Printf("Sentinel EDR Agent v%s (Linux, headless)", version)
	log.Printf("Server: %s", serverAddress())

	runAgent()
}

func runAgent() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var creds credentials.TransportCredentials
	creds, err := loadAgentTLSCredentials()
	if err != nil {
		log.Printf("Warning: Failed to load TLS credentials (%v). Using insecure mode.", err)
		creds = credentials.NewTLS(&tls.Config{InsecureSkipVerify: true})
	} else {
		log.Println("mTLS certificates loaded successfully")
	}

	conn, err := grpc.Dial(serverAddress(), grpc.WithTransportCredentials(creds))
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
		Os:       "linux",
		Arch:     "amd64",
		Version:  version,
		Metadata: map[string]string{
			"platform": "linux",
		},
	})
	if err != nil {
		log.Fatalf("Failed to register: %v", err)
	}
	log.Printf("Agent registered: %s (Server v%s)", regResp.Message, regResp.ServerVersion)

	stream, err := client.Stream(ctx)
	if err != nil {
		log.Fatalf("Failed to create stream: %v", err)
	}

	processCol := collectors.NewProcessCollector()
	networkCol := collectors.NewNetworkCollector()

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
		default:
			return
		}

		if err := stream.Send(pbEvent); err != nil {
			log.Printf("Failed to send event: %v", err)
			return
		}
		atomic.AddInt64(&eventCount, 1)
	}

	// Periodic process/network snapshots
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, proc := range processCol.GetProcesses() {
					eventSender(proc)
				}
				for _, conn := range networkCol.GetConnections() {
					eventSender(conn)
				}
			}
		}
	}()

	// Action receiver
	go func() {
		for {
			action, err := stream.Recv()
			if err != nil {
				log.Printf("Action stream error: %v", err)
				return
			}

			log.Printf("Received action: %s - %s (dry_run: %t)", action.ActionType, action.Reason, action.DryRun)

			var success bool
			var resultMsg, errorMsg string

			if action.DryRun {
				success = true
				resultMsg = fmt.Sprintf("DRY RUN: Would execute %s with parameters: %s", action.ActionType, string(action.Parameters))
				log.Print(resultMsg)
			} else {
				success, resultMsg, errorMsg = executeAction(action)
			}

			if success {
				log.Printf("Action %s completed: %s", action.ActionId, resultMsg)
			} else {
				log.Printf("Action %s failed: %s", action.ActionId, errorMsg)
			}
		}
	}()

	// Heartbeat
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
						"events": fmt.Sprintf("%d", atomic.LoadInt64(&eventCount)),
					},
				})
				if err != nil {
					log.Printf("Heartbeat failed: %v", err)
				}
			}
		}
	}()

	log.Printf("gRPC agent started successfully. Agent ID: %s", hostID)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("Shutting down agent...")
	cancel()
	time.Sleep(time.Second)
}

// executeAction performs the requested action on the Linux endpoint.
func executeAction(action *pb.Action) (success bool, resultMsg string, errorMsg string) {
	var params ActionParameters
	if len(action.Parameters) > 0 {
		if err := json.Unmarshal(action.Parameters, &params); err != nil {
			log.Printf("Failed to parse action parameters: %v", err)
			return false, "", fmt.Sprintf("Invalid parameters: %v", err)
		}
	}

	targetID := params.TargetID
	if targetID == "" {
		targetID = string(action.Parameters)
	}

	switch action.ActionType {
	case "terminate", "kill":
		pid, err := strconv.Atoi(targetID)
		if err != nil {
			return false, "", fmt.Sprintf("Invalid PID: %s", targetID)
		}
		if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
			return false, "", fmt.Sprintf("Failed to kill PID %d: %v", pid, err)
		}
		return true, fmt.Sprintf("Process %d terminated", pid), ""

	case "quarantine":
		// targetID carries the file path on Linux deployments
		filePath := targetID
		if filePath == "" {
			return false, "", "No file path provided"
		}
		quarantineDir := "/var/lib/sentinel/quarantine"
		if err := os.MkdirAll(quarantineDir, 0700); err != nil {
			return false, "", fmt.Sprintf("Failed to create quarantine dir: %v", err)
		}
		dest := fmt.Sprintf("%s/%d_%s", quarantineDir, time.Now().Unix(), sanitizeFileName(filePath))
		if err := os.Rename(filePath, dest); err != nil {
			return false, "", fmt.Sprintf("Failed to quarantine %s: %v", filePath, err)
		}
		return true, fmt.Sprintf("File quarantined: %s -> %s", filePath, dest), ""

	case "block", "isolate":
		return false, "", fmt.Sprintf("Action '%s' not supported by Linux agent yet", action.ActionType)

	case "allow", "collect":
		return true, fmt.Sprintf("Action '%s' acknowledged for %s", action.ActionType, targetID), ""

	default:
		return false, "", fmt.Sprintf("Unknown action type: %s", action.ActionType)
	}
}

func sanitizeFileName(path string) string {
	name := path
	for i := len(name) - 1; i >= 0; i-- {
		if name[i] == '/' {
			name = name[i+1:]
			break
		}
	}
	if name == "" {
		name = "file"
	}
	return name
}
