package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"

	"sentinel/pkg/agent/spool"
	pb "sentinel/pkg/common"
)

const (
	// eventBufferSize bounds the events queued while the server is unreachable.
	eventBufferSize = 4096
	heartbeatPeriod = 30 * time.Second
	heartbeatLimit  = 10 * time.Second
	registerLimit   = 15 * time.Second
	minBackoff      = time.Second
	maxBackoff      = 30 * time.Second
)

var (
	eventCount     atomic.Int64
	agentStartedAt = time.Now()
)

// agentHooks receives status changes for the platform UI (the tray on
// Windows). Every hook is optional.
type agentHooks struct {
	onConnected func(connected bool)
	onStatus    func(status string)
	onAgentID   func(id string)
	onEventSent func()
	onRefresh   func()
}

func (h agentHooks) connected(connected bool) {
	if h.onConnected != nil {
		h.onConnected(connected)
	}
}

func (h agentHooks) status(status string) {
	if h.onStatus != nil {
		h.onStatus(status)
	}
}

func (h agentHooks) agentID(id string) {
	if h.onAgentID != nil {
		h.onAgentID(id)
	}
}

func (h agentHooks) eventSent() {
	if h.onEventSent != nil {
		h.onEventSent()
	}
}

// runAgent is the main loop shared by every platform: it starts the
// collectors once and then keeps a session with the server alive for as long
// as the process runs. Any session failure (network blip, server restart) is
// recovered by reconnecting with exponential back-off instead of leaving the
// agent silently disconnected.
func runAgent(hooks agentHooks) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	hostID := loadAgentID()
	initAgentState(hostID)
	initLocalSignatures()
	initLocalMaintenanceWindows()
	initLocalVPatch()
	initLocalAppControl()
	defer shutdownLocalVPatch()
	hooks.agentID(hostID)

	creds, err := loadTransportCredentials()
	if err != nil {
		log.Fatalf("cannot load the mTLS credentials: %v\n"+
			"Install the agent with the server's installer or set SENTINEL_CERT_DIR; "+
			"set SENTINEL_INSECURE=true only for a development server started with GRPC_INSECURE=true.", err)
	}

	events := make(chan *pb.Event, eventBufferSize)
	go runCollectors(ctx, hostID, events)
	go startBehaviorContainmentLoop(ctx)
	go startApexDefenseLoops(ctx)
	go startAutoUpdateLoop(ctx)
	go startSignatureSyncLoop(ctx)
	go startLocalUIServer(ctx)

	backoff := minBackoff
	for {
		started := time.Now()
		err := runSession(ctx, hostID, creds, events, hooks)
		if ctx.Err() != nil {
			log.Println("Agent stopped")
			return
		}

		hooks.connected(false)
		hooks.status("Reconnecting")
		globalState.SetConnected(false, "Reconnecting")
		log.Printf("connection to the server lost: %v - retrying in %s", err, backoff)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			log.Println("Agent stopped")
			return
		case <-timer.C:
		}
		if time.Since(started) > time.Minute {
			backoff = minBackoff // the previous session was stable: start over
		} else {
			backoff = min(backoff*2, maxBackoff)
		}
	}
}

// runSession registers the agent, streams the queued and new events to the
// server and receives the actions it sends back. It returns as soon as any
// part of the session fails; all goroutines it starts are stopped first.
func runSession(ctx context.Context, hostID string, creds credentials.TransportCredentials,
	events <-chan *pb.Event, hooks agentHooks) error {

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	conn, err := grpc.NewClient(serverAddress(),
		grpc.WithTransportCredentials(creds),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                30 * time.Second,
			Timeout:             20 * time.Second,
			PermitWithoutStream: true,
		}),
	)
	if err != nil {
		return fmt.Errorf("invalid server address %q: %w", serverAddress(), err)
	}
	defer conn.Close()
	client := pb.NewAgentServiceClient(conn)

	snap := globalState.Snapshot()
	hostname, _ := os.Hostname()
	regCtx, regCancel := context.WithTimeout(ctx, registerLimit)
	_, err = client.Register(regCtx, &pb.AgentRegistration{
		HostId:   hostID,
		Hostname: hostname,
		Os:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		Version:  version,
		Metadata: map[string]string{
			"platform":      runtime.GOOS,
			"binary_sha256": snap.BinarySHA256,
			"local_ip":      snap.LocalIP,
		},
	})
	regCancel()
	if err != nil {
		return fmt.Errorf("registration failed: %w", err)
	}

	streamCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("x-host-id", hostID))
	stream, err := client.Stream(streamCtx)
	if err != nil {
		return fmt.Errorf("opening the event stream: %w", err)
	}

	log.Printf("connected to server %s (agent %s)", serverAddress(), hostID)
	globalState.SetConnected(true, "Running")
	hooks.connected(true)
	hooks.status("Running")

	// The first error tears the session down; it is reported to the caller.
	var cause error
	var failOnce sync.Once
	fail := func(err error) {
		failOnce.Do(func() {
			cause = err
			cancel()
		})
	}

	var wg sync.WaitGroup

	// Only this goroutine calls Send: gRPC streams allow one sender and one
	// receiver at a time. On connect it drains the encrypted disk spool so
	// events captured offline survive restarts; send failures are re-spooled.
	var eventSpool *spool.DiskSpool
	if dir := defaultStateDirectory(); dir != "" {
		if sp, spErr := spool.Open(filepath.Join(dir, "spool"), 16<<20); spErr == nil {
			eventSpool = sp
			defer sp.Close()
		}
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		// Register stream immediately with server even if no collector events are queued yet.
		hello := &pb.Event{
			EventId:   fmt.Sprintf("stream-hello-%d", time.Now().UnixNano()),
			HostId:    hostID,
			EventType: pb.EventType_EVENT_TYPE_UNSPECIFIED,
			Timestamp: time.Now().Unix(),
		}
		if sendErr := stream.Send(hello); sendErr != nil {
			fail(fmt.Errorf("sending stream handshake: %w", sendErr))
			return
		}
		if eventSpool != nil {
			for ctx.Err() == nil {
				batch, err := eventSpool.DrainBatch(128)
				if err != nil || len(batch) == 0 {
					break
				}
				for i, ev := range batch {
					if sendErr := stream.Send(ev); sendErr != nil {
						for _, rem := range batch[i:] {
							_ = eventSpool.Enqueue(rem)
						}
						fail(fmt.Errorf("draining spooled events: %w", sendErr))
						return
					}
					eventCount.Add(1)
					hooks.eventSent()
				}
			}
		}
		for {
			select {
			case <-ctx.Done():
				stream.CloseSend()
				return
			case event := <-events:
				if err := stream.Send(event); err != nil {
					if eventSpool != nil {
						_ = eventSpool.Enqueue(event)
					}
					fail(fmt.Errorf("sending events: %w", err))
					return
				}
				eventCount.Add(1)
				hooks.eventSent()
			}
		}
	}()

	// Actions pushed by the server. Each one runs in its own goroutine so a
	// slow action cannot block the stream.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			action, err := stream.Recv()
			if err != nil {
				if ctx.Err() == nil {
					fail(fmt.Errorf("receiving actions: %w", err))
				}
				return
			}
			go handleAction(ctx, client, action)
		}
	}()

	// Heartbeats let the server tell "agent running" from "agent gone" and
	// carry live signature, version, quarantine, and detection telemetry.
	wg.Add(1)
	go func() {
		defer wg.Done()
		sendHB := func() error {
			hbStart := time.Now()
			hbCtx, hbCancel := context.WithTimeout(ctx, heartbeatLimit)
			_, err := client.SendHeartbeat(hbCtx, &pb.Heartbeat{
				HostId:    hostID,
				Timestamp: time.Now().Unix(),
				Status:    globalState.HeartbeatStatus(),
			})
			hbCancel()
			if err == nil {
				globalState.SetHeartbeat(time.Since(hbStart))
				if hooks.onRefresh != nil {
					hooks.onRefresh()
				}
			}
			return err
		}
		if err := sendHB(); err != nil {
			fail(fmt.Errorf("heartbeat: %w", err))
			return
		}
		ticker := time.NewTicker(heartbeatPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := sendHB(); err != nil {
					fail(fmt.Errorf("heartbeat: %w", err))
					return
				}
			}
		}
	}()

	<-ctx.Done()
	wg.Wait()
	return cause
}

// handleAction executes one action, logs its outcome and reports the result
// back to the server so operators see whether containment actually succeeded.
func handleAction(ctx context.Context, client pb.AgentServiceClient, action *pb.Action) {
	if action == nil {
		return
	}
	result := executeAction(action)
	if result.Success {
		log.Printf("action %s (%s) completed: %s", action.ActionId, action.ActionType, result.Message)
	} else {
		log.Printf("action %s (%s) failed: %s", action.ActionId, action.ActionType, result.Message)
	}

	if client == nil || action.ActionId == "" {
		return
	}
	reportCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req := &pb.ActionResult{
		ActionId:  action.ActionId,
		Success:   result.Success,
		Result:    []byte(result.Message),
		Timestamp: time.Now().Unix(),
	}
	if !result.Success {
		req.ErrorMessage = result.Message
	}
	if _, err := client.ReportActionResult(reportCtx, req); err != nil {
		log.Printf("failed to report action %s result: %v", action.ActionId, err)
	}
}
