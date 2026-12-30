package collectors

import (
	"context"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

// NetworkData describes one TCP connection observed on the endpoint. Only
// fields read from the operating system are set; there is no geolocation,
// reverse-DNS or reputation data fabricated at this layer.
type NetworkData struct {
	Protocol      string    `json:"protocol"`
	LocalAddress  string    `json:"local_address"`
	LocalPort     int       `json:"local_port"`
	RemoteAddress string    `json:"remote_address"`
	RemotePort    int       `json:"remote_port"`
	State         string    `json:"state"`
	PID           int       `json:"pid"`
	ProcessName   string    `json:"process_name"`
	ProcessPath   string    `json:"process_path"`
	CommandLine   string    `json:"command_line,omitempty"`
	ParentPID     int       `json:"parent_pid,omitempty"`
	ParentName    string    `json:"parent_name,omitempty"`
	ParentPath    string    `json:"parent_path,omitempty"`
	User          string    `json:"user,omitempty"`
	StdinSocket   bool      `json:"stdin_socket,omitempty"`
	StdoutSocket  bool      `json:"stdout_socket,omitempty"`
	StderrSocket  bool      `json:"stderr_socket,omitempty"`
	StdioSocket   bool      `json:"stdio_socket,omitempty"`
	FirstSeen     time.Time `json:"first_seen"`
}

func (n *NetworkData) key() string {
	return fmt.Sprintf("%s|%s:%d|%s:%d", n.Protocol, n.LocalAddress, n.LocalPort, n.RemoteAddress, n.RemotePort)
}

type NetworkCollector struct {
	interval time.Duration

	// list is the platform-specific part; tests replace it.
	list func() ([]*NetworkData, error)

	mu     sync.Mutex
	lookup ProcessLookup
	seen   map[string]string // connection key -> last reported state
}

func NewNetworkCollector() *NetworkCollector {
	c := &NetworkCollector{
		interval: envDuration("SENTINEL_NETWORK_INTERVAL", 5*time.Second),
		seen:     make(map[string]string),
	}
	c.list = c.listConnections
	return c
}

// SetProcessLookup lets the collector attach the process that owns each
// connection, using the latest process snapshot.
func (c *NetworkCollector) SetProcessLookup(lookup ProcessLookup) {
	c.mu.Lock()
	c.lookup = lookup
	c.mu.Unlock()
}

// SnapshotConnections returns the current TCP connections from the native source.
func SnapshotConnections() ([]*NetworkData, error) {
	return (&NetworkCollector{}).listConnections()
}

// Start polls the TCP table until ctx is cancelled. A connection is reported
// the first time it is seen and again whenever its state changes; unchanged
// connections are not re-sent on every tick.
func (c *NetworkCollector) Start(ctx context.Context, eventCh chan<- interface{}) {
	if eventCh == nil {
		return
	}

	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.collect(ctx, eventCh)
		}
	}
}

func (c *NetworkCollector) collect(ctx context.Context, eventCh chan<- interface{}) {
	conns, err := c.list()
	if err != nil {
		log.Printf("network collector: %v", err)
		return
	}

	c.mu.Lock()
	lookup := c.lookup
	c.mu.Unlock()

	now := time.Now()
	current := make(map[string]string, len(conns))

	for _, conn := range conns {
		key := conn.key()
		current[key] = conn.State
		if last, known := c.seen[key]; known && last == conn.State {
			continue
		}
		conn.FirstSeen = now
		c.attachProcess(conn, lookup)

		select {
		case eventCh <- conn:
		case <-ctx.Done():
			return
		}
	}

	c.mu.Lock()
	c.seen = current
	c.mu.Unlock()
}

func (c *NetworkCollector) attachProcess(conn *NetworkData, lookup ProcessLookup) {
	conn.ProcessName = "unknown"
	if lookup == nil || conn.PID <= 0 {
		return
	}
	if ctxLookup, ok := lookup.(ProcessContextLookup); ok {
		if ctx, found := ctxLookup.LookupProcessContext(conn.PID); found {
			conn.ProcessName = ctx.Name
			conn.ProcessPath = ctx.Path
			conn.CommandLine = ctx.CommandLine
			conn.ParentPID = ctx.ParentPID
			conn.ParentName = ctx.ParentName
			conn.ParentPath = ctx.ParentPath
			conn.User = ctx.User
			conn.StdinSocket, conn.StdoutSocket, conn.StderrSocket = readStdioSockets(conn.PID)
			conn.StdioSocket = conn.StdinSocket || conn.StdoutSocket || conn.StderrSocket
			return
		}
	}
	if name, path, ok := lookup.LookupProcess(conn.PID); ok {
		conn.ProcessName = name
		conn.ProcessPath = path
	}
}

// isReportable filters out rows that are not connections between the endpoint
// and another host: listening sockets, closing sockets without an owner,
// loopback peers and empty remotes.
func isReportable(conn *NetworkData) bool {
	if conn.State == "LISTEN" || conn.State == "TIME_WAIT" || conn.RemotePort <= 0 {
		return false
	}
	ip := net.ParseIP(conn.RemoteAddress)
	return ip != nil && !ip.IsLoopback() && !ip.IsUnspecified()
}

// SnapshotListeningPorts returns all active LISTEN sockets (TCP) on the host
// for attack-surface discovery and live_query's listening_ports table.
func SnapshotListeningPorts() ([]*NetworkData, error) {
	c := NewNetworkCollector()
	conns, err := c.list()
	if err != nil {
		return nil, err
	}
	var out []*NetworkData
	for _, conn := range conns {
		conn.State = canonicalState(conn.State)
		if conn.State == "LISTEN" && conn.LocalPort > 0 {
			out = append(out, conn)
		}
	}
	return out, nil
}

// canonicalState normalises the state names of the different tools
// ("ESTAB", "TIME-WAIT") into one set ("ESTABLISHED", "TIME_WAIT").
func canonicalState(state string) string {
	state = strings.ToUpper(strings.TrimSpace(state))
	state = strings.ReplaceAll(state, "-", "_")
	switch state {
	case "ESTAB":
		return "ESTABLISHED"
	case "SYN_RECV", "SYN_RCVD":
		return "SYN_RCVD"
	default:
		return state
	}
}
