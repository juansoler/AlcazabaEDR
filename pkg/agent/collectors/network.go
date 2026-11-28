package collectors

import (
	"context"
	"log"
	"net"
	"strings"
	"time"
)

// NetworkData describes a network connection event. Platform-specific
// collectors (network_windows.go, network_linux.go) fill it from native
// sources (netstat / ss / /proc).
type NetworkData struct {
	Protocol           string    `json:"protocol"`
	LocalAddress       string    `json:"local_address"`
	LocalPort          int       `json:"local_port"`
	RemoteAddress      string    `json:"remote_address"`
	RemotePort         int       `json:"remote_port"`
	State              string    `json:"state"`
	PID                int       `json:"pid"`
	ProcessName        string    `json:"process_name"`
	ProcessPath        string    `json:"process_path"`
	BytesSent          int64     `json:"bytes_sent"`
	BytesReceived      int64     `json:"bytes_received"`
	ConnectionDuration int64     `json:"connection_duration"`
	RemoteHostname     string    `json:"remote_hostname"`
	RemoteCountry      string    `json:"remote_country"`
	RemoteASN          string    `json:"remote_asn"`
	IsTorExit          bool      `json:"is_tor_exit"`
	IsKnownMalicious   bool      `json:"is_known_malicious"`
	TCPFlags           string    `json:"tcp_flags"`
	LastActivity       time.Time `json:"last_activity"`
}

type NetworkCollector struct {
	enabled bool
}

func NewNetworkCollector() *NetworkCollector {
	return &NetworkCollector{
		enabled: true,
	}
}

func (c *NetworkCollector) Start(ctx context.Context, eventCh chan<- interface{}) {
	if !c.enabled {
		return
	}

	log.Println("Starting Network Collector")

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.collectNetworkConnections(eventCh)
		}
	}
}

// enrichConnection fills the enrichment fields shared by all platforms.
func (c *NetworkCollector) enrichConnection(conn *NetworkData) {
	conn.RemoteHostname = c.resolveHostname(conn.RemoteAddress)
	conn.RemoteCountry, conn.RemoteASN = c.getGeoInfo(conn.RemoteAddress)
	conn.IsTorExit = c.isTorExitNode(conn.RemoteAddress)
	conn.IsKnownMalicious = c.isKnownMaliciousIP(conn.RemoteAddress)
	conn.LastActivity = time.Now()
}

func (c *NetworkCollector) resolveHostname(ip string) string {
	names, err := net.LookupAddr(ip)
	if err != nil || len(names) == 0 {
		return ip
	}
	return names[0]
}

func (c *NetworkCollector) getGeoInfo(ip string) (string, string) {
	// Simplified geoip lookup - in real implementation would use a GeoIP database
	if strings.HasPrefix(ip, "192.168.") || strings.HasPrefix(ip, "10.") || strings.HasPrefix(ip, "172.") {
		return "Private", "Private Network"
	}

	// Some common IP ranges for demonstration
	if strings.HasPrefix(ip, "142.250.") {
		return "US", "AS15169 Google LLC"
	}
	if strings.HasPrefix(ip, "151.101.") {
		return "US", "AS36459 GitHub, Inc."
	}
	if strings.HasPrefix(ip, "185.") {
		return "RU", "AS62239 DREAMSHEET"
	}

	return "Unknown", "Unknown"
}

func (c *NetworkCollector) isTorExitNode(ip string) bool {
	// Simplified Tor exit node detection
	// In real implementation, would check against Tor exit node lists
	return false
}

func (c *NetworkCollector) isKnownMaliciousIP(ip string) bool {
	// Simplified malicious IP detection
	// In real implementation, would check against threat intelligence feeds
	maliciousIPs := []string{
		"185.141.63.10",
		"192.111.132.246",
		"203.160.69.58",
	}

	for _, maliciousIP := range maliciousIPs {
		if strings.Contains(ip, maliciousIP) {
			return true
		}
	}
	return false
}
