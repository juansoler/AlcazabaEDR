package external

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/detection"
)

// ParseResult holds normalized Sentinel events and direct alerts extracted
// from an external NIDS/NDR or cloud runtime sensor payload.
type ParseResult struct {
	Events  []*pb.Event
	Alerts  []detection.Alert
	Parsed  int
	Skipped int
}

type suricataEVE struct {
	Timestamp string `json:"timestamp"`
	EventType string `json:"event_type"`
	Host      string `json:"host"`
	SrcIP     string `json:"src_ip"`
	SrcPort   int32  `json:"src_port"`
	DestIP    string `json:"dest_ip"`
	DestPort  int32  `json:"dest_port"`
	Proto     string `json:"proto"`
	Alert     *struct {
		Signature   string `json:"signature"`
		SignatureID int64  `json:"signature_id"`
		Category    string `json:"category"`
		Severity    int    `json:"severity"` // 1=high/critical, 2=medium, 3=low
	} `json:"alert"`
	DNS *struct {
		RRName string `json:"rrname"`
		RRType string `json:"rrtype"`
		Type   string `json:"type"`
	} `json:"dns"`
	TLS *struct {
		SNI string `json:"sni"`
	} `json:"tls"`
	HTTP *struct {
		Hostname string `json:"hostname"`
		URL      string `json:"url"`
		Method   string `json:"http_method"`
	} `json:"http"`
}

// ParseSuricataEVE parses Suricata EVE JSON (single object or NDJSON lines).
func ParseSuricataEVE(data []byte, defaultHost string) (ParseResult, error) {
	if defaultHost == "" {
		defaultHost = "suricata-sensor"
	}
	var res ParseResult
	lines := splitJSONLines(data)
	for i, line := range lines {
		var ev suricataEVE
		if err := json.Unmarshal(line, &ev); err != nil {
			res.Skipped++
			continue
		}
		if ev.EventType == "" {
			res.Skipped++
			continue
		}
		res.Parsed++
		host := ev.Host
		if host == "" {
			host = defaultHost
		}
		ts := parseFlexibleTimestamp(ev.Timestamp)
		evID := fmt.Sprintf("suricata-%d-%d", ts, i+1)

		proto := strings.ToLower(ev.Proto)
		if proto == "" {
			proto = "tcp"
		}

		switch strings.ToLower(ev.EventType) {
		case "dns":
			if ev.DNS != nil && ev.DNS.RRName != "" {
				res.Events = append(res.Events, &pb.Event{
					EventId:   evID,
					HostId:    host,
					EventType: pb.EventType_EVENT_TYPE_NETWORK,
					Timestamp: ts,
					EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
						Protocol:      "dns",
						LocalAddress:  ev.SrcIP,
						LocalPort:     ev.SrcPort,
						RemoteAddress: strings.TrimSuffix(strings.ToLower(ev.DNS.RRName), "."),
						RemotePort:    53,
						State:         "QUERY",
						ProcessName:   "suricata",
						Timestamp:     ts,
					}},
				})
			}
		case "alert":
			if ev.SrcIP != "" || ev.DestIP != "" {
				res.Events = append(res.Events, &pb.Event{
					EventId:   evID,
					HostId:    host,
					EventType: pb.EventType_EVENT_TYPE_NETWORK,
					Timestamp: ts,
					EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
						Protocol:      proto,
						LocalAddress:  ev.SrcIP,
						LocalPort:     ev.SrcPort,
						RemoteAddress: ev.DestIP,
						RemotePort:    ev.DestPort,
						State:         "ALERT",
						ProcessName:   "suricata",
						Timestamp:     ts,
					}},
				})
			}
			if ev.Alert != nil {
				sev := mapSuricataSeverity(ev.Alert.Severity)
				res.Alerts = append(res.Alerts, detection.Alert{
					ID:          fmt.Sprintf("suricata_%d_%d", ev.Alert.SignatureID, time.Now().UnixNano()),
					RuleID:      fmt.Sprintf("suricata/%d", ev.Alert.SignatureID),
					RuleTitle:   ev.Alert.Signature,
					Severity:    sev,
					Description: fmt.Sprintf("Suricata IDS alert (%s): %s -> %s:%d", ev.Alert.Category, ev.SrcIP, ev.DestIP, ev.DestPort),
					HostID:      host,
					EventID:     evID,
					Timestamp:   time.Unix(ts, 0),
					EventData: map[string]interface{}{
						"src_ip":       ev.SrcIP,
						"src_port":     ev.SrcPort,
						"dst_ip":       ev.DestIP,
						"dst_port":     ev.DestPort,
						"proto":        proto,
						"signature":    ev.Alert.Signature,
						"signature_id": ev.Alert.SignatureID,
						"category":     ev.Alert.Category,
					},
					Category:        "network",
					Tags:            []string{"suricata", "nids"},
					Status:          "new",
					Score:           scoreForSeverity(sev),
					DetectionMethod: "nids",
					DetectionType:   "network_ids",
					Engine:          "suricata",
					Source:          "suricata_eve",
				})
			}
		default:
			if ev.DestIP != "" {
				res.Events = append(res.Events, &pb.Event{
					EventId:   evID,
					HostId:    host,
					EventType: pb.EventType_EVENT_TYPE_NETWORK,
					Timestamp: ts,
					EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
						Protocol:      proto,
						LocalAddress:  ev.SrcIP,
						LocalPort:     ev.SrcPort,
						RemoteAddress: ev.DestIP,
						RemotePort:    ev.DestPort,
						State:         strings.ToUpper(ev.EventType),
						ProcessName:   "suricata",
						Timestamp:     ts,
					}},
				})
			}
		}
	}
	return res, nil
}

func mapSuricataSeverity(sev int) string {
	switch sev {
	case 1:
		return "critical"
	case 2:
		return "high"
	case 3:
		return "medium"
	default:
		return "low"
	}
}

func scoreForSeverity(sev string) float64 {
	switch strings.ToLower(sev) {
	case "critical":
		return 95
	case "high":
		return 80
	case "medium":
		return 55
	case "low":
		return 30
	default:
		return 20
	}
}

func splitJSONLines(data []byte) [][]byte {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil
	}
	var out [][]byte
	for _, line := range bytes.Split(trimmed, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) > 0 {
			out = append(out, line)
		}
	}
	return out
}

func parseFlexibleTimestamp(raw string) int64 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Now().Unix()
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999-0700"} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.Unix()
		}
	}
	return time.Now().Unix()
}
