package external

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/detection"
)

type zeekRecord struct {
	TS        float64 `json:"ts"`
	UID       string  `json:"uid"`
	OrigH     string  `json:"id.orig_h"`
	OrigP     int32   `json:"id.orig_p"`
	RespH     string  `json:"id.resp_h"`
	RespP     int32   `json:"id.resp_p"`
	Proto     string  `json:"proto"`
	ConnState string  `json:"conn_state"`
	Query     string  `json:"query"`
	Server    string  `json:"server_name"` // ssl.log SNI
	Host      string  `json:"host"`        // http.log Host header
	URI       string  `json:"uri"`
	Note      string  `json:"note"` // notice.log
	Msg       string  `json:"msg"`
}

// ParseZeekJSON parses Zeek JSON logs (conn, dns, ssl, http, notice) into
// Sentinel network events and alerts. If logType is empty, it is inferred.
func ParseZeekJSON(data []byte, logType, defaultHost string) (ParseResult, error) {
	if defaultHost == "" {
		defaultHost = "zeek-sensor"
	}
	logType = strings.ToLower(strings.TrimSpace(logType))
	var res ParseResult

	for i, line := range splitJSONLines(data) {
		var rec zeekRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			res.Skipped++
			continue
		}
		if rec.OrigH == "" && rec.RespH == "" && rec.Query == "" && rec.Note == "" {
			res.Skipped++
			continue
		}
		res.Parsed++

		ts := int64(rec.TS)
		if ts <= 0 {
			ts = time.Now().Unix()
		}
		evID := fmt.Sprintf("zeek-%d-%d", ts, i+1)
		if rec.UID != "" {
			evID = "zeek-" + rec.UID
		}

		kind := logType
		if kind == "" {
			switch {
			case rec.Note != "":
				kind = "notice"
			case rec.Query != "":
				kind = "dns"
			case rec.Server != "":
				kind = "ssl"
			case rec.URI != "":
				kind = "http"
			default:
				kind = "conn"
			}
		}

		proto := strings.ToLower(rec.Proto)
		if proto == "" {
			proto = "tcp"
		}

		switch kind {
		case "dns":
			qname := strings.TrimSuffix(strings.ToLower(rec.Query), ".")
			if qname != "" {
				res.Events = append(res.Events, &pb.Event{
					EventId:   evID,
					HostId:    defaultHost,
					EventType: pb.EventType_EVENT_TYPE_NETWORK,
					Timestamp: ts,
					EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
						Protocol:      "dns",
						LocalAddress:  rec.OrigH,
						LocalPort:     rec.OrigP,
						RemoteAddress: qname,
						RemotePort:    53,
						State:         "QUERY",
						ProcessName:   "zeek",
						Timestamp:     ts,
					}},
				})
			}
		case "notice":
			res.Alerts = append(res.Alerts, detection.Alert{
				ID:          fmt.Sprintf("zeek_%d_%d", ts, time.Now().UnixNano()),
				RuleID:      "zeek/" + strings.ToLower(rec.Note),
				RuleTitle:   fmt.Sprintf("Zeek Notice: %s", rec.Note),
				Severity:    "high",
				Description: rec.Msg,
				HostID:      defaultHost,
				EventID:     evID,
				Timestamp:   time.Unix(ts, 0),
				EventData: map[string]interface{}{
					"src_ip":   rec.OrigH,
					"dst_ip":   rec.RespH,
					"dst_port": rec.RespP,
					"note":     rec.Note,
					"msg":      rec.Msg,
				},
				Category:        "network",
				Tags:            []string{"zeek", "ndr"},
				Status:          "new",
				Score:           80,
				DetectionMethod: "ndr",
				DetectionType:   "network_behavior",
				Engine:          "zeek",
				Source:          "zeek_notice",
			})
		default:
			state := rec.ConnState
			if state == "" {
				state = strings.ToUpper(kind)
			}
			res.Events = append(res.Events, &pb.Event{
				EventId:   evID,
				HostId:    defaultHost,
				EventType: pb.EventType_EVENT_TYPE_NETWORK,
				Timestamp: ts,
				EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
					Protocol:      proto,
					LocalAddress:  rec.OrigH,
					LocalPort:     rec.OrigP,
					RemoteAddress: rec.RespH,
					RemotePort:    rec.RespP,
					State:         state,
					ProcessName:   "zeek:" + kind,
					Timestamp:     ts,
				}},
			})
		}
	}
	return res, nil
}
