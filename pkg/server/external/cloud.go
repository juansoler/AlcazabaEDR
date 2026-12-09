package external

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/detection"
)

type falcoEvent struct {
	UUID         string                 `json:"uuid"`
	Output       string                 `json:"output"`
	Priority     string                 `json:"priority"`
	Rule         string                 `json:"rule"`
	Time         string                 `json:"time"`
	Hostname     string                 `json:"hostname"`
	OutputFields map[string]interface{} `json:"output_fields"`
}

// ParseFalcoJSON parses Falco / Falcosidekick JSON alerts into Sentinel alerts.
func ParseFalcoJSON(data []byte, defaultHost string) (ParseResult, error) {
	if defaultHost == "" {
		defaultHost = "falco-sensor"
	}
	var res ParseResult

	for i, line := range splitJSONLines(data) {
		var ev falcoEvent
		if err := json.Unmarshal(line, &ev); err != nil || ev.Rule == "" {
			res.Skipped++
			continue
		}
		res.Parsed++
		host := ev.Hostname
		if host == "" {
			if h, ok := ev.OutputFields["k8s.ns.name"].(string); ok && h != "" {
				host = h
			} else {
				host = defaultHost
			}
		}
		ts := parseFlexibleTimestamp(ev.Time)
		sev := mapFalcoPriority(ev.Priority)
		evID := ev.UUID
		if evID == "" {
			evID = fmt.Sprintf("falco-%d-%d", ts, i+1)
		}

		res.Alerts = append(res.Alerts, detection.Alert{
			ID:              fmt.Sprintf("falco_%d_%d", i+1, time.Now().UnixNano()),
			RuleID:          "falco/" + slugifyRule(ev.Rule),
			RuleTitle:       ev.Rule,
			Severity:        sev,
			Description:     ev.Output,
			HostID:          host,
			EventID:         evID,
			Timestamp:       time.Unix(ts, 0),
			EventData:       ev.OutputFields,
			Category:        "container",
			Tags:            []string{"falco", "ebpf", "runtime"},
			Status:          "new",
			Score:           scoreForSeverity(sev),
			DetectionMethod: "ebpf",
			DetectionType:   "container_runtime",
			Engine:          "falco",
			Source:          "falco_webhook",
		})
	}
	return res, nil
}

type tetragonProcess struct {
	ExecID       string `json:"exec_id"`
	PID          int32  `json:"pid"`
	Binary       string `json:"binary"`
	Arguments    string `json:"arguments"`
	ParentExecID string `json:"parent_exec_id"`
	Pod          *struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
	} `json:"pod"`
}

type tetragonEvent struct {
	NodeName    string `json:"node_name"`
	Time        string `json:"time"`
	ProcessExec *struct {
		Process tetragonProcess `json:"process"`
		Parent  tetragonProcess `json:"parent"`
	} `json:"process_exec"`
	ProcessKprobe *struct {
		Process      tetragonProcess `json:"process"`
		FunctionName string          `json:"function_name"`
		Action       string          `json:"action"`
	} `json:"process_kprobe"`
}

// ParseTetragonJSON parses Cilium Tetragon process_exec and process_kprobe JSON events.
func ParseTetragonJSON(data []byte, defaultHost string) (ParseResult, error) {
	if defaultHost == "" {
		defaultHost = "tetragon-node"
	}
	var res ParseResult

	for i, line := range splitJSONLines(data) {
		var ev tetragonEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			res.Skipped++
			continue
		}
		if ev.ProcessExec == nil && ev.ProcessKprobe == nil {
			res.Skipped++
			continue
		}
		res.Parsed++
		host := ev.NodeName
		if host == "" {
			host = defaultHost
		}
		ts := parseFlexibleTimestamp(ev.Time)

		if ev.ProcessExec != nil {
			p := ev.ProcessExec.Process
			parent := ev.ProcessExec.Parent
			evID := fmt.Sprintf("tetragon-exec-%d-%d", ts, i+1)
			user := ""
			if p.Pod != nil && p.Pod.Name != "" {
				user = fmt.Sprintf("k8s:%s/%s", p.Pod.Namespace, p.Pod.Name)
			}
			cmd := strings.TrimSpace(p.Binary + " " + p.Arguments)
			res.Events = append(res.Events, &pb.Event{
				EventId:   evID,
				HostId:    host,
				EventType: pb.EventType_EVENT_TYPE_PROCESS,
				Timestamp: ts,
				EventData: &pb.Event_Process{Process: &pb.ProcessEvent{
					Pid:         p.PID,
					Name:        filepath.Base(p.Binary),
					Path:        p.Binary,
					CommandLine: cmd,
					ParentName:  parent.Binary,
					ParentPath:  parent.Binary,
					ParentPid:   parent.PID,
					User:        user,
					Timestamp:   ts,
				}},
			})
		}

		if ev.ProcessKprobe != nil {
			kp := ev.ProcessKprobe
			evID := fmt.Sprintf("tetragon-kp-%d-%d", ts, i+1)
			sev := "medium"
			if strings.Contains(strings.ToLower(kp.Action), "sigkill") || strings.Contains(strings.ToLower(kp.Action), "override") {
				sev = "critical"
			}
			res.Alerts = append(res.Alerts, detection.Alert{
				ID:          fmt.Sprintf("tetragon_%d_%d", i+1, time.Now().UnixNano()),
				RuleID:      "tetragon/" + kp.FunctionName,
				RuleTitle:   fmt.Sprintf("Tetragon Kernel Probe: %s (%s)", kp.FunctionName, kp.Action),
				Severity:    sev,
				Description: fmt.Sprintf("Tetragon kprobe %s triggered by %s (PID %d) with action %s.", kp.FunctionName, kp.Process.Binary, kp.Process.PID, kp.Action),
				HostID:      host,
				EventID:     evID,
				Timestamp:   time.Unix(ts, 0),
				EventData: map[string]interface{}{
					"pid":      kp.Process.PID,
					"binary":   kp.Process.Binary,
					"function": kp.FunctionName,
					"action":   kp.Action,
				},
				Category:        "container",
				Tags:            []string{"tetragon", "ebpf", "kernel"},
				Status:          "new",
				Score:           scoreForSeverity(sev),
				DetectionMethod: "ebpf",
				DetectionType:   "kernel_enforcement",
				Engine:          "tetragon",
				Source:          "tetragon_grpc",
			})
		}
	}
	return res, nil
}

func mapFalcoPriority(prio string) string {
	switch strings.ToLower(strings.TrimSpace(prio)) {
	case "emergency", "alert", "critical":
		return "critical"
	case "error", "warning":
		return "high"
	case "notice":
		return "medium"
	default:
		return "low"
	}
}

func slugifyRule(rule string) string {
	rule = strings.ToLower(strings.TrimSpace(rule))
	rule = strings.ReplaceAll(rule, " ", "_")
	return rule
}
