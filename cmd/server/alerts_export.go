package main

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// AlertExportGroup aggregates alerts sharing the same rule, source, severity
// and normalized target/process signature so thousands of noisy alerts can be
// triaged quickly.
type AlertExportGroup struct {
	RuleID         string   `json:"rule_id"`
	RuleTitle      string   `json:"rule_title"`
	Source         string   `json:"source"`
	Severity       string   `json:"severity"`
	Count          int      `json:"count"`
	Hosts          []string `json:"hosts"`
	SampleTarget   string   `json:"sample_target,omitempty"`
	SampleProcess  string   `json:"sample_process,omitempty"`
	SampleCommand  string   `json:"sample_command,omitempty"`
	SampleAlertIDs []string `json:"sample_alert_ids"`
	FirstSeen      string   `json:"first_seen"`
	LastSeen       string   `json:"last_seen"`
}

// AlertExportSummary is a compact triage digest returned by
// GET /api/v1/alerts/export?format=summary.
type AlertExportSummary struct {
	ExportedAt string             `json:"exported_at"`
	Total      int                `json:"total_alerts"`
	Groups     []AlertExportGroup `json:"groups"`
	BySeverity map[string]int     `json:"by_severity"`
	BySource   map[string]int     `json:"by_source"`
	ByStatus   map[string]int     `json:"by_status"`
}

func alertEventDataString(data map[string]interface{}, keys ...string) string {
	if data == nil {
		return ""
	}
	for _, k := range keys {
		if v, ok := data[k]; ok && v != nil {
			s := strings.TrimSpace(fmt.Sprintf("%v", v))
			if s != "" && s != "<nil>" {
				return s
			}
		}
	}
	return ""
}

func buildAlertsExportSummary(alerts []AlertResponse) AlertExportSummary {
	summary := AlertExportSummary{
		ExportedAt: time.Now().UTC().Format(time.RFC3339),
		Total:      len(alerts),
		BySeverity: map[string]int{},
		BySource:   map[string]int{},
		ByStatus:   map[string]int{},
	}

	type acc struct {
		group   AlertExportGroup
		hostSet map[string]struct{}
		firstMs int64
		lastMs  int64
	}
	groups := make(map[string]*acc)

	for _, a := range alerts {
		sev := strings.ToLower(strings.TrimSpace(a.Severity))
		if sev == "" {
			sev = "unknown"
		}
		src := strings.ToLower(strings.TrimSpace(a.Source))
		if src == "" {
			src = strings.ToLower(strings.TrimSpace(a.DetectionMethod))
		}
		if src == "" {
			src = "unknown"
		}
		st := strings.ToLower(strings.TrimSpace(a.Status))
		if st == "" {
			st = "new"
		}
		summary.BySeverity[sev]++
		summary.BySource[src]++
		summary.ByStatus[st]++

		target := alertEventDataString(a.EventData, "target_object", "targetObject", "file_path", "path")
		proc := alertEventDataString(a.EventData, "process_name", "processName", "image", "name")
		cmd := alertEventDataString(a.EventData, "command_line", "commandLine")

		key := strings.Join([]string{a.RuleID, src, sev, strings.ToLower(target), strings.ToLower(proc)}, "|")
		entry, ok := groups[key]
		if !ok {
			entry = &acc{
				group: AlertExportGroup{
					RuleID:        a.RuleID,
					RuleTitle:     a.RuleTitle,
					Source:        src,
					Severity:      sev,
					SampleTarget:  target,
					SampleProcess: proc,
					SampleCommand: cmd,
				},
				hostSet: map[string]struct{}{},
				firstMs: a.Timestamp,
				lastMs:  a.Timestamp,
			}
			groups[key] = entry
		}
		entry.group.Count++
		if a.HostID != "" {
			entry.hostSet[a.HostID] = struct{}{}
		}
		if len(entry.group.SampleAlertIDs) < 3 {
			entry.group.SampleAlertIDs = append(entry.group.SampleAlertIDs, a.ID)
		}
		if a.Timestamp > 0 && (entry.firstMs == 0 || a.Timestamp < entry.firstMs) {
			entry.firstMs = a.Timestamp
		}
		if a.Timestamp > entry.lastMs {
			entry.lastMs = a.Timestamp
		}
	}

	summary.Groups = make([]AlertExportGroup, 0, len(groups))
	for _, entry := range groups {
		hosts := make([]string, 0, len(entry.hostSet))
		for h := range entry.hostSet {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		entry.group.Hosts = hosts
		if entry.firstMs > 0 {
			entry.group.FirstSeen = time.UnixMilli(entry.firstMs).UTC().Format(time.RFC3339)
		}
		if entry.lastMs > 0 {
			entry.group.LastSeen = time.UnixMilli(entry.lastMs).UTC().Format(time.RFC3339)
		}
		summary.Groups = append(summary.Groups, entry.group)
	}

	sort.Slice(summary.Groups, func(i, j int) bool {
		if summary.Groups[i].Count != summary.Groups[j].Count {
			return summary.Groups[i].Count > summary.Groups[j].Count
		}
		return summary.Groups[i].RuleID < summary.Groups[j].RuleID
	})

	return summary
}
