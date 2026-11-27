package providers

import (
	"context"
	"fmt"
	"strings"
	"time"

	"sentinel/pkg/server/telemetry/elastic"
)

type ElasticProvider struct {
	client *elastic.Client
}

func NewElasticProvider(client *elastic.Client) *ElasticProvider {
	return &ElasticProvider{
		client: client,
	}
}

func (p *ElasticProvider) SearchEvents(ctx context.Context, query SearchQuery) ([]TelemetryEvent, error) {
	esQuery := buildElasticQuery(query)

	results, err := p.client.Search(ctx, esQuery, query.Limit)
	if err != nil {
		return nil, fmt.Errorf("elastic search failed: %w", err)
	}

	events := make([]TelemetryEvent, 0, len(results))
	for _, result := range results {
		event := normalizeEcsEvent(result)
		if event != nil {
			events = append(events, *event)
		}
	}

	return events, nil
}

func (p *ElasticProvider) GetHostEvents(ctx context.Context, hostID string, tr TimeRange) ([]TelemetryEvent, error) {
	query := SearchQuery{
		HostName: hostID,
		TimeRange: TimeRange{
			From: tr.From,
			To:   tr.To,
		},
		Limit: 500,
	}
	return p.SearchEvents(ctx, query)
}

func (p *ElasticProvider) GetProcessEvents(ctx context.Context, hostID string, tr TimeRange) ([]ProcessEvent, error) {
	esQuery := map[string]interface{}{
		"bool": map[string]interface{}{
			"must": []map[string]interface{}{
				{"term": map[string]interface{}{"host.name": hostID}},
				{"term": map[string]interface{}{"event.category": "process"}},
				{"range": map[string]interface{}{
					"@timestamp": map[string]interface{}{
						"gte": tr.From.Format(time.RFC3339),
						"lte": tr.To.Format(time.RFC3339),
					},
				}},
			},
		},
	}

	results, err := p.client.Search(ctx, esQuery, 500)
	if err != nil {
		return nil, err
	}

	events := make([]ProcessEvent, 0, len(results))
	for _, result := range results {
		event := normalizeProcessEvent(result)
		events = append(events, *event)
	}

	return events, nil
}

func (p *ElasticProvider) GetNetworkEvents(ctx context.Context, hostID string, tr TimeRange) ([]NetworkEvent, error) {
	esQuery := map[string]interface{}{
		"bool": map[string]interface{}{
			"must": []map[string]interface{}{
				{"term": map[string]interface{}{"host.name": hostID}},
				{"term": map[string]interface{}{"event.category": "network"}},
				{"range": map[string]interface{}{
					"@timestamp": map[string]interface{}{
						"gte": tr.From.Format(time.RFC3339),
						"lte": tr.To.Format(time.RFC3339),
					},
				}},
			},
		},
	}

	results, err := p.client.Search(ctx, esQuery, 500)
	if err != nil {
		return nil, err
	}

	events := make([]NetworkEvent, 0, len(results))
	for _, result := range results {
		event := normalizeNetworkEvent(result)
		events = append(events, *event)
	}

	return events, nil
}

func (p *ElasticProvider) GetAuthEvents(ctx context.Context, hostID string, tr TimeRange) ([]AuthEvent, error) {
	esQuery := map[string]interface{}{
		"bool": map[string]interface{}{
			"must": []map[string]interface{}{
				{"term": map[string]interface{}{"host.name": hostID}},
				{"term": map[string]interface{}{"event.category": "authentication"}},
				{"range": map[string]interface{}{
					"@timestamp": map[string]interface{}{
						"gte": tr.From.Format(time.RFC3339),
						"lte": tr.To.Format(time.RFC3339),
					},
				}},
			},
		},
	}

	results, err := p.client.Search(ctx, esQuery, 500)
	if err != nil {
		return nil, err
	}

	events := make([]AuthEvent, 0, len(results))
	for _, result := range results {
		event := normalizeAuthEvent(result)
		events = append(events, *event)
	}

	return events, nil
}

func (p *ElasticProvider) GetSecurityAlerts(ctx context.Context, tr TimeRange) ([]SecurityAlert, error) {
	esQuery := map[string]interface{}{
		"bool": map[string]interface{}{
			"must": []map[string]interface{}{
				{"prefix": map[string]interface{}{"_index": ".alerts-security"}},
				{"range": map[string]interface{}{
					"@timestamp": map[string]interface{}{
						"gte": tr.From.Format(time.RFC3339),
						"lte": tr.To.Format(time.RFC3339),
					},
				}},
			},
		},
	}

	results, err := p.client.Search(ctx, esQuery, 200)
	if err != nil {
		return nil, err
	}

	alerts := make([]SecurityAlert, 0, len(results))
	for _, result := range results {
		alert := SecurityAlert{
			ID:        getStringValue(result, "alert.id"),
			Title:     getStringValue(result, "alert.title"),
			Severity:  getStringValue(result, "alert.severity"),
			RiskScore: getIntValue(result, "alert.risk_score"),
			Status:    getStringValue(result, "alert.status"),
			HostName:  getStringValue(result, "host.name"),
			Timestamp: getTimeValue(result, "@timestamp"),
			Raw:       result,
		}
		alerts = append(alerts, alert)
	}

	return alerts, nil
}

func (p *ElasticProvider) GetHosts(ctx context.Context) ([]Host, error) {
	hostsData, err := p.client.GetHosts(ctx)
	if err != nil {
		return nil, err
	}

	hosts := make([]Host, 0, len(hostsData))
	for _, h := range hostsData {
		host := Host{
			ID:       getHostValue(h, "host_id"),
			Name:     getHostValue(h, "host_name"),
			Hostname: getHostValue(h, "host_name"),
			Provider: "elastic",
		}
		if ip, ok := h["host_ip"].(string); ok {
			host.IP = ip
		}
		if osName, ok := h["os_name"].(string); ok {
			host.OSName = osName
		}
		if lastSeen, ok := h["last_seen"].(string); ok {
			if t, err := time.Parse(time.RFC3339, lastSeen); err == nil {
				host.LastSeenAt = t
			}
		}
		hosts = append(hosts, host)
	}

	return hosts, nil
}

func (p *ElasticProvider) Health(ctx context.Context) error {
	return p.client.Health(ctx)
}

func buildElasticQuery(query SearchQuery) map[string]interface{} {
	must := []map[string]interface{}{}

	if query.HostName != "" {
		must = append(must, map[string]interface{}{
			"bool": map[string]interface{}{
				"should": []map[string]interface{}{
					{"term": map[string]interface{}{"host.name": query.HostName}},
					{"match": map[string]interface{}{"host.hostname": query.HostName}},
				},
				"minimum_should_match": 1,
			},
		})
	}

	if len(query.EventTypes) > 0 {
		eventCategories := make([]string, 0, len(query.EventTypes))
		for _, et := range query.EventTypes {
			eventCategories = append(eventCategories, string(et))
		}
		must = append(must, map[string]interface{}{
			"terms": map[string]interface{}{
				"event.category": eventCategories,
			},
		})
	}

	if query.Query != "" {
		must = append(must, map[string]interface{}{
			"query_string": map[string]interface{}{
				"query": query.Query,
			},
		})
	}

	if !query.TimeRange.From.IsZero() || !query.TimeRange.To.IsZero() {
		rangeQuery := map[string]interface{}{}
		if !query.TimeRange.From.IsZero() {
			rangeQuery["gte"] = query.TimeRange.From.Format(time.RFC3339)
		}
		if !query.TimeRange.To.IsZero() {
			rangeQuery["lte"] = query.TimeRange.To.Format(time.RFC3339)
		}
		must = append(must, map[string]interface{}{
			"range": map[string]interface{}{
				"@timestamp": rangeQuery,
			},
		})
	}

	boolQuery := map[string]interface{}{}
	if len(must) > 0 {
		boolQuery["must"] = must
	} else {
		boolQuery["must"] = []map[string]interface{}{
			{"match_all": map[string]interface{}{}},
		}
	}

	return map[string]interface{}{
		"bool": boolQuery,
	}
}

func normalizeEcsEvent(source map[string]interface{}) *TelemetryEvent {
	event := &TelemetryEvent{
		ID:        getStringValue(source, "event.id"),
		Timestamp: getTimeValue(source, "@timestamp"),
		HostName:  getStringValue(source, "host.name"),
		HostID:    getStringValue(source, "host.id"),
		UserName:  getStringValue(source, "user.name"),
		Provider:  "elastic",
		Raw:       source,
	}

	if event.ID == "" {
		event.ID = getStringValue(source, "_id")
	}

	event.EventType = detectEventType(source)
	event.EventAction = getStringValue(source, "event.action")

	process := getMapValue(source, "process")
	if process != nil {
		event.ProcessName = getStringValue(process, "name")
		event.ProcessCommandLine = getStringValue(process, "command_line")
	}

	sourceNet := getMapValue(source, "source")
	if sourceNet != nil {
		event.SourceIP = getStringValue(sourceNet, "ip")
	}

	destNet := getMapValue(source, "destination")
	if destNet != nil {
		event.DestinationIP = getStringValue(destNet, "ip")
		event.DestinationPort = getIntValue(destNet, "port")
	}

	return event
}

func detectEventType(source map[string]interface{}) EventType {
	if categories, ok := source["event.category"].([]interface{}); ok {
		for _, cat := range categories {
			if catStr, ok := cat.(string); ok {
				switch catStr {
				case "process":
					return EventTypeProcess
				case "network":
					return EventTypeNetwork
				case "authentication":
					return EventTypeAuth
				case "file":
					return EventTypeFile
				case "registry":
					return EventTypeRegistry
				}
			}
		}
	}

	if _, ok := source["process"]; ok {
		process := getMapValue(source, "process")
		if process != nil {
			name := getStringValue(process, "name")
			if strings.ToLower(name) == "powershell.exe" || strings.ToLower(name) == "powershell_ise.exe" {
				return EventTypePowerShell
			}
		}
		return EventTypeProcess
	}

	_, destOk := source["destination"]
	_, sourceOk := source["source"]
	if destOk || sourceOk {
		return EventTypeNetwork
	}

	if winlog := getMapValue(source, "winlog"); winlog != nil {
		channel := getStringValue(winlog, "channel")
		if strings.Contains(channel, "PowerShell") {
			return EventTypePowerShell
		}
		if strings.Contains(channel, "Security") {
			return EventTypeAuth
		}
	}

	return EventTypeUnknown
}

func normalizeProcessEvent(source map[string]interface{}) *ProcessEvent {
	event := &ProcessEvent{
		Timestamp: getTimeValue(source, "@timestamp"),
	}

	process := getMapValue(source, "process")
	if process != nil {
		event.Name = getStringValue(process, "name")
		event.Path = getStringValue(process, "executable")
		event.CommandLine = getStringValue(process, "command_line")
		event.PID = getIntValue(process, "pid")
	}

	if parent := getMapValue(process, "parent"); parent != nil {
		event.ParentName = getStringValue(parent, "name")
		event.ParentPID = getIntValue(parent, "pid")
	}

	event.User = getStringValue(source, "user.name")

	return event
}

func normalizeNetworkEvent(source map[string]interface{}) *NetworkEvent {
	event := &NetworkEvent{
		Timestamp: getTimeValue(source, "@timestamp"),
	}

	process := getMapValue(source, "process")
	if process != nil {
		event.ProcessName = getStringValue(process, "name")
	}

	if network := getMapValue(source, "network"); network != nil {
		event.Protocol = getStringValue(network, "protocol")
		event.State = getStringValue(network, "state")
	}

	sourceNet := getMapValue(source, "source")
	if sourceNet != nil {
		event.LocalAddress = getStringValue(sourceNet, "ip")
		event.LocalPort = getIntValue(sourceNet, "port")
	}

	destNet := getMapValue(source, "destination")
	if destNet != nil {
		event.RemoteAddress = getStringValue(destNet, "ip")
		event.RemotePort = getIntValue(destNet, "port")
	}

	return event
}

func normalizeAuthEvent(source map[string]interface{}) *AuthEvent {
	event := &AuthEvent{
		Timestamp: getTimeValue(source, "@timestamp"),
		Username:  getStringValue(source, "user.name"),
		SourceIP:  getStringValue(source, "source.ip"),
	}

	eventType := getStringValue(source, "event.type")
	if eventType == "authentication_success" {
		event.Success = true
	} else if eventType == "authentication_failure" {
		event.Success = false
	}

	if winlog := getMapValue(source, "winlog"); winlog != nil {
		if logonType := getMapValue(winlog, "event_data.LogonType"); logonType != nil {
			if v, ok := logonType["Keyword"]; ok {
				if fv, ok := v.(float64); ok {
					event.LogonType = int(fv)
				}
			}
		}
	}

	return event
}

func getStringValue(m map[string]interface{}, key string) string {
	keys := strings.Split(key, ".")
	current := m
	for i, k := range keys {
		if i == len(keys)-1 {
			if v, ok := current[k].(string); ok {
				return v
			}
		} else {
			if next, ok := current[k].(map[string]interface{}); ok {
				current = next
			} else {
				return ""
			}
		}
	}
	return ""
}

func getIntValue(m map[string]interface{}, key string) int {
	keys := strings.Split(key, ".")
	current := m
	for i, k := range keys {
		if i == len(keys)-1 {
			if v, ok := current[k].(float64); ok {
				return int(v)
			}
		} else {
			if next, ok := current[k].(map[string]interface{}); ok {
				current = next
			} else {
				return 0
			}
		}
	}
	return 0
}

func getTimeValue(m map[string]interface{}, key string) time.Time {
	if v, ok := m[key].(string); ok {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			return t
		}
	}
	return time.Time{}
}

func getMapValue(m map[string]interface{}, key string) map[string]interface{} {
	if v, ok := m[key].(map[string]interface{}); ok {
		return v
	}
	return nil
}

func getHostValue(m map[string]interface{}, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}
