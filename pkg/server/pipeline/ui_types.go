package pipeline

import (
	"fmt"
	"strings"
	"time"
)

type Incident struct {
	ID              string           `json:"id"`
	Severity        string           `json:"severity"`
	Title           string           `json:"title"`
	Description     string           `json:"description"`
	HostID          string           `json:"host_id"`
	HostName        string           `json:"host_name"`
	Score           int              `json:"score"`
	Status          string           `json:"status"`
	CreatedAt       time.Time        `json:"created_at"`
	UpdatedAt       time.Time        `json:"updated_at"`
	ResolvedAt      *time.Time       `json:"resolved_at,omitempty"`
	Events          []*IncidentEvent `json:"events"`
	Timeline        []TimelineEvent  `json:"timeline"`
	WhyThisAlert    string           `json:"why_this_alert"`
	Indicators      []Indicator      `json:"indicators"`
	ResponseActions []string         `json:"response_actions"`
}

type IncidentEvent struct {
	Timestamp   time.Time `json:"timestamp"`
	EventType   string    `json:"event_type"`
	ProcessName string    `json:"process_name"`
	ProcessPath string    `json:"process_path"`
	PID         int       `json:"pid"`
	SrcIP       string    `json:"src_ip,omitempty"`
	DstIP       string    `json:"dst_ip,omitempty"`
	SrcPort     int       `json:"src_port,omitempty"`
	DstPort     int       `json:"dst_port,omitempty"`
	Score       int       `json:"score"`
	Details     string    `json:"details"`
}

type TimelineEvent struct {
	Timestamp   time.Time   `json:"timestamp"`
	EventType   string      `json:"event_type"`
	Title       string      `json:"title"`
	Description string      `json:"description"`
	Score       int         `json:"score"`
	Data        interface{} `json:"data,omitempty"`
}

type Indicator struct {
	Type       string   `json:"type"`
	Value      string   `json:"value"`
	Context    string   `json:"context"`
	Severity   string   `json:"severity"`
	Reputation int      `json:"reputation"`
	FirstSeen  string   `json:"first_seen"`
	LastSeen   string   `json:"last_seen"`
	Tags       []string `json:"tags"`
}

type AlertSummary struct {
	TotalIncidents    int            `json:"total_incidents"`
	OpenIncidents     int            `json:"open_incidents"`
	CriticalCount     int            `json:"critical_count"`
	HighCount         int            `json:"high_count"`
	MediumCount       int            `json:"medium_count"`
	LowCount          int            `json:"low_count"`
	ResolvedToday     int            `json:"resolved_today"`
	MeanTimeToResolve time.Duration  `json:"mean_time_to_resolve"`
	TopAttackVectors  []AttackVector `json:"top_attack_vectors"`
}

type AttackVector struct {
	Vector   string `json:"vector"`
	Count    int    `json:"count"`
	AvgScore int    `json:"avg_score"`
}

func NewIncidentFromEvent(event *NormalizedEvent, correlatedEvents []*NormalizedEvent) *Incident {
	whyAlert := generateWhyAlert(event)
	indicators := extractIndicators(event)

	events := make([]*IncidentEvent, 0, len(correlatedEvents)+1)
	timeline := make([]TimelineEvent, 0, len(correlatedEvents)+1)

	for _, e := range correlatedEvents {
		ie := convertToIncidentEvent(e)
		events = append(events, ie)
		timeline = append(timeline, TimelineEvent{
			Timestamp:   e.Timestamp,
			EventType:   string(e.Type),
			Title:       getEventTitle(e),
			Description: getEventDescription(e),
			Score:       e.Score,
			Data:        e,
		})
	}

	mainEvent := convertToIncidentEvent(event)
	events = append(events, mainEvent)
	timeline = append(timeline, TimelineEvent{
		Timestamp:   event.Timestamp,
		EventType:   string(event.Type),
		Title:       getEventTitle(event),
		Description: getEventDescription(event),
		Score:       event.Score,
		Data:        event,
	})

	severity := getSeverity(event.Score)
	avgScore := event.Score
	if len(correlatedEvents) > 0 {
		for _, e := range correlatedEvents {
			avgScore += e.Score
		}
		avgScore = avgScore / (len(correlatedEvents) + 1)
	}

	return &Incident{
		ID:              event.CorrelationID,
		Severity:        severity,
		Title:           generateIncidentTitle(event),
		Description:     generateIncidentDescription(event, correlatedEvents),
		HostID:          event.HostID,
		Score:           avgScore,
		Status:          "open",
		CreatedAt:       event.Timestamp,
		UpdatedAt:       time.Now(),
		Events:          events,
		Timeline:        timeline,
		WhyThisAlert:    whyAlert,
		Indicators:      indicators,
		ResponseActions: []string{},
	}
}

func convertToIncidentEvent(event *NormalizedEvent) *IncidentEvent {
	ie := &IncidentEvent{
		Timestamp: event.Timestamp,
		EventType: string(event.Type),
		Score:     event.Score,
	}

	if event.Process != nil {
		ie.ProcessName = event.Process.Name
		ie.ProcessPath = event.Process.Path
		ie.PID = event.Process.PID
	}

	if event.Network != nil {
		ie.SrcIP = event.Network.SrcIP
		ie.DstIP = event.Network.DstIP
		ie.SrcPort = event.Network.SrcPort
		ie.DstPort = event.Network.DstPort
	}

	return ie
}

func generateWhyAlert(event *NormalizedEvent) string {
	reasons := make([]string, 0)

	if event.Network != nil && event.Network.Reputation > 70 {
		reasons = append(reasons, fmt.Sprintf("IP destination has high reputation score (%d)", event.Network.Reputation))
	}

	if event.Network != nil && event.Network.DstPort > 0 {
		isCommonPort := false
		for _, port := range []int{80, 443, 8080, 53} {
			if event.Network.DstPort == port {
				isCommonPort = true
				break
			}
		}
		if !isCommonPort {
			reasons = append(reasons, fmt.Sprintf("Unusual destination port (%d)", event.Network.DstPort))
		}
	}

	if event.Process != nil && !event.Process.Signed {
		reasons = append(reasons, "Process is not digitally signed")
	}

	if event.EnrichedData != nil {
		if val, ok := event.EnrichedData["recent_execution"]; ok && val.(bool) {
			reasons = append(reasons, "Process executed within last 5 minutes")
		}
		if val, ok := event.EnrichedData["tor_exit_node"]; ok && val.(bool) {
			reasons = append(reasons, "Connection to known Tor exit node")
		}
		if val, ok := event.EnrichedData["baseline_deviation"]; ok {
			reasons = append(reasons, fmt.Sprintf("Behavior deviates from baseline (%.2f)", val.(float64)))
		}
	}

	if event.RareScore > 0.5 {
		reasons = append(reasons, "Event has low historical frequency (rare event)")
	}

	if len(reasons) == 0 {
		return "Multiple suspicious indicators detected"
	}

	return "Alert triggered because:\n- " + strings.Join(reasons, "\n- ")
}

func extractIndicators(event *NormalizedEvent) []Indicator {
	indicators := make([]Indicator, 0)

	if event.Network != nil {
		if event.Network.DstIP != "" {
			indicators = append(indicators, Indicator{
				Type:       "ip",
				Value:      event.Network.DstIP,
				Context:    "Destination IP",
				Severity:   getSeverityLabel(event.Network.Reputation),
				Reputation: event.Network.Reputation,
				Tags:       []string{"network", "destination"},
			})
		}

		if event.Network.ASN != "" {
			indicators = append(indicators, Indicator{
				Type:     "asn",
				Value:    event.Network.ASN,
				Context:  "ASN: " + event.Network.ASNName,
				Severity: "info",
				Tags:     []string{"network", "asn"},
			})
		}
	}

	if event.Process != nil {
		severity := "info"
		if !event.Process.Signed {
			severity = "medium"
		}
		indicators = append(indicators, Indicator{
			Type:     "process",
			Value:    event.Process.Name,
			Context:  event.Process.Path,
			Severity: severity,
			Tags:     []string{"process", "execution"},
		})
	}

	return indicators
}

func getEventTitle(event *NormalizedEvent) string {
	switch event.Type {
	case EventTypeProcess:
		if event.Process != nil {
			return "Process Execution: " + event.Process.Name
		}
	case EventTypeNetwork:
		if event.Network != nil {
			return "Network Connection: " + event.Network.DstIP
		}
	case EventTypeFile:
		return "File Activity"
	case EventTypeDNS:
		return "DNS Query"
	}
	return string(event.Type)
}

func getEventDescription(event *NormalizedEvent) string {
	var desc string

	switch event.Type {
	case EventTypeNetwork:
		if event.Network != nil {
			desc = "Connection to " + event.Network.DstIP + ":" + fmt.Sprintf("%d", event.Network.DstPort)
			if event.Network.Hostname != "" {
				desc += " (" + event.Network.Hostname + ")"
			}
			if event.Network.Country != "" {
				desc += " from " + event.Network.Country
			}
		}
	case EventTypeProcess:
		if event.Process != nil {
			desc = "Process " + event.Process.Name
			if event.Process.User != "" {
				desc += " running as " + event.Process.User
			}
		}
	}

	return desc
}

func generateIncidentTitle(event *NormalizedEvent) string {
	var title string

	switch event.Type {
	case EventTypeNetwork:
		title = "Suspicious Network Activity"
		if event.Network != nil {
			if event.Network.Reputation > 70 {
				title = "Malicious IP Communication"
			}
		}
	case EventTypeProcess:
		title = "Suspicious Process Activity"
		if event.Process != nil && !event.Process.Signed {
			title = "Unsigned Process Execution"
		}
	default:
		title = "Security Alert"
	}

	return title
}

func generateIncidentDescription(event *NormalizedEvent, correlatedEvents []*NormalizedEvent) string {
	eventCount := len(correlatedEvents) + 1
	var desc string

	switch event.Type {
	case EventTypeNetwork:
		if event.Network != nil {
			desc = fmt.Sprintf("Detected %d network connection(s) to suspicious destination", eventCount)
			if event.Network.Country != "" && event.Network.Country != "Private" {
				desc += " in " + event.Network.Country
			}
		}
	case EventTypeProcess:
		desc = fmt.Sprintf("Detected %d process execution(s) with suspicious characteristics", eventCount)
	default:
		desc = fmt.Sprintf("Detected %d related security events", eventCount)
	}

	return desc
}

func getSeverity(score int) string {
	switch {
	case score >= 80:
		return "critical"
	case score >= 60:
		return "high"
	case score >= 40:
		return "medium"
	default:
		return "low"
	}
}

func getSeverityLabel(score int) string {
	return getSeverity(score)
}
