package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/enrichment"
)

// findingRepeatInterval is how long a malicious address is reported once per
// host: an endpoint that keeps contacting it raises one alert per interval.
const findingRepeatInterval = time.Hour

// maxFindings bounds the memory used by the repeat suppression.
const maxFindings = 10_000

// threatIntelConfigFromEnv builds the threat intelligence configuration from
// the environment. It returns nil when no source is enabled: the server must
// not send the addresses behind alerts to third parties unless an operator
// opted in.
//
//	ABUSEIPDB_API_KEY          enables AbuseIPDB
//	GREYNOISE_API_KEY          enables GreyNoise (free tier: 50 lookups a week)
//	ALIENVAULT_OTX_ENABLED      "true" enables OTX, which answers without a key
//	ALIENVAULT_OTX_API_KEY      optional, raises the OTX rate limit
func threatIntelConfigFromEnv() *enrichment.ThreatIntelConfig {
	config := enrichment.NewDefaultThreatIntelConfig()
	config.AbuseIPDBAPIKey = strings.TrimSpace(os.Getenv("ABUSEIPDB_API_KEY"))
	config.AbuseIPDBEnabled = config.AbuseIPDBAPIKey != ""
	config.GreyNoiseAPIKey = strings.TrimSpace(os.Getenv("GREYNOISE_API_KEY"))
	config.GreyNoiseEnabled = config.GreyNoiseAPIKey != ""
	config.AlienVaultEnabled = getEnv("ALIENVAULT_OTX_ENABLED", "false") == "true"
	config.AlienVaultAPIKey = strings.TrimSpace(os.Getenv("ALIENVAULT_OTX_API_KEY"))
	if len(config.EnabledSources()) == 0 {
		return nil
	}
	return config
}

// queueThreatIntel asks the reputation worker about the remote address of an
// event that raised an alert.
func (s *Server) queueThreatIntel(hostID, eventID, ip string) {
	s.queueThreatIntelWithAlert(hostID, eventID, "", ip)
}

func (s *Server) queueThreatIntelWithAlert(hostID, eventID, alertID, ip string) {
	if s.threatIntel == nil || !enrichment.IsPublicIP(ip) {
		return
	}
	s.threatIntel.Queue(enrichment.Lookup{IP: ip, HostID: hostID, EventID: eventID, AlertID: alertID})
}

// handleThreatIntelResult attaches every completed IP reputation lookup (clean or
// malicious) to its originating alert for contextual triage and re-scoring.
func (s *Server) handleThreatIntelResult(lookup enrichment.Lookup, reputation *enrichment.IPReputation) {
	if s.alertEnrichment == nil || reputation == nil {
		return
	}
	s.alertEnrichment.AttachIPReputation(lookup.AlertID, lookup.EventID, reputation)
}

// handleThreatIntelFinding turns a confirmed malicious address into an alert.
// It runs on the worker goroutine.
func (s *Server) handleThreatIntelFinding(lookup enrichment.Lookup, reputation *enrichment.IPReputation) {
	if reputation.Score < enrichment.MaliciousScore {
		return
	}
	if !s.firstFinding(lookup.HostID, lookup.IP, time.Now()) {
		return
	}
	s.publishAlert(context.Background(), threatIntelAlert(lookup, reputation, s.eventPipeline.SeverityFor(reputation.Score)))
}

// firstFinding reports whether no finding for the host and address was
// published inside findingRepeatInterval, and records this one.
func (s *Server) firstFinding(hostID, ip string, now time.Time) bool {
	key := hostID + "|" + ip

	s.findingsMu.Lock()
	defer s.findingsMu.Unlock()
	if last, ok := s.findings[key]; ok && now.Sub(last) < findingRepeatInterval {
		return false
	}
	if len(s.findings) >= maxFindings {
		for key, last := range s.findings {
			if now.Sub(last) >= findingRepeatInterval {
				delete(s.findings, key)
			}
		}
	}
	if s.findings == nil {
		s.findings = make(map[string]time.Time)
	}
	s.findings[key] = now
	return true
}

// threatIntelAlert describes what the sources reported about an address, with
// one score factor per source so the alert explains its own score.
func threatIntelAlert(lookup enrichment.Lookup, reputation *enrichment.IPReputation, severity string) *detection.Alert {
	details := make([]string, 0, len(reputation.Contributions))
	factors := make([]detection.ScoreFactor, 0, len(reputation.Contributions))
	tags := make([]string, 0, len(reputation.Contributions)+1)
	for _, contribution := range reputation.Contributions {
		details = append(details, fmt.Sprintf("%s: %s (confidence %d)",
			contribution.Source, contribution.Detail, contribution.Score))
		factors = append(factors, detection.ScoreFactor{
			Name:        contribution.Source,
			Weight:      float64(contribution.Score),
			Description: contribution.Detail,
		})
		tags = append(tags, contribution.Source)
	}
	if reputation.Country != "" {
		tags = append(tags, "country:"+reputation.Country)
	}
	// The address is a command-and-control lead: the technique is not known
	// from the reputation lookup, but the tactic is.
	tags = append(tags, "attack.command_and_control")

	return &detection.Alert{
		ID:        fmt.Sprintf("threatintel_%s_%s_%d", lookup.HostID, lookup.IP, time.Now().Unix()),
		RuleID:    "threat-intel/ip-reputation",
		RuleTitle: fmt.Sprintf("Malicious IP address: %s", lookup.IP),
		Severity:  severity,
		Description: fmt.Sprintf(
			"Threat intelligence reports abuse confidence %d for %s, the remote address of a network event on %s (event %s). %s",
			reputation.Score, lookup.IP, lookup.HostID, lookup.EventID, strings.Join(details, "; ")),
		HostID:          lookup.HostID,
		EventID:         lookup.EventID,
		Timestamp:       time.Now(),
		EventData:       map[string]interface{}{"ip": lookup.IP, "remote_address": lookup.IP, "reputation": reputation},
		Category:        "network",
		Tags:            tags,
		Status:          "new",
		Score:           float64(reputation.Score),
		DetectionMethod: "threat_intel",
		DetectionType:   "threat_intel",
		Indicators:      []string{lookup.IP},
		ScoreBreakdown: &detection.ScoreBreakdown{
			BaseScore:  0,
			FinalScore: float64(reputation.Score),
			Factors:    factors,
		},
	}
}
