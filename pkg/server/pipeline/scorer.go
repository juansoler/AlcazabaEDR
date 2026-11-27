package pipeline

import (
	"math"
	"strings"
)

type DefaultScorer struct {
	config *EnrichmentConfig
}

func NewDefaultScorer(config *EnrichmentConfig) *DefaultScorer {
	return &DefaultScorer{config: config}
}

func (s *DefaultScorer) CalculateScore(event *NormalizedEvent) int {
	score := 0

	if event.Network != nil {
		score += s.calculateNetworkScore(event.Network)
	}

	if event.Process != nil {
		score += s.calculateProcessScore(event.Process)
	}

	score += int(event.RareScore * 20)

	if event.EnrichedData != nil {
		score += s.calculateEnrichmentScore(event.EnrichedData)
	}

	if score > 100 {
		score = 100
	}

	return score
}

func (s *DefaultScorer) calculateNetworkScore(net *NetworkInfo) int {
	score := 0

	if net.Reputation > 70 {
		score += 40
	} else if net.Reputation > 40 {
		score += 20
	} else if net.Reputation > 0 {
		score += 10
	}

	if IsPrivateIP(net.DstIP) {
		score -= 10
	}

	isCommonPort := false
	for _, port := range s.config.CommonPorts {
		if net.DstPort == port {
			isCommonPort = true
			break
		}
	}
	if !isCommonPort && net.DstPort > 0 {
		score += 10
	}

	asn := 0
	if net.ASN != "" {
		// parseASN strips the optional "AS" prefix before parsing.
		parseASN(net.ASN, &asn)
		if IsCloudProviderASN(asn) {
			score -= 15
		}
	}

	return score
}

func (s *DefaultScorer) calculateProcessScore(proc *ProcessInfo) int {
	score := 0

	if proc.Signed {
		score -= 10
	} else {
		score += 15
	}

	if len(proc.Path) > 0 && strings.Contains(strings.ToLower(proc.Path), "temp") {
		score += 10
	}

	if len(proc.CommandLine) > 200 {
		score += 5
	}

	suspiciousNames := []string{"svch0st", "expl0rer", "rundll32", "cmd32", "powerhell"}
	for _, name := range suspiciousNames {
		if strings.Contains(strings.ToLower(proc.Name), name) && proc.Name != name {
			score += 20
		}
	}

	if proc.Integrity == "System" && proc.User != "SYSTEM" {
		score += 25
	}

	return int(math.Max(0, float64(score)))
}

func (s *DefaultScorer) calculateEnrichmentScore(enriched map[string]interface{}) int {
	score := 0

	if val, ok := enriched["frequency_score"]; ok {
		if freq, ok := val.(float64); ok {
			score += int(freq * 20)
		}
	}

	if val, ok := enriched["tor_exit_node"]; ok {
		if tor, ok := val.(bool); ok && tor {
			score += 30
		}
	}

	if val, ok := enriched["recent_execution"]; ok {
		if recent, ok := val.(bool); ok && recent {
			score += 10
		}
	}

	return score
}

func (s *DefaultScorer) Name() string {
	return "default_scorer"
}

func parseASN(asn string, result *int) error {
	if len(asn) > 2 && asn[:2] == "AS" {
		parseASNResult(asn[2:], result)
		return nil
	}
	parseASNResult(asn, result)
	return nil
}

func parseASNResult(s string, result *int) {
	*result = 0
	for _, c := range s {
		if c < '0' || c > '9' {
			break
		}
		*result = *result*10 + int(c-'0')
	}
}
