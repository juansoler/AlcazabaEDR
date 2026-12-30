package aisoc

import (
	"regexp"
	"strings"
)

var (
	// OWASP Agentic Applications 2026 (ASI01) prompt injection patterns inside untrusted telemetry.
	promptInjectionPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)ignore\s+(all\s+)?previous\s+instructions`),
		regexp.MustCompile(`(?i)disregard\s+(system|developer|prior)\s+(prompt|instructions)`),
		regexp.MustCompile(`(?i)you\s+are\s+now\s+(in\s+developer\s+mode|unrestricted|root)`),
		regexp.MustCompile(`(?i)(execute|run|invoke)\s+(destructive|rm\s+-rf|kill_all|isolate_all)`),
		regexp.MustCompile(`(?i)override\s+(policy|rbac|approval|safety)`),
	}

	secretRedactPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(api[_-]?key|token|password|secret)\s*[:=]\s*[^\s"']+`),
		regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		regexp.MustCompile(`(?s)-----BEGIN [A-Z ]+PRIVATE KEY-----.*?-----END [A-Z ]+PRIVATE KEY-----`),
	}
)

// SanitizeUntrustedTelemetry detects and neutralizes prompt-injection payloads
// and redacts secrets before any telemetry enters an agent prompt (ASI01/ASI06).
func SanitizeUntrustedTelemetry(raw string) (cleaned string, injectionDetected bool) {
	cleaned = raw
	for _, re := range secretRedactPatterns {
		cleaned = re.ReplaceAllString(cleaned, "[REDACTED_SECRET]")
	}
	for _, re := range promptInjectionPatterns {
		if re.MatchString(cleaned) {
			injectionDetected = true
			cleaned = re.ReplaceAllString(cleaned, "[PROMPT_INJECTION_BLOCKED]")
		}
	}
	cleaned = strings.TrimSpace(cleaned)
	return cleaned, injectionDetected
}

// ValidateEvidenceRefs enforces zero-hallucination citations: only EventIDs
// actually present in groundTruth are kept; invented IDs are dropped and counted.
func ValidateEvidenceRefs(cited []string, groundTruth map[string]bool) (verified, dropped []string) {
	seen := make(map[string]bool, len(cited))
	for _, id := range cited {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		if groundTruth[id] {
			verified = append(verified, id)
		} else {
			dropped = append(dropped, id)
		}
	}
	return verified, dropped
}
