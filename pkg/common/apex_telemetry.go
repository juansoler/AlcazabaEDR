package common

import "encoding/json"

// ApexTelemetryEnvelope carries Phase 1–4 agent telemetry (memscan, amsi, mlav,
// tamper, rollback, dlp) inside existing protobuf Hash/Process/Resource events
// without modifying agent.proto.
type ApexTelemetryEnvelope struct {
	Subsystem   string            `json:"subsystem"` // memscan | amsi | mlav | tamper | rollback | dlp
	Severity    string            `json:"severity"`
	Title       string            `json:"title"`
	Description string            `json:"description"`
	MITRE       string            `json:"mitre,omitempty"`
	PID         uint32            `json:"pid,omitempty"`
	Path        string            `json:"path,omitempty"`
	Score       float64           `json:"score,omitempty"`
	Fields      map[string]string `json:"fields,omitempty"`
	Timestamp   int64             `json:"timestamp"`
}

// EncodeApexTelemetry serializes an ApexTelemetryEnvelope with a recognizable prefix.
const ApexTelemetryPrefix = "APEX_JSON:"

func EncodeApexTelemetry(env ApexTelemetryEnvelope) string {
	raw, err := json.Marshal(env)
	if err != nil {
		return ""
	}
	return ApexTelemetryPrefix + string(raw)
}

// DecodeApexTelemetry parses an ApexTelemetryEnvelope if the prefix matches.
func DecodeApexTelemetry(s string) (ApexTelemetryEnvelope, bool) {
	if len(s) <= len(ApexTelemetryPrefix) || s[:len(ApexTelemetryPrefix)] != ApexTelemetryPrefix {
		return ApexTelemetryEnvelope{}, false
	}
	var env ApexTelemetryEnvelope
	if err := json.Unmarshal([]byte(s[len(ApexTelemetryPrefix):]), &env); err != nil {
		return ApexTelemetryEnvelope{}, false
	}
	return env, true
}
