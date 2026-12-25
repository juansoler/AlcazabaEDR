package common

import (
	"encoding/json"
	"strings"
)

// BehaviorEventPrefix is the HashEvent.ProcessName prefix used to transport
// structured behavioral/ransomware/canary/CPU telemetry without changing the
// gRPC protobuf descriptor.
const BehaviorEventPrefix = "beh:"

// BehaviorKind enumerates behavioral and anti-ransomware detection kinds.
type BehaviorKind string

const (
	BehaviorCanaryHit           BehaviorKind = "canary_hit"
	BehaviorEntropyBurst        BehaviorKind = "entropy_burst"
	BehaviorMassRename          BehaviorKind = "mass_rename"
	BehaviorRansomNote          BehaviorKind = "ransom_note"
	BehaviorCPUAnomaly          BehaviorKind = "cpu_anomaly"
	BehaviorDiskAnomaly         BehaviorKind = "disk_anomaly"
	BehaviorDiskReadAnomaly     BehaviorKind = "disk_read_anomaly"
	BehaviorNetExfilAnomaly     BehaviorKind = "net_exfil_anomaly"
	BehaviorCompositeRansomware BehaviorKind = "composite_ransomware"
)

// BehaviorPayload carries structured behavioral detection evidence from the
// endpoint to the server.
type BehaviorPayload struct {
	Kind            BehaviorKind `json:"kind"`
	PID             uint32       `json:"pid"`
	PIDAttributed   bool         `json:"pid_attributed,omitempty"`
	ProcessName     string       `json:"process_name"`
	ProcessPath     string       `json:"process_path,omitempty"`
	SHA256          string       `json:"sha256,omitempty"`
	User            string       `json:"user,omitempty"`
	SignedValid     bool         `json:"signed_valid,omitempty"`
	Signer          string       `json:"signer,omitempty"`
	RiskScore       int          `json:"risk_score"`
	Severity        string       `json:"severity"`
	FilesAffected   int          `json:"files_affected,omitempty"`
	DirsAffected    int          `json:"dirs_affected,omitempty"`
	AvgEntropyDelta float64      `json:"avg_entropy_delta,omitempty"`
	RateValue       float64      `json:"rate_value,omitempty"`
	BaselineValue   float64      `json:"baseline_value,omitempty"`
	AutoSuspended   bool         `json:"auto_suspended,omitempty"`
	MatchedWindowID string       `json:"matched_window_id,omitempty"`
	SamplePaths     []string     `json:"sample_paths,omitempty"`
	Reasons         []string     `json:"reasons,omitempty"`
	Timestamp       int64        `json:"timestamp"`
}

// BehaviorSignals holds independent behavioral indicators observed for a
// process within a short correlation window.
type BehaviorSignals struct {
	CanaryHit              bool
	EntropyBurst           bool
	DirsAffected           int
	MassRename             bool
	RansomNoteMultiDir     bool
	PrecursorVSS           bool
	SustainedCPUAnomaly    bool
	DiskWriteAnomaly       bool
	DiskReadAnomaly        bool
	FirstSeenUnsigned      bool
	UserOrTempPath         bool
	UnseenLineage          bool
	PrecedingNetExfil      bool
	MaintenanceWindowMatch bool
}

// ComputeCompositeRiskScore evaluates independent behavioral signals into a
// bounded 0..100 risk score, severity, and human-readable reason list.
func ComputeCompositeRiskScore(s BehaviorSignals) (int, string, []string) {
	score := 0
	var reasons []string

	if s.CanaryHit {
		score += 95
		reasons = append(reasons, "Modificación/eliminación de archivo canario (+95)")
	}
	if s.EntropyBurst {
		score += 65
		reasons = append(reasons, "Ráfaga de alta entropía / pérdida de magic bytes (+65)")
		if s.DirsAffected >= 3 {
			score += 20
			reasons = append(reasons, "Afectación transversal de >=3 directorios (+20)")
		}
	}
	if s.MassRename {
		score += 55
		reasons = append(reasons, "Renombrado masivo de archivos (+55)")
	}
	if s.RansomNoteMultiDir {
		score += 45
		reasons = append(reasons, "Creación de notas de rescate en múltiples carpetas (+45)")
	}
	if s.PrecursorVSS {
		score += 50
		reasons = append(reasons, "Precursor de ransomware (VSS/ShadowCopy/servicio backup) (+50)")
	}
	if s.SustainedCPUAnomaly && !s.MaintenanceWindowMatch {
		score += 35
		reasons = append(reasons, "Consumo sostenido anómalo de CPU sin preaviso (+35)")
	}
	if s.DiskWriteAnomaly && !s.MaintenanceWindowMatch {
		score += 30
		reasons = append(reasons, "Tasa anómala de escritura en disco sin preaviso (+30)")
	}
	if s.DiskReadAnomaly && !s.MaintenanceWindowMatch {
		score += 25
		reasons = append(reasons, "Tasa anómala de lectura en disco sin preaviso (+25)")
	}
	if s.FirstSeenUnsigned {
		score += 25
		reasons = append(reasons, "Binario nunca visto sin firma digital válida (+25)")
	}
	if s.UserOrTempPath {
		score += 15
		reasons = append(reasons, "Ejecución desde ruta de usuario o temporal (+15)")
	}
	if s.UnseenLineage {
		score += 15
		reasons = append(reasons, "Linaje padre->hijo inusual en este host (+15)")
	}
	if s.PrecedingNetExfil {
		score += 20
		reasons = append(reasons, "Exfiltración de red previa anómala (+20)")
	}

	if score > 100 {
		score = 100
	}

	severity := "low"
	switch {
	case score >= 85:
		severity = "critical"
	case score >= 65:
		severity = "high"
	case score >= 40:
		severity = "medium"
	}
	return score, severity, reasons
}

// EncodeBehaviorPayload serializes payload with the BehaviorEventPrefix.
func EncodeBehaviorPayload(p BehaviorPayload) (string, error) {
	if len(p.SamplePaths) > 5 {
		p.SamplePaths = p.SamplePaths[:5]
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return BehaviorEventPrefix + string(raw), nil
}

// DecodeBehaviorPayload parses a HashEvent.ProcessName carrying a behavior event.
func DecodeBehaviorPayload(raw string) (*BehaviorPayload, bool) {
	if !strings.HasPrefix(raw, BehaviorEventPrefix) {
		return nil, false
	}
	body := strings.TrimPrefix(raw, BehaviorEventPrefix)
	var p BehaviorPayload
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		return nil, false
	}
	return &p, true
}
