package reputation

import (
	"context"
	"strings"
	"time"
)

// VerdictKind classifies a file hash lookup result.
type VerdictKind string

const (
	VerdictUnknown   VerdictKind = "unknown"
	VerdictKnownGood VerdictKind = "known_good"
	VerdictMalicious VerdictKind = "malicious"
)

// Verdict is the outcome of checking a SHA-256 hash against a reputation provider.
type Verdict struct {
	SHA256     string      `json:"sha256"`
	Kind       VerdictKind `json:"kind"`
	Source     string      `json:"source"`
	Detections int         `json:"detections,omitempty"`
	Total      int         `json:"total,omitempty"`
	Family     string      `json:"family,omitempty"`
	CheckedAt  time.Time   `json:"checked_at"`
}

// Provider looks up a single canonical lowercase SHA-256 hash.
type Provider interface {
	Name() string
	Lookup(ctx context.Context, sha256 string) (Verdict, error)
}

func normalizeSHA256(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if len(h) != 64 {
		return ""
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return ""
		}
	}
	return h
}
