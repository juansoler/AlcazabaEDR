package scanner

import (
	"context"
	"log"
	"os"
	"strings"
)

// Match represents a YARA rule match on a local file or process memory.
type Match struct {
	Rule      string            `json:"rule"`
	Namespace string            `json:"namespace,omitempty"`
	Tags      []string          `json:"tags,omitempty"`
	Meta      map[string]string `json:"meta,omitempty"`
}

// Scanner evaluates local files against compiled YARA rules.
type Scanner interface {
	Enabled() bool
	ScanFile(ctx context.Context, path string) ([]Match, error)
	Close() error
}

// RuleEngine extends Scanner with rule-loading, byte-scanning, and engine
// introspection shared by the YARA-X and pure-Go backends.
type RuleEngine interface {
	Scanner
	EngineName() string
	RuleCount() int
	LoadDir(dir string) (loaded int, skipped int, err error)
	LoadRuleBytes(namespace string, content []byte) (loaded int, skipped int)
	ScanBytes(ctx context.Context, data []byte) ([]Match, error)
}

// NewEngine selects the best available YARA engine according to
// SENTINEL_YARA_ENGINE ("", "auto", "yarax", "purego"). When YARA-X is
// unavailable on the host it falls back to the pure-Go RuleScanner.
func NewEngine(maxFileBytes int64) RuleEngine {
	pref := strings.ToLower(strings.TrimSpace(os.Getenv("SENTINEL_YARA_ENGINE")))
	if pref == "purego" || pref == "pure-go" {
		return NewRuleScanner(maxFileBytes)
	}
	if eng := newYaraXEngine(maxFileBytes); eng != nil {
		return eng
	}
	if pref == "yarax" || pref == "yara-x" {
		log.Printf("yara: SENTINEL_YARA_ENGINE=%s requested but YARA-X runtime is unavailable; falling back to pure-go", pref)
	}
	return NewRuleScanner(maxFileBytes)
}
