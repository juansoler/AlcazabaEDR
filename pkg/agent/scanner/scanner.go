package scanner

import "context"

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
