//go:build !yara

package scanner

import "context"

type stubScanner struct{}

// NewYaraScanner returns a no-op scanner when the agent is built without -tags yara (CGO).
func NewYaraScanner(_ string) (Scanner, error) {
	return &stubScanner{}, nil
}

func (s *stubScanner) Enabled() bool                                         { return false }
func (s *stubScanner) ScanFile(_ context.Context, _ string) ([]Match, error) { return nil, nil }
func (s *stubScanner) Close() error                                          { return nil }
