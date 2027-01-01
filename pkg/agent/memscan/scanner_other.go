//go:build !windows && !linux && !darwin

package memscan

type otherScanner struct {
	cfg Config
}

func newPlatformScanner(cfg Config) Scanner {
	return &otherScanner{cfg: cfg}
}

func (s *otherScanner) ScanProcess(pid uint32, procName, procPath string) ([]Finding, error) {
	return nil, nil
}
