//go:build darwin

package memscan

type darwinScanner struct {
	cfg Config
}

func newPlatformScanner(cfg Config) Scanner {
	return &darwinScanner{cfg: cfg}
}

// ScanProcess on macOS requires com.apple.security.cs.debugger / task_for_pid
// entitlements for live VM inspection; unentitled agents return cleanly.
func (s *darwinScanner) ScanProcess(pid uint32, procName, procPath string) ([]Finding, error) {
	return nil, nil
}
