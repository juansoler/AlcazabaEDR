//go:build !windows && !yarax

package scanner

func newYaraXEngine(_ int64) RuleEngine {
	return nil
}
