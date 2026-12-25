//go:build !windows && !linux

package vpatch

import "sentinel/pkg/common"

// Apply is a no-op stub on unsupported platforms.
func (e *NetShieldExecutor) Apply(rules []common.VirtualPatchRule) (int, []string) {
	return 0, nil
}

// CleanupAll is a no-op stub on unsupported platforms.
func (e *NetShieldExecutor) CleanupAll() {}
