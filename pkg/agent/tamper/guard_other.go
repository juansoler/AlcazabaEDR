//go:build !windows && !linux && !darwin

package tamper

func detectDebugger() bool {
	return false
}

func applyPlatformHardening() bool {
	return false
}
