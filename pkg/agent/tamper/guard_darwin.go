//go:build darwin

package tamper

func detectDebugger() bool {
	return false
}

func applyPlatformHardening() bool {
	return false
}
