//go:build !linux

package appcontrol

// IsContainerProcess returns false on non-Linux operating systems.
func IsContainerProcess(pid uint32) bool {
	return false
}
