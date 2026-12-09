//go:build !windows && !linux

package posture

// CollectInventory returns an empty inventory on unsupported platforms.
func CollectInventory() []PackageInfo {
	return nil
}
