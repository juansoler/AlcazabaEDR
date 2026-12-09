//go:build windows

package posture

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

// CollectInventory enumerates installed Windows applications from Uninstall registry keys.
func CollectInventory() []PackageInfo {
	paths := []string{
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
		`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
	}
	seen := make(map[string]bool)
	var pkgs []PackageInfo

	for _, basePath := range paths {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, basePath, registry.READ)
		if err != nil {
			continue
		}
		subkeys, err := k.ReadSubKeyNames(-1)
		k.Close()
		if err != nil {
			continue
		}
		for _, sub := range subkeys {
			if len(pkgs) >= maxInventoryPackages {
				return pkgs
			}
			sk, err := registry.OpenKey(registry.LOCAL_MACHINE, basePath+`\`+sub, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			name, _, _ := sk.GetStringValue("DisplayName")
			ver, _, _ := sk.GetStringValue("DisplayVersion")
			sk.Close()

			name = strings.TrimSpace(name)
			ver = strings.TrimSpace(ver)
			if name == "" {
				continue
			}
			dedupKey := strings.ToLower(name) + "|" + ver
			if seen[dedupKey] {
				continue
			}
			seen[dedupKey] = true
			pkgs = append(pkgs, PackageInfo{
				Name:      name,
				Version:   ver,
				Ecosystem: "Windows",
				Source:    "registry",
			})
		}
	}
	return pkgs
}
