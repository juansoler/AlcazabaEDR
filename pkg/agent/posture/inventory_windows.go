//go:build windows

package posture

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

// CollectInventory enumerates installed Windows applications from Uninstall registry keys.
func CollectInventory() []PackageInfo {
	roots := []struct {
		key   registry.Key
		path  string
		scope string
	}{
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, "machine"},
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`, "machine"},
		{registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, "user"},
	}
	seen := make(map[string]bool)
	var pkgs []PackageInfo

	for _, r := range roots {
		k, err := registry.OpenKey(r.key, r.path, registry.READ)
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
			sk, err := registry.OpenKey(r.key, r.path+`\`+sub, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			sysComp, _, scErr := sk.GetIntegerValue("SystemComponent")
			if scErr == nil && sysComp == 1 {
				sk.Close()
				continue
			}
			name, _, _ := sk.GetStringValue("DisplayName")
			ver, _, _ := sk.GetStringValue("DisplayVersion")
			publisher, _, _ := sk.GetStringValue("Publisher")
			installDate, _, _ := sk.GetStringValue("InstallDate")
			installLoc, _, _ := sk.GetStringValue("InstallLocation")
			uninst, _, _ := sk.GetStringValue("UninstallString")
			quietUninst, _, _ := sk.GetStringValue("QuietUninstallString")
			estSize, _, sizeErr := sk.GetIntegerValue("EstimatedSize")
			sk.Close()

			name = strings.TrimSpace(name)
			ver = strings.TrimSpace(ver)
			if name == "" {
				continue
			}
			dedupKey := strings.ToLower(name) + "|" + ver + "|" + r.scope
			if seen[dedupKey] {
				continue
			}
			seen[dedupKey] = true

			var productCode string
			if strings.HasPrefix(sub, "{") && strings.HasSuffix(sub, "}") && len(sub) >= 38 {
				productCode = sub
			}
			var sizeKB int64
			if sizeErr == nil && estSize > 0 {
				sizeKB = int64(estSize)
			}

			pkgs = append(pkgs, PackageInfo{
				Name:                 name,
				Version:              ver,
				Ecosystem:            "Windows",
				Source:               "registry",
				Publisher:            strings.TrimSpace(publisher),
				InstallDate:          strings.TrimSpace(installDate),
				InstallLocation:      strings.TrimSpace(installLoc),
				UninstallString:      strings.TrimSpace(uninst),
				QuietUninstallString: strings.TrimSpace(quietUninst),
				ProductCode:          productCode,
				SizeKB:               sizeKB,
				Scope:                r.scope,
				PackageID:            name,
			})
		}
	}
	return pkgs
}
