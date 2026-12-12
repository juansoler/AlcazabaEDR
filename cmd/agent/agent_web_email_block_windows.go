//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows/registry"
)

var refreshGroupPolicyFn = platformRefreshGroupPolicy

func platformRefreshGroupPolicy() {
	proc := syscall.NewLazyDLL("userenv.dll").NewProc("RefreshPolicyEx")
	if proc.Find() != nil {
		return
	}
	go func() {
		_, _, _ = proc.Call(1, 0)
		_, _, _ = proc.Call(0, 0)
	}()
}

func defaultHostsFilePath() string {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	return filepath.Join(sysRoot, "System32", "drivers", "etc", "hosts")
}

func platformFlushDNSCache() {
	_ = exec.Command("ipconfig", "/flushdns").Run()
}

// platformSyncBrowserBlocklist writes blocked domains and exact URLs into the
// native Chrome and Edge URLBlocklist enterprise policy registry keys so DoH
// cannot bypass hosts-file sinkholing.
func platformSyncBrowserBlocklist(domains []string, urls []string) {
	entries := make([]string, 0, len(domains)+len(urls))
	seen := make(map[string]bool)
	for _, u := range urls {
		if u != "" && !seen[u] {
			seen[u] = true
			entries = append(entries, u)
		}
	}
	for _, d := range domains {
		if d != "" && !seen[d] {
			seen[d] = true
			entries = append(entries, d)
		}
	}
	if len(entries) > 1000 {
		entries = entries[:1000]
	}

	policyPaths := []string{
		`SOFTWARE\Policies\Google\Chrome\URLBlocklist`,
		`SOFTWARE\Policies\Microsoft\Edge\URLBlocklist`,
		`SOFTWARE\Policies\BraveSoftware\Brave\URLBlocklist`,
	}

	for _, regPath := range policyPaths {
		if len(entries) == 0 {
			_ = registry.DeleteKey(registry.LOCAL_MACHINE, regPath)
			_ = registry.DeleteKey(registry.CURRENT_USER, regPath)
			continue
		}
		k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, regPath, registry.ALL_ACCESS)
		if err != nil {
			k, _, err = registry.CreateKey(registry.CURRENT_USER, regPath, registry.ALL_ACCESS)
			if err != nil {
				continue
			}
		}
		if names, rErr := k.ReadValueNames(-1); rErr == nil {
			for _, name := range names {
				_ = k.DeleteValue(name)
			}
		}
		for i, val := range entries {
			_ = k.SetStringValue(fmt.Sprintf("%d", i+1), val)
		}
		_ = k.Close()
	}
	refreshGroupPolicyFn()
}
