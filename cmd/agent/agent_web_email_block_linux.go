//go:build !windows

package main

import "os/exec"

func defaultHostsFilePath() string {
	return "/etc/hosts"
}

func platformFlushDNSCache() {
	_ = exec.Command("resolvectl", "flush-caches").Run()
}

func platformSyncBrowserBlocklist([]string, []string) {}
