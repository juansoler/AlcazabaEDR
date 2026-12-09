//go:build !windows && !linux

package livequery

func collectUsers() []map[string]interface{}        { return nil }
func collectStartupItems() []map[string]interface{} { return nil }
