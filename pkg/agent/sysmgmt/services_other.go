//go:build !windows && !linux

package sysmgmt

import (
	"context"
	"fmt"
	"runtime"
)

func ListServices(_ context.Context) ([]ServiceInfo, error) {
	return nil, fmt.Errorf("service listing not supported on %s", runtime.GOOS)
}

func ControlService(_ context.Context, _, _ string) error {
	return fmt.Errorf("service control not supported on %s", runtime.GOOS)
}
