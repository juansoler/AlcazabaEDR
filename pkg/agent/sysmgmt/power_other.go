//go:build !windows && !linux

package sysmgmt

import (
	"context"
	"fmt"
	"runtime"
)

func ExecutePower(_ context.Context, _ PowerRequest) (string, error) {
	return "", fmt.Errorf("power control not supported on %s", runtime.GOOS)
}
