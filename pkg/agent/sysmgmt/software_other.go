//go:build !windows && !linux

package sysmgmt

import (
	"context"
	"runtime"
)

func ExecuteSoftware(_ context.Context, req SoftwareRequest) SoftwareResult {
	return SoftwareResult{
		Success:   false,
		Provider:  req.Provider,
		Operation: req.Operation,
		Package:   req.PackageName,
		ExitCode:  -1,
		Output:    "software management not supported on " + runtime.GOOS,
	}
}
