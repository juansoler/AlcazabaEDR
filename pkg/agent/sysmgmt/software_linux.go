//go:build linux

package sysmgmt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func runCommandCapture(ctx context.Context, exe string, args []string, extraEnv ...string) (int, string, error) {
	out, err := runControlledCombinedOutput(ctx, exe, args, extraEnv...)
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return exitCode, TruncateOutput(out, defaultOutputLimit), err
}

func detectLinuxPkgManager() string {
	for _, mgr := range []string{"apt-get", "dnf", "yum", "apk", "snap"} {
		if _, err := exec.LookPath(mgr); err == nil {
			if mgr == "apt-get" {
				return "apt"
			}
			return mgr
		}
	}
	return ""
}

// ExecuteSoftware runs install, update, or uninstall on Linux via apt, dnf, yum, apk, snap, or custom deb/rpm.
func ExecuteSoftware(ctx context.Context, req SoftwareRequest) SoftwareResult {
	start := time.Now()
	op := strings.ToLower(strings.TrimSpace(req.Operation))
	provider := strings.ToLower(strings.TrimSpace(req.Provider))
	if provider == "" || provider == "auto" {
		if req.DownloadURL != "" {
			provider = "custom"
		} else {
			provider = detectLinuxPkgManager()
		}
	}

	pkgLabel := req.PackageName
	if pkgLabel == "" {
		pkgLabel = req.PackageID
	}
	if pkgLabel == "" {
		pkgLabel = req.FileName
	}

	res := SoftwareResult{
		Provider:  provider,
		Operation: op,
		Package:   pkgLabel,
	}
	defer func() {
		res.DurationMs = time.Since(start).Milliseconds()
	}()

	switch op {
	case "install", "update", "uninstall":
	default:
		res.Output = fmt.Sprintf("unsupported operation %q", req.Operation)
		res.ExitCode = -1
		return res
	}

	if provider == "custom" {
		if op == "uninstall" && req.DownloadURL == "" {
			provider = detectLinuxPkgManager()
		} else {
			tmpPath, err := DownloadAndVerifyInstallerForServer(ctx, req.DownloadURL, req.TrustedServerURL, req.APIKey, req.FileName, req.SHA256)
			if err != nil {
				res.Output = err.Error()
				res.ExitCode = -1
				return res
			}
			defer os.Remove(tmpPath)

			ext := strings.ToLower(filepath.Ext(tmpPath))
			var code int
			var out string
			var runErr error
			switch ext {
			case ".deb":
				code, out, runErr = runCommandCapture(ctx, "apt-get", []string{"install", "-y", tmpPath}, "DEBIAN_FRONTEND=noninteractive")
			case ".rpm":
				if _, err := exec.LookPath("dnf"); err == nil {
					code, out, runErr = runCommandCapture(ctx, "dnf", []string{"install", "-y", tmpPath})
				} else {
					code, out, runErr = runCommandCapture(ctx, "rpm", []string{"-Uvh", tmpPath})
				}
			default:
				res.Output = fmt.Sprintf("unsupported Linux installer extension %q", ext)
				res.ExitCode = -1
				return res
			}
			res.ExitCode = code
			res.Output = out
			res.Success = runErr == nil
			if !res.Success && res.Output == "" {
				res.Output = runErr.Error()
			}
			return res
		}
	}

	if err := ValidatePackageID(req.PackageID); err != nil {
		res.Output = err.Error()
		res.ExitCode = -1
		return res
	}
	if err := ValidateVersion(req.Version); err != nil {
		res.Output = err.Error()
		res.ExitCode = -1
		return res
	}

	pkgSpec := req.PackageID
	if req.Version != "" && (op == "install" || op == "update") {
		switch provider {
		case "apt":
			pkgSpec = req.PackageID + "=" + req.Version
		case "dnf", "yum":
			pkgSpec = req.PackageID + "-" + req.Version
		}
	}

	switch provider {
	case "apt":
		var args []string
		switch op {
		case "install":
			_, _, _ = runCommandCapture(ctx, "apt-get", []string{"update", "-qq"}, "DEBIAN_FRONTEND=noninteractive")
			args = []string{"install", "-y", pkgSpec}
		case "update":
			_, _, _ = runCommandCapture(ctx, "apt-get", []string{"update", "-qq"}, "DEBIAN_FRONTEND=noninteractive")
			args = []string{"install", "--only-upgrade", "-y", pkgSpec}
		case "uninstall":
			args = []string{"remove", "-y", req.PackageID}
		}
		code, out, runErr := runCommandCapture(ctx, "apt-get", args, "DEBIAN_FRONTEND=noninteractive")
		res.ExitCode = code
		res.Output = out
		res.Success = runErr == nil
		if !res.Success && res.Output == "" {
			res.Output = runErr.Error()
		}
		return res

	case "dnf", "yum":
		var args []string
		switch op {
		case "install":
			args = []string{"install", "-y", pkgSpec}
		case "update":
			args = []string{"upgrade", "-y", pkgSpec}
		case "uninstall":
			args = []string{"remove", "-y", req.PackageID}
		}
		code, out, runErr := runCommandCapture(ctx, provider, args)
		res.ExitCode = code
		res.Output = out
		res.Success = runErr == nil
		if !res.Success && res.Output == "" {
			res.Output = runErr.Error()
		}
		return res

	case "apk":
		var args []string
		switch op {
		case "install":
			args = []string{"add", "--no-cache", req.PackageID}
		case "update":
			args = []string{"upgrade", "--no-cache", req.PackageID}
		case "uninstall":
			args = []string{"del", req.PackageID}
		}
		code, out, runErr := runCommandCapture(ctx, "apk", args)
		res.ExitCode = code
		res.Output = out
		res.Success = runErr == nil
		if !res.Success && res.Output == "" {
			res.Output = runErr.Error()
		}
		return res

	case "snap":
		var args []string
		switch op {
		case "install":
			args = []string{"install", req.PackageID}
		case "update":
			args = []string{"refresh", req.PackageID}
		case "uninstall":
			args = []string{"remove", req.PackageID}
		}
		code, out, runErr := runCommandCapture(ctx, "snap", args)
		res.ExitCode = code
		res.Output = out
		res.Success = runErr == nil
		if !res.Success && res.Output == "" {
			res.Output = runErr.Error()
		}
		return res

	default:
		res.Output = fmt.Sprintf("unsupported Linux software provider %q", provider)
		res.ExitCode = -1
		return res
	}
}
