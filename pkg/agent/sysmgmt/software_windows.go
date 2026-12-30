//go:build windows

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

func findWinget() (string, error) {
	if p, err := exec.LookPath("winget"); err == nil {
		return p, nil
	}
	matches, _ := filepath.Glob(`C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*\winget.exe`)
	if len(matches) > 0 {
		return matches[len(matches)-1], nil
	}
	return "", errors.New("winget is not installed on this endpoint")
}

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

// ExecuteSoftware runs install, update, or uninstall on Windows via winget, choco, custom MSI/EXE, or registry uninstaller.
func ExecuteSoftware(ctx context.Context, req SoftwareRequest) SoftwareResult {
	start := time.Now()
	op := strings.ToLower(strings.TrimSpace(req.Operation))
	provider := strings.ToLower(strings.TrimSpace(req.Provider))
	if provider == "" || provider == "auto" {
		switch {
		case req.DownloadURL != "":
			provider = "custom"
		case op == "uninstall" && (req.ProductCode != "" || req.UninstallString != "") && req.PackageID == "":
			provider = "registry"
		default:
			provider = "winget"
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

	switch provider {
	case "winget":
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
		wingetExe, err := findWinget()
		if err != nil {
			res.Output = err.Error()
			res.ExitCode = -1
			return res
		}
		var args []string
		switch op {
		case "install":
			args = []string{"install", "--id", req.PackageID, "--exact", "--silent", "--accept-package-agreements", "--accept-source-agreements"}
			if req.Version != "" {
				args = append(args, "--version", req.Version)
			}
		case "update":
			args = []string{"upgrade", "--id", req.PackageID, "--exact", "--silent", "--accept-package-agreements", "--accept-source-agreements"}
			if req.Version != "" {
				args = append(args, "--version", req.Version)
			}
		case "uninstall":
			args = []string{"uninstall", "--id", req.PackageID, "--exact", "--silent", "--accept-source-agreements"}
		}
		code, out, runErr := runCommandCapture(ctx, wingetExe, args)
		res.ExitCode = code
		res.Output = out
		res.Success = runErr == nil
		if !res.Success && res.Output == "" {
			res.Output = runErr.Error()
		}
		return res

	case "choco":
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
		chocoExe, err := exec.LookPath("choco")
		if err != nil {
			res.Output = "chocolatey (choco) is not installed on this endpoint"
			res.ExitCode = -1
			return res
		}
		var args []string
		switch op {
		case "install":
			args = []string{"install", req.PackageID, "-y", "--no-progress"}
			if req.Version != "" {
				args = append(args, "--version", req.Version)
			}
		case "update":
			args = []string{"upgrade", req.PackageID, "-y", "--no-progress"}
			if req.Version != "" {
				args = append(args, "--version", req.Version)
			}
		case "uninstall":
			args = []string{"uninstall", req.PackageID, "-y", "--no-progress"}
		}
		code, out, runErr := runCommandCapture(ctx, chocoExe, args)
		res.ExitCode = code
		res.Output = out
		res.Success = runErr == nil
		if !res.Success && res.Output == "" {
			res.Output = runErr.Error()
		}
		return res

	case "custom", "msi":
		if op == "uninstall" && (req.ProductCode != "" || req.UninstallString != "") && req.DownloadURL == "" {
			return runWindowsRegistryUninstall(ctx, req, res)
		}
		tmpPath, err := DownloadAndVerifyInstallerForServer(ctx, req.DownloadURL, req.TrustedServerURL, req.APIKey, req.FileName, req.SHA256)
		if err != nil {
			res.Output = err.Error()
			res.ExitCode = -1
			return res
		}
		defer os.Remove(tmpPath)

		silentArgs, err := ValidateSilentArgs(req.SilentArgs)
		if err != nil {
			res.Output = err.Error()
			res.ExitCode = -1
			return res
		}

		ext := strings.ToLower(filepath.Ext(tmpPath))
		var exe string
		var args []string
		switch ext {
		case ".msi":
			exe = "msiexec.exe"
			if op == "uninstall" {
				args = []string{"/x", tmpPath, "/qn", "/norestart"}
			} else {
				args = []string{"/i", tmpPath, "/qn", "/norestart"}
			}
			args = append(args, silentArgs...)
		case ".exe":
			exe = tmpPath
			if len(silentArgs) > 0 {
				args = silentArgs
			} else {
				args = []string{"/S"}
			}
		default:
			res.Output = fmt.Sprintf("unsupported Windows installer extension %q", ext)
			res.ExitCode = -1
			return res
		}

		code, out, runErr := runCommandCapture(ctx, exe, args)
		res.ExitCode = code
		res.Output = out
		res.Success = runErr == nil
		if res.Success && res.Output == "" {
			res.Output = fmt.Sprintf("%s completed successfully (exit code 0)", filepath.Base(tmpPath))
		} else if !res.Success && res.Output == "" {
			res.Output = runErr.Error()
		}
		return res

	case "registry":
		if op != "uninstall" {
			res.Output = "registry provider only supports uninstall"
			res.ExitCode = -1
			return res
		}
		return runWindowsRegistryUninstall(ctx, req, res)

	default:
		res.Output = fmt.Sprintf("unsupported Windows software provider %q", provider)
		res.ExitCode = -1
		return res
	}
}

func runWindowsRegistryUninstall(ctx context.Context, req SoftwareRequest, res SoftwareResult) SoftwareResult {
	guid := strings.TrimSpace(req.ProductCode)
	if guid == "" && req.UninstallString != "" {
		guid = ExtractGUID(req.UninstallString)
	}
	if ValidateGUID(guid) {
		code, out, runErr := runCommandCapture(ctx, "msiexec.exe", []string{"/x", guid, "/qn", "/norestart"})
		res.ExitCode = code
		res.Output = out
		res.Success = runErr == nil
		if res.Success && res.Output == "" {
			res.Output = fmt.Sprintf("uninstalled MSI product %s", guid)
		} else if !res.Success && res.Output == "" {
			res.Output = runErr.Error()
		}
		return res
	}

	if req.UninstallString == "" {
		res.Output = "uninstall_string or product_code is required for registry uninstall"
		res.ExitCode = -1
		return res
	}

	exe, args, err := ParseCommandLineArgs(req.UninstallString)
	if err != nil {
		res.Output = err.Error()
		res.ExitCode = -1
		return res
	}
	if silentArgs, err := ValidateSilentArgs(req.SilentArgs); err == nil && len(silentArgs) > 0 {
		args = append(args, silentArgs...)
	} else if len(args) == 0 {
		args = []string{"/S"}
	}

	code, out, runErr := runCommandCapture(ctx, exe, args)
	res.ExitCode = code
	res.Output = out
	res.Success = runErr == nil
	if res.Success && res.Output == "" {
		res.Output = fmt.Sprintf("uninstalled via %s", filepath.Base(exe))
	} else if !res.Success && res.Output == "" {
		res.Output = runErr.Error()
	}
	return res
}
