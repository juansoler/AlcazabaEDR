//go:build windows

package sysmgmt

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// ExecutePower schedules or cancels a Windows reboot or shutdown.
func ExecutePower(ctx context.Context, req PowerRequest) (string, error) {
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "cancel" {
		out, err := runControlledCombinedOutput(ctx, "shutdown.exe", []string{"/a"})
		if err != nil {
			return "", fmt.Errorf("cancel shutdown failed: %v (%s)", err, TruncateOutput(out, 1024))
		}
		return "scheduled shutdown/reboot cancelled", nil
	}

	delay := req.DelaySeconds
	if delay == 0 {
		delay = 30
	}
	if delay < 5 {
		delay = 5
	}
	if delay > 3600 {
		delay = 3600
	}

	msg := SanitizePowerMessage(req.Message)
	if msg == "" {
		msg = "Sentinel EDR: operación de energía iniciada por el administrador"
	}

	var flag string
	switch action {
	case "reboot":
		flag = "/r"
	case "shutdown":
		flag = "/s"
	default:
		return "", fmt.Errorf("unsupported power action %q", req.Action)
	}

	args := []string{flag, "/t", strconv.Itoa(delay), "/c", msg}
	out, err := runControlledCombinedOutput(ctx, "shutdown.exe", args)
	if err != nil {
		return "", fmt.Errorf("power %s failed: %v (%s)", action, err, TruncateOutput(out, 1024))
	}
	return fmt.Sprintf("%s scheduled in %d seconds", action, delay), nil
}
