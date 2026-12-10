//go:build linux

package sysmgmt

import (
	"context"
	"fmt"
	"strings"
)

// ExecutePower schedules or cancels a Linux reboot or shutdown.
func ExecutePower(ctx context.Context, req PowerRequest) (string, error) {
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "cancel" {
		out, err := runControlledCombinedOutput(ctx, "shutdown", []string{"-c"})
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
	// Linux `shutdown` accepts +minutes (minimum +1 minute).
	mins := (delay + 59) / 60
	if mins < 1 {
		mins = 1
	}

	msg := SanitizePowerMessage(req.Message)
	if msg == "" {
		msg = "Sentinel EDR: power operation initiated by administrator"
	}

	var flag string
	switch action {
	case "reboot":
		flag = "-r"
	case "shutdown":
		flag = "-h"
	default:
		return "", fmt.Errorf("unsupported power action %q", req.Action)
	}

	timeArg := fmt.Sprintf("+%d", mins)
	out, err := runControlledCombinedOutput(ctx, "shutdown", []string{flag, timeArg, msg})
	if err != nil {
		return "", fmt.Errorf("power %s failed: %v (%s)", action, err, TruncateOutput(out, 1024))
	}
	return fmt.Sprintf("%s scheduled in %d minute(s)", action, mins), nil
}
