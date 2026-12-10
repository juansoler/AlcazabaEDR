//go:build linux

package sysmgmt

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// ListServices enumerates systemd service units on Linux.
func ListServices(ctx context.Context) ([]ServiceInfo, error) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return nil, fmt.Errorf("systemctl is not available on this endpoint")
	}
	out, err := exec.CommandContext(ctx, "systemctl", "list-units", "--type=service", "--all", "--no-pager", "--no-legend", "--plain").Output()
	if err != nil {
		return nil, fmt.Errorf("systemctl list-units: %w", err)
	}

	var services []ServiceInfo
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		unit := fields[0]
		sub := fields[3]
		status := "stopped"
		switch sub {
		case "running":
			status = "running"
		case "dead", "exited", "failed":
			status = "stopped"
		default:
			status = "pending"
		}
		desc := ""
		if len(fields) > 4 {
			desc = strings.Join(fields[4:], " ")
		}
		services = append(services, ServiceInfo{
			Name:        unit,
			DisplayName: strings.TrimSuffix(unit, ".service"),
			Status:      status,
			StartType:   "auto",
			Description: desc,
		})
	}
	return services, nil
}

// ControlService starts, stops, or restarts a systemd unit.
func ControlService(ctx context.Context, name, action string) error {
	if err := ValidateServiceName(name); err != nil {
		return err
	}
	action = strings.ToLower(strings.TrimSpace(action))
	switch action {
	case "start", "stop", "restart":
	default:
		return fmt.Errorf("unsupported service action %q", action)
	}
	if (action == "stop" || action == "restart") && IsProtectedService(name) {
		return fmt.Errorf("refusing to %s protected service %q", action, name)
	}
	out, err := runControlledCombinedOutput(ctx, "systemctl", []string{action, name})
	if err != nil {
		return fmt.Errorf("systemctl %s %s failed (%v): %s", action, name, err, TruncateOutput(out, 2048))
	}
	return nil
}
