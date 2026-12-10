//go:build windows

package sysmgmt

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func serviceStateString(st svc.State) string {
	switch st {
	case svc.Running:
		return "running"
	case svc.Stopped:
		return "stopped"
	case svc.Paused:
		return "paused"
	default:
		return "pending"
	}
}

func startTypeString(st uint32) string {
	switch st {
	case mgr.StartAutomatic:
		return "auto"
	case mgr.StartManual:
		return "manual"
	case mgr.StartDisabled:
		return "disabled"
	default:
		return "manual"
	}
}

// ListServices enumerates Windows services via the Service Control Manager.
func ListServices(_ context.Context) ([]ServiceInfo, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, fmt.Errorf("connect SCM: %w", err)
	}
	defer m.Disconnect()

	names, err := m.ListServices()
	if err != nil {
		return nil, fmt.Errorf("list services: %w", err)
	}

	services := make([]ServiceInfo, 0, len(names))
	for _, name := range names {
		s, err := m.OpenService(name)
		if err != nil {
			continue
		}
		info := ServiceInfo{
			Name:        name,
			DisplayName: name,
			Status:      "unknown",
			StartType:   "manual",
		}
		if st, err := s.Query(); err == nil {
			info.Status = serviceStateString(st.State)
			info.PID = st.ProcessId
		}
		if cfg, err := s.Config(); err == nil {
			if cfg.DisplayName != "" {
				info.DisplayName = cfg.DisplayName
			}
			info.StartType = startTypeString(cfg.StartType)
			info.Description = cfg.Description
		}
		s.Close()
		services = append(services, info)
	}

	sort.Slice(services, func(i, j int) bool {
		return strings.ToLower(services[i].Name) < strings.ToLower(services[j].Name)
	})
	return services, nil
}

// ControlService starts, stops, or restarts a Windows service.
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

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("open service %q: %w", name, err)
	}
	defer s.Close()

	stopAndWait := func() error {
		st, err := s.Query()
		if err == nil && st.State == svc.Stopped {
			return nil
		}
		if _, err := s.Control(svc.Stop); err != nil {
			return fmt.Errorf("stop %q: %w", name, err)
		}
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			st, err := s.Query()
			if err == nil && st.State == svc.Stopped {
				return nil
			}
			time.Sleep(300 * time.Millisecond)
		}
		return fmt.Errorf("timeout waiting for %q to stop", name)
	}

	startAndWait := func() error {
		st, err := s.Query()
		if err == nil && st.State == svc.Running {
			return nil
		}
		if err := s.Start(); err != nil {
			return fmt.Errorf("start %q: %w", name, err)
		}
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			st, err := s.Query()
			if err == nil && st.State == svc.Running {
				return nil
			}
			time.Sleep(300 * time.Millisecond)
		}
		return fmt.Errorf("timeout waiting for %q to start", name)
	}

	switch action {
	case "start":
		return startAndWait()
	case "stop":
		return stopAndWait()
	case "restart":
		if err := stopAndWait(); err != nil {
			return err
		}
		return startAndWait()
	}
	return nil
}
