package providers

import (
	"context"
	"fmt"
	"time"
)

type ClickHouseProvider struct{}

func NewClickHouseProvider() *ClickHouseProvider {
	return &ClickHouseProvider{}
}

func (p *ClickHouseProvider) SearchEvents(ctx context.Context, query SearchQuery) ([]TelemetryEvent, error) {
	return nil, fmt.Errorf("clickhouse provider not implemented yet")
}

func (p *ClickHouseProvider) GetHostEvents(ctx context.Context, hostID string, tr TimeRange) ([]TelemetryEvent, error) {
	return nil, fmt.Errorf("clickhouse provider not implemented yet")
}

func (p *ClickHouseProvider) GetProcessEvents(ctx context.Context, hostID string, tr TimeRange) ([]ProcessEvent, error) {
	return nil, fmt.Errorf("clickhouse provider not implemented yet")
}

func (p *ClickHouseProvider) GetNetworkEvents(ctx context.Context, hostID string, tr TimeRange) ([]NetworkEvent, error) {
	return nil, fmt.Errorf("clickhouse provider not implemented yet")
}

func (p *ClickHouseProvider) GetAuthEvents(ctx context.Context, hostID string, tr TimeRange) ([]AuthEvent, error) {
	return nil, fmt.Errorf("clickhouse provider not implemented yet")
}

func (p *ClickHouseProvider) GetSecurityAlerts(ctx context.Context, tr TimeRange) ([]SecurityAlert, error) {
	return nil, fmt.Errorf("clickhouse provider not implemented yet")
}

func (p *ClickHouseProvider) GetHosts(ctx context.Context) ([]Host, error) {
	return nil, fmt.Errorf("clickhouse provider not implemented yet")
}

func (p *ClickHouseProvider) Health(ctx context.Context) error {
	return fmt.Errorf("clickhouse provider not implemented yet")
}

func (p *ClickHouseProvider) GetEventsInRange(ctx context.Context, hostID string, from, to time.Time) ([]TelemetryEvent, error) {
	return nil, fmt.Errorf("clickhouse provider not implemented yet")
}

func (p *ClickHouseProvider) GetAlertsByHost(ctx context.Context, hostID string, tr TimeRange) ([]SecurityAlert, error) {
	return nil, fmt.Errorf("clickhouse provider not implemented yet")
}
