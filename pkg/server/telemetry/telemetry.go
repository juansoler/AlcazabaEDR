package telemetry

import (
	"context"
	"fmt"
	"os"
	"time"

	"sentinel/pkg/server/telemetry/elastic"
	"sentinel/pkg/server/telemetry/providers"
)

type Service struct {
	elasticProvider    *providers.ElasticProvider
	clickHouseProvider *providers.ClickHouseProvider
}

func NewService() (*Service, error) {
	svc := &Service{}

	if os.Getenv("ELASTICSEARCH_ENABLED") == "true" {
		cfg := elastic.NewConfig()
		client, err := elastic.NewClient(cfg)
		if err != nil {
			return nil, fmt.Errorf("failed to create elastic client: %w", err)
		}
		svc.elasticProvider = providers.NewElasticProvider(client)
	}

	return svc, nil
}

func (s *Service) SearchEvents(ctx context.Context, query providers.SearchQuery) ([]providers.TelemetryEvent, error) {
	if query.Limit == 0 {
		query.Limit = 100
	}

	if s.elasticProvider != nil && shouldSearchProvider(query.Providers, "elastic") {
		events, err := s.elasticProvider.SearchEvents(ctx, query)
		if err != nil {
			return nil, fmt.Errorf("elastic search: %w", err)
		}
		return events, nil
	}

	return nil, fmt.Errorf("no provider available for search")
}

func (s *Service) GetHostTimeline(ctx context.Context, hostID string, tr providers.TimeRange) ([]providers.TelemetryEvent, error) {
	if s.elasticProvider != nil {
		return s.elasticProvider.GetHostEvents(ctx, hostID, tr)
	}
	return nil, fmt.Errorf("no provider available")
}

func (s *Service) GetHosts(ctx context.Context) ([]providers.Host, error) {
	if s.elasticProvider != nil {
		return s.elasticProvider.GetHosts(ctx)
	}
	return nil, fmt.Errorf("no provider available")
}

func (s *Service) GetSecurityAlerts(ctx context.Context, tr providers.TimeRange) ([]providers.SecurityAlert, error) {
	if s.elasticProvider != nil {
		return s.elasticProvider.GetSecurityAlerts(ctx, tr)
	}
	return nil, fmt.Errorf("no provider available")
}

func (s *Service) Health(ctx context.Context) map[string]string {
	status := make(map[string]string)

	if s.elasticProvider != nil {
		if err := s.elasticProvider.Health(ctx); err != nil {
			status["elastic"] = "unhealthy: " + err.Error()
		} else {
			status["elastic"] = "healthy"
		}
	} else {
		status["elastic"] = "disabled"
	}

	status["clickhouse"] = "disabled"

	return status
}

func shouldSearchProvider(providers []string, target string) bool {
	if len(providers) == 0 {
		return true
	}
	for _, p := range providers {
		if p == target || p == "all" {
			return true
		}
	}
	return false
}

func NewDefaultTimeRange(minutes int) providers.TimeRange {
	return providers.TimeRange{
		From: time.Now().Add(-time.Duration(minutes) * time.Minute),
		To:   time.Now(),
	}
}
