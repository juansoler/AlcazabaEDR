package main

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/pipeline"
	"sentinel/pkg/server/storage/postgres"
)

type postgresUEBAStore struct {
	pg *postgres.Client
}

func (s postgresUEBAStore) SaveHourlyBaseline(ctx context.Context, b pipeline.HourlyBaselineBucket) error {
	return s.pg.UpsertHourlyBaseline(ctx, postgres.HourlyBaselineRow{
		HostID:       b.HostID,
		IsWeekend:    b.IsWeekend,
		HourOfDay:    b.HourOfDay,
		MetricName:   b.MetricName,
		SampleCount:  b.SampleCount,
		EWMAMean:     b.EWMAMean,
		EWMAVariance: b.EWMAVariance,
		P95Estimate:  b.P95Estimate,
		UpdatedAt:    b.UpdatedAt,
	})
}

func (s postgresUEBAStore) SaveProcessLineage(ctx context.Context, hostID string, l pipeline.LineageEntry) error {
	return s.pg.UpsertProcessLineage(ctx, postgres.ProcessLineageRow{
		HostID:      hostID,
		ParentImage: l.ParentImage,
		ChildImage:  l.ChildImage,
		SeenCount:   l.SeenCount,
		FirstSeen:   l.FirstSeen,
		LastSeen:    l.LastSeen,
	})
}

func (s postgresUEBAStore) SaveKnownBinary(ctx context.Context, hostID string, b pipeline.KnownBinaryEntry) error {
	return s.pg.UpsertKnownBinary(ctx, postgres.KnownBinaryRow{
		HostID:      hostID,
		SHA256:      b.SHA256,
		FirstPath:   b.FirstPath,
		Signer:      b.Signer,
		SignedValid: b.SignedValid,
		SeenCount:   b.SeenCount,
		FirstSeen:   b.FirstSeen,
		LastSeen:    b.LastSeen,
	})
}

func (s postgresUEBAStore) LoadHourlyBaselines(ctx context.Context) ([]pipeline.HourlyBaselineBucket, error) {
	rows, err := s.pg.LoadHourlyBaselines(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]pipeline.HourlyBaselineBucket, 0, len(rows))
	for _, r := range rows {
		out = append(out, pipeline.HourlyBaselineBucket{
			HostID:       r.HostID,
			IsWeekend:    r.IsWeekend,
			HourOfDay:    r.HourOfDay,
			MetricName:   r.MetricName,
			SampleCount:  r.SampleCount,
			EWMAMean:     r.EWMAMean,
			EWMAVariance: r.EWMAVariance,
			P95Estimate:  r.P95Estimate,
			UpdatedAt:    r.UpdatedAt,
		})
	}
	return out, nil
}

func (s postgresUEBAStore) LoadProcessLineage(ctx context.Context) (map[string][]pipeline.LineageEntry, error) {
	rows, err := s.pg.LoadProcessLineage(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]pipeline.LineageEntry)
	for _, r := range rows {
		out[r.HostID] = append(out[r.HostID], pipeline.LineageEntry{
			ParentImage: r.ParentImage,
			ChildImage:  r.ChildImage,
			SeenCount:   r.SeenCount,
			FirstSeen:   r.FirstSeen,
			LastSeen:    r.LastSeen,
		})
	}
	return out, nil
}

func (s postgresUEBAStore) LoadKnownBinaries(ctx context.Context) (map[string][]pipeline.KnownBinaryEntry, error) {
	rows, err := s.pg.LoadKnownBinaries(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]pipeline.KnownBinaryEntry)
	for _, r := range rows {
		out[r.HostID] = append(out[r.HostID], pipeline.KnownBinaryEntry{
			SHA256:      r.SHA256,
			FirstPath:   r.FirstPath,
			Signer:      r.Signer,
			SignedValid: r.SignedValid,
			SeenCount:   r.SeenCount,
			FirstSeen:   r.FirstSeen,
			LastSeen:    r.LastSeen,
		})
	}
	return out, nil
}

// UEBAServer exposes REST endpoints for host behavioral baselines and lineage.
type UEBAServer struct {
	engine *pipeline.UEBAEngine
}

func NewUEBAServer(engine *pipeline.UEBAEngine) *UEBAServer {
	return &UEBAServer{engine: engine}
}

func (us *UEBAServer) SetupRoutes(router *gin.RouterGroup) {
	if us == nil || us.engine == nil {
		return
	}
	router.GET("/ueba/hosts/:host_id", us.GetHostProfile)
	router.GET("/ueba/summary", us.GetSummary)
}

func (us *UEBAServer) GetHostProfile(c *gin.Context) {
	hostID := c.Param("host_id")
	c.JSON(http.StatusOK, us.engine.GetHostProfile(hostID))
}

func (us *UEBAServer) GetSummary(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"hosts": us.engine.Summary()})
}
