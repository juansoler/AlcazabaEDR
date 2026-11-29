package main

import (
	"context"
	"encoding/json"

	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/storage"
)

// maxAlertMetadataBytes bounds the evidence document stored with an alert.
// The document is built key by key and the largest values are dropped until
// it fits, so it is always valid JSON and never an arbitrary blob.
const maxAlertMetadataBytes = 4096

// alertSink persists detection alerts in ClickHouse. It is the bridge
// between the detection package and the storage layer.
type alertSink struct {
	chClient *storage.ClickHouseClient
}

func (s alertSink) PersistAlert(ctx context.Context, alert *detection.Alert) error {
	return s.chClient.StoreAlert(ctx, alertRecord(alert))
}

// alertRecord maps a detection alert to its stored form. Every field of the
// alert that says where it came from is kept.
func alertRecord(alert *detection.Alert) *storage.AlertRecord {
	status := alert.Status
	if status == "" {
		status = "new"
	}
	eventDataJSON := ""
	if alert.EventData != nil {
		if data, err := json.Marshal(alert.EventData); err == nil {
			eventDataJSON = string(data)
		}
	}
	return &storage.AlertRecord{
		AlertID:         alert.ID,
		HostID:          alert.HostID,
		Severity:        alert.Severity,
		Title:           alert.RuleTitle,
		Description:     alert.Description,
		DetectionType:   alert.DetectionType,
		RuleID:          alert.RuleID,
		Score:           int32(alert.Score),
		Timestamp:       alert.Timestamp,
		Status:          status,
		EventID:         alert.EventID,
		DetectionMethod: alert.DetectionMethod,
		RulesVersion:    alert.RulesVersion,
		Source:          alert.Source,
		Engine:          alert.Engine,
		EngineVersion:   alert.EngineVersion,
		IOCType:         alert.IOCType,
		IOCValue:        alert.IOCValue,
		MetadataJSON:    boundedMetadata(alert),
		EventDataJSON:   eventDataJSON,
	}
}

// boundedMetadata renders the evidence of an alert (factors, indicators,
// score breakdown) as a small JSON document. Keys are dropped, largest
// first, until the document fits the limit.
func boundedMetadata(alert *detection.Alert) string {
	meta := map[string]interface{}{}
	put := func(key string, value interface{}) {
		switch v := value.(type) {
		case nil:
		case []string:
			if len(v) > 0 {
				meta[key] = v
			}
		default:
			meta[key] = value
		}
	}

	put("tags", alert.Tags)
	put("indicators", alert.Indicators)
	put("false_positives", alert.FalsePositives)
	if alert.ScoreBreakdown != nil {
		put("score_breakdown", alert.ScoreBreakdown)
	}
	// The event data of an alert carries the evidence the engine attached:
	// the heuristic factors, the correlation group, the matched indicator.
	for _, key := range []string{"factors", "correlation_id", "ip", "ioc", "matched_field"} {
		if value, ok := alert.EventData[key]; ok {
			put(key, value)
		}
	}

	data, err := json.Marshal(meta)
	if err != nil {
		return "{}"
	}
	for len(data) > maxAlertMetadataBytes && len(meta) > 0 {
		delete(meta, largestKey(meta))
		if data, err = json.Marshal(meta); err != nil {
			return "{}"
		}
	}
	return string(data)
}

// largestKey returns the key whose serialized value is the largest.
func largestKey(meta map[string]interface{}) string {
	largest, largestSize := "", -1
	for key, value := range meta {
		encoded, err := json.Marshal(value)
		if err != nil {
			continue
		}
		if len(encoded) > largestSize {
			largest, largestSize = key, len(encoded)
		}
	}
	return largest
}
