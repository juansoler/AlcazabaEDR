package main

import (
	"encoding/json"
	"testing"

	"sentinel/pkg/server/storage"
)

// GetAlertDetails reports the techniques of a stored alert; an alert stored
// before the metadata carried them still reports them, derived from its tags.
func TestAlertMITREMetadata_DerivesTechniquesFromTags(t *testing.T) {
	meta, err := json.Marshal(map[string]interface{}{
		"tags":       []string{"attack.execution", "attack.t1204.002"},
		"indicators": []string{"5f1b2d3c"},
	})
	if err != nil {
		t.Fatal(err)
	}
	record := &storage.AlertRecord{MetadataJSON: string(meta)}

	tags, techniques, indicators := alertMITREMetadata(record)
	if len(indicators) != 1 || indicators[0] != "5f1b2d3c" {
		t.Fatalf("indicators = %v", indicators)
	}
	if len(techniques) != 1 || techniques[0] != "T1204.002 - Malicious File" {
		t.Fatalf("techniques = %v", techniques)
	}
	if len(tags) != 2 {
		t.Fatalf("tags = %v", tags)
	}
}

func TestAlertMITREMetadata_KeepsStoredTechniques(t *testing.T) {
	meta, err := json.Marshal(map[string]interface{}{
		"tags":             []string{"attack.t1486"},
		"mitre_techniques": []string{"T1486 - Data Encrypted for Impact"},
	})
	if err != nil {
		t.Fatal(err)
	}
	record := &storage.AlertRecord{MetadataJSON: string(meta)}

	_, techniques, _ := alertMITREMetadata(record)
	if len(techniques) != 1 || techniques[0] != "T1486 - Data Encrypted for Impact" {
		t.Fatalf("techniques = %v", techniques)
	}
}

func TestAlertMITREMetadata_EmptyMetadata(t *testing.T) {
	record := &storage.AlertRecord{}
	tags, techniques, indicators := alertMITREMetadata(record)
	if tags != nil || techniques != nil || indicators != nil {
		t.Fatalf("tags=%v techniques=%v indicators=%v", tags, techniques, indicators)
	}
}
