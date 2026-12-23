package main

import (
	"encoding/json"
	"testing"

	"sentinel/pkg/server/storage"
)

// The MITRE tab reads the techniques from the stored metadata.
func TestToAlertResponse_MitreTechniquesFromMetadata(t *testing.T) {
	meta, err := json.Marshal(map[string]interface{}{
		"tags":             []string{"attack.defense_evasion", "attack.t1574.001"},
		"mitre_techniques": []string{"T1574.001 - DLL Search Order Hijacking"},
	})
	if err != nil {
		t.Fatal(err)
	}
	record := storage.AlertRecord{AlertID: "a1", RuleID: "r1", MetadataJSON: string(meta)}

	resp := toAlertResponse(record)
	if len(resp.MitreTechniques) != 1 || resp.MitreTechniques[0] != "T1574.001 - DLL Search Order Hijacking" {
		t.Fatalf("techniques = %v", resp.MitreTechniques)
	}
}

// Alerts stored before the metadata carried the techniques are still
// rendered: the tags name the techniques, the same way the engines do.
func TestToAlertResponse_MitreTechniquesDerivedFromTags(t *testing.T) {
	meta, err := json.Marshal(map[string]interface{}{
		"tags": []string{"attack.impact", "attack.t1486"},
	})
	if err != nil {
		t.Fatal(err)
	}
	record := storage.AlertRecord{AlertID: "a1", RuleID: "r1", MetadataJSON: string(meta)}

	resp := toAlertResponse(record)
	want := "T1486 - Data Encrypted for Impact"
	if len(resp.MitreTechniques) != 1 || resp.MitreTechniques[0] != want {
		t.Fatalf("techniques = %v, want [%s]", resp.MitreTechniques, want)
	}
}

func TestToAlertResponse_MitreTechniquesFromLegacyTags(t *testing.T) {
	// A record whose metadata predates the techniques altogether still
	// renders its techniques from the tags kept in the same document.
	meta, err := json.Marshal(map[string]interface{}{
		"tags": []string{"attack.credential_access", "attack.t1003.001"},
	})
	if err != nil {
		t.Fatal(err)
	}
	record := storage.AlertRecord{AlertID: "a1", RuleID: "r1", MetadataJSON: string(meta)}

	resp := toAlertResponse(record)
	if len(resp.MitreTechniques) != 1 || resp.MitreTechniques[0] != "T1003.001 - LSASS Memory" {
		t.Fatalf("techniques = %v", resp.MitreTechniques)
	}
}

func TestToAlertResponse_EmptyMetadataHasNoTechniques(t *testing.T) {
	record := storage.AlertRecord{AlertID: "a1", RuleID: "r1"}

	resp := toAlertResponse(record)
	if len(resp.MitreTechniques) != 0 {
		t.Fatalf("techniques = %v, want none", resp.MitreTechniques)
	}
}
