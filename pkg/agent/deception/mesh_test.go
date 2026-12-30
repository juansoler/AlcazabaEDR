package deception

import (
	"os"
	"strings"
	"testing"
)

func TestDeployAndRemoveDecoy_SyntheticZeroRealCreds(t *testing.T) {
	dir := t.TempDir()
	m, err := DeployDecoy(dir, "d1", "aws_honeytoken", "test-seed")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(m.Path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "SYNTHETIC HONEYTOKEN") || !strings.Contains(string(raw), m.TokenID) {
		t.Fatalf("unexpected decoy content: %s", string(raw))
	}
	if err := RemoveDecoy(m); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(m.Path); !os.IsNotExist(err) {
		t.Fatal("expected decoy file to be removed")
	}
}
