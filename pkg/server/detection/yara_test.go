package detection

import (
	"testing"
)

func TestYaraEngine_LoadsRepoRulesAndMatchesEICAR(t *testing.T) {
	eng, err := LoadYaraDir("../../../rules/yara")
	if err != nil {
		t.Fatalf("LoadYaraDir failed: %v", err)
	}
	if eng.RuleCount() == 0 {
		t.Fatal("expected at least 1 YARA rule loaded from rules/yara")
	}

	eicar := []byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`)
	matches := eng.ScanBytes(eicar)
	if len(matches) == 0 {
		t.Fatal("expected EICAR rule to match")
	}

	clean := []byte("hello world, nothing malicious here")
	if got := eng.ScanBytes(clean); len(got) != 0 {
		t.Fatalf("expected no matches on clean bytes, got %+v", got)
	}
}
