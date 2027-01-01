package dlp

import (
	"strings"
	"testing"
)

func TestDLP_MasksSensitiveValuesAndValidatesChecksums(t *testing.T) {
	rawAWS := "AKIA" + "IOSFODNN7EXAMPLE"
	rawPEM := "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAK..."
	sample := "key=" + rawAWS + " card=4532015112830366 dni=12345678Z " + rawPEM

	findings := ScanText(sample)
	if len(findings) != 4 {
		t.Fatalf("expected 4 DLP findings (aws, cc, dni, pem), got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if strings.Contains(f.Preview, rawAWS) || strings.Contains(f.Preview, "4532015112830366") || strings.Contains(f.Preview, "12345678Z") {
			t.Fatalf("DLP leaked raw secret in preview: %+v", f)
		}
	}

	// Invalid Luhn must not false-positive.
	if got := ScanText("ref=4532015112830367"); len(got) != 0 {
		t.Fatalf("expected invalid Luhn to be ignored, got %+v", got)
	}
}
