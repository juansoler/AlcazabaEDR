package trust

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
)

func TestSelectLeafCodeSigningCert_SkipsCAsAndTSA(t *testing.T) {
	certs := []*x509.Certificate{
		{
			Subject: pkix.Name{CommonName: "AAA Certificate Services"},
			IsCA:    true,
		},
		{
			Subject: pkix.Name{CommonName: "Sectigo Public Code Signing CA E36"},
			IsCA:    true,
		},
		{
			Subject:     pkix.Name{CommonName: "DigiCert Timestamp 2024"},
			IsCA:        false,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		},
		{
			Subject:     pkix.Name{CommonName: "Ghisler Software GmbH"},
			IsCA:        false,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		},
	}

	leaf := SelectLeafCodeSigningCert(certs)
	if leaf == nil || leaf.Subject.CommonName != "Ghisler Software GmbH" {
		t.Fatalf("expected leaf cert 'Ghisler Software GmbH', got %+v", leaf)
	}

	for _, ca := range []string{
		"AAA Certificate Services",
		"GlobalSign GCC R45 EV CodeSigning CA 2020",
		"Sectigo Public Code Signing CA E36",
	} {
		if !IsCertificateAuthorityName(ca) {
			t.Fatalf("expected %q to be detected as CA", ca)
		}
	}
	if IsCertificateAuthorityName("Ghisler Software GmbH") {
		t.Fatalf("did not expect real vendor to be flagged as CA")
	}
}
