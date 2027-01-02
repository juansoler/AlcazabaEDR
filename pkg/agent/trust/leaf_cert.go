package trust

import (
	"crypto/x509"
	"strings"
)

// SelectLeafCodeSigningCert picks the true end-entity (leaf) code-signing
// certificate from a PKCS#7 Authenticode store, ignoring Root/Intermediate CAs
// and timestamping certificates.
func SelectLeafCodeSigningCert(certs []*x509.Certificate) *x509.Certificate {
	var fallback *x509.Certificate
	for _, c := range certs {
		if c == nil || c.IsCA {
			continue
		}
		if IsCertificateAuthorityName(c.Subject.CommonName) {
			continue
		}
		hasCodeSign := false
		hasTimestamp := false
		for _, eku := range c.ExtKeyUsage {
			if eku == x509.ExtKeyUsageCodeSigning {
				hasCodeSign = true
			}
			if eku == x509.ExtKeyUsageTimeStamping {
				hasTimestamp = true
			}
		}
		if hasTimestamp && !hasCodeSign {
			continue
		}
		if hasCodeSign {
			return c
		}
		if fallback == nil {
			fallback = c
		}
	}
	return fallback
}

// IsCertificateAuthorityName heuristically identifies Root/Intermediate CA or
// timestamping subject names so they are never treated as trusted publishers.
func IsCertificateAuthorityName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"authority", "root", "certificate services", "codesigning ca", "code signing ca",
		"certification ca", "timestamping", "time stamping", "intermediate ca",
		" ca ", "ca 20", "globalsign gcc", "sectigo public code signing", "digicert trusted",
		"aaa certificate services", "verisign", "thawte", "entrust",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	if strings.HasSuffix(lower, " ca") {
		return true
	}
	return false
}
