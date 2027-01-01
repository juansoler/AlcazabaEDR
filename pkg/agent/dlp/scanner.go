package dlp

import (
	"regexp"
	"strings"
)

// Finding describes a privacy-preserving DLP match. Raw sensitive values are NEVER returned.
type Finding struct {
	Kind     string `json:"kind"`     // credit_card | spanish_dni | aws_access_key | github_pat | private_key | jwt
	Severity string `json:"severity"` // medium | high | critical
	Preview  string `json:"preview"`  // strictly masked preview
	Count    int    `json:"count"`
}

var (
	ccRe     = regexp.MustCompile(`\b(?:\d[ -]*?){13,16}\b`)
	dniRe    = regexp.MustCompile(`\b([XYZ0-9]\d{7}[A-Z])\b`)
	awsKeyRe = regexp.MustCompile(`\b(AKIA[0-9A-Z]{16})\b`)
	ghPatRe  = regexp.MustCompile(`\b(ghp_[A-Za-z0-9]{36})\b`)
	pemRe    = regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----`)
	jwtRe    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
)

const dniLetters = "TRWAGMYFPDXBNJZSQVHLCKE"

// ScanText detects sensitive PII and leaked secrets and returns strictly masked previews.
func ScanText(text string) []Finding {
	if text == "" {
		return nil
	}
	var findings []Finding

	// Credit cards (strict Luhn check).
	for _, m := range ccRe.FindAllString(text, 8) {
		digits := onlyDigits(m)
		if len(digits) >= 13 && len(digits) <= 16 && validLuhn(digits) {
			findings = append(findings, Finding{
				Kind:     "credit_card",
				Severity: "high",
				Preview:  "****-****-****-" + digits[len(digits)-4:],
				Count:    1,
			})
		}
	}

	// Spanish DNI/NIE (strict mod-23 control letter check).
	for _, m := range dniRe.FindAllString(text, 8) {
		if validSpanishDNI(m) {
			findings = append(findings, Finding{
				Kind:     "spanish_dni",
				Severity: "high",
				Preview:  "******" + m[len(m)-3:],
				Count:    1,
			})
		}
	}

	// AWS Access Keys.
	for _, m := range awsKeyRe.FindAllString(text, 8) {
		findings = append(findings, Finding{
			Kind:     "aws_access_key",
			Severity: "critical",
			Preview:  m[:4] + "************" + m[len(m)-4:],
			Count:    1,
		})
	}

	// GitHub PATs.
	for _, m := range ghPatRe.FindAllString(text, 8) {
		findings = append(findings, Finding{
			Kind:     "github_pat",
			Severity: "critical",
			Preview:  m[:4] + "********" + m[len(m)-4:],
			Count:    1,
		})
	}

	// PEM Private Keys.
	if pemRe.MatchString(text) {
		findings = append(findings, Finding{
			Kind:     "private_key",
			Severity: "critical",
			Preview:  "-----BEGIN [REDACTED] PRIVATE KEY-----",
			Count:    1,
		})
	}

	// JWT tokens.
	for _, m := range jwtRe.FindAllString(text, 4) {
		findings = append(findings, Finding{
			Kind:     "jwt",
			Severity: "medium",
			Preview:  m[:10] + "...[REDACTED]",
			Count:    1,
		})
	}

	return findings
}

func onlyDigits(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c >= '0' && c <= '9' {
			b.WriteRune(c)
		}
	}
	return b.String()
}

func validLuhn(digits string) bool {
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

func validSpanishDNI(s string) bool {
	if len(s) != 9 {
		return false
	}
	numStr := s[:8]
	switch numStr[0] {
	case 'X':
		numStr = "0" + numStr[1:]
	case 'Y':
		numStr = "1" + numStr[1:]
	case 'Z':
		numStr = "2" + numStr[1:]
	}
	num := 0
	for _, c := range numStr {
		if c < '0' || c > '9' {
			return false
		}
		num = num*10 + int(c-'0')
	}
	return s[8] == dniLetters[num%23]
}
