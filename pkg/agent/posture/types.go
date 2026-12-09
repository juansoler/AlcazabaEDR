package posture

// CheckResult represents the outcome of one CIS/hardening configuration check.
type CheckResult struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Category    string `json:"category"`
	Status      string `json:"status"` // "pass", "fail", "warn"
	Current     string `json:"current"`
	Expected    string `json:"expected"`
	Remediation string `json:"remediation,omitempty"`
}

// PostureReport summarizes an endpoint's hardening posture scan.
type PostureReport struct {
	HostID    string        `json:"host_id"`
	OS        string        `json:"os"`
	Score     int           `json:"score"` // 0-100
	Passed    int           `json:"passed"`
	Failed    int           `json:"failed"`
	Warned    int           `json:"warned"`
	Checks    []CheckResult `json:"checks"`
	ScannedAt int64         `json:"scanned_at"`
}

// PackageInfo represents one installed software package or application.
type PackageInfo struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem"` // "Windows", "Debian", "Ubuntu", "Alpine"
	Source    string `json:"source,omitempty"`
}

// CalculateScore computes the 0-100 compliance score and status counts.
func CalculateScore(checks []CheckResult) (score, passed, failed, warned int) {
	if len(checks) == 0 {
		return 100, 0, 0, 0
	}
	for _, c := range checks {
		switch c.Status {
		case "pass":
			passed++
		case "fail":
			failed++
		default:
			warned++
		}
	}
	applicable := passed + failed
	if applicable == 0 {
		return 100, passed, failed, warned
	}
	score = (passed * 100) / applicable
	return score, passed, failed, warned
}
