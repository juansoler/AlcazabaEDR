package trust

// SignatureInfo holds cryptographic signature and PE version identity for a file.
type SignatureInfo struct {
	FilePath      string `json:"file_path,omitempty"`
	Valid         bool   `json:"valid"`
	CatalogSigned bool   `json:"catalog_signed,omitempty"`
	Publisher     string `json:"publisher,omitempty"`
	Issuer        string `json:"issuer,omitempty"`
	Thumbprint    string `json:"thumbprint,omitempty"`
	ProductName   string `json:"product_name,omitempty"`
	FileVersion   string `json:"file_version,omitempty"`
	Error         string `json:"error,omitempty"`
}

// TaskSemanticInfo summarizes the parsed structure and actions of a Windows Scheduled Task XML.
type TaskSemanticInfo struct {
	TaskURI          string   `json:"task_uri,omitempty"`
	Author           string   `json:"author,omitempty"`
	UserID           string   `json:"user_id,omitempty"`
	RunLevel         string   `json:"run_level,omitempty"`
	ExecCommands     []string `json:"exec_commands,omitempty"`
	ExecArgs         []string `json:"exec_args,omitempty"`
	SuspiciousAction bool     `json:"suspicious_action,omitempty"`
	SuspiciousReason string   `json:"suspicious_reason,omitempty"`
}

// FIMTrustContext carries STUI evidence gathered on the endpoint for a FIM event.
type FIMTrustContext struct {
	TargetPath   string            `json:"target_path,omitempty"`
	Signature    *SignatureInfo    `json:"signature,omitempty"`
	Task         *TaskSemanticInfo `json:"task,omitempty"`
	TrustVerdict string            `json:"trust_verdict,omitempty"` // "trusted_update", "needs_investigation", "suspicious", "unknown"
	TrustScore   int               `json:"trust_score,omitempty"`
	Reasons      []string          `json:"reasons,omitempty"`
}
