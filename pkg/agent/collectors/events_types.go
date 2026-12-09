package collectors

// RegistryData describes a Windows Registry modification or persistence event
// observed via ETW or Sysmon.
type RegistryData struct {
	Operation    string `json:"operation"`     // "create", "set", "delete"
	TargetObject string `json:"target_object"` // full registry key/value path
	Details      string `json:"details"`       // value data if available
	PID          int    `json:"pid"`
	ProcessName  string `json:"process_name"`
	Severity     string `json:"severity"` // "high", "medium", "low"
	Timestamp    int64  `json:"timestamp"`
}

// FIMEventData describes a File Integrity Monitoring event (create/modify/delete)
// on a critical system or configuration path.
type FIMEventData struct {
	FilePath  string `json:"file_path"`
	Operation string `json:"operation"` // "created", "modified", "deleted"
	OldSHA256 string `json:"old_sha256,omitempty"`
	NewSHA256 string `json:"new_sha256,omitempty"`
	FileSize  int64  `json:"file_size"`
	Severity  string `json:"severity"`
	Timestamp int64  `json:"timestamp"`
}

// DNSQueryData describes a DNS query observed on the endpoint via ETW or Sysmon.
type DNSQueryData struct {
	QueryName   string `json:"query_name"`
	QueryType   string `json:"query_type,omitempty"`
	QueryResult string `json:"query_result,omitempty"`
	PID         int    `json:"pid"`
	ProcessName string `json:"process_name"`
	ProcessPath string `json:"process_path"`
	Timestamp   int64  `json:"timestamp"`
}
