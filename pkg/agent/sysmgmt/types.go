package sysmgmt

// QuickMetrics holds lightweight endpoint resource metrics sent in every heartbeat.
type QuickMetrics struct {
	CPUPercent    float64 `json:"cpu_percent"`
	MemPercent    float64 `json:"mem_percent"`
	MemUsedMB     uint64  `json:"mem_used_mb"`
	MemTotalMB    uint64  `json:"mem_total_mb"`
	DiskPercent   float64 `json:"disk_percent"`
	DiskUsedGB    float64 `json:"disk_used_gb"`
	DiskTotalGB   float64 `json:"disk_total_gb"`
	DiskIOPercent float64 `json:"disk_io_percent"`
	DiskReadMBps  float64 `json:"disk_read_mbps"`
	DiskWriteMBps float64 `json:"disk_write_mbps"`
	OSUptimeSec   uint64  `json:"os_uptime_sec"`
	ProcessCount  int     `json:"proc_count"`
	OSVersion     string  `json:"os_version"`
	CPUCores      int     `json:"cpu_cores"`
}

// SystemResources is the full endpoint resource snapshot returned on demand.
type SystemResources struct {
	HostID        string            `json:"host_id"`
	OS            string            `json:"os"`
	Arch          string            `json:"arch"`
	OSVersion     string            `json:"os_version"`
	CPUModel      string            `json:"cpu_model"`
	CPUCores      int               `json:"cpu_cores"`
	CPUPercent    float64           `json:"cpu_percent"`
	LoadAvg       [3]float64        `json:"load_avg,omitempty"`
	MemTotalMB    uint64            `json:"mem_total_mb"`
	MemUsedMB     uint64            `json:"mem_used_mb"`
	MemPercent    float64           `json:"mem_percent"`
	SwapTotalMB   uint64            `json:"swap_total_mb"`
	SwapUsedMB    uint64            `json:"swap_used_mb"`
	Disks         []DiskUsage       `json:"disks"`
	DiskIOPercent float64           `json:"disk_io_percent"`
	DiskReadMBps  float64           `json:"disk_read_mbps"`
	DiskWriteMBps float64           `json:"disk_write_mbps"`
	NetIO         []NetIOStat       `json:"net_io,omitempty"`
	TopProcesses  []ProcessResource `json:"top_processes"`
	ProcessCount  int               `json:"process_count"`
	OSUptimeSec   uint64            `json:"os_uptime_sec"`
	CollectedAt   int64             `json:"collected_at"`
}

// DiskUsage describes one fixed filesystem/volume.
type DiskUsage struct {
	Mount       string  `json:"mount"`
	FSType      string  `json:"fs_type,omitempty"`
	TotalGB     float64 `json:"total_gb"`
	UsedGB      float64 `json:"used_gb"`
	FreeGB      float64 `json:"free_gb"`
	UsedPercent float64 `json:"used_percent"`
}

// NetIOStat reports cumulative bytes/packets for one network interface.
type NetIOStat struct {
	Interface string `json:"interface"`
	BytesSent uint64 `json:"bytes_sent"`
	BytesRecv uint64 `json:"bytes_recv"`
}

// ProcessResource describes a running process's resource consumption.
type ProcessResource struct {
	PID        int32   `json:"pid"`
	Name       string  `json:"name"`
	User       string  `json:"user,omitempty"`
	CPUPercent float64 `json:"cpu_percent"`
	MemoryMB   float64 `json:"memory_mb"`
	MemPercent float64 `json:"mem_percent"`
	Threads    int32   `json:"threads,omitempty"`
}

// SoftwareRequest specifies an install, update, or uninstall operation.
type SoftwareRequest struct {
	Operation        string `json:"operation"`          // "install", "update", "uninstall"
	Provider         string `json:"provider,omitempty"` // "auto", "winget", "choco", "apt", "dnf", "apk", "snap", "custom", "msi", "registry"
	PackageName      string `json:"package_name,omitempty"`
	PackageID        string `json:"package_id,omitempty"`
	Version          string `json:"version,omitempty"`
	DownloadURL      string `json:"download_url,omitempty"`
	TrustedServerURL string `json:"trusted_server_url,omitempty"`
	APIKey           string `json:"api_key,omitempty"`
	SHA256           string `json:"sha256,omitempty"`
	FileName         string `json:"file_name,omitempty"`
	SilentArgs       string `json:"silent_args,omitempty"`
	UninstallString  string `json:"uninstall_string,omitempty"`
	ProductCode      string `json:"product_code,omitempty"`
}

// SoftwareResult summarizes the outcome of a software management action.
type SoftwareResult struct {
	Success    bool   `json:"success"`
	Provider   string `json:"provider"`
	Operation  string `json:"operation"`
	Package    string `json:"package"`
	ExitCode   int    `json:"exit_code"`
	Output     string `json:"output"`
	DurationMs int64  `json:"duration_ms"`
}

// ServiceInfo describes one OS service (Windows Service or systemd unit).
type ServiceInfo struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Status      string `json:"status"`     // "running", "stopped", "paused", "pending"
	StartType   string `json:"start_type"` // "auto", "manual", "disabled", "static"
	Description string `json:"description,omitempty"`
	PID         uint32 `json:"pid,omitempty"`
}

// OSUpdateInfo describes one pending OS patch or package upgrade.
type OSUpdateInfo struct {
	ID               string `json:"id"`
	Title            string `json:"title"`
	CurrentVersion   string `json:"current_version,omitempty"`
	AvailableVersion string `json:"available_version,omitempty"`
	Category         string `json:"category,omitempty"`
	Severity         string `json:"severity,omitempty"`
	RebootRequired   bool   `json:"reboot_required,omitempty"`
}

// OSUpdatesReport is the result of checking pending OS updates on an endpoint.
type OSUpdatesReport struct {
	HostID         string         `json:"host_id"`
	OS             string         `json:"os"`
	Manager        string         `json:"manager"` // "windows_update", "apt", "dnf", "apk"
	Updates        []OSUpdateInfo `json:"updates"`
	Count          int            `json:"count"`
	RebootRequired bool           `json:"reboot_required"`
	CheckedAt      int64          `json:"checked_at"`
	Error          string         `json:"error,omitempty"`
}

// PowerRequest specifies a remote reboot, shutdown, or cancellation.
type PowerRequest struct {
	Action       string `json:"action"`                  // "reboot", "shutdown", "cancel"
	DelaySeconds int    `json:"delay_seconds,omitempty"` // clamped to 5..3600 (default 30)
	Message      string `json:"message,omitempty"`
}
