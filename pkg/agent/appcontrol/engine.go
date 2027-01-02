package appcontrol

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sentinel/pkg/common"
)

// ProcessCandidate holds normalized facts about a newly started process.
type ProcessCandidate struct {
	PID             uint32
	ProcessName     string
	FilePath        string
	CommandLine     string
	ParentName      string
	User            string
	SHA256          string
	SignedValid     bool
	Signer          string
	ProductName     string
	FileDescription string
	OS              string
	IsContainer     bool
}

// Decision represents the Application Control verdict for a ProcessCandidate.
type Decision struct {
	Allowed     bool   `json:"allowed"`
	Enforce     bool   `json:"enforce"`
	Action      string `json:"action"`   // allowed | audited | blocked | hash_updated
	Category    string `json:"category"` // "" | portable | installer | removable_drive | denylist | untrusted_strict | tampered_baseline
	Reason      string `json:"reason"`
	Mode        string `json:"mode"`
	HashUpdated bool   `json:"hash_updated,omitempty"`
	OldSHA256   string `json:"old_sha256,omitempty"`
	NewSHA256   string `json:"new_sha256,omitempty"`
}

// Status summarizes local Application Control readiness and counters.
type Status struct {
	Mode         string `json:"mode"`
	Version      int64  `json:"version"`
	BlockedCount int64  `json:"blocked_count"`
	AuditedCount int64  `json:"audited_count"`
}

// Engine evaluates process executions against a persisted AppControlPolicy.
type Engine struct {
	mu             sync.RWMutex
	policy         common.AppControlPolicy
	baselineByPath map[string]common.AppControlBaselineEntry
	persistPath    string
	selfPID        uint32
	authDepth      atomic.Int32
	blockedCount   atomic.Int64
	auditedCount   atomic.Int64
	removableFn    func(string) bool
}

// NewEngine creates an Engine persisting policy JSON to stateDir/appcontrol_policy.json.
func NewEngine(stateDir string, selfPID uint32) *Engine {
	path := ""
	if strings.TrimSpace(stateDir) != "" {
		path = filepath.Join(stateDir, "appcontrol_policy.json")
	}
	return &Engine{
		policy:         common.DefaultAppControlPolicy(),
		baselineByPath: make(map[string]common.AppControlBaselineEntry),
		persistPath:    path,
		selfPID:        selfPID,
		removableFn:    IsRemovableOrNetworkPath,
	}
}

func (e *Engine) rebuildBaselineIndexLocked() {
	idx := make(map[string]common.AppControlBaselineEntry, len(e.policy.BaselineEntries))
	for _, entry := range e.policy.BaselineEntries {
		norm := normalizePath(ResolveExecutablePath(entry.Path))
		if norm != "" {
			idx[norm] = entry
		}
	}
	e.baselineByPath = idx
}

// LoadPersisted restores the last policy saved to disk if available.
func (e *Engine) LoadPersisted() error {
	if e.persistPath == "" {
		return nil
	}
	raw, err := os.ReadFile(e.persistPath)
	if err != nil {
		return err
	}
	var p common.AppControlPolicy
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	if !common.IsValidAppControlMode(p.Mode) {
		p.Mode = common.AppControlModeOff
	}
	e.mu.Lock()
	e.policy = p
	e.rebuildBaselineIndexLocked()
	e.mu.Unlock()
	return nil
}

// GetPolicy returns a copy of the active policy.
func (e *Engine) GetPolicy() common.AppControlPolicy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.policy
}

// SetPolicy validates, applies, and persists the new policy to disk.
func (e *Engine) SetPolicy(p common.AppControlPolicy) error {
	if !common.IsValidAppControlMode(p.Mode) {
		p.Mode = common.AppControlModeOff
	}
	if p.UpdatedAt == 0 {
		p.UpdatedAt = time.Now().Unix()
	}
	e.mu.Lock()
	e.policy = p
	e.rebuildBaselineIndexLocked()
	err := e.persistLocked()
	e.mu.Unlock()
	return err
}

func (e *Engine) persistLocked() error {
	if e.persistPath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(e.persistPath), 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(e.policy, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(e.persistPath, raw, 0600)
}

// MergeBaseline adds or updates legitimized baseline entries and their SHA-256 hashes.
func (e *Engine) MergeBaseline(entries []common.AppControlBaselineEntry) int {
	if len(entries) == 0 {
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.baselineByPath == nil {
		e.rebuildBaselineIndexLocked()
	}
	added := 0
	for _, entry := range entries {
		cleanPath := ResolveExecutablePath(entry.Path)
		norm := normalizePath(cleanPath)
		sha := strings.ToLower(strings.TrimSpace(entry.SHA256))
		if norm == "" || sha == "" {
			continue
		}
		entry.Path = cleanPath
		entry.SHA256 = sha
		if entry.UpdatedAt == 0 {
			entry.UpdatedAt = time.Now().Unix()
		}
		prev, exists := e.baselineByPath[norm]
		if !exists || !strings.EqualFold(prev.SHA256, sha) {
			added++
		}
		e.baselineByPath[norm] = entry
		if !containsExactFold(e.policy.AllowedHashes, sha) {
			e.policy.AllowedHashes = append(e.policy.AllowedHashes, sha)
		}
	}
	e.policy.BaselineEntries = make([]common.AppControlBaselineEntry, 0, len(e.baselineByPath))
	for _, entry := range e.baselineByPath {
		e.policy.BaselineEntries = append(e.policy.BaselineEntries, entry)
	}
	e.policy.UpdatedAt = time.Now().Unix()
	_ = e.persistLocked()
	return added
}

// RefreshModifiedBaselinePaths re-hashes every known baseline path after an
// authorized Sentinel software update and returns hash_updated events.
func (e *Engine) RefreshModifiedBaselinePaths(hostID string, resolve SignatureResolver) []common.AppControlEventPayload {
	if resolve == nil {
		return nil
	}
	e.mu.RLock()
	entries := make([]common.AppControlBaselineEntry, len(e.policy.BaselineEntries))
	copy(entries, e.policy.BaselineEntries)
	mode := e.policy.Mode
	e.mu.RUnlock()

	var events []common.AppControlEventPayload
	now := time.Now().Unix()
	for _, entry := range entries {
		newSHA, signed, signer := resolve(entry.Path)
		newSHA = strings.ToLower(strings.TrimSpace(newSHA))
		if newSHA == "" || strings.EqualFold(newSHA, entry.SHA256) {
			continue
		}
		oldSHA := entry.SHA256
		e.replaceBaselineHash(entry.Path, oldSHA, newSHA, signed, signer)
		events = append(events, common.AppControlEventPayload{
			HostID:      hostID,
			Action:      "hash_updated",
			Category:    "baseline_update",
			Reason:      "hash actualizado automáticamente tras actualización autorizada por Sentinel",
			ProcessName: entry.Name,
			FilePath:    entry.Path,
			SHA256:      newSHA,
			OldSHA256:   oldSHA,
			SignedValid: signed,
			Signer:      signer,
			PolicyMode:  mode,
			Timestamp:   now,
		})
	}
	return events
}

func (e *Engine) replaceBaselineHash(rawPath, oldSHA, newSHA string, signed bool, signer string) {
	norm := normalizePath(ResolveExecutablePath(rawPath))
	newSHA = strings.ToLower(strings.TrimSpace(newSHA))
	if norm == "" || newSHA == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if entry, ok := e.baselineByPath[norm]; ok {
		entry.SHA256 = newSHA
		if signed {
			entry.SignedValid = true
			if signer != "" {
				entry.Signer = signer
			}
		}
		entry.UpdatedAt = time.Now().Unix()
		e.baselineByPath[norm] = entry
		for i := range e.policy.BaselineEntries {
			if normalizePath(ResolveExecutablePath(e.policy.BaselineEntries[i].Path)) == norm {
				e.policy.BaselineEntries[i] = entry
				break
			}
		}
	}
	replaced := false
	for i, h := range e.policy.AllowedHashes {
		if oldSHA != "" && strings.EqualFold(h, oldSHA) {
			e.policy.AllowedHashes[i] = newSHA
			replaced = true
			break
		}
	}
	if !replaced && !containsExactFold(e.policy.AllowedHashes, newSHA) {
		e.policy.AllowedHashes = append(e.policy.AllowedHashes, newSHA)
	}
	e.policy.UpdatedAt = time.Now().Unix()
	_ = e.persistLocked()
}

// BeginAuthorizedInstall temporarily permits installs initiated by Sentinel sysmgmt.
func (e *Engine) BeginAuthorizedInstall() {
	e.authDepth.Add(1)
}

// EndAuthorizedInstall ends a Sentinel-authorized install window.
func (e *Engine) EndAuthorizedInstall() {
	if e.authDepth.Add(-1) < 0 {
		e.authDepth.Store(0)
	}
}

// IsAuthorizedInstall reports whether Sentinel is currently running an
// authorized software deployment/update.
func (e *Engine) IsAuthorizedInstall() bool {
	return e.authDepth.Load() > 0
}

// Status returns current mode and hit counters.
func (e *Engine) Status() Status {
	p := e.GetPolicy()
	return Status{
		Mode:         p.Mode,
		Version:      p.Version,
		BlockedCount: e.blockedCount.Load(),
		AuditedCount: e.auditedCount.Load(),
	}
}

// Evaluate determines whether cand is allowed to run under the active policy.
func (e *Engine) Evaluate(cand ProcessCandidate) Decision {
	p := e.GetPolicy()
	mode := strings.ToLower(strings.TrimSpace(p.Mode))
	if mode == "" || mode == common.AppControlModeOff {
		return Decision{Allowed: true, Action: "allowed", Mode: common.AppControlModeOff}
	}
	if e.authDepth.Load() > 0 {
		return Decision{Allowed: true, Action: "allowed", Mode: mode, Reason: "authorized Sentinel software deployment"}
	}
	if e.selfPID != 0 && cand.PID == e.selfPID {
		return Decision{Allowed: true, Action: "allowed", Mode: mode}
	}

	deny := func(category, reason string) Decision {
		if mode == common.AppControlModeAudit {
			e.auditedCount.Add(1)
			return Decision{Allowed: false, Enforce: false, Action: "audited", Category: category, Reason: reason, Mode: mode}
		}
		e.blockedCount.Add(1)
		return Decision{Allowed: false, Enforce: true, Action: "blocked", Category: category, Reason: reason, Mode: mode}
	}

	nameLower := strings.ToLower(strings.TrimSpace(cand.ProcessName))
	parentLower := strings.ToLower(strings.TrimSpace(cand.ParentName))
	cand.FilePath = ResolveExecutablePath(cand.FilePath)
	pathNorm := normalizePath(cand.FilePath)
	shaLower := strings.ToLower(strings.TrimSpace(cand.SHA256))
	trustedPub := p.AllowSignedTrustedPublishers && cand.SignedValid && matchesAnyFold(cand.Signer, p.TrustedPublishers)

	// 1. Explicit denylist (always wins over allowlist/OS install dirs).
	if shaLower != "" && containsExactFold(p.BlockedHashes, shaLower) {
		return deny("denylist", "hash bloqueado explícitamente por política")
	}
	if nameLower != "" && containsExactFold(p.BlockedNames, nameLower) {
		return deny("denylist", "aplicación bloqueada explícitamente por política: "+cand.ProcessName)
	}

	// 1b. Golden baseline check (same path): detect legitimate signed updates vs tampering.
	if pathNorm != "" && shaLower != "" {
		e.mu.RLock()
		baseEntry, hasBase := e.baselineByPath[pathNorm]
		e.mu.RUnlock()
		if hasBase {
			if strings.EqualFold(baseEntry.SHA256, shaLower) {
				return Decision{Allowed: true, Action: "allowed", Mode: mode, Reason: "legitimizado en línea base"}
			}
			if p.AutoUpdateBaselineHashes && baseEntry.SignedValid && baseEntry.Signer != "" &&
				cand.SignedValid && strings.EqualFold(baseEntry.Signer, cand.Signer) {
				oldSHA := baseEntry.SHA256
				e.replaceBaselineHash(cand.FilePath, oldSHA, shaLower, cand.SignedValid, cand.Signer)
				return Decision{
					Allowed:     true,
					Action:      "hash_updated",
					Mode:        mode,
					HashUpdated: true,
					OldSHA256:   oldSHA,
					NewSHA256:   shaLower,
					Reason:      "actualización legítima verificada (mismo editor firmado: " + cand.Signer + "); hash actualizado",
				}
			}
			if baseEntry.SignedValid && baseEntry.Signer != "" &&
				(!cand.SignedValid || !strings.EqualFold(baseEntry.Signer, cand.Signer)) {
				return deny("tampered_baseline", "el ejecutable en línea base cambió de hash sin firma coincidente del editor original")
			}
		}
	}

	// 2. Explicit allowlist (hash, path prefix, or exact name).
	if shaLower != "" && containsExactFold(p.AllowedHashes, shaLower) {
		return Decision{Allowed: true, Action: "allowed", Mode: mode, Reason: "hash autorizado"}
	}
	if pathNorm != "" && matchesPathPrefix(pathNorm, p.AllowedPaths) {
		return Decision{Allowed: true, Action: "allowed", Mode: mode, Reason: "ruta autorizada"}
	}
	if nameLower != "" && containsExactFold(p.AllowedNames, nameLower) {
		return Decision{Allowed: true, Action: "allowed", Mode: mode, Reason: "nombre autorizado"}
	}

	// 3. Unauthorized software installers & package managers (checked before OS allowlist
	// because msiexec, winget, apt, brew, etc. live in System32 / /usr/bin!).
	if p.BlockInstallers {
		if reason, isInst := detectInstaller(cand, trustedPub); isInst {
			return deny("installer", reason)
		}
	}

	// 4. Core OS safety allowlist (never break booting or basic OS administration).
	if isCoreOSBinary(nameLower, pathNorm) {
		return Decision{Allowed: true, Action: "allowed", Mode: mode, Reason: "binario base del sistema operativo"}
	}

	// 4b. Container workloads & runtimes (Docker, containerd, Podman, LXC, Proxmox).
	// Allowed by default so strict_allowlist never kills postgres, node, python, watchtower, runc, etc.
	if !p.BlockContainerWorkloads && (cand.IsContainer || isContainerRuntimeOrPath(nameLower, parentLower, pathNorm)) {
		return Decision{Allowed: true, Action: "allowed", Mode: mode, Reason: "carga de trabajo de contenedor autorizada"}
	}

	// 4c. Unknown / unresolvable exe path (e.g. short-lived runc init / cross-namespace helpers):
	// fail open after denylist and installer checks.
	if pathNorm == "" {
		return Decision{Allowed: true, Action: "allowed", Mode: mode}
	}

	// 5. Removable / USB / network share execution.
	if p.BlockRemovableDrives && cand.FilePath != "" && e.removableFn != nil && e.removableFn(cand.FilePath) {
		return deny("removable_drive", "ejecución desde unidad extraíble, USB o recurso de red no autorizada")
	}

	// 6. Unauthorized script execution from user-writable paths.
	if p.BlockUnauthorizedScripts && isScriptProcess(nameLower) && isPortableUserPath(normalizePath(cand.CommandLine)) {
		return deny("portable", "ejecución de script no autorizado desde carpeta de usuario")
	}

	// 7. Mode-specific evaluation.
	if mode == common.AppControlModeStrictAllowlist {
		if trustedPub {
			return Decision{Allowed: true, Action: "allowed", Mode: mode, Reason: "editor firmado de confianza: " + cand.Signer}
		}
		// Linux ELF binaries do not carry Windows Authenticode signatures:
		// allow root-owned system/package paths while strictly blocking user-writable/portable paths.
		if isLinuxCandidate(cand, pathNorm) && isLinuxTrustedInstallPath(pathNorm) && !isPortableUserPath(pathNorm) {
			return Decision{Allowed: true, Action: "allowed", Mode: mode, Reason: "paquete/binario del sistema Linux instalado"}
		}
		return deny("untrusted_strict", "modo lista blanca estricta: aplicación no firmada por editor de confianza")
	}

	// block_untrusted / audit:
	if p.BlockPortableUserPaths && isPortableUserPath(pathNorm) && !trustedPub {
		return deny("portable", "aplicación portable o no autorizada ejecutada desde carpeta de usuario")
	}
	if isStandardInstallPath(pathNorm) {
		return Decision{Allowed: true, Action: "allowed", Mode: mode, Reason: "instalada en directorio estándar del sistema"}
	}
	if trustedPub {
		return Decision{Allowed: true, Action: "allowed", Mode: mode, Reason: "editor firmado de confianza: " + cand.Signer}
	}
	if pathNorm == "" {
		// Unknown path with no installer/denylist hit: fail open to avoid false positives.
		return Decision{Allowed: true, Action: "allowed", Mode: mode}
	}
	return deny("portable", "ejecutable no autorizado fuera de directorios instalados y sin firma de confianza")
}

func detectInstaller(cand ProcessCandidate, trustedPub bool) (string, bool) {
	nameLower := strings.ToLower(strings.TrimSpace(cand.ProcessName))
	pathLower := normalizePath(cand.FilePath)
	cmdLower := strings.ToLower(strings.TrimSpace(cand.CommandLine))

	// msiexec.exe installing MSI/MSP packages
	if nameLower == "msiexec.exe" || nameLower == "msiexec" {
		for _, flag := range []string{" /i ", " /i\"", " /a ", " /p ", "/package", ".msi", ".msp"} {
			if strings.Contains(" "+cmdLower, flag) {
				return "instalación de paquete MSI/MSP no autorizada (msiexec)", true
			}
		}
	}

	// CLI package managers
	pkgPatterns := []struct {
		substr string
		reason string
	}{
		{"winget install", "instalación no autorizada vía winget"},
		{"winget.exe install", "instalación no autorizada vía winget"},
		{"choco install", "instalación no autorizada vía Chocolatey"},
		{"scoop install", "instalación no autorizada vía Scoop"},
		{"apt install", "instalación no autorizada vía apt"},
		{"apt-get install", "instalación no autorizada vía apt-get"},
		{"dpkg -i", "instalación no autorizada vía dpkg"},
		{"rpm -i", "instalación no autorizada vía rpm"},
		{"rpm -u", "actualización/instalación no autorizada vía rpm"},
		{"dnf install", "instalación no autorizada vía dnf"},
		{"yum install", "instalación no autorizada vía yum"},
		{"brew install", "instalación no autorizada vía Homebrew"},
		{"installer -pkg", "instalación no autorizada vía macOS installer"},
		{"pip install", "instalación no autorizada vía pip"},
		{"pip3 install", "instalación no autorizada vía pip3"},
		{"npm install -g", "instalación global no autorizada vía npm"},
	}
	for _, pat := range pkgPatterns {
		if strings.Contains(cmdLower, pat.substr) {
			return pat.reason, true
		}
	}

	// Installer file extensions
	for _, ext := range []string{".msi", ".msix", ".appx", ".deb", ".rpm", ".pkg", ".dmg", ".appimage"} {
		if strings.HasSuffix(pathLower, ext) || strings.HasSuffix(nameLower, ext) {
			return "instalador no autorizado (" + ext + ")", true
		}
	}

	// Standalone installer executables (unless explicitly trusted publisher or core OS dir).
	if !trustedPub && !isCoreSystemDir(pathLower) {
		base := strings.TrimSuffix(nameLower, ".exe")
		if strings.HasPrefix(base, "setup") || strings.HasSuffix(base, "_setup") || strings.HasSuffix(base, "-setup") ||
			strings.Contains(base, "installer") || strings.Contains(base, "_install") || strings.Contains(base, "-install") {
			return "instalador ejecutable no autorizado: " + cand.ProcessName, true
		}
		meta := strings.ToLower(cand.ProductName + " " + cand.FileDescription)
		for _, hint := range []string{"inno setup", "nullsoft", "installshield", "wix toolset", "squirrel setup"} {
			if strings.Contains(meta, hint) {
				return "instalador detectado por metadatos PE (" + hint + ")", true
			}
		}
	}

	return "", false
}

func isCoreOSBinary(nameLower, pathNorm string) bool {
	protectedNames := map[string]bool{
		"system": true, "smss.exe": true, "csrss.exe": true, "wininit.exe": true,
		"services.exe": true, "lsass.exe": true, "svchost.exe": true, "winlogon.exe": true,
		"explorer.exe": true, "dwm.exe": true, "fontdrvhost.exe": true, "taskhostw.exe": true,
		"sihost.exe": true, "conhost.exe": true, "sentinel-agent.exe": true, "sentinel-agent": true,
		"systemd": true, "init": true, "sshd": true, "dbus-daemon": true, "launchd": true,
		// Linux / Proxmox / Mail / Container runtime daemons
		"runc": true, "crun": true, "containerd": true, "containerd-shim": true, "containerd-shim-runc-v2": true,
		"dockerd": true, "docker-proxy": true, "podman": true, "conmon": true, "lxc-start": true,
		"pvedaemon": true, "pveproxy": true, "pvestatd": true,
		"pickup": true, "qmgr": true, "smtpd": true, "tlsmgr": true, "master": true,
		"cron": true, "rsyslogd": true, "systemd-udevd": true, "systemd-journald": true,
		"systemd-logind": true, "systemd-resolved": true, "systemd-timesyncd": true,
	}
	if protectedNames[nameLower] {
		return true
	}
	for _, prefix := range []string{
		"c:/windows/system32/", "c:/windows/syswow64/", "c:/windows/winsxs/",
		"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/local/sbin/",
		"/usr/local/bin/", "/usr/share/", "/lib/", "/lib64/",
		"/system/", "/usr/libexec/",
	} {
		if strings.HasPrefix(pathNorm, prefix) {
			return true
		}
	}
	return false
}

// ParseLinuxCgroupIsContainer parses /proc/<pid>/cgroup content and reports
// whether the process belongs to a container namespace.
func ParseLinuxCgroupIsContainer(content string) bool {
	lower := strings.ToLower(content)
	for _, marker := range []string{
		"docker", "containerd", "kubepods", "libpod", "podman",
		"lxc", "crio", "cri-containerd", "pve-container",
		"machine.slice", "lxc.payload",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isCoreSystemDir(pathNorm string) bool {
	for _, prefix := range []string{
		"c:/windows/system32/", "c:/windows/syswow64/", "c:/windows/winsxs/",
		"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/",
		"/lib/", "/lib64/", "/system/",
	} {
		if strings.HasPrefix(pathNorm, prefix) {
			return true
		}
	}
	return false
}

func isContainerRuntimeOrPath(nameLower, parentLower, pathNorm string) bool {
	parentBase := baseNameCross(parentLower)
	if strings.Contains(parentLower, "containerd-shim") {
		return true
	}
	for _, rt := range []string{"runc", "crun", "containerd", "docker", "podman", "conmon", "lxc-"} {
		if strings.HasPrefix(nameLower, rt) || strings.HasPrefix(parentBase, rt) {
			return true
		}
	}
	for _, prefix := range []string{"/var/lib/docker/", "/var/lib/containerd/", "/var/lib/containers/"} {
		if strings.HasPrefix(pathNorm, prefix) {
			return true
		}
	}
	return false
}

func baseNameCross(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	if idx := strings.LastIndex(p, "/"); idx >= 0 && idx+1 < len(p) {
		return p[idx+1:]
	}
	return p
}

func isLinuxCandidate(cand ProcessCandidate, pathNorm string) bool {
	if strings.EqualFold(cand.OS, "linux") {
		return true
	}
	return strings.HasPrefix(pathNorm, "/") && !strings.HasPrefix(pathNorm, "/applications/") && !strings.HasPrefix(pathNorm, "/system/")
}

func isLinuxTrustedInstallPath(pathNorm string) bool {
	for _, prefix := range []string{"/opt/", "/snap/", "/usr/local/", "/var/lib/docker/", "/var/lib/containerd/", "/var/lib/containers/"} {
		if strings.HasPrefix(pathNorm, prefix) {
			return true
		}
	}
	return false
}

func isStandardInstallPath(pathNorm string) bool {
	for _, prefix := range []string{
		"c:/program files/", "c:/program files (x86)/", "c:/windows/",
		"/opt/", "/usr/local/bin/", "/applications/",
	} {
		if strings.HasPrefix(pathNorm, prefix) {
			return true
		}
	}
	return false
}

func isPortableUserPath(pathNorm string) bool {
	if pathNorm == "" {
		return false
	}
	for _, seg := range []string{
		"/downloads/", "/desktop/", "/documents/", "/appdata/local/temp/", "/appdata/roaming/",
		"/temp/", "/tmp/", "/var/tmp/", "/dev/shm/", "/users/shared/", "portable",
	} {
		if strings.Contains(pathNorm, seg) {
			return true
		}
	}
	return false
}

func isScriptProcess(nameLower string) bool {
	switch nameLower {
	case "powershell.exe", "pwsh.exe", "pwsh", "wscript.exe", "cscript.exe", "mshta.exe", "python.exe", "python3", "bash", "sh":
		return true
	}
	return false
}

// TranslateNTDevicePath converts \Device\HarddiskVolumeN\... and \??\ prefixes
// into Win32 drive paths using deviceMap (e.g. "\device\harddiskvolume2" -> "C:").
// Kept cross-platform so unit tests execute on all OSes.
func TranslateNTDevicePath(path string, deviceMap map[string]string) string {
	p := strings.TrimSpace(path)
	if strings.HasPrefix(p, `\??\`) {
		return p[4:]
	}
	lower := strings.ToLower(p)
	for dev, drive := range deviceMap {
		if dev == "" {
			continue
		}
		if strings.HasPrefix(lower, dev+`\`) {
			return drive + p[len(dev):]
		}
		if lower == dev {
			return drive + `\`
		}
	}
	return p
}

func normalizePath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.TrimPrefix(p, `\??\`)
	p = strings.ToLower(p)
	p = strings.ReplaceAll(p, `\`, `/`)
	return p
}

func containsExactFold(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), target) {
			return true
		}
	}
	return false
}

func matchesAnyFold(value string, list []string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" {
		return false
	}
	for _, item := range list {
		t := strings.ToLower(strings.TrimSpace(item))
		if t != "" && strings.Contains(v, t) {
			return true
		}
	}
	return false
}

func matchesPathPrefix(pathNorm string, prefixes []string) bool {
	for _, p := range prefixes {
		np := normalizePath(p)
		if np != "" && strings.HasPrefix(pathNorm, np) {
			return true
		}
	}
	return false
}

// DetectAgentTamperAttempt detects process executions attempting to terminate,
// disable, stop, or remove the Sentinel EDR agent on Windows or Linux.
func DetectAgentTamperAttempt(cand ProcessCandidate, agentPID uint32) (string, bool) {
	if agentPID != 0 && cand.PID == agentPID {
		return "", false
	}
	name := strings.ToLower(strings.TrimSpace(cand.ProcessName))
	if name == "sentinel-agent" || name == "sentinel-agent.exe" {
		return "", false
	}
	cmd := strings.ToLower(strings.TrimSpace(cand.CommandLine))
	if cmd == "" {
		return "", false
	}

	containsPIDToken := func(cmdline string, pid uint32) bool {
		if pid == 0 {
			return false
		}
		target := formatUint(pid)
		fields := strings.Fields(strings.NewReplacer(",", " ", ";", " ", ":", " ", "=", " ", "\"", " ", "'", " ").Replace(cmdline))
		for _, f := range fields {
			if f == target {
				return true
			}
		}
		return false
	}

	containsAny := func(s string, subs ...string) bool {
		for _, sub := range subs {
			if strings.Contains(s, sub) {
				return true
			}
		}
		return false
	}

	// Windows tamper tools
	switch name {
	case "taskkill", "taskkill.exe":
		if strings.Contains(cmd, "sentinel-agent") || (strings.Contains(cmd, "/pid") && containsPIDToken(cmd, agentPID)) {
			return "intento bloqueado de terminar sentinel-agent con taskkill", true
		}
	case "schtasks", "schtasks.exe":
		if strings.Contains(cmd, "sentineledr") && containsAny(cmd, "/end", "/delete", "/change") {
			return "intento bloqueado de detener o eliminar la tarea SentinelEDRAgent", true
		}
	case "sc", "sc.exe":
		if strings.Contains(cmd, "sentinel") && containsAny(cmd, " stop", " delete", " config") {
			return "intento bloqueado de detener o modificar el servicio Sentinel", true
		}
	case "net", "net.exe", "net1", "net1.exe":
		if strings.Contains(cmd, " stop") && strings.Contains(cmd, "sentinel") {
			return "intento bloqueado de detener el servicio Sentinel con net stop", true
		}
	case "powershell", "powershell.exe", "pwsh", "pwsh.exe", "cmd", "cmd.exe":
		hasTarget := containsAny(cmd, "sentinel-agent", "sentineledr", `sentinel\`)
		hasAction := containsAny(cmd, "stop-process", "kill", "stop-scheduledtask", "disable-scheduledtask", "unregister-scheduledtask", "stop-service", "remove-item", "taskkill", "schtasks")
		if hasTarget && hasAction {
			return "intento bloqueado de manipular o detener Sentinel EDR desde consola", true
		}
	}

	// Linux tamper tools
	switch name {
	case "systemctl":
		if containsAny(cmd, "sentinel-agent", "sentinel-watchdog") && containsAny(cmd, " stop", " disable", " mask", " kill", " reset-failed") {
			return "intento bloqueado de detener o deshabilitar sentinel-agent con systemctl", true
		}
	case "service":
		if strings.Contains(cmd, "sentinel-agent") && strings.Contains(cmd, " stop") {
			return "intento bloqueado de detener sentinel-agent con service", true
		}
	case "pkill", "killall":
		if strings.Contains(cmd, "sentinel-agent") {
			return "intento bloqueado de terminar sentinel-agent con " + name, true
		}
	case "kill":
		if containsPIDToken(cmd, agentPID) {
			return "intento bloqueado de enviar señal de terminación al PID de sentinel-agent", true
		}
	case "rm", "unlink", "mv":
		if containsAny(cmd, "/opt/sentinel/sentinel-agent", "/etc/systemd/system/sentinel-agent.service", "sentinel-watchdog") {
			return "intento bloqueado de eliminar o mover archivos protegidos de Sentinel EDR", true
		}
	}

	return "", false
}

func formatUint(v uint32) string {
	if v == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
