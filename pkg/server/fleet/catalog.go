package fleet

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const MaxCatalogUploadBytes = 256 << 20 // 256 MiB

// SoftwarePackage represents an application entry in the server catalog
// (either native winget/choco/apt/dnf/apk/snap or an uploaded custom installer).
type SoftwarePackage struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Version      string `json:"version,omitempty"`
	OS           string `json:"os"`       // "windows", "linux", "any"
	Provider     string `json:"provider"` // "winget", "choco", "apt", "dnf", "apk", "snap", "custom"
	PackageID    string `json:"package_id,omitempty"`
	FileName     string `json:"file_name,omitempty"`
	LocalPath    string `json:"-"`
	DownloadPath string `json:"download_path,omitempty"`
	SHA256       string `json:"sha256,omitempty"`
	SizeBytes    int64  `json:"size_bytes,omitempty"`
	SilentArgs   string `json:"silent_args,omitempty"`
	Description  string `json:"description,omitempty"`
	CreatedAt    int64  `json:"created_at"`
}

func (m *Manager) savePackagesLocked() error {
	list := make([]*SoftwarePackage, 0, len(m.packages))
	for _, p := range m.packages {
		list = append(list, p)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].CreatedAt > list[j].CreatedAt
	})
	return writeJSONFile(filepath.Join(m.baseDir, "packages.json"), list)
}

func (m *Manager) ListPackages() []SoftwarePackage {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]SoftwarePackage, 0, len(m.packages))
	for _, p := range m.packages {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out
}

func (m *Manager) GetPackage(id string) (SoftwarePackage, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.packages[id]
	if !ok {
		return SoftwarePackage{}, false
	}
	return *p, true
}

func (m *Manager) AddPackage(pkg SoftwarePackage) (SoftwarePackage, error) {
	pkg.Name = strings.TrimSpace(pkg.Name)
	if pkg.Name == "" {
		return SoftwarePackage{}, fmt.Errorf("package name is required")
	}
	pkg.Provider = strings.ToLower(strings.TrimSpace(pkg.Provider))
	if pkg.Provider == "" {
		pkg.Provider = "winget"
	}
	pkg.OS = strings.ToLower(strings.TrimSpace(pkg.OS))
	if pkg.OS == "" {
		pkg.OS = "windows"
	}
	if pkg.ID == "" {
		pkg.ID = fmt.Sprintf("pkg_%d", time.Now().UnixNano())
	}
	pkg.CreatedAt = time.Now().Unix()

	m.mu.Lock()
	defer m.mu.Unlock()
	cp := pkg
	m.packages[pkg.ID] = &cp
	if err := m.savePackagesLocked(); err != nil {
		return SoftwarePackage{}, err
	}
	return pkg, nil
}

// SaveUploadedInstaller stores an uploaded .msi/.exe/.deb/.rpm file, computes its
// SHA-256, and registers it in the software catalog.
func (m *Manager) SaveUploadedInstaller(meta SoftwarePackage, fileName string, r io.Reader) (SoftwarePackage, error) {
	safeName := filepath.Base(strings.TrimSpace(fileName))
	if safeName == "" || safeName == "." || safeName == ".." {
		return SoftwarePackage{}, fmt.Errorf("invalid file name")
	}
	ext := strings.ToLower(filepath.Ext(safeName))
	switch ext {
	case ".msi", ".exe", ".deb", ".rpm":
	default:
		return SoftwarePackage{}, fmt.Errorf("unsupported installer extension %q (allowed: .msi, .exe, .deb, .rpm)", ext)
	}

	if meta.ID == "" {
		meta.ID = fmt.Sprintf("pkg_%d", time.Now().UnixNano())
	}
	if meta.Name == "" {
		meta.Name = strings.TrimSuffix(safeName, ext)
	}
	if meta.OS == "" {
		if ext == ".deb" || ext == ".rpm" {
			meta.OS = "linux"
		} else {
			meta.OS = "windows"
		}
	}
	meta.Provider = "custom"
	meta.FileName = safeName
	meta.DownloadPath = "/api/v1/fleet/packages/" + meta.ID + "/download"
	meta.CreatedAt = time.Now().Unix()

	if err := os.MkdirAll(m.packagesDir, 0o755); err != nil {
		return SoftwarePackage{}, err
	}
	destPath := filepath.Join(m.packagesDir, meta.ID+"_"+safeName)
	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return SoftwarePackage{}, err
	}

	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, MaxCatalogUploadBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(destPath)
		return SoftwarePackage{}, copyErr
	}
	if closeErr != nil {
		_ = os.Remove(destPath)
		return SoftwarePackage{}, closeErr
	}
	if n > MaxCatalogUploadBytes {
		_ = os.Remove(destPath)
		return SoftwarePackage{}, fmt.Errorf("installer exceeds %d MB limit", MaxCatalogUploadBytes>>20)
	}

	meta.SHA256 = hex.EncodeToString(h.Sum(nil))
	meta.SizeBytes = n
	meta.LocalPath = destPath

	m.mu.Lock()
	defer m.mu.Unlock()
	cp := meta
	m.packages[meta.ID] = &cp
	if err := m.savePackagesLocked(); err != nil {
		_ = os.Remove(destPath)
		delete(m.packages, meta.ID)
		return SoftwarePackage{}, err
	}
	return meta, nil
}

// PackageFilePath returns the local disk path of an uploaded installer.
func (m *Manager) PackageFilePath(id string) (string, string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.packages[id]
	if !ok || p.LocalPath == "" {
		return "", "", false
	}
	return p.LocalPath, p.FileName, true
}

func (m *Manager) DeletePackage(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.packages[id]
	if !ok {
		return fmt.Errorf("package %q not found", id)
	}
	if p.LocalPath != "" {
		_ = os.Remove(p.LocalPath)
	}
	delete(m.packages, id)
	return m.savePackagesLocked()
}
