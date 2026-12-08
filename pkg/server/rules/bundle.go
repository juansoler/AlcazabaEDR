package rules

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// BuildYaraBundle packages rules/yara and platform-specific rules (windows|linux)
// into a gzipped tar archive and returns the archive bytes and its SHA-256 hex.
func BuildYaraBundle(rulesRoot, platform string) ([]byte, string, int, error) {
	dirs := []string{filepath.Join(rulesRoot, "yara")}
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "windows", "linux":
		dirs = append(dirs, filepath.Join(rulesRoot, strings.ToLower(strings.TrimSpace(platform))))
	}

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	count := 0

	for _, dir := range dirs {
		if _, err := os.Stat(dir); err != nil {
			continue
		}
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			ext := strings.ToLower(filepath.Ext(d.Name()))
			if ext != ".yar" && ext != ".yara" {
				return nil
			}
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			rel, _ := filepath.Rel(rulesRoot, path)
			hdr := &tar.Header{
				Name: filepath.ToSlash(rel),
				Mode: 0o644,
				Size: int64(len(data)),
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if _, err := tw.Write(data); err != nil {
				return err
			}
			count++
			return nil
		})
		if err != nil {
			_ = tw.Close()
			_ = gw.Close()
			return nil, "", 0, err
		}
	}

	if err := tw.Close(); err != nil {
		return nil, "", 0, err
	}
	if err := gw.Close(); err != nil {
		return nil, "", 0, err
	}

	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:]), count, nil
}
