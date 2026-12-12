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
			count += countYaraRules(data)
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

// countYaraRules counts non-comment YARA rule declarations in a .yar file.
func countYaraRules(data []byte) int {
	count := 0
	inBlockComment := false
	lines := strings.Split(string(data), "\n")
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if inBlockComment {
			if idx := strings.Index(line, "*/"); idx >= 0 {
				inBlockComment = false
				line = strings.TrimSpace(line[idx+2:])
			} else {
				continue
			}
		}
		for strings.HasPrefix(line, "/*") {
			if idx := strings.Index(line, "*/"); idx >= 0 {
				line = strings.TrimSpace(line[idx+2:])
			} else {
				inBlockComment = true
				line = ""
				break
			}
		}
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		for {
			if strings.HasPrefix(line, "private ") || strings.HasPrefix(line, "private\t") {
				line = strings.TrimSpace(line[len("private"):])
				continue
			}
			if strings.HasPrefix(line, "global ") || strings.HasPrefix(line, "global\t") {
				line = strings.TrimSpace(line[len("global"):])
				continue
			}
			break
		}
		if strings.HasPrefix(line, "rule ") || strings.HasPrefix(line, "rule\t") {
			count++
		}
	}
	if count == 0 && len(bytes.TrimSpace(data)) > 0 {
		return 1
	}
	return count
}
