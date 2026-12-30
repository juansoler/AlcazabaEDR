package sysmgmt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	maxInstallerDownloadBytes = 512 << 20 // 512 MiB
	defaultOutputLimit        = 16 << 10  // 16 KiB
)

var (
	packageIDRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+:~/@-]{0,127}$`)
	versionRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+:~-]{0,63}$`)
	serviceNameRe = regexp.MustCompile(`^[A-Za-z0-9._@ -]{1,128}$`)
	sha256Re      = regexp.MustCompile(`^[A-Fa-f0-9]{64}$`)
	guidRe        = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)
	guidFindRe    = regexp.MustCompile(`\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}`)
	uuidBareRe    = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
	kbIDRe        = regexp.MustCompile(`^KB[0-9]{4,9}$`)
)

var protectedServices = map[string]bool{
	"sentinel-agent":   true,
	"sentinel":         true,
	"sshd":             true,
	"ssh":              true,
	"systemd-journald": true,
	"dbus":             true,
	"rpcss":            true,
	"windefend":        true,
	"eventlog":         true,
	"lsass":            true,
	"plugplay":         true,
	"dhcp":             true,
	"dnscache":         true,
}

// ValidatePackageID ensures a package identifier contains only safe characters.
func ValidatePackageID(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("package_id is required")
	}
	if strings.Contains(id, "..") || !packageIDRe.MatchString(id) {
		return fmt.Errorf("invalid package_id %q", id)
	}
	return nil
}

// ValidateVersion ensures an optional version string is safe.
func ValidateVersion(ver string) error {
	ver = strings.TrimSpace(ver)
	if ver == "" {
		return nil
	}
	if strings.Contains(ver, "..") || !versionRe.MatchString(ver) {
		return fmt.Errorf("invalid version %q", ver)
	}
	return nil
}

// ValidateServiceName ensures a service name is safe for direct process arguments.
func ValidateServiceName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("service_name is required")
	}
	if strings.HasPrefix(name, "-") || !serviceNameRe.MatchString(name) {
		return fmt.Errorf("invalid service_name %q", name)
	}
	return nil
}

// IsProtectedService reports whether stopping/disabling the service is refused.
func IsProtectedService(name string) bool {
	norm := strings.ToLower(strings.TrimSpace(name))
	norm = strings.TrimSuffix(norm, ".service")
	return protectedServices[norm]
}

// ValidateSilentArgs splits silent installer flags and rejects shell metacharacters.
func ValidateSilentArgs(args string) ([]string, error) {
	args = strings.TrimSpace(args)
	if args == "" {
		return nil, nil
	}
	if strings.ContainsAny(args, "&|;$`><\r\n") {
		return nil, errors.New("silent_args contains forbidden shell characters")
	}
	var out []string
	var cur strings.Builder
	var quote rune
	for _, r := range args {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote = r
		case r == ' ' || r == '\t':
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if quote != 0 {
		return nil, errors.New("unclosed quote in silent_args")
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out, nil
}

// ValidateSHA256 checks that h is a 64-character hexadecimal SHA-256 digest.
func ValidateSHA256(h string) error {
	h = strings.TrimSpace(h)
	if !sha256Re.MatchString(h) {
		return fmt.Errorf("invalid sha256 %q", h)
	}
	return nil
}

// ValidateGUID checks that code is a Windows ProductCode GUID like {XXXXXXXX-...}.
func ValidateGUID(code string) bool {
	return guidRe.MatchString(strings.TrimSpace(code))
}

// ExtractGUID extracts a Windows MSI ProductCode GUID from an uninstall command string.
func ExtractGUID(s string) string {
	return guidFindRe.FindString(s)
}

// ValidateKBID checks that id is a valid Windows KB identifier (e.g. KB5034441).
func ValidateKBID(id string) bool {
	return kbIDRe.MatchString(strings.ToUpper(strings.TrimSpace(id)))
}

// ValidateWindowsUpdateID checks that id is either a KB identifier or a bare WUA UpdateID UUID.
func ValidateWindowsUpdateID(id string) bool {
	id = strings.TrimSpace(id)
	return ValidateKBID(id) || uuidBareRe.MatchString(id)
}

// SanitizePowerMessage strips control characters and quotes and caps length at 200 chars.
func SanitizePowerMessage(msg string) string {
	var b strings.Builder
	for _, r := range msg {
		if r < 32 || r == '"' || r == '\'' || r == '`' || r == '$' {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= 200 {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

// TruncateOutput keeps at most maxBytes from the end of out.
func TruncateOutput(out []byte, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = defaultOutputLimit
	}
	if len(out) <= maxBytes {
		return strings.TrimSpace(string(out))
	}
	return "...(truncated)\n" + strings.TrimSpace(string(out[len(out)-maxBytes:]))
}

// ParseCommandLineArgs parses an executable path and arguments from a Windows
// UninstallString without invoking a shell.
func ParseCommandLineArgs(cmdLine string) (string, []string, error) {
	s := strings.TrimSpace(cmdLine)
	if s == "" {
		return "", nil, errors.New("empty command line")
	}
	if strings.ContainsAny(s, "&|;$`><\r\n") {
		return "", nil, errors.New("command line contains forbidden shell characters")
	}

	var tokens []string
	var cur strings.Builder
	inQuotes := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			inQuotes = !inQuotes
		case (c == ' ' || c == '\t') && !inQuotes:
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if inQuotes {
		return "", nil, errors.New("unclosed quote in command line")
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	if len(tokens) == 0 {
		return "", nil, errors.New("no executable found in command line")
	}
	return tokens[0], tokens[1:], nil
}

// shouldAttachAPIKey reports whether downloadURL shares the exact scheme and
// host origin with trustedServerURL. When trustedServerURL is empty, credentials
// are attached only for callers using the legacy DownloadAndVerifyInstaller API.
func shouldAttachAPIKey(downloadURL, trustedServerURL string) bool {
	trustedServerURL = strings.TrimSpace(trustedServerURL)
	if trustedServerURL == "" {
		return true
	}
	dl, err := url.Parse(strings.TrimSpace(downloadURL))
	if err != nil || dl.Scheme == "" || dl.Host == "" {
		return false
	}
	tr, err := url.Parse(trustedServerURL)
	if err != nil || tr.Scheme == "" || tr.Host == "" {
		return false
	}
	return strings.EqualFold(dl.Scheme, tr.Scheme) && strings.EqualFold(dl.Host, tr.Host)
}

// DownloadAndVerifyInstaller downloads an installer from url into a temporary file,
// enforces size and extension limits, and verifies its SHA-256 digest.
func DownloadAndVerifyInstaller(ctx context.Context, url, apiKey, fileName, expectedSHA string) (string, error) {
	return downloadAndVerifyInstallerWithClient(ctx, &http.Client{Timeout: 4 * time.Minute}, url, "", apiKey, fileName, expectedSHA)
}

// DownloadAndVerifyInstallerForServer behaves like DownloadAndVerifyInstaller
// but attaches apiKey only when rawURL matches trustedServerURL's origin.
func DownloadAndVerifyInstallerForServer(ctx context.Context, rawURL, trustedServerURL, apiKey, fileName, expectedSHA string) (string, error) {
	return downloadAndVerifyInstallerWithClient(ctx, &http.Client{Timeout: 4 * time.Minute}, rawURL, trustedServerURL, apiKey, fileName, expectedSHA)
}

func downloadAndVerifyInstallerWithClient(ctx context.Context, client *http.Client, rawURL, trustedServerURL, apiKey, fileName, expectedSHA string) (string, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return "", errors.New("download_url is required")
	}
	if err := ValidateSHA256(expectedSHA); err != nil {
		return "", err
	}

	safeName := filepath.Base(strings.TrimSpace(fileName))
	if safeName == "" || safeName == "." || safeName == ".." {
		safeName = filepath.Base(strings.Split(rawURL, "?")[0])
	}
	ext := strings.ToLower(filepath.Ext(safeName))
	switch ext {
	case ".msi", ".exe", ".deb", ".rpm":
	default:
		return "", fmt.Errorf("unsupported installer extension %q", ext)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", fmt.Errorf("invalid download_url: %w", err)
	}
	if apiKey != "" && shouldAttachAPIKey(rawURL, trustedServerURL) {
		req.Header.Set("X-API-Key", apiKey)
	}

	if client == nil {
		client = &http.Client{Timeout: 4 * time.Minute}
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download returned HTTP %d", resp.StatusCode)
	}

	tmpFile, err := os.CreateTemp("", "sentinel-pkg-*-"+safeName)
	if err != nil {
		return "", fmt.Errorf("cannot create temp installer: %w", err)
	}
	tmpPath := tmpFile.Name()

	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(tmpFile, h), io.LimitReader(resp.Body, maxInstallerDownloadBytes+1))
	closeErr := tmpFile.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("download read failed: %w", copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("temp installer close failed: %w", closeErr)
	}
	if n > maxInstallerDownloadBytes {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("installer exceeds %d MB limit", maxInstallerDownloadBytes>>20)
	}

	gotSHA := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(gotSHA, strings.TrimSpace(expectedSHA)) {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("sha256 mismatch: got %s, want %s", gotSHA, expectedSHA)
	}

	return tmpPath, nil
}
