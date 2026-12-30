package sysmgmt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestValidatePackageID(t *testing.T) {
	valid := []string{"Google.Chrome", "7zip.7zip", "curl", "python3.11", "canonical/pkg", "libssl3:amd64"}
	for _, id := range valid {
		if err := ValidatePackageID(id); err != nil {
			t.Errorf("ValidatePackageID(%q) unexpected error: %v", id, err)
		}
	}

	invalid := []string{"", " ", "../evil", "pkg;rm -rf /", "pkg && calc", "pkg|whoami", "$(id)", "pkg\nid"}
	for _, id := range invalid {
		if err := ValidatePackageID(id); err == nil {
			t.Errorf("ValidatePackageID(%q) expected error, got nil", id)
		}
	}
}

func TestValidateVersion(t *testing.T) {
	valid := []string{"", "1.2.3", "125.0.6422.142", "3.0.11-1~deb12u2", "2:1.0+dfsg"}
	for _, v := range valid {
		if err := ValidateVersion(v); err != nil {
			t.Errorf("ValidateVersion(%q) unexpected error: %v", v, err)
		}
	}
	invalid := []string{"1.0;id", "../2.0", "1.0 && echo"}
	for _, v := range invalid {
		if err := ValidateVersion(v); err == nil {
			t.Errorf("ValidateVersion(%q) expected error, got nil", v)
		}
	}
}

func TestValidateServiceNameAndProtected(t *testing.T) {
	if err := ValidateServiceName("wuauserv"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := ValidateServiceName("nginx.service"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, bad := range []string{"", "-flag", "svc;reboot", "svc|cat"} {
		if err := ValidateServiceName(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
	if !IsProtectedService("sentinel-agent.service") || !IsProtectedService("SSHD") {
		t.Errorf("expected protected services to match")
	}
	if IsProtectedService("spooler") {
		t.Errorf("spooler should not be protected")
	}
}

func TestValidateSilentArgs(t *testing.T) {
	args, err := ValidateSilentArgs(`/S /ALLUSERS /DIR="C:\Program Files\App"`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(args) != 3 || args[2] != `/DIR=C:\Program Files\App` {
		t.Fatalf("unexpected parsed args: %#v", args)
	}
	for _, bad := range []string{"/S && calc.exe", "/S; id", "/S | whoami", "/S `id`", "/S > out"} {
		if _, err := ValidateSilentArgs(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestParseCommandLineArgs(t *testing.T) {
	exe, args, err := ParseCommandLineArgs(`"C:\Program Files\7-Zip\Uninstall.exe" /S`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exe != `C:\Program Files\7-Zip\Uninstall.exe` || len(args) != 1 || args[0] != "/S" {
		t.Fatalf("got exe=%q args=%#v", exe, args)
	}

	if _, _, err := ParseCommandLineArgs(`"C:\App\uninst.exe" & calc.exe`); err == nil {
		t.Errorf("expected error for shell metacharacters")
	}
}

func TestDownloadAndVerifyInstaller(t *testing.T) {
	payload := []byte("MZ-fake-msi-installer-content")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("X-API-Key") != "secret-key" {
				return &http.Response{
					StatusCode: http.StatusUnauthorized,
					Body:       io.NopCloser(strings.NewReader("unauthorized")),
					Header:     make(http.Header),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(payload)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	ctx := context.Background()
	p, err := downloadAndVerifyInstallerWithClient(ctx, client, "https://sentinel.local/app.msi", "https://sentinel.local", "secret-key", "app.msi", hexSum)
	if err != nil {
		t.Fatalf("expected valid download, got %v", err)
	}
	defer os.Remove(p)

	if _, err := os.Stat(p); err != nil {
		t.Fatalf("downloaded file missing: %v", err)
	}

	// External origin must NEVER receive X-API-Key
	var sawKey string
	extClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			sawKey = r.Header.Get("X-API-Key")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(payload)),
				Header:     make(http.Header),
			}, nil
		}),
	}
	extPath, err := downloadAndVerifyInstallerWithClient(ctx, extClient, "https://evil.example/app.msi", "https://sentinel.local", "secret-key", "app.msi", hexSum)
	if err != nil {
		t.Fatalf("expected external download without key to succeed, got %v", err)
	}
	defer os.Remove(extPath)
	if sawKey != "" {
		t.Fatalf("SSRF credential leak: sent X-API-Key=%q to untrusted origin", sawKey)
	}

	// Mismatched SHA-256 must fail and clean up
	badSHA := strings.Repeat("0", 64)
	if _, err := downloadAndVerifyInstallerWithClient(ctx, client, "https://sentinel.local/app.msi", "https://sentinel.local", "secret-key", "app.msi", badSHA); err == nil {
		t.Fatalf("expected sha256 mismatch error")
	}

	// Unsupported extension must fail
	if _, err := downloadAndVerifyInstallerWithClient(ctx, client, "https://sentinel.local/app.sh", "https://sentinel.local", "secret-key", "app.sh", hexSum); err == nil {
		t.Fatalf("expected unsupported extension error")
	}
}

func TestCollectQuickMetricsAndResources(t *testing.T) {
	qm := CollectQuickMetrics()
	if qm.CPUCores <= 0 || qm.MemTotalMB == 0 {
		t.Fatalf("unexpected quick metrics: %+v", qm)
	}
	if qm.DiskIOPercent < 0 || qm.DiskIOPercent > 100 || qm.DiskReadMBps < 0 || qm.DiskWriteMBps < 0 {
		t.Fatalf("unexpected quick disk IO metrics: %+v", qm)
	}

	res := CollectResources(context.Background(), "host-test")
	if res.HostID != "host-test" || res.CPUCores <= 0 || res.MemTotalMB == 0 || len(res.Disks) == 0 {
		t.Fatalf("unexpected system resources: %+v", res)
	}
	if res.DiskIOPercent < 0 || res.DiskIOPercent > 100 || res.DiskReadMBps < 0 || res.DiskWriteMBps < 0 {
		t.Fatalf("unexpected resource disk IO metrics: %+v", res)
	}
}

func TestControlledProcessTracking(t *testing.T) {
	done := trackControlledCommand("powershell.exe", []string{
		"-NoProfile", "-NonInteractive", "-Command",
		"$session = New-Object -ComObject Microsoft.Update.Session\n$searcher = $session.CreateUpdateSearcher()",
	})

	matchedCmd := "powershell.exe -NoProfile -NonInteractive -Command \"$session = New-Object -ComObject Microsoft.Update.Session\n$searcher = $session.CreateUpdateSearcher()\""
	if !IsControlledProcess(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "powershell.exe", matchedCmd) {
		t.Fatalf("expected controlled powershell command to match")
	}

	// Malicious command on the same executable must NOT match
	if IsControlledProcess(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "powershell.exe", `powershell.exe -enc SQBFAFgA`) {
		t.Fatalf("malicious encoded command must not match controlled tracker")
	}

	// Empty command line must NOT match
	if IsControlledProcess(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "powershell.exe", "") {
		t.Fatalf("empty command line must not match")
	}

	done()
	// Still matches within TTL after completion
	if !IsControlledProcess(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "powershell.exe", matchedCmd) {
		t.Fatalf("expected controlled command to remain valid during TTL")
	}
}

func TestValidateWindowsUpdateID(t *testing.T) {
	valid := []string{
		"KB5034441",
		"kb5001234",
		"12345678-1234-1234-1234-123456789abc",
		"ABCDEF01-2345-6789-ABCD-EF0123456789",
	}
	for _, id := range valid {
		if !ValidateWindowsUpdateID(id) {
			t.Errorf("ValidateWindowsUpdateID(%q) expected true, got false", id)
		}
	}

	invalid := []string{
		"",
		"KB123",
		"{12345678-1234-1234-1234-123456789abc}",
		"docker-ce",
		"KB5034441; calc",
	}
	for _, id := range invalid {
		if ValidateWindowsUpdateID(id) {
			t.Errorf("ValidateWindowsUpdateID(%q) expected false, got true", id)
		}
	}
}
