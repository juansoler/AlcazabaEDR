//go:build linux

package sysmgmt

import (
	"reflect"
	"strings"
	"testing"
)

func TestAptApplyArgs(t *testing.T) {
	allArgs := aptApplyArgs(nil)
	wantAll := []string{
		"-y",
		"-o", "DPkg::Lock::Timeout=60",
		"-o", "Dpkg::Options::=--force-confdef",
		"-o", "Dpkg::Options::=--force-confold",
		"upgrade",
		"--with-new-pkgs",
	}
	if !reflect.DeepEqual(allArgs, wantAll) {
		t.Fatalf("aptApplyArgs(nil) = %v, want %v", allArgs, wantAll)
	}

	pkgArgs := aptApplyArgs([]string{"docker-ce", "netbird"})
	wantPkgs := []string{
		"-y",
		"-o", "DPkg::Lock::Timeout=60",
		"-o", "Dpkg::Options::=--force-confdef",
		"-o", "Dpkg::Options::=--force-confold",
		"install",
		"--only-upgrade",
		"docker-ce",
		"netbird",
	}
	if !reflect.DeepEqual(pkgArgs, wantPkgs) {
		t.Fatalf("aptApplyArgs(pkgs) = %v, want %v", pkgArgs, wantPkgs)
	}
}

func TestParseAPKPackageName(t *testing.T) {
	cases := []struct {
		in      string
		wantPkg string
		wantVer string
	}{
		{"openssl-3.3.2-r1", "openssl", "3.3.2-r1"},
		{"libcrypto3-3.3.2-r0", "libcrypto3", "3.3.2-r0"},
		{"ca-certificates-bundle-20240705-r0", "ca-certificates-bundle", "20240705-r0"},
		{"plainpkg", "plainpkg", ""},
	}
	for _, tc := range cases {
		pkg, ver := parseAPKPackageName(tc.in)
		if pkg != tc.wantPkg || ver != tc.wantVer {
			t.Errorf("parseAPKPackageName(%q) = (%q, %q), want (%q, %q)", tc.in, pkg, ver, tc.wantPkg, tc.wantVer)
		}
	}
}

func TestParseZypperUpdates(t *testing.T) {
	out := `
S | Repository       | Name        | Current Version | Available Version | Arch
--+------------------+-------------+-----------------+-------------------+-------
v | repo-sle-update  | curl        | 8.0.1-150400.1  | 8.0.1-150400.5    | x86_64
v | repo-oss-update  | docker      | 25.0.1-1        | 26.1.0-2          | x86_64
`
	updates := parseZypperUpdates(out)
	if len(updates) != 2 {
		t.Fatalf("expected 2 updates, got %d: %+v", len(updates), updates)
	}
	if updates[0].ID != "curl" || updates[0].CurrentVersion != "8.0.1-150400.1" || updates[0].AvailableVersion != "8.0.1-150400.5" || updates[0].Category != "repo-sle-update" {
		t.Fatalf("unexpected first update: %+v", updates[0])
	}
	if updates[1].ID != "docker" || updates[1].AvailableVersion != "26.1.0-2" {
		t.Fatalf("unexpected second update: %+v", updates[1])
	}
}

func TestLinuxUpdateEnv(t *testing.T) {
	t.Setenv("PATH", "/usr/bin:/bin")
	env := linuxUpdateEnv("DEBIAN_FRONTEND=noninteractive")
	joined := strings.Join(env, "\n")
	if !strings.Contains(joined, "LC_ALL=C") {
		t.Errorf("expected LC_ALL=C in env: %v", env)
	}
	if !strings.Contains(joined, "PATH=/usr/local/sbin:") || !strings.Contains(joined, "/usr/sbin") {
		t.Errorf("expected /usr/sbin in PATH env: %v", env)
	}
	if !strings.Contains(joined, "DEBIAN_FRONTEND=noninteractive") {
		t.Errorf("expected extra env var in env: %v", env)
	}
}
