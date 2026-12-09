package posture

import "testing"

func TestCalculateScore(t *testing.T) {
	score, passed, failed, warned := CalculateScore([]CheckResult{
		{Status: "pass"},
		{Status: "pass"},
		{Status: "fail"},
		{Status: "warn"},
	})
	if score != 66 || passed != 2 || failed != 1 || warned != 1 {
		t.Fatalf("CalculateScore() = (%d, %d, %d, %d), want (66, 2, 1, 1)", score, passed, failed, warned)
	}
}

func TestParseSSHDConfigAndUIDZero(t *testing.T) {
	cfg := ParseSSHDConfig("# comment\nPermitRootLogin no\nPasswordAuthentication yes\n")
	if cfg["permitrootlogin"] != "no" || cfg["passwordauthentication"] != "yes" {
		t.Fatalf("unexpected sshd config: %+v", cfg)
	}

	users := FindUIDZeroUsers("root:x:0:0:root:/root:/bin/bash\nbackdoor:x:0:0::/:/bin/sh\nnobody:x:65534:65534:::\n")
	if len(users) != 2 || users[0] != "root" || users[1] != "backdoor" {
		t.Fatalf("unexpected UID 0 users: %v", users)
	}
}

func TestParseDPKGAndAPK(t *testing.T) {
	dpkg := `Package: openssl
Status: install ok installed
Version: 3.0.11-1~deb12u2

Package: removed-pkg
Status: deinstall ok config-files
Version: 1.0.0
`
	pkgs := ParseDPKGStatus(dpkg)
	if len(pkgs) != 1 || pkgs[0].Name != "openssl" || pkgs[0].Ecosystem != "Debian" {
		t.Fatalf("unexpected dpkg parse: %+v", pkgs)
	}

	apk := `C:Q1abc
P:musl
V:1.2.4-r2

P:busybox
V:1.36.1-r5
`
	apks := ParseAPKInstalled(apk)
	if len(apks) != 2 || apks[1].Name != "busybox" || apks[1].Ecosystem != "Alpine" {
		t.Fatalf("unexpected apk parse: %+v", apks)
	}
}

func TestRunScanSmoke(t *testing.T) {
	rep := RunScan("test-host")
	if rep.HostID != "test-host" || rep.ScannedAt == 0 || len(rep.Checks) == 0 {
		t.Fatalf("unexpected posture report: %+v", rep)
	}
}
