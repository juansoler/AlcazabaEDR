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
	if apks[0].PackageID != "musl" {
		t.Fatalf("expected PackageID=musl, got %q", apks[0].PackageID)
	}
}

func TestParseRPMAndSnap(t *testing.T) {
	rpmOut := "curl\t8.5.0-1.el9\tRed Hat, Inc.\t1048576\nopenssl\t3.0.7-24.el9\t(none)\t204800\n"
	rpms := ParseRPMQuery(rpmOut)
	if len(rpms) != 2 {
		t.Fatalf("expected 2 rpm packages, got %d", len(rpms))
	}
	if rpms[0].Name != "curl" || rpms[0].Version != "8.5.0-1.el9" || rpms[0].Publisher != "Red Hat, Inc." || rpms[0].SizeKB != 1024 || rpms[0].PackageID != "curl" {
		t.Fatalf("unexpected rpm[0]: %+v", rpms[0])
	}
	if rpms[1].Publisher != "" {
		t.Fatalf("expected empty publisher for (none), got %q", rpms[1].Publisher)
	}

	snapOut := `Name    Version    Rev   Tracking       Publisher     Notes
core22  20240408   1380  latest/stable  canonical**   base
firefox 125.0.3-1  4173  latest/stable  mozilla**     -
`
	snaps := ParseSnapList(snapOut)
	if len(snaps) != 2 {
		t.Fatalf("expected 2 snap packages, got %d", len(snaps))
	}
	if snaps[1].Name != "firefox" || snaps[1].Version != "125.0.3-1" || snaps[1].Publisher != "mozilla**" || snaps[1].Source != "snap" || snaps[1].PackageID != "firefox" {
		t.Fatalf("unexpected snap[1]: %+v", snaps[1])
	}
}

func TestRunScanSmoke(t *testing.T) {
	rep := RunScan("test-host")
	if rep.HostID != "test-host" || rep.ScannedAt == 0 || len(rep.Checks) == 0 {
		t.Fatalf("unexpected posture report: %+v", rep)
	}
}
