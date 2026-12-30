package posture

import "testing"

func TestDetectLinuxDistroEcosystem(t *testing.T) {
	if got := DetectLinuxDistroEcosystem("ID=ubuntu\nVERSION_ID=\"24.04\"\n"); got != "Ubuntu" {
		t.Fatalf("expected Ubuntu, got %s", got)
	}
	if got := DetectLinuxDistroEcosystem("ID=debian\nVERSION_ID=\"12\"\n"); got != "Debian" {
		t.Fatalf("expected Debian, got %s", got)
	}
	pkgs := ParseDPKGStatusForEcosystem("Package: openssl\nVersion: 3.0.13-0ubuntu3.1\nStatus: install ok installed\n\n", "Ubuntu")
	if len(pkgs) != 1 || pkgs[0].Ecosystem != "Ubuntu" {
		t.Fatalf("expected Ubuntu ecosystem package, got %+v", pkgs)
	}
}
