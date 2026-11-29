package pipeline

import "testing"

func TestCanonicalSHA256(t *testing.T) {
	const digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	tests := []struct {
		name string
		hash string
		want string
	}{
		{"lower-case", digest, digest},
		{"upper-case", "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", digest},
		{"mixed-case", "E3b0C44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", digest},
		{"surrounding spaces", "  " + digest + "\n", digest},
		{"empty", "", ""},
		{"spaces only", "   ", ""},
		{"md5 (32 hex)", "d41d8cd98f00b204e9800998ecf8427e", ""},
		{"sha1 (40 hex)", "da39a3ee5e6b4b0d3255bfef95601890afd80709", ""},
		{"one character short", digest[:63], ""},
		{"one character too many", digest + "0", ""},
		{"non-hex character", "g" + digest[1:], ""},
		{"hashes= prefix", "SHA256=" + digest, ""},
		{"abbreviated hash", digest[:16], ""},
	}
	for _, tt := range tests {
		if got := CanonicalSHA256(tt.hash); got != tt.want {
			t.Errorf("%s: CanonicalSHA256(%q) = %q, want %q", tt.name, tt.hash, got, tt.want)
		}
	}
}

func TestParseAddr(t *testing.T) {
	valid := []struct {
		name string
		ip   string
		want string
	}{
		{"IPv4", "203.0.113.7", "203.0.113.7"},
		{"IPv4 with spaces", " 203.0.113.7 ", "203.0.113.7"},
		{"IPv6", "2001:db8::1", "2001:db8::1"},
		{"IPv6 expanded", "2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"},
		{"IPv4-mapped IPv6", "::ffff:203.0.113.7", "203.0.113.7"},
		{"IPv4-mapped, hex form", "::ffff:cb00:7107", "203.0.113.7"},
	}
	for _, tt := range valid {
		addr, ok := ParseAddr(tt.ip)
		if !ok || addr.String() != tt.want {
			t.Errorf("%s: ParseAddr(%q) = %v %v, want %q", tt.name, tt.ip, addr, ok, tt.want)
		}
	}

	for _, ip := range []string{"", "not-an-ip", "203.0.113", "203.0.113.7:443", "example.com", "010.0.0.1", "fe80::1%"} {
		if addr, ok := ParseAddr(ip); ok {
			t.Errorf("ParseAddr(%q) accepted %v", ip, addr)
		}
	}

	if got := CanonicalIP("bad"); got != "" {
		t.Errorf("CanonicalIP(bad) = %q, want empty", got)
	}
}

func TestIsPrivateIP_UnmappedForms(t *testing.T) {
	// The IPv4-mapped spelling of a private address is the same address.
	if !IsPrivateIP("::ffff:10.0.0.1") || !IsPrivateIP("::ffff:127.0.0.1") {
		t.Fatal("IPv4-mapped private addresses must be recognised as private")
	}
	if IsPrivateIP("::ffff:8.8.8.8") {
		t.Fatal("IPv4-mapped public address reported as private")
	}
}
