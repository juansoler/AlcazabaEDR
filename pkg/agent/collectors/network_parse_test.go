package collectors

import "testing"

func TestSplitHostPort(t *testing.T) {
	tests := []struct {
		in       string
		ok       bool
		wantHost string
		wantPort int
	}{
		{"192.168.1.10:443", true, "192.168.1.10", 443},
		{"[::1]:8080", true, "::1", 8080},
		{"[::ffff:192.168.1.10]:443", true, "192.168.1.10", 443},
		{"[::ffff:8.8.8.8]:443", true, "8.8.8.8", 443},
		{"2606:4700::1111:443", true, "2606:4700::1111", 443},
		{"*:*", true, "*", 0},
		{"[::]:*", true, "::", 0},
		{"0.0.0.0:0", true, "0.0.0.0", 0},
		{"noport", false, "", 0},
		{"[::1]8080", false, "", 0},
		{"", false, "", 0},
	}
	for _, tt := range tests {
		got, ok := splitHostPort(tt.in)
		if ok != tt.ok || got.host != tt.wantHost || got.port != tt.wantPort {
			t.Errorf("splitHostPort(%q) = %+v %v, want %s:%d %v", tt.in, got, ok, tt.wantHost, tt.wantPort, tt.ok)
		}
	}
}

func TestParseSSOutput(t *testing.T) {
	const out = `State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
ESTAB  0      0      192.168.1.10:443   142.250.191.14:443  users:(("chrome",pid=5678,fd=12))
ESTAB  0      0      [::ffff:192.168.1.10]:50000 2606:4700::1111:443 users:(("firefox",pid=99,fd=7))
ESTAB  0      0      10.0.0.5:40000 10.0.0.9:22    users:(("my app name",pid=42,fd=3),("other",pid=43,fd=4))
SYN-SENT 0      0      10.0.0.5:40001 203.0.113.7:4444 users:(("nc",pid=7,fd=3))
ESTAB  0      0      127.0.0.1:5000 127.0.0.1:8080 users:(("local",pid=5,fd=3))
LISTEN 0      128    0.0.0.0:22        0.0.0.0:*           users:(("sshd",pid=800,fd=3))
TIME-WAIT 0 0      10.0.0.5:40002 198.51.100.1:80   ::
UNCONN 0      0      10.0.0.5:40003 198.51.100.1:81
`

	conns := parseSSOutput(out)
	want := []struct {
		local, remote string
		lport, rport  int
		state         string
		pid           int
		name          string
	}{
		{"192.168.1.10", "142.250.191.14", 443, 443, "ESTABLISHED", 5678, "chrome"},
		{"192.168.1.10", "2606:4700::1111", 50000, 443, "ESTABLISHED", 99, "firefox"},
		{"10.0.0.5", "10.0.0.9", 40000, 22, "ESTABLISHED", 42, "my app name"},
		{"10.0.0.5", "203.0.113.7", 40001, 4444, "SYN_SENT", 7, "nc"},
		{"10.0.0.5", "198.51.100.1", 40003, 81, "UNCONN", 0, "unknown"},
	}

	if len(conns) != len(want) {
		t.Fatalf("parsed %d connections, want %d: %+v", len(conns), len(want), conns)
	}
	for i, w := range want {
		c := conns[i]
		if c.LocalAddress != w.local || c.RemoteAddress != w.remote || c.LocalPort != w.lport ||
			c.RemotePort != w.rport || c.State != w.state || c.PID != w.pid || c.ProcessName != w.name {
			t.Errorf("row %d = %+v, want %+v", i, c, w)
		}
		if c.Protocol != "tcp" {
			t.Errorf("row %d protocol = %q", i, c.Protocol)
		}
	}
}

func TestParseNetstatOutput(t *testing.T) {
	const out = `Active Internet connections (servers and established)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name    
tcp        0      0 192.168.1.10:443         142.250.191.14:443     ESTABLISHED 5678/chrome          
tcp        0      0 10.0.0.5:40000           10.0.0.9:22            ESTABLISHED 42/my app name      
tcp6       0      0 :::22                    :::*                    LISTEN      800/sshd            
tcp        0      0 127.0.0.1:5000           127.0.0.1:8080         ESTABLISHED 5/local            
tcp        0      0 10.0.0.5:40001           203.0.113.7:4444       SYN_SENT    -                   
`

	conns := parseNetstatOutput(out)
	want := []struct {
		remote string
		rport  int
		state  string
		pid    int
		name   string
	}{
		{"142.250.191.14", 443, "ESTABLISHED", 5678, "chrome"},
		{"10.0.0.9", 22, "ESTABLISHED", 42, "my app name"},
		{"203.0.113.7", 4444, "SYN_SENT", 0, "unknown"},
	}

	if len(conns) != len(want) {
		t.Fatalf("parsed %d connections, want %d: %+v", len(conns), len(want), conns)
	}
	for i, w := range want {
		c := conns[i]
		if c.RemoteAddress != w.remote || c.RemotePort != w.rport || c.State != w.state ||
			c.PID != w.pid || c.ProcessName != w.name {
			t.Errorf("row %d = %+v, want %+v", i, c, w)
		}
	}
}

func TestParseSSUsers(t *testing.T) {
	tests := []struct {
		in   string
		pid  int
		name string
	}{
		{`users:(("chrome",pid=5678,fd=12))`, 5678, "chrome"},
		{`users:(("a b(c)",pid=1,fd=3),("x",pid=2,fd=4))`, 1, `a b(c)`},
		{`users:(("x",pid=2,fd=4))`, 2, "x"},
		{``, 0, "unknown"},
		{`users:((pid=3,fd=4))`, 0, "unknown"},
	}
	for _, tt := range tests {
		if pid, name := parseSSUsers(tt.in); pid != tt.pid || name != tt.name {
			t.Errorf("parseSSUsers(%q) = %d %q, want %d %q", tt.in, pid, name, tt.pid, tt.name)
		}
	}
}
