//go:build linux

package collectors

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestParseProcStat(t *testing.T) {
	// pid (comm) state ppid pgrp session tty_nr tpgid flags minflt cminflt majflt cmajflt utime stime
	// cutime cstime priority nice num_threads itrealvalue starttime ...
	const stat = `1234 (my app (x)) S 1200 1234 7 0 -1 4194560 100 0 0 0 10 5 0 0 20 0 3 0 98765 0 0`

	comm, ppid, session, starttime := parseProcStat(stat)
	if comm != "my app (x)" || ppid != 1200 || session != 7 || starttime != 98765 {
		t.Fatalf("parseProcStat = %q %d %d %d", comm, ppid, session, starttime)
	}

	if comm, ppid, _, _ := parseProcStat("1 (systemd) S 0"); comm != "systemd" || ppid != 0 {
		t.Fatalf("truncated stat: %q %d", comm, ppid)
	}
	if comm, _, _, _ := parseProcStat("garbage"); comm != "" {
		t.Fatalf("invalid stat must be rejected, got %q", comm)
	}
}

func TestParseProcUser(t *testing.T) {
	const status = `Name:	bash
Umask:	0022
State:	S (sleeping)
Uid:	1000	1000	1000	1000
Gid:	1000	1000	1000	1000`

	// The UID of this test is resolved to a real account name...
	self := readProcUser(os.Getpid())
	if self == "" || self == unknownUser {
		t.Fatalf("owner of the test process not resolved: %q", self)
	}

	// ...and an unknown UID is reported numerically instead of invented.
	// UID 1000 may be a real account on the machine (CI runners have one), so
	// the result is either its name or the number: never empty or "unknown".
	if got := parseProcUser(status); got == "" || got == unknownUser {
		t.Fatalf("parseProcUser = %q", got)
	}
	if got := parseProcUser("Name: x\n"); got != unknownUser {
		t.Fatalf("status without Uid = %q, want %q", got, unknownUser)
	}
}

func TestProcessCollector_SnapshotIsReal(t *testing.T) {
	procs, err := NewProcessCollector().getProcessesNative()
	if err != nil {
		t.Fatalf("getProcessesNative: %v", err)
	}

	var self *ProcessEntry
	for i := range procs {
		if procs[i].Name == "" || procs[i].ProcessID == 0 {
			t.Fatalf("entry without identity: %+v", procs[i])
		}
		if int(procs[i].ProcessID) == os.Getpid() {
			self = &procs[i]
		}
	}
	if self == nil {
		t.Fatal("the test process itself is missing from the snapshot")
	}
	if !strings.Contains(self.CommandLine, "-test") {
		t.Errorf("command line = %q, want it to contain the test flags", self.CommandLine)
	}
	if self.CreateTime < time.Now().Add(-time.Hour).Unix() {
		t.Errorf("creation time = %d, want a recent Unix time", self.CreateTime)
	}
	if self.SessionID <= 0 {
		t.Errorf("session ID = %d, want a positive value", self.SessionID)
	}
}
