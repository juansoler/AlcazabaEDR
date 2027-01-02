//go:build linux

package collectors

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

var (
	selfNSOnce sync.Once
	selfPidNS  string
	selfMntNS  string
)

func loadSelfNamespaces() {
	selfNSOnce.Do(func() {
		selfPidNS, _ = os.Readlink("/proc/self/ns/pid")
		selfMntNS, _ = os.Readlink("/proc/self/ns/mnt")
	})
}

// detectLinuxContainerProcess determines whether pid runs inside a container
// while /proc/<pid> is still alive. It checks PID namespace divergence first,
// then cgroup membership, and finally mount-namespace paths absent on the host.
func detectLinuxContainerProcess(pid int, exe string) bool {
	if pid <= 0 {
		return false
	}
	loadSelfNamespaces()
	if selfPidNS != "" {
		if pidNS, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/pid", pid)); err == nil && pidNS != "" && pidNS != selfPidNS {
			return true
		}
	}
	if cg, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid)); err == nil && IsContainerCgroup(string(cg)) {
		return true
	}
	if exe != "" && selfMntNS != "" {
		if mntNS, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/mnt", pid)); err == nil && mntNS != "" && mntNS != selfMntNS {
			cleanExe := strings.TrimSuffix(exe, " (deleted)")
			if cleanExe != "" {
				if _, err := os.Stat(cleanExe); os.IsNotExist(err) {
					return true
				}
			}
		}
	}
	return false
}

// clockTicks is USER_HZ, the unit of the process start time in /proc/<pid>/stat.
const clockTicks = 100

// getProcessesNative enumerates processes by reading /proc. One stat read per
// process gives the parent, the session and the start time; the executable and
// the command line are read from the per-process symlinks/files.
func (c *ProcessCollector) getProcessesNative() ([]ProcessEntry, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("failed to read /proc: %w", err)
	}

	bootTime := readBootTime()
	var procs []ProcessEntry

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid64, err := strconv.ParseInt(entry.Name(), 10, 32)
		if err != nil || pid64 <= 0 {
			continue // not a PID directory
		}
		pid := int(pid64)

		comm, ppid, session, startTime := readProcStat(pid)
		if comm == "" {
			continue // the process exited while we were scanning
		}

		cmdline := readProcCmdline(pid)
		exe := readProcExePath(pid)
		if exe == "" && cmdline == "" {
			continue // kernel thread: nothing to detect there
		}
		if exe != "" {
			// comm is truncated to 15 characters; the executable is exact.
			comm = filepath.Base(strings.TrimSuffix(exe, " (deleted)"))
		}

		isContainer := detectLinuxContainerProcess(pid, exe)

		procs = append(procs, ProcessEntry{
			Name:            comm,
			ProcessID:       uint32(pid),
			ParentProcessID: uint32(ppid),
			ExePath:         exe,
			CommandLine:     cmdline,
			CreateTime:      bootTime + startTime/clockTicks,
			SessionID:       int(session),
			IsContainer:     isContainer,
		})
	}

	return procs, nil
}

func (c *ProcessCollector) getProcessesLight() ([]ProcessEntry, error) {
	return c.getProcessesNative()
}

// readProcStat returns the command name, the parent PID, the session ID and
// the start time (in clock ticks since boot) of a process.
func readProcStat(pid int) (comm string, ppid, session, startTime int64) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", 0, 0, 0
	}
	return parseProcStat(string(data))
}

// parseProcStat parses the content of /proc/<pid>/stat. The command name is
// wrapped in parentheses and may itself contain spaces or parentheses.
func parseProcStat(data string) (comm string, ppid, session, startTime int64) {
	end := strings.LastIndex(data, ")")
	start := strings.Index(data, "(")
	if start < 0 || end < start {
		return "", 0, 0, 0
	}
	comm = data[start+1 : end]

	fields := strings.Fields(data[end+1:])
	// fields[0] is the state; ppid, session and starttime are fields 4, 6
	// and 22 of stat.
	if len(fields) <= 19 {
		return comm, 0, 0, 0
	}
	ppid, _ = strconv.ParseInt(fields[1], 10, 64)
	session, _ = strconv.ParseInt(fields[3], 10, 64)
	startTime, _ = strconv.ParseInt(fields[19], 10, 64)
	return comm, ppid, session, startTime
}

// readBootTime returns the boot time in Unix seconds.
func readBootTime() int64 {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "btime ") {
			boot, _ := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "btime ")), 10, 64)
			return boot
		}
	}
	return 0
}

func readProcExePath(pid int) string {
	path, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return ""
	}
	return path
}

func readProcCmdline(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return ""
	}
	// cmdline is NUL-separated
	return strings.TrimSpace(strings.ReplaceAll(string(data), "\x00", " "))
}

// describe turns a fresh snapshot row into an event, adding the owner and the
// hash of the image.
func (c *ProcessCollector) describePlatform(p ProcessEntry, byPID map[uint32]ProcessEntry, baseline bool) *ProcessData {
	data := newProcessData(p, byPID, baseline)
	data.SessionID = p.SessionID
	data.Username = readProcUser(int(p.ProcessID))

	// Hashing every image of the startup snapshot would read gigabytes for
	// little value, so only processes created afterwards are hashed.
	if !baseline {
		hashTarget := p.ExePath
		if strings.HasSuffix(hashTarget, " (deleted)") {
			// Hash the still-open inode via /proc/<pid>/exe rather than a stale
			// or replaced filesystem path.
			hashTarget = fmt.Sprintf("/proc/%d/exe", p.ProcessID)
		}
		data.Hash = c.hasher.SHA256(hashTarget)
	}
	return data
}

// readProcUser returns the owner of a process. When the UID has no entry in
// the user database the numeric UID is returned instead of a made-up name.
func readProcUser(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return unknownUser
	}
	return parseProcUser(string(data))
}

func parseProcUser(status string) string {
	uid := ""
	for _, line := range strings.Split(status, "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			// Uid: Real Effective Saved FS — prefer Effective UID (fields[2]) so
			// SUID-root privilege escalations report root rather than the caller UID.
			if len(fields) >= 3 {
				uid = fields[2]
			} else if len(fields) >= 2 {
				uid = fields[1]
			}
			break
		}
	}
	if uid == "" {
		return unknownUser
	}
	if u, err := user.LookupId(uid); err == nil {
		return u.Username
	}
	return uid
}

const unknownUser = "unknown"
