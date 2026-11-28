package pipeline

import (
	"fmt"
	"strings"
)

// ScoreFactor is one fact that contributed to the score of an event. Every
// alert produced by the heuristic scorer lists its factors, so an analyst can
// see why something was flagged instead of trusting an opaque number.
type ScoreFactor struct {
	Name   string `json:"name"`
	Points int    `json:"points"`
	Detail string `json:"detail"`
}

// DefaultScorer computes a heuristic score from the facts carried by the
// event itself. It never invents data: reputation, geolocation or signature
// status are not available at this point, so they are not scored. A perfectly
// ordinary event scores 0.
type DefaultScorer struct{}

func (s *DefaultScorer) CalculateScore(event *NormalizedEvent) (int, []ScoreFactor) {
	score := &scoreBuilder{}
	if event.Process != nil {
		s.scoreProcess(score, event.Process)
	}
	if event.Network != nil {
		s.scoreNetwork(score, event.Network)
	}
	if score.total < 0 {
		score.total = 0
	}
	return score.total, score.factors
}

type scoreBuilder struct {
	total   int
	factors []ScoreFactor
}

func (b *scoreBuilder) add(name string, points int, format string, args ...interface{}) {
	b.total += points
	b.factors = append(b.factors, ScoreFactor{Name: name, Points: points, Detail: fmt.Sprintf(format, args...)})
}

func (s *DefaultScorer) scoreProcess(score *scoreBuilder, proc *ProcessInfo) {
	name := strings.ToLower(baseName(proc.Name))
	base, _ := splitExt(name)
	image := strings.ToLower(proc.Path)

	if name != "" && isSystemBinaryOutsideSystemDir(name, image) {
		score.add("system_binary_outside_system_dir", 50,
			"%s normally runs from a system directory, but this one runs from %s", proc.Name, proc.Path)
	} else if isLookalikeSystemBinary(base) {
		score.add("lookalike_system_binary_name", 50, "%s imitates the name of a system binary", proc.Name)
	}

	if isCredentialTheftTool(base) {
		score.add("credential_theft_tool", 40, "%s is a known credential dumping tool", proc.Name)
	}

	if dir := userWritableDir(image); dir != "" {
		score.add("execution_from_user_writable_dir", 25, "the image %s was executed from %s", proc.Name, dir)
	}

	if parent, child := baseName(proc.ParentName), base; parentSpawnsInterpreter(parent, child) {
		score.add("office_to_script_interpreter", 35, "%s started the script interpreter %s", parent, proc.Name)
	}
}

func (s *DefaultScorer) scoreNetwork(score *scoreBuilder, net *NetworkInfo) {
	if isScriptInterpreter(strings.ToLower(baseName(net.ProcessName))) {
		score.add("script_interpreter_network", 25, "%s opened a network connection", net.ProcessName)
	}

	if commonlyAbusedPorts[net.DstPort] {
		score.add("commonly_abused_port", 15, "destination port %d is frequently used by backdoors and C2 frameworks", net.DstPort)
	}

	if IsPrivateIP(net.DstIP) {
		score.add("private_destination", -10, "%s is a private address", net.DstIP)
	}
}

// --- helpers -----------------------------------------------------------------

// baseName returns the last element of a path written with either separator.
func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// splitExt splits "name.exe" into "name" and ".exe".
func splitExt(name string) (base, ext string) {
	if i := strings.LastIndex(name, "."); i > 0 {
		return name[:i], name[i:]
	}
	return name, ""
}

// windowsSystemBinaries are the Windows executables that are only ever
// legitimate when they run from the Windows directory.
var windowsSystemBinaries = map[string]bool{
	"svchost.exe": true, "csrss.exe": true, "lsass.exe": true, "winlogon.exe": true,
	"services.exe": true, "smss.exe": true, "wininit.exe": true, "explorer.exe": true,
	"taskhost.exe": true, "taskhostw.exe": true, "conhost.exe": true, "dllhost.exe": true,
	"regsvr32.exe": true, "rundll32.exe": true, "spoolsv.exe": true, "dwm.exe": true,
	"fontdrvhost.exe": true, "sihost.exe": true, "ctfmon.exe": true, "wmiprvse.exe": true,
	"audiodg.exe": true, "runtimebroker.exe": true, "searchindexer.exe": true,
}

// linuxSystemServices live in the system binary directories.
var linuxSystemServices = map[string]bool{
	"sshd": true, "systemd": true, "cron": true, "crond": true, "rsyslogd": true,
	"dbus-daemon": true, "systemd-journald": true, "systemd-logind": true, "init": true,
}

var linuxSystemDirs = []string{`\usr\sbin\`, `\usr\bin\`, `\sbin\`, `\bin\`, `\lib\systemd\`, `\usr\lib\systemd\`, `\lib64\systemd\`}

func isSystemBinaryOutsideSystemDir(lowerName, lowerImage string) bool {
	if lowerImage == "" {
		return false // nothing to compare against
	}
	image := normalizePath(lowerImage)

	if windowsSystemBinaries[lowerName] {
		// "X:\Windows\..." on any drive
		return !(len(image) > 3 && image[1] == ':' && strings.HasPrefix(image[3:], `windows\`))
	}
	if linuxSystemServices[lowerName] {
		for _, dir := range linuxSystemDirs {
			if strings.HasPrefix(image, dir) {
				return false
			}
		}
		return strings.HasPrefix(image, `\`)
	}
	return false
}

// lookalikeSources are the names most often imitated by malware
// ("svch0st.exe", "expl0rer.exe", "scvhost.exe").
var lookalikeSources = []string{"svchost", "csrss", "lsass", "winlogon", "services", "wininit", "explorer", "taskhost", "conhost", "dllhost", "regsvr32", "rundll32", "runtimebroker"}

// isLookalikeSystemBinary reports whether base differs from a system binary
// name by a single character, appends one character to it, or adds trailing
// spaces or dots before the extension (Windows strips those).
func isLookalikeSystemBinary(base string) bool {
	if base == "" {
		return false
	}
	if trimmed := strings.TrimRight(base, " ."); trimmed != base && windowsSystemBinaries[trimmed+".exe"] {
		return true
	}
	for _, source := range lookalikeSources {
		switch {
		case len(base) == len(source):
			if windowsSystemBinaries[base+".exe"] {
				continue
			}
			// One replaced character ("svch0st") or one swapped pair ("scvhost")
			if hamming(base, source) == 1 || oneAdjacentTransposition(base, source) {
				return true
			}
		case len(base) == len(source)+1:
			// taskhostw is a real system binary; anything else built by
			// appending one character to a system binary name is not.
			if strings.HasPrefix(base, source) && !windowsSystemBinaries[base+".exe"] {
				return true
			}
		}
	}
	return false
}

// hamming returns the number of differing positions of two strings of equal
// length.
func hamming(a, b string) int {
	diff := 0
	for i := 0; i < len(a); i++ {
		if a[i] != b[i] {
			diff++
		}
	}
	return diff
}

// oneAdjacentTransposition reports whether b differs from a only by two
// adjacent characters being swapped ("scvhost" for "svchost").
func oneAdjacentTransposition(a, b string) bool {
	for i := 0; i < len(a)-1; i++ {
		if a[i] == b[i] {
			continue
		}
		return a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
	}
	return false
}

var credentialTheftTools = map[string]bool{
	"mimikatz": true, "pypykatz": true, "safetykatz": true, "kekeo": true, "lazagne": true,
	"mimidrv": true, "pwdump": true, "pwdump7": true, "fgdump": true, "gsecdump": true,
	"dumpert": true, "nanodump": true, "sharpdump": true, "procdump64": true,
}

func isCredentialTheftTool(base string) bool {
	return credentialTheftTools[base]
}

// userWritableDirs are locations where any user can drop an executable; the
// operating system and installed software never run their binaries from them
// (the temporary directories are used by installers and updaters, which is
// why this fact alone does not reach the alert threshold). They are written
// with backslashes and matched against a normalized path.
var userWritableDirs = []string{
	`\temp\`, `\tmp\`, `\downloads\`, `\public\`,
	`\var\tmp\`, `\dev\shm\`, `\run\shm\`,
}

// normalizePath makes Windows and POSIX paths comparable.
func normalizePath(p string) string {
	return strings.ReplaceAll(p, "/", `\`)
}

func userWritableDir(lowerImage string) string {
	normalized := normalizePath(lowerImage)
	for _, dir := range userWritableDirs {
		if strings.Contains(normalized, dir) {
			return strings.Trim(dir, `\`)
		}
	}
	return ""
}

var scriptInterpreters = map[string]bool{
	"powershell.exe": true, "pwsh.exe": true, "wscript.exe": true, "cscript.exe": true,
	"mshta.exe": true, "rundll32.exe": true, "regsvr32.exe": true, "certutil.exe": true, "bitsadmin.exe": true,
}

var officeApplications = map[string]bool{
	"winword.exe": true, "excel.exe": true, "powerpnt.exe": true, "outlook.exe": true,
	"msaccess.exe": true, "onenote.exe": true, "mspub.exe": true, "acrord32.exe": true, "acrobat.exe": true,
}

func isScriptInterpreter(lowerName string) bool { return scriptInterpreters[lowerName] }

// parentSpawnsInterpreter reports whether an Office/PDF application started a
// script interpreter, the classic macro-driven attack chain.
func parentSpawnsInterpreter(parent, childBase string) bool {
	if parent == "" {
		return false
	}
	if !officeApplications[strings.ToLower(parent)] {
		return false
	}
	for name := range scriptInterpreters {
		if base, _ := splitExt(name); base == childBase {
			return true
		}
	}
	return false
}

var commonlyAbusedPorts = map[int]bool{
	4444: true, 4445: true, 4446: true, 5555: true, 6666: true, 6667: true, 6668: true,
	7777: true, 1337: true, 31337: true, 12345: true, 54321: true, 65000: true,
}
