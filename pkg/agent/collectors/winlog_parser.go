package collectors

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type windowsEventXML struct {
	System struct {
		EventID       uint32 `xml:"EventID"`
		Channel       string `xml:"Channel"`
		EventRecordID uint64 `xml:"EventRecordID"`
		TimeCreated   struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

const maxScriptBlockLen = 8192

// ParseWindowsEventXML parses a rendered Windows Event Log XML document (Sysmon,
// Security 4688, PowerShell ScriptBlock 4104) into a Sentinel collector event.
func ParseWindowsEventXML(rawXML string) (channel string, recordID uint64, item interface{}, ok bool) {
	var ev windowsEventXML
	if err := xml.Unmarshal([]byte(rawXML), &ev); err != nil {
		return "", 0, nil, false
	}

	channel = strings.TrimSpace(ev.System.Channel)
	recordID = ev.System.EventRecordID
	fields := make(map[string]string, len(ev.EventData.Data))
	for _, d := range ev.EventData.Data {
		if d.Name != "" {
			fields[d.Name] = strings.TrimSpace(d.Value)
		}
	}

	ts := parseWinEventTime(ev.System.TimeCreated.SystemTime)
	lowerChan := strings.ToLower(channel)

	switch {
	case strings.Contains(lowerChan, "sysmon"):
		switch ev.System.EventID {
		case 1:
			return channel, recordID, parseSysmonProcessCreate(fields), true
		case 3:
			return channel, recordID, parseSysmonNetworkConnect(fields, ts), true
		case 11:
			return channel, recordID, parseSysmonFileCreate(fields, ts), true
		case 12, 13, 14:
			return channel, recordID, parseSysmonRegistry(fields, ev.System.EventID, ts), true
		case 22:
			return channel, recordID, parseSysmonDNSQuery(fields, ts), true
		}
	case strings.Contains(lowerChan, "powershell") && ev.System.EventID == 4104:
		return channel, recordID, parsePowerShellScriptBlock(fields, ts), true
	case lowerChan == "security" && ev.System.EventID == 4688:
		return channel, recordID, parseSecurityProcessCreate(fields, ts), true
	}

	return channel, recordID, nil, false
}

func parseWinEventTime(raw string) int64 {
	if raw == "" {
		return time.Now().Unix()
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.Unix()
	}
	return time.Now().Unix()
}

func parsePIDString(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if strings.HasPrefix(raw, "0x") || strings.HasPrefix(raw, "0X") {
		if v, err := strconv.ParseInt(raw[2:], 16, 32); err == nil {
			return int(v)
		}
		return 0
	}
	v, _ := strconv.Atoi(raw)
	return v
}

func extractSHA256FromSysmonHashes(hashes string) string {
	for _, part := range strings.Split(hashes, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToUpper(part), "SHA256=") {
			return strings.ToLower(strings.TrimSpace(part[len("SHA256="):]))
		}
	}
	return ""
}

func parseSysmonProcessCreate(fields map[string]string) *ProcessData {
	image := fields["Image"]
	parentImage := fields["ParentImage"]
	return &ProcessData{
		ID:          parsePIDString(fields["ProcessId"]),
		PPID:        parsePIDString(fields["ParentProcessId"]),
		ParentID:    parsePIDString(fields["ParentProcessId"]),
		Name:        filepath.Base(strings.ReplaceAll(image, `\`, "/")),
		Path:        image,
		CommandLine: fields["CommandLine"],
		ParentName:  parentImage,
		ParentPath:  parentImage,
		Username:    fields["User"],
		Hash:        extractSHA256FromSysmonHashes(fields["Hashes"]),
	}
}

func parseSysmonNetworkConnect(fields map[string]string, ts int64) *NetworkData {
	srcPort, _ := strconv.Atoi(fields["SourcePort"])
	dstPort, _ := strconv.Atoi(fields["DestinationPort"])
	image := fields["Image"]
	proto := strings.ToLower(fields["Protocol"])
	if proto == "" {
		proto = "tcp"
	}
	return &NetworkData{
		Protocol:      proto,
		LocalAddress:  fields["SourceIp"],
		LocalPort:     srcPort,
		RemoteAddress: fields["DestinationIp"],
		RemotePort:    dstPort,
		State:         "ESTABLISHED",
		PID:           parsePIDString(fields["ProcessId"]),
		ProcessName:   filepath.Base(strings.ReplaceAll(image, `\`, "/")),
		ProcessPath:   image,
		FirstSeen:     time.Unix(ts, 0),
	}
}

func parseSysmonFileCreate(fields map[string]string, ts int64) *HashData {
	return &HashData{
		FilePath:     fields["TargetFilename"],
		Timestamp:    ts,
		CreatorImage: fields["Image"],
		CreatorPID:   parsePIDString(fields["ProcessId"]),
	}
}

func parseSysmonRegistry(fields map[string]string, eventID uint32, ts int64) *RegistryData {
	op := strings.ToLower(fields["EventType"])
	if op == "" {
		switch eventID {
		case 12:
			op = "create"
		case 13:
			op = "set"
		case 14:
			op = "rename"
		}
	}
	target := fields["TargetObject"]
	_, sev := ClassifyRegistryPersistencePath(target)
	if sev == "" {
		sev = "medium"
	}
	image := fields["Image"]
	return &RegistryData{
		Operation:    op,
		TargetObject: target,
		Details:      fields["Details"],
		PID:          parsePIDString(fields["ProcessId"]),
		ProcessName:  filepath.Base(strings.ReplaceAll(image, `\`, "/")),
		Severity:     sev,
		Timestamp:    ts,
	}
}

func parseSysmonDNSQuery(fields map[string]string, ts int64) *DNSQueryData {
	image := fields["Image"]
	return &DNSQueryData{
		QueryName:   strings.ToLower(strings.TrimSuffix(fields["QueryName"], ".")),
		QueryResult: fields["QueryResults"],
		PID:         parsePIDString(fields["ProcessId"]),
		ProcessName: filepath.Base(strings.ReplaceAll(image, `\`, "/")),
		ProcessPath: image,
		Timestamp:   ts,
	}
}

func parseSecurityProcessCreate(fields map[string]string, ts int64) *ProcessData {
	image := fields["NewProcessName"]
	parent := fields["ParentProcessName"]
	user := fields["SubjectUserName"]
	if dom := fields["SubjectDomainName"]; dom != "" && user != "" {
		user = dom + `\` + user
	}
	return &ProcessData{
		ID:          parsePIDString(fields["NewProcessId"]),
		PPID:        parsePIDString(fields["ProcessId"]),
		ParentID:    parsePIDString(fields["ProcessId"]),
		Name:        filepath.Base(strings.ReplaceAll(image, `\`, "/")),
		Path:        image,
		CommandLine: fields["CommandLine"],
		ParentName:  parent,
		ParentPath:  parent,
		Username:    user,
		CreateTime:  ts,
	}
}

func parsePowerShellScriptBlock(fields map[string]string, ts int64) *ProcessData {
	script := fields["ScriptBlockText"]
	if len(script) > maxScriptBlockLen {
		script = script[:maxScriptBlockLen]
	}
	return &ProcessData{
		ID:          parsePIDString(fields["ExecutionProcessID"]),
		Name:        "powershell_scriptblock",
		Path:        `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		CommandLine: script,
		CreateTime:  ts,
	}
}

// BookmarkStore persists the last processed EventRecordID per Windows Event
// channel (Winlogbeat-style checkpointing) so restarts neither miss nor replay events.
type BookmarkStore struct {
	mu       sync.Mutex
	filePath string
	records  map[string]uint64
}

// NewBookmarkStore loads existing bookmarks from filePath, or starts empty.
func NewBookmarkStore(filePath string) *BookmarkStore {
	b := &BookmarkStore{
		filePath: filePath,
		records:  make(map[string]uint64),
	}
	if filePath != "" {
		if data, err := os.ReadFile(filePath); err == nil {
			_ = json.Unmarshal(data, &b.records)
		}
	}
	return b
}

// Get returns the last saved EventRecordID for channel.
func (b *BookmarkStore) Get(channel string) uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.records[channel]
}

// Set records the latest EventRecordID for channel when it advances.
func (b *BookmarkStore) Set(channel string, recordID uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if recordID > b.records[channel] {
		b.records[channel] = recordID
	}
}

// Save writes bookmarks atomically to disk.
func (b *BookmarkStore) Save() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.filePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(b.filePath), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(b.records, "", "  ")
	if err != nil {
		return err
	}
	tmp := b.filePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, b.filePath)
}
