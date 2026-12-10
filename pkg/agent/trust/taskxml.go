package trust

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"strings"
	"unicode/utf16"
)

type taskXMLDoc struct {
	RegistrationInfo struct {
		Author string `xml:"Author"`
		URI    string `xml:"URI"`
	} `xml:"RegistrationInfo"`
	Principals struct {
		Principal []struct {
			UserID   string `xml:"UserId"`
			RunLevel string `xml:"RunLevel"`
		} `xml:"Principal"`
	} `xml:"Principals"`
	Actions struct {
		Exec []struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
		} `xml:"Exec"`
	} `xml:"Actions"`
}

var suspiciousTaskBinaries = []string{
	"powershell.exe", "powershell", "pwsh.exe", "pwsh",
	"cmd.exe", "cmd", "wscript.exe", "wscript", "cscript.exe", "cscript",
	"mshta.exe", "mshta", "rundll32.exe", "rundll32", "regsvr32.exe", "regsvr32",
	"certutil.exe", "certutil", "bitsadmin.exe", "bitsadmin",
	"curl.exe", "curl", "wget.exe", "wget",
}

var suspiciousTaskPatterns = []string{
	"http://", "https://", " -enc", " -encodedcommand", "downloadstring",
	"invoke-expression", "iex ", "bypass", "frombase64string",
	`\temp\`, `\appdata\local\temp\`, `\users\public\`, `\programdata\`,
}

// decodeTaskXMLBytes converts UTF-16LE/BE (common in C:\Windows\System32\Tasks\*) or UTF-8 to UTF-8.
func decodeTaskXMLBytes(raw []byte) []byte {
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		return utf16ToUTF8(raw[2:], binary.LittleEndian)
	}
	if len(raw) >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
		return utf16ToUTF8(raw[2:], binary.BigEndian)
	}
	// Heuristic: UTF-16LE without BOM starts with '<\x00'
	if len(raw) >= 4 && raw[0] == '<' && raw[1] == 0x00 {
		return utf16ToUTF8(raw, binary.LittleEndian)
	}
	// Strip UTF-8 BOM if present
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	return raw
}

func utf16ToUTF8(b []byte, order binary.ByteOrder) []byte {
	n := len(b) / 2
	u16 := make([]uint16, 0, n)
	for i := 0; i+1 < len(b); i += 2 {
		u16 = append(u16, order.Uint16(b[i:i+2]))
	}
	return []byte(string(utf16.Decode(u16)))
}

// ParseTaskXML parses a Windows Scheduled Task XML definition and checks for suspicious actions.
func ParseTaskXML(raw []byte) (*TaskSemanticInfo, error) {
	utf8Raw := decodeTaskXMLBytes(raw)
	// encoding/xml rejects <?xml ... encoding="UTF-16"?> when input is now UTF-8.
	utf8Str := strings.ReplaceAll(string(utf8Raw), `encoding="UTF-16"`, `encoding="UTF-8"`)
	utf8Str = strings.ReplaceAll(utf8Str, `encoding='UTF-16'`, `encoding='UTF-8'`)
	utf8Str = strings.ReplaceAll(utf8Str, `encoding="utf-16"`, `encoding="UTF-8"`)

	var doc taskXMLDoc
	if err := xml.Unmarshal([]byte(utf8Str), &doc); err != nil {
		return nil, err
	}

	info := &TaskSemanticInfo{
		TaskURI: strings.TrimSpace(doc.RegistrationInfo.URI),
		Author:  strings.TrimSpace(doc.RegistrationInfo.Author),
	}
	if len(doc.Principals.Principal) > 0 {
		info.UserID = strings.TrimSpace(doc.Principals.Principal[0].UserID)
		info.RunLevel = strings.TrimSpace(doc.Principals.Principal[0].RunLevel)
	}
	for _, ex := range doc.Actions.Exec {
		cmd := strings.Trim(strings.TrimSpace(ex.Command), `"`)
		args := strings.TrimSpace(ex.Arguments)
		if cmd != "" {
			info.ExecCommands = append(info.ExecCommands, cmd)
			info.ExecArgs = append(info.ExecArgs, args)
			if reason := detectSuspiciousTaskExec(cmd, args); reason != "" {
				info.SuspiciousAction = true
				info.SuspiciousReason = reason
			}
		}
	}
	return info, nil
}

func detectSuspiciousTaskExec(cmd, args string) string {
	normCmd := strings.ToLower(strings.ReplaceAll(cmd, "/", `\`))
	base := normCmd
	if idx := strings.LastIndex(normCmd, `\`); idx != -1 {
		base = normCmd[idx+1:]
	}
	for _, bin := range suspiciousTaskBinaries {
		if base == bin {
			return "scheduled task invokes script/LOLBin interpreter: " + base
		}
	}
	combined := normCmd + " " + strings.ToLower(args)
	for _, pat := range suspiciousTaskPatterns {
		if strings.Contains(combined, pat) {
			return "scheduled task contains suspicious pattern: " + pat
		}
	}
	return ""
}
