package trust

import (
	"os"
	"path/filepath"
	"strings"
)

// IsWindowsTaskPath reports whether filePath is inside the Windows Task Scheduler directory.
func IsWindowsTaskPath(filePath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(filePath), "/", `\`))
	return strings.Contains(norm, `\windows\system32\tasks\`)
}

// IsCoherentWindowsProgramPath checks whether an executable resides in standard protected OS/program directories.
func IsCoherentWindowsProgramPath(exePath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(exePath), "/", `\`))
	for _, prefix := range []string{
		`c:\program files\`,
		`c:\program files (x86)\`,
		`c:\windows\system32\`,
		`c:\windows\syswow64\`,
		`c:\programdata\microsoft\`,
	} {
		if strings.HasPrefix(norm, prefix) {
			return true
		}
	}
	return false
}

// ExpandEnvVarsWindows expands common Windows environment placeholders in task <Command> paths.
func ExpandEnvVarsWindows(p string) string {
	p = strings.TrimSpace(p)
	replacements := []struct{ k, v string }{
		{"%ProgramFiles%", os.Getenv("ProgramFiles")},
		{"%ProgramFiles(x86)%", os.Getenv("ProgramFiles(x86)")},
		{"%SystemRoot%", os.Getenv("SystemRoot")},
		{"%windir%", os.Getenv("SystemRoot")},
		{"%ProgramData%", os.Getenv("ProgramData")},
	}
	for _, r := range replacements {
		if r.v != "" {
			if idx := strings.Index(strings.ToLower(p), strings.ToLower(r.k)); idx != -1 {
				p = p[:idx] + r.v + p[idx+len(r.k):]
			}
		}
	}
	return filepath.Clean(p)
}

// EvaluateFIMContext gathers STUI cryptographic and semantic evidence for a FIM file event.
// Returns nil when the path does not require STUI inspection (e.g. non-task paths).
func EvaluateFIMContext(filePath string) *FIMTrustContext {
	if !IsWindowsTaskPath(filePath) {
		return nil
	}
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil
	}
	return EvaluateTaskXMLBytes(filePath, raw)
}

// EvaluateTaskXMLBytes evaluates a Scheduled Task XML payload and verifies its target binary signature.
func EvaluateTaskXMLBytes(filePath string, raw []byte) *FIMTrustContext {
	taskInfo, err := ParseTaskXML(raw)
	if err != nil {
		return &FIMTrustContext{
			TargetPath:   filePath,
			TrustVerdict: "needs_investigation",
			Reasons:      []string{"failed to parse scheduled task XML: " + err.Error()},
		}
	}

	ctx := &FIMTrustContext{
		TargetPath: filePath,
		Task:       taskInfo,
	}

	if taskInfo.SuspiciousAction {
		ctx.TrustVerdict = "suspicious"
		ctx.TrustScore = 0
		ctx.Reasons = append(ctx.Reasons, taskInfo.SuspiciousReason)
		return ctx
	}

	if len(taskInfo.ExecCommands) == 0 {
		ctx.TrustVerdict = "needs_investigation"
		ctx.Reasons = append(ctx.Reasons, "scheduled task has no <Exec><Command> action")
		return ctx
	}

	exePath := ExpandEnvVarsWindows(taskInfo.ExecCommands[0])
	sig := VerifyFileSignature(exePath)
	ctx.Signature = &sig

	score := 0
	if sig.Valid {
		score += 35
		ctx.Reasons = append(ctx.Reasons, "valid Authenticode/Catalog signature: "+sig.Publisher)
	} else {
		ctx.TrustVerdict = "suspicious"
		ctx.TrustScore = 0
		ctx.Reasons = append(ctx.Reasons, "invalid or missing digital signature on task binary: "+sig.Error)
		return ctx
	}

	if sig.ProductName != "" {
		score += 15
		ctx.Reasons = append(ctx.Reasons, "product identified: "+sig.ProductName)
	}
	if IsCoherentWindowsProgramPath(exePath) {
		score += 20
		ctx.Reasons = append(ctx.Reasons, "coherent installation path")
	}
	if taskInfo.Author != "" && sig.Publisher != "" && strings.Contains(strings.ToLower(sig.Publisher), strings.ToLower(strings.Split(taskInfo.Author, " ")[0])) {
		score += 15
		ctx.Reasons = append(ctx.Reasons, "task author matches publisher")
	}
	if !taskInfo.SuspiciousAction {
		score += 15
	}

	ctx.TrustScore = score
	if score >= 70 {
		ctx.TrustVerdict = "trusted_update"
	} else {
		ctx.TrustVerdict = "needs_investigation"
	}
	return ctx
}
