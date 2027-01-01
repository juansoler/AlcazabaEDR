package mlav

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"math"
	"path/filepath"
	"strings"

	"sentinel/pkg/agent/amsi"
)

// FileFormat identifies the binary/script type being classified.
type FileFormat string

const (
	FormatPE      FileFormat = "pe"
	FormatELF     FileFormat = "elf"
	FormatMachO   FileFormat = "macho"
	FormatScript  FileFormat = "script"
	FormatUnknown FileFormat = "unknown"
)

// SignatureHint passes Authenticode/code-signing metadata into the ML extractor.
type SignatureHint struct {
	Checked       bool
	Valid         bool
	CatalogSigned bool
	Signer        string
}

// FeatureVector holds normalized static features extracted in pure Go (<10ms).
type FeatureVector struct {
	Format            FileFormat         `json:"format"`
	FileSize          int64              `json:"file_size"`
	Values            map[string]float64 `json:"values"`
	SuspiciousImports []string           `json:"suspicious_imports,omitempty"`
}

var (
	injectionAPIs = []string{"virtualallocex", "writeprocessmemory", "createremotethread", "ntunmapviewofsection", "queueuserapc", "setthreadcontext", "rtlcreateuserthread"}
	credAPIs      = []string{"lsass", "credenum", "cryptunprotectdata", "samr", "minidumpwritedump", "openprocess"}
	evasionAPIs   = []string{"isdebuggerpresent", "ntqueryinformationprocess", "etweventwrite", "amsiscanbuffer", "virtualprotect"}
	ransomAPIs    = []string{"cryptencrypt", "cryptgenkey", "bcryptencrypt", "vssadmin", "deleteshadows"}
	packedNames   = []string{"upx", "aspack", "mpress", "themida", "vmp", "enigma", "petite", ".packed"}
	elfSuspSyms   = []string{"ptrace", "memfd_create", "dlopen", "execve", "socket", "mprotect"}
)

// ExtractFeatures extracts static PE, ELF, Mach-O, or Script features without executing the file.
func ExtractFeatures(filePath string, data []byte, sig SignatureHint) FeatureVector {
	fv := FeatureVector{
		Format:   FormatUnknown,
		FileSize: int64(len(data)),
		Values:   make(map[string]float64, 24),
	}
	if len(data) == 0 {
		return fv
	}

	overallEnt := shannonEntropy(data)
	fv.Values["overall_entropy"] = overallEnt
	fv.Values["file_size_log10"] = math.Log10(float64(len(data) + 1))
	fv.Values["signed_valid"] = boolFloat(sig.Valid || sig.CatalogSigned)
	fv.Values["unsigned"] = boolFloat(sig.Checked && !sig.Valid && !sig.CatalogSigned)

	lowerPath := strings.ToLower(filePath)
	ext := filepath.Ext(lowerPath)
	if strings.Contains(lowerPath, `\temp\`) || strings.Contains(lowerPath, `/tmp/`) || strings.Contains(lowerPath, `\appdata\`) || strings.Contains(lowerPath, `\downloads\`) {
		fv.Values["temp_or_user_path"] = 1
	}

	reader := bytes.NewReader(data)
	switch {
	case len(data) >= 2 && data[0] == 'M' && data[1] == 'Z':
		fv.Format = FormatPE
		extractPE(reader, data, &fv)
	case len(data) >= 4 && bytes.Equal(data[:4], []byte{0x7f, 'E', 'L', 'F'}):
		fv.Format = FormatELF
		extractELF(reader, data, &fv)
	case isMachO(data):
		fv.Format = FormatMachO
		extractMachO(reader, data, &fv)
	case isScriptExt(ext) || isPrintableScript(data):
		fv.Format = FormatScript
		extractScript(filePath, data, &fv)
	}

	// Cross-format string IOC scan (fast lower-bound check).
	if len(data) <= 4<<20 {
		lower := strings.ToLower(string(data))
		for _, api := range injectionAPIs {
			if strings.Contains(lower, api) {
				fv.Values["api_injection"] += 1
				fv.SuspiciousImports = appendUnique(fv.SuspiciousImports, api)
			}
		}
		for _, api := range credAPIs {
			if strings.Contains(lower, api) {
				fv.Values["api_credential"] += 1
				fv.SuspiciousImports = appendUnique(fv.SuspiciousImports, api)
			}
		}
		for _, api := range evasionAPIs {
			if strings.Contains(lower, api) {
				fv.Values["api_evasion"] += 1
				fv.SuspiciousImports = appendUnique(fv.SuspiciousImports, api)
			}
		}
		for _, api := range ransomAPIs {
			if strings.Contains(lower, api) {
				fv.Values["api_ransom"] += 1
				fv.SuspiciousImports = appendUnique(fv.SuspiciousImports, api)
			}
		}
		for _, pn := range packedNames {
			if strings.Contains(lower, pn) {
				fv.Values["packed_section_hint"] = 1
			}
		}
	}

	return fv
}

func extractPE(r *bytes.Reader, data []byte, fv *FeatureVector) {
	f, err := pe.NewFile(r)
	if err != nil {
		fv.Values["malformed_header"] = 1
		return
	}
	defer f.Close()

	fv.Values["section_count"] = float64(len(f.Sections))
	maxEnt := 0.0
	sumEnt := 0.0
	rwxCount := 0.0
	maxSectionEnd := uint32(0)
	const (
		scnMemExecute = 0x20000000
		scnMemWrite   = 0x80000000
	)
	for _, sec := range f.Sections {
		name := strings.ToLower(strings.TrimRight(sec.Name, "\x00"))
		for _, pn := range packedNames {
			if strings.Contains(name, pn) {
				fv.Values["packed_section_hint"] = 1
			}
		}
		if sec.Characteristics&scnMemExecute != 0 && sec.Characteristics&scnMemWrite != 0 {
			rwxCount++
		}
		if secEnd := sec.Offset + sec.Size; secEnd > maxSectionEnd {
			maxSectionEnd = secEnd
		}
		if secData, err := sec.Data(); err == nil && len(secData) > 0 {
			e := shannonEntropy(secData)
			sumEnt += e
			if e > maxEnt {
				maxEnt = e
			}
		}
	}
	fv.Values["rwx_sections"] = rwxCount
	fv.Values["max_section_entropy"] = maxEnt
	if len(f.Sections) > 0 {
		fv.Values["mean_section_entropy"] = sumEnt / float64(len(f.Sections))
	}
	if int64(maxSectionEnd) < int64(len(data)) && len(data) > 0 {
		overlay := float64(int64(len(data))-int64(maxSectionEnd)) / float64(len(data))
		fv.Values["overlay_ratio"] = overlay
	}
	if syms, err := f.ImportedSymbols(); err == nil {
		fv.Values["import_count"] = float64(len(syms))
	}
}

func extractELF(r *bytes.Reader, data []byte, fv *FeatureVector) {
	f, err := elf.NewFile(r)
	if err != nil {
		fv.Values["malformed_header"] = 1
		return
	}
	defer f.Close()

	fv.Values["section_count"] = float64(len(f.Sections))
	rwx := 0.0
	for _, prog := range f.Progs {
		if prog.Flags&elf.PF_X != 0 && prog.Flags&elf.PF_W != 0 {
			rwx++
		}
	}
	fv.Values["rwx_sections"] = rwx
	if _, err := f.Symbols(); err != nil {
		fv.Values["stripped"] = 1
	}
	if syms, err := f.ImportedSymbols(); err == nil {
		fv.Values["import_count"] = float64(len(syms))
		for _, sym := range syms {
			lower := strings.ToLower(sym.Name)
			for _, susp := range elfSuspSyms {
				if strings.Contains(lower, susp) {
					fv.Values["api_injection"] += 1
					fv.SuspiciousImports = appendUnique(fv.SuspiciousImports, sym.Name)
				}
			}
		}
	}
	if len(data) < 64*1024 && fv.Values["overall_entropy"] > 6.8 {
		fv.Values["small_packed_dropper"] = 1
	}
}

func extractMachO(r *bytes.Reader, data []byte, fv *FeatureVector) {
	f, err := macho.NewFile(r)
	if err != nil {
		fv.Values["malformed_header"] = 1
		return
	}
	defer f.Close()
	fv.Values["section_count"] = float64(len(f.Sections))
	if f.Symtab == nil {
		fv.Values["stripped"] = 1
	}
}

func extractScript(path string, data []byte, fv *FeatureVector) {
	ins := &amsi.Inspector{MaxLayers: 3, UseNative: false}
	res := ins.Inspect(path, string(data))
	fv.Values["script_amsi_score"] = float64(res.Score) / 100.0
	fv.Values["script_decoded_layers"] = float64(res.DecodedLayers)
	for _, r := range res.MatchedRules {
		fv.SuspiciousImports = appendUnique(fv.SuspiciousImports, r)
	}
}

func isMachO(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	magic := string(data[:4])
	return magic == "\xfe\xed\xfa\xce" || magic == "\xce\xfa\xed\xfe" ||
		magic == "\xfe\xed\xfa\xcf" || magic == "\xcf\xfa\xed\xfe"
}

func isScriptExt(ext string) bool {
	switch ext {
	case ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf", ".sh", ".bash", ".py", ".pl":
		return true
	}
	return false
}

func isPrintableScript(data []byte) bool {
	limit := len(data)
	if limit > 512 {
		limit = 512
	}
	if limit == 0 {
		return false
	}
	printable := 0
	for _, b := range data[:limit] {
		if (b >= 32 && b <= 126) || b == '\n' || b == '\r' || b == '\t' {
			printable++
		}
	}
	return float64(printable)/float64(limit) >= 0.90
}

func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	n := float64(len(data))
	ent := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func boolFloat(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func appendUnique(slice []string, val string) []string {
	for _, s := range slice {
		if s == val {
			return slice
		}
	}
	return append(slice, val)
}
