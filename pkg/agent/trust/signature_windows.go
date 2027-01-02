//go:build windows

package trust

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wintrust                   = windows.NewLazySystemDLL("wintrust.dll")
	crypt32                    = windows.NewLazySystemDLL("crypt32.dll")
	versionDLL                 = windows.NewLazySystemDLL("version.dll")
	procWinVerifyTrust         = wintrust.NewProc("WinVerifyTrust")
	procCryptCATAdminAcquire2  = wintrust.NewProc("CryptCATAdminAcquireContext2")
	procCryptCATAdminRelease   = wintrust.NewProc("CryptCATAdminReleaseContext")
	procCryptCATAdminCalcHash2 = wintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	procCryptCATAdminEnumCat   = wintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	procCryptCATAdminRelCat    = wintrust.NewProc("CryptCATAdminReleaseCatalogContext")
	procCryptCATCatInfo        = wintrust.NewProc("CryptCATCatalogInfoFromContext")
	procCryptQueryObject       = crypt32.NewProc("CryptQueryObject")
	procCertGetNameStringW     = crypt32.NewProc("CertGetNameStringW")
	procCryptMsgClose          = crypt32.NewProc("CryptMsgClose")
	procGetFileVersionInfoSize = versionDLL.NewProc("GetFileVersionInfoSizeW")
	procGetFileVersionInfo     = versionDLL.NewProc("GetFileVersionInfoW")
	procVerQueryValue          = versionDLL.NewProc("VerQueryValueW")
)

var wintrustActionGenericVerifyV2 = windows.GUID{
	Data1: 0xaac56b,
	Data2: 0xcd44,
	Data3: 0x11d0,
	Data4: [8]byte{0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee},
}

const (
	wtdUINone             = 2
	wtdRevokeNone         = 0
	wtdChoiceFile         = 1
	wtdChoiceCatalog      = 2
	wtdStateActionVerify  = 1
	wtdStateActionClose   = 2
	wtdCacheOnlyURLRet    = 0x00001000
	certQueryObjectFile   = 1
	certQueryPKCS7Embed   = 1 << 10
	certQueryFormatBinary = 1 << 1
	certNameSimpleDisplay = 4
	certNameIssuerFlag    = 1
)

type winTrustFileInfo struct {
	StructSize   uint32
	FilePath     *uint16
	FileHandle   windows.Handle
	KnownSubject *windows.GUID
}

type winTrustCatalogInfo struct {
	StructSize         uint32
	CatalogVersion     uint32
	CatalogFilePath    *uint16
	MemberTag          *uint16
	MemberFilePath     *uint16
	MemberFile         windows.Handle
	CalculatedFileHash *byte
	CalculatedHashSize uint32
	CatalogContext     uintptr
}

type winTrustData struct {
	StructSize         uint32
	PolicyCallbackData uintptr
	SIPClientData      uintptr
	UIChoice           uint32
	RevocationChecks   uint32
	UnionChoice        uint32
	InfoPtr            uintptr
	StateAction        uint32
	StateData          windows.Handle
	URLReference       *uint16
	ProvFlags          uint32
	UIContext          uint32
	SignatureSettings  uintptr
}

type catalogInfo struct {
	StructSize  uint32
	CatalogFile [260]uint16
}

// VerifyFileSignature verifies embedded Authenticode and Windows Catalog (.cat)
// signatures via WinVerifyTrust, and extracts signer and PE version metadata.
func VerifyFileSignature(filePath string) SignatureInfo {
	info := SignatureInfo{FilePath: filePath}
	if filePath == "" {
		info.Error = "empty file path"
		return info
	}
	if _, err := os.Stat(filePath); err != nil {
		info.Error = err.Error()
		return info
	}

	info.ProductName, info.FileVersion = readPEVersionStrings(filePath)

	valid, err := verifyEmbeddedAuthenticode(filePath)
	if valid {
		info.Valid = true
		info.Publisher, info.Issuer, info.Thumbprint = readEmbeddedSignerInfo(filePath)
		return info
	}

	// Fallback: check Windows Security Catalog (.cat) signature.
	catValid, catPath := verifyCatalogSignature(filePath)
	if catValid {
		info.Valid = true
		info.CatalogSigned = true
		info.Publisher, info.Issuer, info.Thumbprint = readEmbeddedSignerInfo(catPath)
		if info.Publisher == "" {
			info.Publisher = "Microsoft Windows (Catalog)"
		}
		return info
	}

	if err != nil {
		info.Error = err.Error()
	} else {
		info.Error = "no valid embedded or catalog signature"
	}
	return info
}

func verifyEmbeddedAuthenticode(filePath string) (bool, error) {
	pathPtr, err := windows.UTF16PtrFromString(filePath)
	if err != nil {
		return false, err
	}
	fileInfo := winTrustFileInfo{
		StructSize: uint32(unsafe.Sizeof(winTrustFileInfo{})),
		FilePath:   pathPtr,
	}
	data := winTrustData{
		StructSize:       uint32(unsafe.Sizeof(winTrustData{})),
		UIChoice:         wtdUINone,
		RevocationChecks: wtdRevokeNone,
		UnionChoice:      wtdChoiceFile,
		InfoPtr:          uintptr(unsafe.Pointer(&fileInfo)),
		StateAction:      wtdStateActionVerify,
		ProvFlags:        wtdCacheOnlyURLRet,
	}
	status, _, callErr := procWinVerifyTrust.Call(
		0,
		uintptr(unsafe.Pointer(&wintrustActionGenericVerifyV2)),
		uintptr(unsafe.Pointer(&data)),
	)
	data.StateAction = wtdStateActionClose
	_, _, _ = procWinVerifyTrust.Call(
		0,
		uintptr(unsafe.Pointer(&wintrustActionGenericVerifyV2)),
		uintptr(unsafe.Pointer(&data)),
	)
	if status == 0 {
		return true, nil
	}
	if callErr != nil && callErr != syscall.Errno(0) {
		return false, fmt.Errorf("WinVerifyTrust 0x%x: %w", status, callErr)
	}
	return false, fmt.Errorf("WinVerifyTrust status 0x%x", status)
}

func verifyCatalogSignature(filePath string) (bool, string) {
	pathPtr, err := windows.UTF16PtrFromString(filePath)
	if err != nil {
		return false, ""
	}
	f, err := os.Open(filePath)
	if err != nil {
		return false, ""
	}
	defer f.Close()

	var hCatAdmin uintptr
	r1, _, _ := procCryptCATAdminAcquire2.Call(uintptr(unsafe.Pointer(&hCatAdmin)), 0, 0, 0, 0)
	if r1 == 0 || hCatAdmin == 0 {
		return false, ""
	}
	defer procCryptCATAdminRelease.Call(hCatAdmin, 0)

	var hashSize uint32 = 32
	hashBuf := make([]byte, hashSize)
	r2, _, _ := procCryptCATAdminCalcHash2.Call(
		hCatAdmin,
		f.Fd(),
		uintptr(unsafe.Pointer(&hashSize)),
		uintptr(unsafe.Pointer(&hashBuf[0])),
		0,
	)
	if r2 == 0 {
		if hashSize > 32 && hashSize <= 128 {
			hashBuf = make([]byte, hashSize)
			r2, _, _ = procCryptCATAdminCalcHash2.Call(
				hCatAdmin, f.Fd(), uintptr(unsafe.Pointer(&hashSize)), uintptr(unsafe.Pointer(&hashBuf[0])), 0,
			)
		}
		if r2 == 0 {
			return false, ""
		}
	}

	catCtx, _, _ := procCryptCATAdminEnumCat.Call(
		hCatAdmin,
		uintptr(unsafe.Pointer(&hashBuf[0])),
		uintptr(hashSize),
		0,
		0,
	)
	if catCtx == 0 {
		return false, ""
	}
	defer procCryptCATAdminRelCat.Call(hCatAdmin, catCtx, 0)

	var ci catalogInfo
	ci.StructSize = uint32(unsafe.Sizeof(ci))
	r3, _, _ := procCryptCATCatInfo.Call(catCtx, uintptr(unsafe.Pointer(&ci)))
	if r3 == 0 {
		return false, ""
	}
	catFilePath := windows.UTF16ToString(ci.CatalogFile[:])
	tagStr := strings.ToUpper(hex.EncodeToString(hashBuf[:hashSize]))
	tagPtr, _ := windows.UTF16PtrFromString(tagStr)

	wci := winTrustCatalogInfo{
		StructSize:         uint32(unsafe.Sizeof(winTrustCatalogInfo{})),
		CatalogFilePath:    &ci.CatalogFile[0],
		MemberTag:          tagPtr,
		MemberFilePath:     pathPtr,
		MemberFile:         windows.Handle(f.Fd()),
		CalculatedFileHash: &hashBuf[0],
		CalculatedHashSize: hashSize,
	}
	data := winTrustData{
		StructSize:       uint32(unsafe.Sizeof(winTrustData{})),
		UIChoice:         wtdUINone,
		RevocationChecks: wtdRevokeNone,
		UnionChoice:      wtdChoiceCatalog,
		InfoPtr:          uintptr(unsafe.Pointer(&wci)),
		StateAction:      wtdStateActionVerify,
		ProvFlags:        wtdCacheOnlyURLRet,
	}
	status, _, _ := procWinVerifyTrust.Call(
		0,
		uintptr(unsafe.Pointer(&wintrustActionGenericVerifyV2)),
		uintptr(unsafe.Pointer(&data)),
	)
	data.StateAction = wtdStateActionClose
	_, _, _ = procWinVerifyTrust.Call(
		0,
		uintptr(unsafe.Pointer(&wintrustActionGenericVerifyV2)),
		uintptr(unsafe.Pointer(&data)),
	)
	return status == 0, catFilePath
}

func readEmbeddedSignerInfo(filePath string) (publisher, issuer, thumbprint string) {
	if filePath == "" {
		return "", "", ""
	}
	pathPtr, err := windows.UTF16PtrFromString(filePath)
	if err != nil {
		return "", "", ""
	}
	var encoding, contentType, formatType uint32
	var store windows.Handle
	var msg uintptr
	r1, _, _ := procCryptQueryObject.Call(
		certQueryObjectFile,
		uintptr(unsafe.Pointer(pathPtr)),
		certQueryPKCS7Embed,
		certQueryFormatBinary,
		0,
		uintptr(unsafe.Pointer(&encoding)),
		uintptr(unsafe.Pointer(&contentType)),
		uintptr(unsafe.Pointer(&formatType)),
		uintptr(unsafe.Pointer(&store)),
		uintptr(unsafe.Pointer(&msg)),
		0,
	)
	if r1 == 0 || store == 0 {
		return "", "", ""
	}
	defer windows.CertCloseStore(store, 0)
	if msg != 0 {
		defer procCryptMsgClose.Call(msg)
	}

	var parsedCerts []*x509.Certificate
	var rawByCert = make(map[*x509.Certificate][]byte)
	var fallbackPublisher, fallbackIssuer, fallbackThumb string

	var prev *windows.CertContext
	for {
		ctx, err := windows.CertEnumCertificatesInStore(store, prev)
		if err != nil || ctx == nil {
			break
		}
		prev = ctx
		subj := certGetNameString(ctx, 0)
		iss := certGetNameString(ctx, certNameIssuerFlag)
		var rawCopy []byte
		if ctx.EncodedCert != nil && ctx.Length > 0 {
			raw := unsafe.Slice(ctx.EncodedCert, ctx.Length)
			rawCopy = make([]byte, len(raw))
			copy(rawCopy, raw)
			if parsed, pErr := x509.ParseCertificate(rawCopy); pErr == nil {
				parsedCerts = append(parsedCerts, parsed)
				rawByCert[parsed] = rawCopy
			}
		}
		if subj != "" && !IsCertificateAuthorityName(subj) && fallbackPublisher == "" {
			fallbackPublisher = subj
			fallbackIssuer = iss
			if len(rawCopy) > 0 {
				sum := sha1.Sum(rawCopy)
				fallbackThumb = strings.ToUpper(hex.EncodeToString(sum[:]))
			}
		}
	}

	if leaf := SelectLeafCodeSigningCert(parsedCerts); leaf != nil {
		publisher = leaf.Subject.CommonName
		if publisher == "" && len(leaf.Subject.Organization) > 0 {
			publisher = leaf.Subject.Organization[0]
		}
		issuer = leaf.Issuer.CommonName
		if raw := rawByCert[leaf]; len(raw) > 0 {
			sum := sha1.Sum(raw)
			thumbprint = strings.ToUpper(hex.EncodeToString(sum[:]))
		}
		if publisher != "" {
			return publisher, issuer, thumbprint
		}
	}
	return fallbackPublisher, fallbackIssuer, fallbackThumb
}

func certGetNameString(ctx *windows.CertContext, flags uint32) string {
	buf := make([]uint16, 256)
	n, _, _ := procCertGetNameStringW.Call(
		uintptr(unsafe.Pointer(ctx)),
		certNameSimpleDisplay,
		uintptr(flags),
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	if n <= 1 {
		return ""
	}
	return windows.UTF16ToString(buf[:n-1])
}

func readPEVersionStrings(filePath string) (productName, fileVersion string) {
	pathPtr, err := windows.UTF16PtrFromString(filePath)
	if err != nil {
		return "", ""
	}
	var handle uint32
	sz, _, _ := procGetFileVersionInfoSize.Call(uintptr(unsafe.Pointer(pathPtr)), uintptr(unsafe.Pointer(&handle)))
	if sz == 0 || sz > 1<<20 {
		return "", ""
	}
	buf := make([]byte, sz)
	r1, _, _ := procGetFileVersionInfo.Call(uintptr(unsafe.Pointer(pathPtr)), 0, sz, uintptr(unsafe.Pointer(&buf[0])))
	if r1 == 0 {
		return "", ""
	}

	type langCodePage struct {
		lang uint16
		cp   uint16
	}
	trPtr, _ := windows.UTF16PtrFromString(`\VarFileInfo\Translation`)
	var valPtr unsafe.Pointer
	var valLen uint32
	r2, _, _ := procVerQueryValue.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(trPtr)), uintptr(unsafe.Pointer(&valPtr)), uintptr(unsafe.Pointer(&valLen)))
	if r2 == 0 || valPtr == nil || valLen < 4 {
		return "", ""
	}
	lcp := (*langCodePage)(valPtr)
	prefix := fmt.Sprintf(`\StringFileInfo\%04x%04x\`, lcp.lang, lcp.cp)

	queryStr := func(field string) string {
		qPtr, _ := windows.UTF16PtrFromString(prefix + field)
		var p unsafe.Pointer
		var l uint32
		ok, _, _ := procVerQueryValue.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(qPtr)), uintptr(unsafe.Pointer(&p)), uintptr(unsafe.Pointer(&l)))
		if ok == 0 || p == nil || l == 0 {
			return ""
		}
		return strings.TrimSpace(windows.UTF16ToString(unsafe.Slice((*uint16)(p), l)))
	}

	return queryStr("ProductName"), queryStr("FileVersion")
}
