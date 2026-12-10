//go:build !windows

package trust

// VerifyFileSignature is only implemented on Windows; other platforms return an unverified stub.
func VerifyFileSignature(filePath string) SignatureInfo {
	return SignatureInfo{
		FilePath: filePath,
		Valid:    false,
		Error:    "authenticode verification not supported on this platform",
	}
}
