package common

import (
	"encoding/json"
	"strings"
)

// DropMetaPrefix is the HashEvent.ProcessName prefix used to transport
// file-creator and Authenticode/Catalog signature evidence on file-drop events
// without changing the gRPC protobuf descriptor.
const DropMetaPrefix = "drop:"

// FileDropMetadata carries contextual identity and signature information for a
// newly observed file on disk.
type FileDropMetadata struct {
	CreatorImage  string `json:"creator_image,omitempty"`
	CreatorPID    int    `json:"creator_pid,omitempty"`
	SigChecked    bool   `json:"sig_checked,omitempty"`
	SignedValid   bool   `json:"signed_valid,omitempty"`
	CatalogSigned bool   `json:"catalog_signed,omitempty"`
	Signer        string `json:"signer,omitempty"`
	ProductName   string `json:"product_name,omitempty"`
	FileVersion   string `json:"file_version,omitempty"`
}

// EncodeFileDropMetadata serializes m with DropMetaPrefix.
func EncodeFileDropMetadata(m FileDropMetadata) (string, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return DropMetaPrefix + string(raw), nil
}

// DecodeFileDropMetadata parses a HashEvent.ProcessName carrying FileDropMetadata.
func DecodeFileDropMetadata(raw string) (*FileDropMetadata, bool) {
	if !strings.HasPrefix(raw, DropMetaPrefix) {
		return nil, false
	}
	body := strings.TrimPrefix(raw, DropMetaPrefix)
	var m FileDropMetadata
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		return nil, false
	}
	return &m, true
}

// IsMicrosoftSigner reports whether signer identifies an authentic Microsoft publisher.
func IsMicrosoftSigner(signer string) bool {
	lower := strings.ToLower(strings.TrimSpace(signer))
	if lower == "" || strings.Contains(lower, "self-signed") {
		return false
	}
	return strings.Contains(lower, "microsoft corporation") || strings.Contains(lower, "microsoft windows")
}
