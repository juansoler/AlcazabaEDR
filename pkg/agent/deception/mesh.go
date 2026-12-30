package deception

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// DecoyManifest describes a synthetic, non-functional decoy file or honeytoken.
type DecoyManifest struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"` // dotenv_honeytoken | aws_honeytoken | ssh_key_decoy | ransom_canary
	Path    string `json:"path"`
	TokenID string `json:"token_id"`
}

// GenerateTokenID returns a deterministic synthetic HMAC tracking ID.
func GenerateTokenID(seed, decoyID string) string {
	mac := hmac.New(sha256.New, []byte(seed))
	mac.Write([]byte(decoyID))
	return "DECOY-" + strings.ToUpper(hex.EncodeToString(mac.Sum(nil)[:6]))
}

// DeployDecoy writes a safe synthetic decoy file containing zero real credentials.
func DeployDecoy(dir, decoyID, kind, seed string) (DecoyManifest, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return DecoyManifest{}, err
	}
	tokenID := GenerateTokenID(seed, decoyID)
	var filename, body string
	switch kind {
	case "aws_honeytoken":
		filename = "aws_credentials.canary"
		body = fmt.Sprintf("[default]\n# SYNTHETIC HONEYTOKEN - NOT A REAL CREDENTIAL (%s)\naws_access_key_id = AKIAEXAMPLE000000000\naws_secret_access_key = INVALID_SYNTHETIC_%s\n", tokenID, tokenID)
	case "dotenv_honeytoken":
		filename = ".env.backup.canary"
		body = fmt.Sprintf("# SYNTHETIC HONEYTOKEN - NOT A REAL CREDENTIAL (%s)\nDB_PASS=INVALID_SYNTHETIC_%s\n", tokenID, tokenID)
	case "ssh_key_decoy":
		filename = "id_ed25519_prod.canary"
		body = fmt.Sprintf("-----BEGIN OPENSSH PRIVATE KEY-----\nINVALID-SYNTHETIC-DECOY-%s\n-----END OPENSSH PRIVATE KEY-----\n", tokenID)
	default:
		kind = "ransom_canary"
		filename = "Q4_Financial_Report.canary.docx"
		body = fmt.Sprintf("ALCAZABA_CANARY_SENTINEL_%s\n", tokenID)
	}
	full := filepath.Join(dir, filename)
	if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
		return DecoyManifest{}, err
	}
	return DecoyManifest{ID: decoyID, Kind: kind, Path: full, TokenID: tokenID}, nil
}

// RemoveDecoy reverses a deployed decoy file cleanly.
func RemoveDecoy(m DecoyManifest) error {
	if m.Path == "" {
		return nil
	}
	if err := os.Remove(m.Path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
