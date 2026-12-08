package common

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

// SignEd25519 signs payload using a hex-encoded 64-byte Ed25519 private key
// and returns a base64-encoded signature.
func SignEd25519(privHex string, payload []byte) (string, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(privHex))
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return "", errors.New("invalid ed25519 private key")
	}
	sig := ed25519.Sign(ed25519.PrivateKey(raw), payload)
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyEd25519 verifies a base64-encoded signature against payload using a
// hex-encoded 32-byte Ed25519 public key.
func VerifyEd25519(pubHex string, payload []byte, sigB64 string) bool {
	pub, err := hex.DecodeString(strings.TrimSpace(pubHex))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), payload, sig)
}
