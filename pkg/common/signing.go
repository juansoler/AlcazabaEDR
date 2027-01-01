package common

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

// GenerateEd25519KeypairHex returns hex-encoded (publicKey, privateKey) strings.
func GenerateEd25519KeypairHex() (string, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(pub), hex.EncodeToString(priv), nil
}

// VerifyHexSHA256AndEd25519 verifies both the raw SHA-256 digest (hex) and the
// Ed25519 signature over the payload. When pubHex is non-empty, sigB64 is required
// (fail-closed).
func VerifyHexSHA256AndEd25519(payload []byte, expectedSHA256Hex, pubHex, sigB64 string) error {
	if expectedSHA256Hex != "" {
		sum := sha256.Sum256(payload)
		got := hex.EncodeToString(sum[:])
		if !strings.EqualFold(got, strings.TrimSpace(expectedSHA256Hex)) {
			return errors.New("SHA-256 checksum mismatch")
		}
	}
	if strings.TrimSpace(pubHex) != "" {
		if strings.TrimSpace(sigB64) == "" {
			return errors.New("missing required Ed25519 signature")
		}
		if !VerifyEd25519(pubHex, payload, sigB64) {
			return errors.New("Ed25519 signature verification failed")
		}
	}
	return nil
}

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
