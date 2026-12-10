package webhook

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
)

// PublicKeyPrefix prefixes the serialised form of an Ed25519 public key, for
// easy identification. The serialised form is the prefix followed by the
// standard (padded) base64 encoding of the 32 raw key bytes.
const PublicKeyPrefix = "whpk_"

// Key is an Ed25519 signing key.
type Key struct {
	private ed25519.PrivateKey
}

// NewKeyFromSeed derives a [Key] from a 32-byte Ed25519 seed. Ed25519 is
// deterministic, so a fixed seed always yields the same key and the same
// signatures.
func NewKeyFromSeed(seed []byte) (Key, error) {
	if len(seed) != ed25519.SeedSize {
		return Key{}, fmt.Errorf("seed must be %d bytes, got %d", ed25519.SeedSize, len(seed))
	}
	return Key{private: ed25519.NewKeyFromSeed(seed)}, nil
}

// GenerateKey creates a new random [Key], reading entropy from r.
func GenerateKey(r io.Reader) (Key, error) {
	_, private, err := ed25519.GenerateKey(r)
	if err != nil {
		return Key{}, fmt.Errorf("generating key: %w", err)
	}
	return Key{private: private}, nil
}

// Seed returns the 32-byte seed from which the key was derived.
func (k Key) Seed() []byte {
	return k.private.Seed()
}

// Public returns the public half of the key.
func (k Key) Public() ed25519.PublicKey {
	return k.private.Public().(ed25519.PublicKey)
}

// Sign validates the message and returns the raw 64-byte signature over its
// digest.
func (k Key) Sign(m Message) ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return k.SignDigest(m.Digest()), nil
}

// SignDigest signs a SHA-256 digest without validating the message it came
// from. It exists so that tests can produce signatures for deliberately
// malformed messages; production code should use [Key.Sign].
func (k Key) SignDigest(digest [sha256.Size]byte) []byte {
	return ed25519.Sign(k.private, digest[:])
}

// SignRaw signs arbitrary bytes with no hashing. It exists so that tests can
// reproduce a common implementation mistake (skipping the SHA-256 step), and
// must not be used to produce real webhook signatures.
func (k Key) SignRaw(data []byte) []byte {
	return ed25519.Sign(k.private, data)
}

// FormatSignature renders a raw signature as a webhook-signature header entry:
// the scheme identifier, a comma, then the standard base64 encoding.
func FormatSignature(signature []byte) string {
	return Scheme + "," + base64.StdEncoding.EncodeToString(signature)
}

// EncodePublicKey serialises a public key as "whpk_" plus padded standard
// base64.
func EncodePublicKey(key ed25519.PublicKey) string {
	return PublicKeyPrefix + base64.StdEncoding.EncodeToString(key)
}

// DecodePublicKey parses the serialised form produced by [EncodePublicKey].
func DecodePublicKey(s string) (ed25519.PublicKey, error) {
	encoded, ok := strings.CutPrefix(s, PublicKeyPrefix)
	if !ok {
		return nil, fmt.Errorf("public key must start with %q", PublicKeyPrefix)
	}

	raw, err := decodeStrictBase64(encoded)
	if err != nil {
		return nil, fmt.Errorf("decoding public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must be %d bytes, got %d", ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// decodeStrictBase64 decodes standard padded base64 and rejects any input that
// is not the canonical encoding of the bytes it decodes to (stray newlines,
// missing padding, non-zero trailing bits). Every language in the published
// examples applies the same rule, so they agree on malformed input.
func decodeStrictBase64(s string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if base64.StdEncoding.EncodeToString(raw) != s {
		return nil, fmt.Errorf("base64 is not in canonical form")
	}
	return raw, nil
}
