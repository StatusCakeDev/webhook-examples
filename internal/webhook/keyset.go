package webhook

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
)

// ParseKeySet extracts the usable Ed25519 public keys from a published key list
// (a JSON Web Key Set).
//
// Only each entry's "public_key" member is read. Entries that are not objects,
// have no usable "public_key", or carry unknown members are skipped without
// error, so that new key types or fields can be added to the published list
// without breaking existing verifiers. An error is returned only if the
// document itself is not a JSON object with a "keys" array.
func ParseKeySet(data []byte) ([]ed25519.PublicKey, error) {
	var document struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("parsing key set: %w", err)
	}

	var keys []ed25519.PublicKey
	for _, raw := range document.Keys {
		var entry struct {
			PublicKey string `json:"public_key"`
		}
		if err := json.Unmarshal(raw, &entry); err != nil {
			continue
		}

		key, err := DecodePublicKey(entry.PublicKey)
		if err != nil {
			continue
		}
		keys = append(keys, key)
	}

	return keys, nil
}

// ParsePrivateKeyPEM reads an Ed25519 private key from a PEM-encoded PKCS#8
// "PRIVATE KEY" block, as produced by `openssl genpkey -algorithm ed25519`.
func ParsePrivateKeyPEM(data []byte) (Key, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return Key{}, fmt.Errorf("no PEM block found")
	}
	if block.Type != "PRIVATE KEY" {
		return Key{}, fmt.Errorf("expected a PRIVATE KEY block, got %q", block.Type)
	}

	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return Key{}, fmt.Errorf("parsing private key: %w", err)
	}

	private, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return Key{}, fmt.Errorf("expected an Ed25519 key, got %T", parsed)
	}
	return Key{private: private}, nil
}
