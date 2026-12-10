// Package webhook models the Standard Webhooks asymmetric signature scheme
// (identifier "v2a"): the message that is signed, the Ed25519 keys that sign
// it, and the verification of the resulting signatures.
//
// A v2a signature is an Ed25519 signature over the SHA-256 hash of
//
//	{endpoint ID}.{webhook ID}.{webhook timestamp}.{raw body bytes}
//
// The endpoint ID is never sent with the request. The receiver supplies the
// value it was given, which binds each signature to one endpoint.
package webhook

import (
	"crypto/sha256"
	"fmt"
	"strings"
)

// Scheme is the signature identifier that prefixes every signature in the
// webhook-signature header.
const Scheme = "v2a"

// Message holds the values that a v2a signature covers.
type Message struct {
	// EndpointID identifies the destination endpoint. It must be unique per
	// endpoint, stable for the endpoint's lifetime, and must not contain a
	// full stop.
	EndpointID string

	// ID is the webhook-id header value. It must not contain a full stop.
	ID string

	// Timestamp is the webhook-timestamp header value exactly as sent: Unix
	// time in whole seconds. It is a string so that the signed bytes are the
	// bytes on the wire, not a reformatted number.
	Timestamp string

	// Body is the raw request body.
	Body []byte
}

// SignedContent returns the bytes that are hashed and signed.
func (m Message) SignedContent() []byte {
	content := make([]byte, 0, len(m.EndpointID)+len(m.ID)+len(m.Timestamp)+len(m.Body)+3)
	content = append(content, m.EndpointID...)
	content = append(content, '.')
	content = append(content, m.ID...)
	content = append(content, '.')
	content = append(content, m.Timestamp...)
	content = append(content, '.')
	content = append(content, m.Body...)
	return content
}

// Digest returns the SHA-256 hash of the signed content. This hash, not the
// content itself, is what Ed25519 signs.
func (m Message) Digest() [sha256.Size]byte {
	return sha256.Sum256(m.SignedContent())
}

// Validate reports whether the message is well formed for signing: the endpoint
// ID and webhook ID are non-empty and free of full stops, and the timestamp is
// a whole number of seconds.
func (m Message) Validate() error {
	if err := validateComponent("endpoint ID", m.EndpointID); err != nil {
		return err
	}
	if err := validateComponent("webhook ID", m.ID); err != nil {
		return err
	}
	if !isDecimal(m.Timestamp) {
		return fmt.Errorf("webhook timestamp %q is not a whole number of seconds", m.Timestamp)
	}
	return nil
}

// validateComponent rejects empty values and values containing a full stop,
// which would let an attacker move the boundaries between signed components.
func validateComponent(name, value string) error {
	if value == "" {
		return fmt.Errorf("%s must not be empty", name)
	}
	if strings.Contains(value, ".") {
		return fmt.Errorf("%s %q must not contain a full stop", name, value)
	}
	return nil
}

// isDecimal reports whether s is a non-empty run of ASCII digits.
func isDecimal(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
