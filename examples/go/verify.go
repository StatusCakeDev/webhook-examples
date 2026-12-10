// Package verify checks StatusCake webhook signatures (Standard Webhooks v2a).
//
// It uses only the Go standard library. Copy this file into your project.
package verify

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Tolerance is how far a webhook's timestamp may be from your clock, in either
// direction.
const Tolerance = 5 * time.Minute

// ErrInvalid is returned for every rejected webhook. Return a 4xx response and
// log the reason; do not tell the sender which check failed.
var ErrInvalid = errors.New("invalid webhook")

// ParsePublicKey decodes a published key of the form "whpk_<base64>".
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	encoded, ok := strings.CutPrefix(s, "whpk_")
	if !ok {
		return nil, errors.New("public key must start with whpk_")
	}

	raw, err := strictBase64(encoded)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("public key is not 32 bytes of standard base64")
	}

	return ed25519.PublicKey(raw), nil
}

// Verify reports whether a webhook is authentic and recent.
//
//   - endpointID is the value StatusCake gave you for this endpoint. It is not
//     sent with the request: use your stored copy, never a value from the
//     request.
//   - id, timestamp and signature are the webhook-id, webhook-timestamp and
//     webhook-signature header values.
//   - body is the raw request body, exactly as received.
//   - keys are the public keys you trust.
//   - now is the current time; pass time.Now().
func Verify(endpointID, id, timestamp string, body []byte, signature string, keys []ed25519.PublicKey, now time.Time) error {
	if endpointID == "" || id == "" || timestamp == "" || signature == "" {
		return fmt.Errorf("%w: missing value", ErrInvalid)
	}

	// Reject anything that is not plain digits before parsing, so that "+5", " 5"
	// and similar are never accepted.
	for _, r := range timestamp {
		if r < '0' || r > '9' {
			return fmt.Errorf("%w: bad timestamp", ErrInvalid)
		}
	}

	sent, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: bad timestamp", ErrInvalid)
	}

	if d := time.Duration(now.Unix()-sent) * time.Second; d > Tolerance || d < -Tolerance {
		return fmt.Errorf("%w: timestamp outside tolerance", ErrInvalid)
	}

	// Signed content: endpoint ID, webhook ID, timestamp and body joined with
	// full stops. The signature is over its SHA-256 digest (32 raw bytes).
	content := endpointID + "." + id + "." + timestamp + "." + string(body)
	digest := sha256.Sum256([]byte(content))

	// The header holds one or more space-separated entries such as
	// "v2a,<base64>". Skip entries you do not understand, and accept if any v2a
	// entry verifies against any trusted key.
	for _, entry := range strings.Split(signature, " ") {
		encoded, ok := strings.CutPrefix(entry, "v2a,")
		if !ok {
			continue
		}
		sig, err := strictBase64(encoded)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		for _, key := range keys {
			if ed25519.Verify(key, digest[:], sig) {
				return nil
			}
		}
	}

	return fmt.Errorf("%w: no matching signature", ErrInvalid)
}

// strictBase64 decodes standard padded base64 and rejects non-canonical input.
func strictBase64(s string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if base64.StdEncoding.EncodeToString(raw) != s {
		return nil, errors.New("non-canonical base64")
	}
	return raw, nil
}
