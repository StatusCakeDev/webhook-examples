package webhook

import (
	"crypto/ed25519"
	"errors"
	"strconv"
	"strings"
	"time"
)

// DefaultTolerance is how far a webhook timestamp may differ from the current
// time, in either direction, before the webhook is rejected.
const DefaultTolerance = 5 * time.Minute

// Reasons a webhook can be rejected. Use [errors.Is] to test for them.
var (
	// ErrIncomplete means the webhook ID, timestamp, signature or endpoint ID was
	// missing.
	ErrIncomplete = errors.New("endpoint ID, webhook ID, timestamp and signature are all required")

	// ErrTimestamp means the timestamp is not a whole number of seconds.
	ErrTimestamp = errors.New("webhook timestamp is not a whole number of seconds")

	// ErrOutsideTolerance means the timestamp is too far from the current time.
	ErrOutsideTolerance = errors.New("webhook timestamp is outside the allowed tolerance")

	// ErrNoMatch means no v2a signature verified against any published key.
	ErrNoMatch = errors.New("no v2a signature matches a published key")
)

// Verifier checks webhook signatures against a set of published public keys.
type Verifier struct {
	// Keys are the published public keys. A webhook is accepted if any signature
	// verifies against any key, because the sender may rotate keys.
	Keys []ed25519.PublicKey

	// Tolerance is the allowed clock difference. Zero means [DefaultTolerance].
	Tolerance time.Duration

	// Now supplies the current time. Nil means [time.Now]. Tests inject a fixed
	// clock so that vectors do not expire.
	Now func() time.Time
}

// Verify returns nil if the webhook is authentic and fresh.
//
// signature is the complete webhook-signature header value: space-separated
// entries, of which only those starting "v2a," are considered. Malformed
// entries and entries for other schemes are skipped, not treated as errors.
func (v Verifier) Verify(m Message, signature string) error {
	if m.EndpointID == "" || m.ID == "" || m.Timestamp == "" || signature == "" {
		return ErrIncomplete
	}

	if !isDecimal(m.Timestamp) {
		return ErrTimestamp
	}

	sent, err := strconv.ParseInt(m.Timestamp, 10, 64)
	if err != nil {
		return ErrTimestamp
	}

	if difference := v.now().Unix() - sent; difference > v.tolerance() || -difference > v.tolerance() {
		return ErrOutsideTolerance
	}

	digest := m.Digest()
	for _, entry := range strings.Split(signature, " ") {
		encoded, ok := strings.CutPrefix(entry, Scheme+",")
		if !ok {
			continue
		}

		raw, err := decodeStrictBase64(encoded)
		if err != nil || len(raw) != ed25519.SignatureSize {
			continue
		}

		for _, key := range v.Keys {
			if ed25519.Verify(key, digest[:], raw) {
				return nil
			}
		}
	}

	return ErrNoMatch
}

func (v Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// tolerance returns the allowed difference in whole seconds.
func (v Verifier) tolerance() int64 {
	if v.Tolerance > 0 {
		return int64(v.Tolerance / time.Second)
	}
	return int64(DefaultTolerance / time.Second)
}
