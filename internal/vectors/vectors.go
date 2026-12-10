// Package vectors builds the published test vectors for v2a webhook
// verification.
//
// A vector is a complete, self-describing verification scenario: the values the
// receiver has, the clock it sees, the published keys it trusts, and whether it
// must accept or reject. Every language example in the public repository runs
// the same file, so they cannot drift apart.
//
// Ed25519 is deterministic, so with fixed key seeds the output is byte-for-byte
// reproducible and a changed vector in review is always a real change.
package vectors

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"strconv"

	"github.com/StatusCakeDev/webhook-examples/internal/webhook"
)

// Version is the format version of the vectors file.
const Version = 1

// ToleranceSeconds is the clock tolerance every vector assumes.
const ToleranceSeconds = 300

// Warning is embedded in the file so nobody mistakes the test keys for real
// ones.
const Warning = "These keys are published test keys. Their private seeds are public. " +
	"Never trust them in production."

// File is the document written to vectors.json.
type File struct {
	Version          int    `json:"version"`
	Scheme           string `json:"scheme"`
	Warning          string `json:"warning"`
	ToleranceSeconds int    `json:"tolerance_seconds"`
	Keys             []Key  `json:"keys"`
	Cases            []Case `json:"cases"`
}

// Key documents a test key. Verifiers only need the public keys that appear in
// each case; the seed is included so implementers can reproduce signatures.
type Key struct {
	Name      string `json:"name"`
	Seed      string `json:"seed_base64"`
	PublicKey string `json:"public_key"`
}

// Case is one verification scenario.
//
// To run it: build the message from EndpointID, WebhookID, WebhookTimestamp
// and the decoded body; trust only PublicKeys; treat Now as the current Unix
// time; call the verifier with WebhookSignature. The outcome must equal Valid.
type Case struct {
	Name             string   `json:"name"`
	Description      string   `json:"description"`
	EndpointID       string   `json:"endpoint_id"`
	WebhookID        string   `json:"webhook_id"`
	WebhookTimestamp string   `json:"webhook_timestamp"`
	Now              int64    `json:"now"`
	BodyBase64       string   `json:"body_base64"`
	WebhookSignature string   `json:"webhook_signature"`
	PublicKeys       []string `json:"public_keys"`
	Valid            bool     `json:"valid"`
}

// Spec vector, copied from the Standard Webhooks specification so that the
// generated file is anchored to an independent source.
const (
	specSeed      = "4uKPjji/dhB8w6GW3YYDnIMYvXcdHrvH6lidTr4Z+EY="
	specEndpoint  = "ep_2fVZdC8Kx9TR4ZoCqHWt3NnLgRb"
	specID        = "msg_2KWPBgLlAfxdpx2AI54pPJ85f4W"
	specTimestamp = 1674087231
	specBody      = `{"type":"contact.created","timestamp":"2022-11-03T20:26:10.344522Z","data":{"id":"1f81eb52-5198-4599-803e-771906343485"}}`
)

// Config controls generation.
type Config struct {
	// Random, when non-nil, is the entropy source for freshly generated keys
	// instead of the fixed test seeds. Output is then not reproducible.
	Random io.Reader

	// Keys, when non-empty, replaces the three default keys. Between one and
	// three are used as signers A, B and C, in that order; any missing slots
	// are filled by generated keys.
	Keys []webhook.Key
}

// Generate builds the vectors file.
func Generate(cfg Config) (File, error) {
	keys, err := resolveKeys(cfg)
	if err != nil {
		return File{}, err
	}

	g := &generator{a: keys[0], b: keys[1], c: keys[2]}

	spec, err := specKey()
	if err != nil {
		return File{}, err
	}
	g.spec = spec

	file := File{
		Version:          Version,
		Scheme:           webhook.Scheme,
		Warning:          Warning,
		ToleranceSeconds: ToleranceSeconds,
		Keys: []Key{
			describe("spec", spec),
			describe("a", g.a),
			describe("b", g.b),
			describe("c", g.c),
		},
	}

	if file.Cases, err = g.cases(); err != nil {
		return File{}, err
	}
	return file, nil
}

func resolveKeys(cfg Config) ([3]webhook.Key, error) {
	var keys [3]webhook.Key

	for i := range keys {
		switch {
		case i < len(cfg.Keys):
			keys[i] = cfg.Keys[i]
		case cfg.Random != nil || len(cfg.Keys) > 0:
			random := cfg.Random
			if random == nil {
				return keys, fmt.Errorf("need random source to fill key %d", i+1)
			}
			key, err := webhook.GenerateKey(random)
			if err != nil {
				return keys, err
			}
			keys[i] = key
		default:
			key, err := webhook.NewKeyFromSeed(sequentialSeed(byte(i * 0x20)))
			if err != nil {
				return keys, err
			}
			keys[i] = key
		}
	}
	return keys, nil
}

// sequentialSeed returns 32 bytes counting up from start. They are trivially
// guessable, which is the point: nobody can mistake them for secrets.
func sequentialSeed(start byte) []byte {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = start + byte(i)
	}
	return seed
}

func specKey() (webhook.Key, error) {
	seed, err := base64.StdEncoding.DecodeString(specSeed)
	if err != nil {
		return webhook.Key{}, err
	}
	return webhook.NewKeyFromSeed(seed)
}

func describe(name string, key webhook.Key) Key {
	return Key{
		Name:      name,
		Seed:      base64.StdEncoding.EncodeToString(key.Seed()),
		PublicKey: webhook.EncodePublicKey(key.Public()),
	}
}

type generator struct {
	spec, a, b, c webhook.Key
}

const (
	endpoint  = "ep_test_0001"
	messageID = "msg_test_0001"
	now       = int64(1700000000)
)

// scenario is the receiver-side view that a case starts from. A case derives
// from it by signing one thing and then presenting another.
type scenario struct {
	endpoint  string
	id        string
	timestamp int64
	body      []byte
	signers   []webhook.Key
	trusted   []webhook.Key
	now       int64
}

func base(body string, signer webhook.Key, trusted ...webhook.Key) scenario {
	if len(trusted) == 0 {
		trusted = []webhook.Key{signer}
	}
	return scenario{
		endpoint:  endpoint,
		id:        messageID,
		timestamp: now,
		body:      []byte(body),
		signers:   []webhook.Key{signer},
		trusted:   trusted,
		now:       now,
	}
}

func (g *generator) build(name, description string, s scenario, valid bool, header func(sig [][]byte) string) (Case, error) {
	m := webhook.Message{
		EndpointID: s.endpoint,
		ID:         s.id,
		Timestamp:  strconv.FormatInt(s.timestamp, 10),
		Body:       s.body,
	}

	signatures := make([][]byte, 0, len(s.signers))
	for _, signer := range s.signers {
		sig, err := signer.Sign(m)
		if err != nil {
			return Case{}, fmt.Errorf("%s: %w", name, err)
		}
		signatures = append(signatures, sig)
	}

	publicKeys := make([]string, 0, len(s.trusted))
	for _, k := range s.trusted {
		publicKeys = append(publicKeys, webhook.EncodePublicKey(k.Public()))
	}

	return Case{
		Name:             name,
		Description:      description,
		EndpointID:       m.EndpointID,
		WebhookID:        m.ID,
		WebhookTimestamp: m.Timestamp,
		Now:              s.now,
		BodyBase64:       base64.StdEncoding.EncodeToString(m.Body),
		WebhookSignature: header(signatures),
		PublicKeys:       publicKeys,
		Valid:            valid,
	}, nil
}

// joined renders every signature as a v2a entry, space separated.
func joined(sigs [][]byte) string {
	out := ""
	for i, sig := range sigs {
		if i > 0 {
			out += " "
		}
		out += webhook.FormatSignature(sig)
	}
	return out
}

func (g *generator) cases() ([]Case, error) {
	var out []Case
	add := func(c Case, err error) error {
		if err != nil {
			return err
		}
		out = append(out, c)
		return nil
	}

	// The specification's own vector, verbatim, with the clock set to its
	// timestamp.
	{
		s := scenario{
			endpoint:  specEndpoint,
			id:        specID,
			timestamp: specTimestamp,
			body:      []byte(specBody),
			signers:   []webhook.Key{g.spec},
			trusted:   []webhook.Key{g.spec},
			now:       specTimestamp,
		}
		if err := add(g.build("spec-vector",
			"The Standard Webhooks specification's own v2a example. If this fails, your implementation does not match the specification.",
			s, true, joined)); err != nil {
			return nil, err
		}
	}

	// Accepted cases.
	accepted := []struct {
		name, desc string
		s          scenario
	}{
		{"json-body", "A typical JSON body.", base(`{"event":"test.down","id":42}`, g.a)},
		{"form-encoded-body", "A form-encoded body, as sent by the legacy notification format. The raw bytes are signed, so keep the body as received.", base("Token=abc123&Status=Down&URL=https%3A%2F%2Fexample.com", g.a)},
		{"empty-body", "An empty body is valid. The signed content ends with a full stop.", base("", g.a)},
		{"unicode-body", "A non-ASCII body. Sign and verify bytes, not characters.", base("{\"name\":\"Zürich – 東京 – 🚀\"}", g.a)},
		{"binary-body", "A body that is not valid UTF-8. Do not decode it as text.", base("\xff\xfe\x00\x01{\"x\":1}\r\n", g.a)},
		{"whitespace-preserved", "A body with significant whitespace and a trailing newline. Do not parse and re-serialise it.", base("{ \"a\" : 1 ,\n  \"b\" : [ 1,2 ] }\n", g.a)},
		{"second-key-matches", "The server trusts two keys and the signature was made by the second. Try every key.", base(`{"k":2}`, g.b, g.a, g.b)},
		{"rotation-two-signatures", "During key rotation the header carries two signatures. Only the second matches a trusted key.", func() scenario {
			s := base(`{"rotating":true}`, g.a, g.b)
			s.signers = []webhook.Key{g.a, g.b}
			return s
		}()},
		{"timestamp-at-tolerance-past", "Exactly 300 seconds old. Accepted: the limit is inclusive.", func() scenario {
			s := base(`{"edge":"past"}`, g.a)
			s.timestamp = now - ToleranceSeconds
			return s
		}()},
		{"timestamp-at-tolerance-future", "Exactly 300 seconds in the future. Accepted: the limit is inclusive.", func() scenario {
			s := base(`{"edge":"future"}`, g.a)
			s.timestamp = now + ToleranceSeconds
			return s
		}()},
	}
	for _, tc := range accepted {
		if err := add(g.build(tc.name, tc.desc, tc.s, true, joined)); err != nil {
			return nil, err
		}
	}

	// Accepted: header contents the verifier must skip rather than choke on.
	{
		s := base(`{"mixed":"header"}`, g.a)
		if err := add(g.build("unknown-entries-ignored",
			"The header also holds a v1 entry and a malformed v2a entry. Skip them and accept the good one.",
			s, true, func(sigs [][]byte) string {
				return "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= v2a,not-base64!! " + joined(sigs)
			})); err != nil {
			return nil, err
		}
	}

	// Rejected cases that change one thing the receiver sees.
	rejectedViews := []struct {
		name, desc string
		change     func(*scenario)
	}{
		{"body-tampered", "One byte of the body differs from what was signed.", func(s *scenario) { s.body = append([]byte(nil), s.body...); s.body[len(s.body)-2] = 'X' }},
		{"body-reserialised", "The same JSON, reformatted. A signature covers bytes, so whitespace changes break it.", func(s *scenario) { s.body = []byte(`{ "event": "test.down", "id": 42 }`) }},
		{"wrong-endpoint-id", "The receiver's stored endpoint ID differs from the one that was signed. This is what stops a signature being replayed to another endpoint.", func(s *scenario) { s.endpoint = "ep_test_9999" }},
		{"wrong-webhook-id", "The webhook-id header was changed after signing.", func(s *scenario) { s.id = "msg_test_9999" }},
		{"wrong-timestamp", "The webhook-timestamp header was changed after signing, but is still within tolerance.", func(s *scenario) { s.timestamp = now + 1 }},
		{"untrusted-key", "A valid signature from a key that is not published.", func(s *scenario) { s.trusted = []webhook.Key{g.c} }},
		{"no-trusted-keys", "The verifier has no keys. Nothing can verify.", func(s *scenario) { s.trusted = nil }},
	}
	for _, tc := range rejectedViews {
		s := base(`{"event":"test.down","id":42}`, g.a)

		// Sign the original, then present the changed view.
		original, err := g.build(tc.name, tc.desc, s, false, joined)
		if err != nil {
			return nil, err
		}

		changed := s
		tc.change(&changed)
		original.EndpointID = changed.endpoint
		original.WebhookID = changed.id
		original.WebhookTimestamp = strconv.FormatInt(changed.timestamp, 10)
		original.BodyBase64 = base64.StdEncoding.EncodeToString(changed.body)
		original.PublicKeys = make([]string, 0, len(changed.trusted))
		for _, k := range changed.trusted {
			original.PublicKeys = append(original.PublicKeys, webhook.EncodePublicKey(k.Public()))
		}
		out = append(out, original)
	}

	// Rejected cases that change the clock.
	for _, tc := range []struct {
		name, desc string
		offset     int64
	}{
		{"timestamp-too-old", "301 seconds old. One second past the limit.", -(ToleranceSeconds + 1)},
		{"timestamp-too-new", "301 seconds in the future. One second past the limit.", ToleranceSeconds + 1},
		{"timestamp-very-old", "A day old. A replayed webhook.", -86400},
	} {
		s := base(`{"replay":true}`, g.a)
		s.timestamp = now + tc.offset
		if err := add(g.build(tc.name, tc.desc, s, false, joined)); err != nil {
			return nil, err
		}
	}

	// Rejected cases that change the signature header.
	malformed := []struct {
		name, desc string
		header     func(good string, sig []byte) string
	}{
		{"scheme-v1-only", "Only a v1 (HMAC) entry is present. A v2a verifier must not accept it.", func(string, []byte) string { return "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" }},
		{"empty-header", "No signature at all.", func(string, []byte) string { return "" }},
		{"signature-truncated", "The signature is cut short.", func(good string, sig []byte) string {
			return webhook.FormatSignature(sig[:63])
		}},
		{"signature-unpadded", "Valid bytes but base64 without padding. The scheme uses standard padded base64.", func(good string, sig []byte) string {
			return webhook.Scheme + "," + base64.RawStdEncoding.EncodeToString(sig)
		}},
		{"wrong-separator", "A semicolon instead of a comma between scheme and signature.", func(good string, sig []byte) string {
			return webhook.Scheme + ";" + base64.StdEncoding.EncodeToString(sig)
		}},
		{"signature-uppercase-scheme", "The scheme identifier is case sensitive.", func(good string, sig []byte) string {
			return "V2A," + base64.StdEncoding.EncodeToString(sig)
		}},
	}
	for _, tc := range malformed {
		s := base(`{"event":"test.down","id":42}`, g.a)
		tc := tc
		if err := add(g.build(tc.name, tc.desc, s, false, func(sigs [][]byte) string {
			return tc.header(joined(sigs), sigs[0])
		})); err != nil {
			return nil, err
		}
	}

	// Rejected: SHA-256 step skipped. A common implementation mistake that
	// produces signatures that look entirely plausible.
	{
		s := base(`{"mistake":"no-hash"}`, g.a)
		m := webhook.Message{EndpointID: s.endpoint, ID: s.id, Timestamp: strconv.FormatInt(s.timestamp, 10), Body: s.body}
		c, err := g.build("signed-content-not-hashed",
			"Signed the content directly instead of its SHA-256 digest. A common mistake. The scheme signs the digest.",
			s, false, func([][]byte) string { return webhook.FormatSignature(g.a.SignRaw(m.SignedContent())) })
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}

	// Rejected: the digest is signed hex-encoded rather than raw.
	{
		s := base(`{"mistake":"hex-digest"}`, g.a)
		m := webhook.Message{EndpointID: s.endpoint, ID: s.id, Timestamp: strconv.FormatInt(s.timestamp, 10), Body: s.body}
		digest := sha256.Sum256(m.SignedContent())
		c, err := g.build("digest-signed-as-hex",
			"Signed the hex text of the digest instead of the 32 raw bytes. The scheme signs the raw bytes.",
			s, false, func([][]byte) string { return webhook.FormatSignature(g.a.SignRaw([]byte(fmt.Sprintf("%x", digest)))) })
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}

	// Rejected: the signed content uses a different component order, which a
	// naive implementation might choose.
	{
		s := base(`{"mistake":"order"}`, g.a)
		swapped := webhook.Message{EndpointID: s.id, ID: s.endpoint, Timestamp: strconv.FormatInt(s.timestamp, 10), Body: s.body}
		c, err := g.build("components-in-wrong-order",
			"Endpoint ID and webhook ID swapped when signing. The order is endpoint, id, timestamp, body.",
			s, false, func([][]byte) string { return webhook.FormatSignature(g.a.SignDigest(swapped.Digest())) })
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}

	return out, nil
}
