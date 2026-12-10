package webhook_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/StatusCakeDev/webhook-examples/internal/webhook"
)

// The Standard Webhooks v2a test vector, from the specification.
const (
	specSeed      = "4uKPjji/dhB8w6GW3YYDnIMYvXcdHrvH6lidTr4Z+EY="
	specPublicKey = "whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w="
	specEndpoint  = "ep_2fVZdC8Kx9TR4ZoCqHWt3NnLgRb"
	specID        = "msg_2KWPBgLlAfxdpx2AI54pPJ85f4W"
	specTimestamp = "1674087231"
	specBody      = `{"type":"contact.created","timestamp":"2022-11-03T20:26:10.344522Z","data":{"id":"1f81eb52-5198-4599-803e-771906343485"}}`
	specSignature = "v2a,kG9XaxZjAEpKB8KeQQb5G1Xp73YH5Rf5gxoWe7cg1kYMiyspdtZXe9w+dAwKeOurAwxfqmlOG/QR4m9s37DzAg=="
)

func specMessage() webhook.Message {
	return webhook.Message{
		EndpointID: specEndpoint,
		ID:         specID,
		Timestamp:  specTimestamp,
		Body:       []byte(specBody),
	}
}

func specKey(t *testing.T) webhook.Key {
	t.Helper()
	seed, err := base64.StdEncoding.DecodeString(specSeed)
	if err != nil {
		t.Fatal(err)
	}
	key, err := webhook.NewKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func fixedClock(unix int64) func() time.Time {
	return func() time.Time { return time.Unix(unix, 0) }
}

func TestSpecVector(t *testing.T) {
	key := specKey(t)

	if got := webhook.EncodePublicKey(key.Public()); got != specPublicKey {
		t.Errorf("public key = %s, want %s", got, specPublicKey)
	}

	signature, err := key.Sign(specMessage())
	if err != nil {
		t.Fatal(err)
	}
	if got := webhook.FormatSignature(signature); got != specSignature {
		t.Errorf("signature = %s, want %s", got, specSignature)
	}
}

func TestVerify(t *testing.T) {
	key := specKey(t)
	other, err := webhook.NewKeyFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}

	verifier := webhook.Verifier{
		Keys: []ed25519.PublicKey{other.Public(), key.Public()},
		Now:  fixedClock(1674087231),
	}

	tests := []struct {
		name      string
		mutate    func(*webhook.Message)
		signature string
		want      error
	}{
		{name: "valid", signature: specSignature},
		{name: "valid among other entries", signature: "v1,AAAA v2a,bad " + specSignature},
		{name: "tampered body", mutate: func(m *webhook.Message) { m.Body = append(m.Body, ' ') }, signature: specSignature, want: webhook.ErrNoMatch},
		{name: "wrong endpoint", mutate: func(m *webhook.Message) { m.EndpointID = "ep_other" }, signature: specSignature, want: webhook.ErrNoMatch},
		{name: "wrong id", mutate: func(m *webhook.Message) { m.ID = "msg_other" }, signature: specSignature, want: webhook.ErrNoMatch},
		{name: "wrong timestamp", mutate: func(m *webhook.Message) { m.Timestamp = "1674087232" }, signature: specSignature, want: webhook.ErrNoMatch},
		{name: "wrong scheme only", signature: "v1," + specSignature[4:], want: webhook.ErrNoMatch},
		{name: "empty signature", signature: "", want: webhook.ErrIncomplete},
		{name: "non numeric timestamp", mutate: func(m *webhook.Message) { m.Timestamp = "12ab" }, signature: specSignature, want: webhook.ErrTimestamp},
		{name: "too old", mutate: func(m *webhook.Message) { m.Timestamp = "1674086930" }, signature: specSignature, want: webhook.ErrOutsideTolerance},
		{name: "too new", mutate: func(m *webhook.Message) { m.Timestamp = "1674087532" }, signature: specSignature, want: webhook.ErrOutsideTolerance},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := specMessage()
			if tt.mutate != nil {
				tt.mutate(&m)
			}
			if err := verifier.Verify(m, tt.signature); !errors.Is(err, tt.want) {
				t.Errorf("Verify() = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestVerifyToleranceBoundary(t *testing.T) {
	key := specKey(t)
	m := specMessage()
	signature, err := key.Sign(m)
	if err != nil {
		t.Fatal(err)
	}
	header := webhook.FormatSignature(signature)

	for _, tt := range []struct {
		now  int64
		want error
	}{
		{1674087231 + 300, nil},
		{1674087231 - 300, nil},
		{1674087231 + 301, webhook.ErrOutsideTolerance},
		{1674087231 - 301, webhook.ErrOutsideTolerance},
	} {
		v := webhook.Verifier{Keys: []ed25519.PublicKey{key.Public()}, Now: fixedClock(tt.now)}
		if err := v.Verify(m, header); !errors.Is(err, tt.want) {
			t.Errorf("now=%d: %v, want %v", tt.now, err, tt.want)
		}
	}
}

func TestSignRejectsInvalidMessages(t *testing.T) {
	key := specKey(t)
	for name, mutate := range map[string]func(*webhook.Message){
		"dot in endpoint": func(m *webhook.Message) { m.EndpointID = "ep.1" },
		"dot in id":       func(m *webhook.Message) { m.ID = "msg.1" },
		"empty endpoint":  func(m *webhook.Message) { m.EndpointID = "" },
		"empty id":        func(m *webhook.Message) { m.ID = "" },
		"bad timestamp":   func(m *webhook.Message) { m.Timestamp = "1.5" },
		"negative":        func(m *webhook.Message) { m.Timestamp = "-1" },
		"empty timestamp": func(m *webhook.Message) { m.Timestamp = "" },
	} {
		m := specMessage()
		mutate(&m)
		if _, err := key.Sign(m); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestDecodePublicKey(t *testing.T) {
	if _, err := webhook.DecodePublicKey(specPublicKey); err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}
	for name, in := range map[string]string{
		"no prefix":    specPublicKey[5:],
		"wrong prefix": "whsk_" + specPublicKey[5:],
		"unpadded":     "whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w",
		"base64url":    "whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89-oUKnkoPjx7w=",
		"too short":    "whpk_AAAA",
		"newline":      specPublicKey + "\n",
	} {
		if _, err := webhook.DecodePublicKey(in); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestParseKeySet(t *testing.T) {
	data := []byte(`{"keys":[
		{"kid":"a","public_key":"` + specPublicKey + `","extra":1},
		{"kid":"b","public_key":"whpk_nope"},
		{"kid":"c"},
		"junk"
	],"unknown":true}`)

	keys, err := webhook.ParseKeySet(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || webhook.EncodePublicKey(keys[0]) != specPublicKey {
		t.Errorf("keys = %d, want exactly the spec key", len(keys))
	}

	if _, err := webhook.ParseKeySet([]byte(`[]`)); err == nil {
		t.Error("expected an error for a non-object document")
	}
}

func TestSignRawDiffersFromSignDigest(t *testing.T) {
	key := specKey(t)
	m := specMessage()
	v := webhook.Verifier{Keys: []ed25519.PublicKey{key.Public()}, Now: fixedClock(1674087231)}

	wrong := webhook.FormatSignature(key.SignRaw(m.SignedContent()))
	if err := v.Verify(m, wrong); !errors.Is(err, webhook.ErrNoMatch) {
		t.Errorf("signature over unhashed content accepted: %v", err)
	}
}
