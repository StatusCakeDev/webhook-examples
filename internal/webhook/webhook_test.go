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

	// specNow is the instant at which the spec timestamp is exactly current.
	specNow = 1674087231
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
	return func() time.Time {
		return time.Unix(unix, 0)
	}
}

func TestSpecVector(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
	key := specKey(t)

	other, err := webhook.NewKeyFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}

	verifier := webhook.Verifier{
		Keys: []ed25519.PublicKey{other.Public(), key.Public()},
		Now:  fixedClock(specNow),
	}

	tests := map[string]struct {
		mutate    func(*webhook.Message)
		signature string
		want      error
	}{
		"valid": {
			signature: specSignature,
		},
		"valid among other entries": {
			signature: "v1,AAAA v2a,bad " + specSignature,
		},
		"tampered body": {
			mutate: func(m *webhook.Message) {
				m.Body = append(m.Body, ' ')
			},
			signature: specSignature,
			want:      webhook.ErrNoMatch,
		},
		"wrong endpoint": {
			mutate: func(m *webhook.Message) {
				m.EndpointID = "ep_other"
			},
			signature: specSignature,
			want:      webhook.ErrNoMatch,
		},
		"wrong id": {
			mutate: func(m *webhook.Message) {
				m.ID = "other"
			},
			signature: specSignature,
			want:      webhook.ErrNoMatch,
		},
		"wrong timestamp": {
			mutate: func(m *webhook.Message) {
				m.Timestamp = "1674087232"
			},
			signature: specSignature,
			want:      webhook.ErrNoMatch,
		},
		"wrong scheme only": {
			signature: "v1," + specSignature[len("v2a,"):],
			want:      webhook.ErrNoMatch,
		},
		"empty signature": {
			signature: "",
			want:      webhook.ErrIncomplete,
		},
		"non numeric timestamp": {
			mutate: func(m *webhook.Message) {
				m.Timestamp = "12ab"
			},
			signature: specSignature,
			want:      webhook.ErrTimestamp,
		},
		"too old": {
			mutate: func(m *webhook.Message) {
				m.Timestamp = "1674086930"
			},
			signature: specSignature,
			want:      webhook.ErrOutsideTolerance,
		},
		"too new": {
			mutate: func(m *webhook.Message) {
				m.Timestamp = "1674087532"
			},
			signature: specSignature,
			want:      webhook.ErrOutsideTolerance,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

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
	t.Parallel()

	key := specKey(t)
	message := specMessage()

	signature, err := key.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	header := webhook.FormatSignature(signature)

	tests := map[string]struct {
		now  int64
		want error
	}{
		"exactly at the limit, in the past": {
			now: specNow + 300,
		},
		"exactly at the limit, in the future": {
			now: specNow - 300,
		},
		"one second beyond the limit, in the past": {
			now:  specNow + 301,
			want: webhook.ErrOutsideTolerance,
		},
		"one second beyond the limit, in the future": {
			now:  specNow - 301,
			want: webhook.ErrOutsideTolerance,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			verifier := webhook.Verifier{
				Keys: []ed25519.PublicKey{key.Public()},
				Now:  fixedClock(tt.now),
			}

			if err := verifier.Verify(message, header); !errors.Is(err, tt.want) {
				t.Errorf("Verify() = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestSignRejectsInvalidMessages(t *testing.T) {
	t.Parallel()
	key := specKey(t)

	tests := map[string]struct {
		mutate func(*webhook.Message)
	}{
		"dot in endpoint": {
			mutate: func(m *webhook.Message) {
				m.EndpointID = "ep.1"
			},
		},
		"dot in id": {
			mutate: func(m *webhook.Message) {
				m.ID = "msg.1"
			},
		},
		"empty endpoint": {
			mutate: func(m *webhook.Message) {
				m.EndpointID = ""
			},
		},
		"empty id": {
			mutate: func(m *webhook.Message) {
				m.ID = ""
			},
		},
		"fractional timestamp": {
			mutate: func(m *webhook.Message) {
				m.Timestamp = "1.5"
			},
		},
		"negative timestamp": {
			mutate: func(m *webhook.Message) {
				m.Timestamp = "-1"
			},
		},
		"empty timestamp": {
			mutate: func(m *webhook.Message) {
				m.Timestamp = ""
			},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			m := specMessage()
			tt.mutate(&m)

			if _, err := key.Sign(m); err == nil {
				t.Error("Sign() = nil, want an error")
			}
		})
	}
}

func TestDecodePublicKey(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		input   string
		wantErr bool
	}{
		"valid": {
			input: specPublicKey,
		},
		"no prefix": {
			input:   specPublicKey[len("whpk_"):],
			wantErr: true,
		},
		"wrong prefix": {
			input:   "whsk_" + specPublicKey[len("whpk_"):],
			wantErr: true,
		},
		"unpadded": {
			input:   "whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w",
			wantErr: true,
		},
		"base64url alphabet": {
			input:   "whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89-oUKnkoPjx7w=",
			wantErr: true,
		},
		"too short": {
			input:   "whpk_AAAA",
			wantErr: true,
		},
		"trailing newline": {
			input:   specPublicKey + "\n",
			wantErr: true,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := webhook.DecodePublicKey(tt.input)
			if gotErr := err != nil; gotErr != tt.wantErr {
				t.Errorf("DecodePublicKey() error = %v, want an error: %t", err, tt.wantErr)
			}
		})
	}
}

func TestParseKeySet(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		document string
		want     []string
		wantErr  bool
	}{
		"skips members it cannot use": {
			document: `{"keys":[
				{"kid":"a","public_key":"` + specPublicKey + `","extra":1},
				{"kid":"b","public_key":"whpk_nope"},
				{"kid":"c"},
				"junk"
			],"unknown":true}`,
			want: []string{specPublicKey},
		},
		"no keys": {
			document: `{"keys":[]}`,
		},
		"not an object": {
			document: `[]`,
			wantErr:  true,
		},
		"not JSON": {
			document: `<html>`,
			wantErr:  true,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			keys, err := webhook.ParseKeySet([]byte(tt.document))
			if gotErr := err != nil; gotErr != tt.wantErr {
				t.Fatalf("ParseKeySet() error = %v, want an error: %t", err, tt.wantErr)
			}
			if len(keys) != len(tt.want) {
				t.Fatalf("ParseKeySet() returned %d keys, want %d", len(keys), len(tt.want))
			}
			for i, key := range keys {
				if got := webhook.EncodePublicKey(key); got != tt.want[i] {
					t.Errorf("key %d = %s, want %s", i, got, tt.want[i])
				}
			}
		})
	}
}

func TestSignRawDiffersFromSignDigest(t *testing.T) {
	t.Parallel()

	key := specKey(t)
	message := specMessage()
	verifier := webhook.Verifier{
		Keys: []ed25519.PublicKey{key.Public()},
		Now:  fixedClock(specNow),
	}

	// A signature over the content itself, rather than over its digest, is the
	// mistake that the "signed-content-not-hashed" vector exists to catch.
	wrong := webhook.FormatSignature(key.SignRaw(message.SignedContent()))

	if err := verifier.Verify(message, wrong); !errors.Is(err, webhook.ErrNoMatch) {
		t.Errorf("signature over unhashed content: Verify() = %v, want %v", err, webhook.ErrNoMatch)
	}
}
