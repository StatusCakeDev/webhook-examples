package verify_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/StatusCakeDev/webhook-examples/verify"
)

type vector struct {
	Name             string   `json:"name"`
	EndpointID       string   `json:"endpoint_id"`
	WebhookID        string   `json:"webhook_id"`
	WebhookTimestamp string   `json:"webhook_timestamp"`
	Now              int64    `json:"now"`
	BodyBase64       string   `json:"body_base64"`
	WebhookSignature string   `json:"webhook_signature"`
	PublicKeys       []string `json:"public_keys"`
	Valid            bool     `json:"valid"`
}

func TestVectors(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}

	var file struct {
		Cases []vector `json:"cases"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) == 0 {
		t.Fatal("no cases found")
	}

	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()

			body, err := base64.StdEncoding.DecodeString(c.BodyBase64)
			if err != nil {
				t.Fatal(err)
			}

			var keys []ed25519.PublicKey
			for _, k := range c.PublicKeys {
				key, err := verify.ParsePublicKey(k)
				if err != nil {
					t.Fatal(err)
				}
				keys = append(keys, key)
			}

			err = verify.Verify(c.EndpointID, c.WebhookID, c.WebhookTimestamp, body, c.WebhookSignature, keys, time.Unix(c.Now, 0))
			if accepted := err == nil; accepted != c.Valid {
				t.Errorf("accepted=%v (err=%v), want valid=%v", accepted, err, c.Valid)
			}
		})
	}
}
