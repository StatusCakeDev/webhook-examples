package vectors_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/StatusCakeDev/webhook-examples/internal/vectors"
	"github.com/StatusCakeDev/webhook-examples/internal/webhook"
)

var update = flag.Bool("update", false, "rewrite the committed vectors.json")

// committed is the published file, relative to this package.
var committed = filepath.Join("..", "..", "vectors", "vectors.json")

func generate(t *testing.T) vectors.File {
	t.Helper()
	file, err := vectors.Generate(vectors.Config{})
	if err != nil {
		t.Fatal(err)
	}
	return file
}

// TestCasesAgreeWithVerifier proves each case's expected outcome using the
// reference verifier. A vector that the reference implementation disagrees with
// would be a bug in the generator, not in a customer's code.
func TestCasesAgreeWithVerifier(t *testing.T) {
	t.Parallel()
	file := generate(t)

	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()

			body, err := base64.StdEncoding.DecodeString(c.BodyBase64)
			if err != nil {
				t.Fatal(err)
			}

			var keys []ed25519.PublicKey
			for _, k := range c.PublicKeys {
				key, err := webhook.DecodePublicKey(k)
				if err != nil {
					t.Fatal(err)
				}
				keys = append(keys, key)
			}

			verifier := webhook.Verifier{
				Keys:      keys,
				Tolerance: time.Duration(file.ToleranceSeconds) * time.Second,
				Now:       func() time.Time { return time.Unix(c.Now, 0) },
			}

			err = verifier.Verify(webhook.Message{
				EndpointID: c.EndpointID,
				ID:         c.WebhookID,
				Timestamp:  c.WebhookTimestamp,
				Body:       body,
			}, c.WebhookSignature)

			if got := err == nil; got != c.Valid {
				t.Errorf("verifier accepted=%v (err=%v), vector says valid=%v", got, err, c.Valid)
			}
		})
	}
}

func TestCaseNamesAreUniqueAndBothOutcomesExist(t *testing.T) {
	t.Parallel()
	file := generate(t)

	seen := map[string]bool{}
	valid, invalid := 0, 0
	for _, c := range file.Cases {
		if seen[c.Name] {
			t.Errorf("duplicate case name %q", c.Name)
		}
		seen[c.Name] = true

		if c.Description == "" {
			t.Errorf("%s: missing description", c.Name)
		}
		if _, err := strconv.ParseInt(c.WebhookTimestamp, 10, 64); err != nil {
			t.Errorf("%s: timestamp %q is not an integer", c.Name, c.WebhookTimestamp)
		}
		if !c.Valid {
			invalid++
			continue
		}
		valid++
	}
	if valid < 8 || invalid < 15 {
		t.Errorf("valid=%d invalid=%d: expected broad coverage of both", valid, invalid)
	}
}

func TestSpecVectorIsFirst(t *testing.T) {
	t.Parallel()

	c := generate(t).Cases[0]
	const want = "v2a,kG9XaxZjAEpKB8KeQQb5G1Xp73YH5Rf5gxoWe7cg1kYMiyspdtZXe9w+dAwKeOurAwxfqmlOG/QR4m9s37DzAg=="
	if c.Name != "spec-vector" || c.WebhookSignature != want {
		t.Errorf("first case = %s %q", c.Name, c.WebhookSignature)
	}
}

func TestGenerationIsDeterministic(t *testing.T) {
	t.Parallel()

	a, err := vectors.Marshal(generate(t))
	if err != nil {
		t.Fatal(err)
	}
	b, err := vectors.Marshal(generate(t))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Error("two runs with fixed seeds differ")
	}
}

func TestRandomKeysDiffer(t *testing.T) {
	t.Parallel()

	random, err := vectors.Generate(vectors.Config{Random: rand()})
	if err != nil {
		t.Fatal(err)
	}
	if random.Keys[1].PublicKey == generate(t).Keys[1].PublicKey {
		t.Error("random generation reused the fixed test key")
	}
	// Random output must still be internally consistent.
	if random.Cases[0].Name != "spec-vector" {
		t.Error("spec vector must stay anchored")
	}
}

// TestCommittedFileIsCurrent is the equivalent of a --check mode. Run with
// -update to regenerate the file.
func TestCommittedFileIsCurrent(t *testing.T) {
	t.Parallel()

	want, err := vectors.Marshal(generate(t))
	if err != nil {
		t.Fatal(err)
	}

	if *update {
		if err := os.MkdirAll(filepath.Dir(committed), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(committed, want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}

	got, err := os.ReadFile(committed)
	if err != nil {
		t.Fatalf("reading committed vectors: %v (run: go test ./internal/vectors -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Error("vectors/vectors.json is out of date (run: go test ./internal/vectors -update)")
	}
}
