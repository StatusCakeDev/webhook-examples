// Command verify checks a single webhook against a published key set. It is a
// quick way to find out whether a webhook you received is authentic, and a
// reference for what a verifier has to do.
//
// Usage:
//
//	go run ./cmd/verify \
//	  -jwks-url https://app.statuscake.com/.well-known/webhook-jwks.json \
//	  -endpoint-id cg_... \
//	  -id ... -timestamp 1674087231 -signature 'v2a,...' \
//	  -body-file body.json
//
// Pass -body-file - to read the body from standard input. The body must be the
// raw bytes exactly as received.
//
// The command exits non-zero, and says why, when the webhook is not valid.
package main

import (
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/StatusCakeDev/webhook-examples/internal/webhook"
)

// maxJWKSBytes is far larger than any real key set. It stops an endpoint from
// feeding the command an endless response.
const maxJWKSBytes = 1 << 20

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		jwksURL    = fs.String("jwks-url", "", "URL of the published key set (required)")
		endpointID = fs.String("endpoint-id", "", "endpoint ID StatusCake gave you for this endpoint (required)")
		id         = fs.String("id", "", "value of the webhook-id header (required)")
		timestamp  = fs.String("timestamp", "", "value of the webhook-timestamp header (required)")
		signature  = fs.String("signature", "", "value of the webhook-signature header (required)")
		body       = fs.String("body", "", "the raw request body")
		bodyFile   = fs.String("body-file", "", `file holding the raw request body ("-" for standard input)`)
		tolerance  = fs.Duration("tolerance", webhook.DefaultTolerance, "how far the timestamp may be from the current time")
		at         = fs.Int64("time", 0, "treat this Unix time as now, to check a webhook received earlier (default: the real time)")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	// Report every missing flag at once, not one per run.
	var missing []string
	for _, f := range []struct{ name, value string }{
		{"-jwks-url", *jwksURL},
		{"-endpoint-id", *endpointID},
		{"-id", *id},
		{"-timestamp", *timestamp},
		{"-signature", *signature},
	} {
		if f.value == "" {
			missing = append(missing, f.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required flags: %s", strings.Join(missing, ", "))
	}
	if *body != "" && *bodyFile != "" {
		return errors.New("use only one of -body and -body-file")
	}

	raw := []byte(*body)
	if *bodyFile != "" {
		var err error
		if *bodyFile == "-" {
			raw, err = io.ReadAll(stdin)
		} else {
			raw, err = os.ReadFile(*bodyFile)
		}
		if err != nil {
			return fmt.Errorf("reading body: %w", err)
		}
	}

	keys, err := fetchKeys(*jwksURL)
	if err != nil {
		return err
	}

	verifier := webhook.Verifier{Keys: keys, Tolerance: *tolerance}
	if *at != 0 {
		verifier.Now = func() time.Time { return time.Unix(*at, 0) }
	}

	err = verifier.Verify(
		webhook.Message{
			EndpointID: *endpointID,
			ID:         *id,
			Timestamp:  *timestamp,
			Body:       raw,
		},
		*signature,
	)
	if err != nil {
		return err
	}

	fmt.Fprintln(stdout, "webhook verified")
	return nil
}

// fetchKeys downloads the key set and parses the public_key member of every key
// in it.
//
// The key set is the root of trust, so it must come over HTTPS: a key set
// fetched over plain HTTP could be swapped for one that signs whatever an
// attacker likes. Plain HTTP is accepted only for a loopback address, which
// keeps local testing possible.
func fetchKeys(rawURL string) ([]ed25519.PublicKey, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid key set URL %q", rawURL)
	}

	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
	default:
		return nil, fmt.Errorf("key set URL %q must use https", rawURL)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(u.String())
	if err != nil {
		return nil, fmt.Errorf("fetching key set: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching key set: unexpected status %s", resp.Status)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading key set: %w", err)
	}
	if len(data) > maxJWKSBytes {
		return nil, fmt.Errorf("key set is larger than %d bytes", maxJWKSBytes)
	}

	keys, err := webhook.ParseKeySet(data)
	if err != nil {
		return nil, err
	}

	// ParseKeySet skips members it cannot use. Without this check a document with
	// no usable keys would surface as "no signature matches", which hides the
	// real problem.
	if len(keys) == 0 {
		return nil, errors.New("the key set has no usable public_key members")
	}
	return keys, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
