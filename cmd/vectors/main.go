// Command vectors generates vectors/vectors.json, the published test vectors
// for verifying v2a webhook signatures.
//
// With no flags the output uses fixed, publicly known test keys, so it is
// identical on every run and safe to commit. The file is anchored by the
// Standard Webhooks specification's own example.
//
// The test keys are not secrets. Never trust them in production.
//
// Usage:
//
//	go run ./cmd/vectors -output vectors/vectors.json   # regenerate
//	go run ./cmd/vectors -check vectors/vectors.json    # fail if out of date
//	go run ./cmd/vectors -key signing.pem               # sign with your own key
//	go run ./cmd/vectors -random                        # sign with random keys
//
// With neither -output nor -check, the vectors are written to standard output.
package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/StatusCakeDev/webhook-examples/internal/vectors"
	"github.com/StatusCakeDev/webhook-examples/internal/webhook"
)

// maxKeys is the number of distinct signing keys the vectors use.
const maxKeys = 3

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}

		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// keyFiles collects every use of a repeatable -key flag.
type keyFiles []string

func (k *keyFiles) String() string {
	return strings.Join(*k, ", ")
}

func (k *keyFiles) Set(v string) error {
	*k = append(*k, v)
	return nil
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vectors", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		keys   keyFiles
		random = fs.Bool("random", false, "sign with random keys instead of the fixed test keys")
		output = fs.String("output", "", "write the vectors to this file instead of standard output")
		check  = fs.String("check", "", "fail if this file differs from the vectors that would be generated")
	)
	fs.Var(&keys, "key", fmt.Sprintf("PEM file holding an Ed25519 private key to sign with (repeatable, at most %d)", maxKeys))

	if err := fs.Parse(args); err != nil {
		return err
	}

	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	if err := validate(*random, keys, *output, *check); err != nil {
		return err
	}

	config, err := configure(*random, keys)
	if err != nil {
		return err
	}

	file, err := vectors.Generate(config)
	if err != nil {
		return fmt.Errorf("generating vectors: %w", err)
	}

	data, err := vectors.Marshal(file)
	if err != nil {
		return fmt.Errorf("encoding vectors: %w", err)
	}

	switch {
	case *check != "":
		return verifyUpToDate(*check, data, stderr)
	case *output != "":
		if err := os.WriteFile(*output, data, 0o644); err != nil {
			return fmt.Errorf("writing %s: %w", *output, err)
		}
		return nil
	default:
		_, err := stdout.Write(data)
		return err
	}
}

// validate rejects combinations of flags that contradict each other.
func validate(random bool, keys keyFiles, output, check string) error {
	switch {
	case random && len(keys) > 0:
		return errors.New("-random and -key cannot be used together")
	case len(keys) > maxKeys:
		return fmt.Errorf("at most %d keys can be used, got %d", maxKeys, len(keys))
	case check != "" && (random || len(keys) > 0):
		return errors.New("-check compares against the fixed test keys, so it cannot be combined with -random or -key")
	case check != "" && output != "":
		return errors.New("-check and -output cannot be used together")
	}
	return nil
}

// configure turns the key flags into a generator configuration. With neither
// flag the configuration is empty, which selects the fixed test keys.
func configure(random bool, keys keyFiles) (vectors.Config, error) {
	var config vectors.Config

	for _, path := range keys {
		data, err := os.ReadFile(path)
		if err != nil {
			return vectors.Config{}, fmt.Errorf("reading key: %w", err)
		}

		key, err := webhook.ParsePrivateKeyPEM(data)
		if err != nil {
			return vectors.Config{}, fmt.Errorf("%s: %w", path, err)
		}

		config.Keys = append(config.Keys, key)
	}

	if random || len(config.Keys) > 0 {
		config.Random = rand.Reader
	}

	return config, nil
}

// verifyUpToDate fails unless the file already holds exactly the generated
// vectors.
func verifyUpToDate(path string, generated []byte, stderr io.Writer) error {
	current, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}

	if !bytes.Equal(current, generated) {
		return fmt.Errorf("%s is out of date: regenerate it with `go run ./cmd/vectors -output %s`", path, path)
	}

	fmt.Fprintf(stderr, "%s is up to date\n", path)
	return nil
}
