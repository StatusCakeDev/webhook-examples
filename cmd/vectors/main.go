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
package main

import (
	"bytes"
	"crypto/rand"
	"flag"
	"fmt"
	"os"

	"github.com/StatusCakeDev/webhook-examples/internal/vectors"
	"github.com/StatusCakeDev/webhook-examples/internal/webhook"
)

// maxKeys is the number of distinct signing keys the vectors use.
const maxKeys = 3

type keyFiles []string

func (k *keyFiles) String() string {
	return fmt.Sprint(*k)
}

func (k *keyFiles) Set(v string) error {
	*k = append(*k, v)
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "vectors:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		keys   keyFiles
		random = flag.Bool("random", false, "generate random keys instead of the fixed test keys")
		output = flag.String("output", "", "write to this file instead of standard output")
		check  = flag.String("check", "", "compare this file with what would be generated, and fail if it differs")
	)
	flag.Var(&keys, "key", "PEM file with an Ed25519 private key to sign with (repeatable, up to 3)")
	flag.Parse()

	if flag.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flag.Arg(0))
	}
	if *random && len(keys) > 0 {
		return fmt.Errorf("-random and -key cannot be used together")
	}
	if len(keys) > maxKeys {
		return fmt.Errorf("at most %d keys can be used, got %d", maxKeys, len(keys))
	}
	if *check != "" && (*random || len(keys) > 0) {
		return fmt.Errorf("-check compares against the fixed test keys, so it cannot be combined with -random or -key")
	}
	if *check != "" && *output != "" {
		return fmt.Errorf("-check and -output cannot be used together")
	}

	config := vectors.Config{}
	for _, path := range keys {
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("reading key: %w", err)
		}
		key, err := webhook.ParsePrivateKeyPEM(data)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		config.Keys = append(config.Keys, key)
	}
	if *random || len(config.Keys) > 0 {
		config.Random = rand.Reader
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
		current, err := os.ReadFile(*check)
		if err != nil {
			return fmt.Errorf("reading %s: %w", *check, err)
		}
		if !bytes.Equal(current, data) {
			return fmt.Errorf("%s is out of date: regenerate it with `go run ./cmd/vectors -output %s`", *check, *check)
		}
		fmt.Fprintf(os.Stderr, "%s is up to date\n", *check)
		return nil

	case *output != "":
		return os.WriteFile(*output, data, 0o644)

	default:
		_, err := os.Stdout.Write(data)
		return err
	}
}
