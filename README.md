# webhook-examples [![test](https://github.com/StatusCakeDev/webhook-examples/actions/workflows/test.yaml/badge.svg?event=push)](https://github.com/StatusCakeDev/webhook-examples/actions/workflows/test.yaml)

Test vectors and verifier examples for StatusCake's asymmetric webhook
signatures, which implement the `v2a` scheme of the [Standard Webhooks
specification][spec].

- [`examples/`](examples): a complete verifier in Go, Python and PHP, each a
  single file you can copy into your project.
- [`vectors/vectors.json`](vectors/vectors.json): scenarios every implementation
  must agree on, for testing a verifier written in any other language.

## Verifying StatusCake webhooks

A webhook carries three headers:

| Header              | Example                                |
| ------------------- | -------------------------------------- |
| `webhook-id`        | `01a2601d-970f-73be-b16c-65ccf47cf76e` |
| `webhook-timestamp` | `1674087231`                           |
| `webhook-signature` | `v2a,kG9X…` (space-separated entries)  |

To verify one:

1. Take the raw request body, exactly as received. Do not parse it and serialise
   it again.
1. Build `{endpoint ID}.{webhook-id}.{webhook-timestamp}.{body}`. The endpoint
   ID is the value StatusCake gave you for the endpoint. It is not sent with the
   request: use your stored copy.
1. Hash that with SHA-256 and verify the signature over the 32 raw digest bytes
   with Ed25519, against the public keys you trust. Accept if any `v2a` entry in
   the header verifies against any key.
1. Reject the webhook if its timestamp is more than five minutes from your
   clock.

Each example below is a single file that does exactly this, using the standard
library (Go) or one well-known cryptography library.

<!-- pyml disable md013 -->
| Language | File                                 | Dependency                  | Run the tests                                  |
| -------- | ------------------------------------ | --------------------------- | ---------------------------------------------- |
| Go       | [`examples/go`](examples/go)         | standard library            | `cd examples/go && go test ./...`              |
| Python   | [`examples/python`](examples/python) | [`cryptography`][crypto]    | `cd examples/python && python3 -m unittest`    |
| PHP      | [`examples/php`](examples/php)       | `sodium` (bundled with PHP) | `cd examples/php && php test.php`              |
<!-- pyml enable md013 -->

The examples need Go 1.22 or later, Python 3.10 or later, or PHP 8.1 or later.
CI runs them on those versions.

### Getting the public keys

Fetch the published key set and read the `public_key` member of each key:

```text
https://app.statuscake.com/.well-known/webhook-jwks.json
```

Keys look like `whpk_` followed by standard, padded base64 of the 32 raw key
bytes. Trust every key in the set, because StatusCake publishes more than one
during a rotation. Cache the set, and refetch it if a webhook fails to verify
and the cache is old.

### Checking one webhook

To find out whether a single webhook is authentic, without writing any code,
give [`cmd/verify`](cmd/verify) the headers and the raw body:

```sh
go run ./cmd/verify \
  -jwks-url https://app.statuscake.com/.well-known/webhook-jwks.json \
  -endpoint-id ep_... \
  -id ... -timestamp 1674087231 -signature 'v2a,...' \
  -body-file body.json
```

It prints `webhook verified` and exits 0, or says why it is not valid and exits
non-zero. The body must be the raw bytes exactly as received (`-body-file -`
reads standard input). Pass `-time` with a Unix time to check a webhook you
received earlier, so that its timestamp is not judged against today. The key set
must be fetched over HTTPS.

## Test vectors

[`vectors/vectors.json`](vectors/vectors.json) holds scenarios that every
implementation must agree on: valid webhooks of different shapes (empty,
non-ASCII and binary bodies, key rotation, extra header entries) and invalid
ones (tampering, replays, wrong endpoint, malformed signatures, and the common
implementation mistakes such as skipping the SHA-256 step).

The first case is the example from the Standard Webhooks specification, so if
only one case fails for you, start there.

Each case looks like this:

```json
{
  "name": "json-body",
  "description": "A typical JSON body.",
  "endpoint_id": "ep_test_0001",
  "webhook_id": "test_0001",
  "webhook_timestamp": "1700000000",
  "now": 1700000000,
  "body_base64": "eyJldmVudCI6InRlc3QuZG93biIsImlkIjo0Mn0=",
  "webhook_signature": "v2a,…",
  "public_keys": ["whpk_…"],
  "valid": true
}
```

To run a case, build the message from `endpoint_id`, `webhook_id`,
`webhook_timestamp` and the decoded `body_base64`, trust only `public_keys`,
treat `now` as the current Unix time, and check that your verifier's answer
equals `valid`. The clock tolerance is `tolerance_seconds` (300). Bodies are
base64 because some are not valid text.

> **The keys in this file are not secrets.** Their private seeds are published
> in the file so that anyone can reproduce the signatures. Never trust them in
> production.

## License

This project is licensed under the [MIT License](LICENSE).

[spec]: https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md
[crypto]: https://cryptography.io
