# How To Contribute

Contributions are welcome as we strive to make this repository as useful as
possible for everyone. However time is not always on our side, and changes may
not be reviewed or merged in a timely manner.

If this repository is found to be missing in functionality, please open an issue
describing the proposed change - discussing changes ahead of time reduces
friction within pull requests.

## Prerequisites

You will need the following things properly installed on your computer:

- [Git](https://git-scm.com/)
- [Go](https://go.dev/) (1.27+)
- [Make](https://www.gnu.org/software/make/) (4.0+)

## Installation

If you wish to work on this repository, you'll first need [Go](https://go.dev/)
installed on your machine (the version named in `go.mod`).

Besides the Go toolchain, you need only the languages that are being changed or
included. `make test` and `make check-vectors` need Go alone.

## Layout

<!-- pyml disable md013 -->
| Path                | What it is                                                         |
| ------------------- | ------------------------------------------------------------------ |
| `examples/`         | The verifiers customers copy: `go`, `python` and `php`.            |
| `vectors/`          | `vectors.json`, the published test vectors. Generated, not edited. |
| `internal/webhook`  | The reference verifier that every vector is checked against.       |
| `internal/vectors`  | The vector generator.                                              |
| `cmd/vectors`       | Writes and checks `vectors/vectors.json`.                          |
| `cmd/verify`        | Verifies a single webhook against a published key set.             |
<!-- pyml enable md013 -->

The examples are single files that people copy into their own projects, so keep
each one self-contained and dependency-light.

## Running Tests

- `make test` vets and tests the package and examples.

## Publishing the Key Set

The published key set is an ordinary JWK Set with one extra member,
`public_key`, holding the key in the `whpk_` form that webhook verifiers read.
[jwtverify](https://github.com/tomasbasham/jwtverify) builds it from the signing
key without knowing anything about webhooks:

```sh
jwtverify jwks create --key signing.pem \
  --field use=sig \
  --field 'public_key=whpk_{{ .x | decodeB64URL | encodeB64 }}'
```

Pass several `--key` options to publish more than one key during a rotation.

## Changing the Test Vectors

`vectors/vectors.json` is generated. Edit the generator in `internal/vectors`,
then run `make vectors` and commit both. The test keys are fixed and Ed25519
signatures are deterministic, so the file only changes when you change the
generator: a diff you did not expect is a bug.

Every case is checked against the reference verifier in `internal/webhook`, so a
new case has to be one that the reference implementation agrees with.

## Adding a Language

1. Add a single-file verifier and a test runner under `examples/<language>`. The
   runner must read `vectors/vectors.json` and check every case.
1. Add a job to `.github/workflows/test.yaml`, and a line to `make
   test-examples`.
1. Add the language to the table in the README and to the knowledge base article
   that links here.

A verifier that passes every case has handled the things that most often go
wrong. Do not skip cases to make a test pass.

## Making Changes

For additional contributing guidelines visit
[devhandbook.org](https://devhandbook.org/contributing)
