# licensekey

The one definition of a Fayse license key, `github.com/fayseio/licensekey`. fayse-server verifies keys with it, and Fayse's website issues them with it, so both run the same code.

A key is a PASETO v4.public token: a versioned JSON payload, signed with Ed25519, with a footer naming the signing key, written after the prefix `FYS-PRO-`.

## Layout

| Path | Holds |
| --- | --- |
| `licensekey.go` | The format: `Encode`, `Decode` and `License.Check` |
| `testkeys/` | The keys that sign licenses for tests and development servers. Their private halves are public, here, so a release build of Fayse trusts neither. |
| `testdata/vectors.json` | Keys this package made, and what a verifier must make of each. Consumers check themselves against it. |

## Rules

- **The standard library alone:** the package imports nothing else, and a test fails if it does.
- **The format can't change once keys are sold:** a verifier ignores fields it doesn't know, refuses only a newer major version, and gives a field a key doesn't carry its default. A change to the format writes `testdata/vectors.json` again (`make vectors`), and every key already in the file must still verify as it did.
- **No secret is ever here:** the real signing keys never enter this repository, or any other.
- **Checks:** `make check` (formatting, `go.mod`, vet, lint and the tests) passes before a merge, and CI runs it on every pull request. Every target works with only Docker installed.
- **Work goes through Jira,** in Fayse's project, with branches named after the ticket's key, as in fayse.
