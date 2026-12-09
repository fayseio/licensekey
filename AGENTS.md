# licensekey

The one definition of a Fayse license key, and of the license check's request and answer, `github.com/fayseio/licensekey`. fayse-server verifies keys and answers with it, and Fayse's website issues them with it, so both run the same code.

A key is a PASETO v4.public token: a versioned JSON payload, signed with Ed25519, with a footer naming the signing key, written after the prefix `FYS-PRO-`. A check's answer is one too, signed by the same key, without the prefix, and with an implicit assertion of its own, so neither passes for the other (FAYS-565).

## Layout

| Path | Holds |
| --- | --- |
| `licensekey.go` | The key's format: `Encode`, `Decode` and `License.Check` |
| `check.go` | The license check's: `CheckRequest`, `NewNonce`, `CheckResponse`, and the signed `Answer`, with `EncodeAnswer`, `DecodeAnswer` and `Answer.Check`, and the signing keys to stop trusting, `Answer.Distrust`, of which a server takes only those older than the answer's signer, `Answer.Distrusts` (FAYS-570); the request's proof of the key, `CheckRequest.Prove` and `ProvenBy`, and the renewed key sealed for it, `CheckRequest.Seal` and `Answer.FreshKey` (FAYS-572) |
| `testkeys/` | The keys that sign licenses for tests and development servers. Their private halves are public, here, so a release build of Fayse trusts neither. |
| `testdata/vectors.json` | Keys, check answers and requests' proofs this package made, and what a verifier must make of each. Consumers check themselves against it. |

## Rules

- **The standard library alone:** the package imports nothing else, and a test fails if it does.
- **The format can't change once keys are sold:** a verifier ignores fields it doesn't know, refuses only a newer major version, and gives a field a key doesn't carry its default. The answer's format grows the same way. A change to either writes `testdata/vectors.json` again (`make vectors`), and every key and answer already in the file must still verify as it did.
- **Documents** live in Fayse's Pages, never here. The only exceptions are this file, `CLAUDE.md`, `LICENSE` and `README.md`. The README is for the module's users: pkg.go.dev shows it, so it links to nothing private (decided by the user on 2026-12-08, FAYS-569).
- **No secret is ever here:** the real signing keys never enter this repository, or any other.
- **Checks:** `make check` (formatting, `go.mod`, vet, lint and the tests) passes before a merge, and CI runs it on every pull request. Every target works with only Docker installed.
- **SonarQube** analyses `main` after every push, with the tests' coverage, which `make coverage` writes (`.github/workflows/sonarqube.yml`, `sonar-project.properties`, FAYS-566). Community Build analyses only `main`, so pull requests aren't scanned. The server and its token are the repository's `SONAR_HOST_URL` and `SONAR_TOKEN` secrets.
- **Work goes through Jira,** in Fayse's project, with branches named after the ticket's key, as in fayse.
