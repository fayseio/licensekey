# licensekey

`github.com/fayseio/licensekey` is the one definition of a Fayse license key, and of the license check that Fayse Pro servers run. Fayse's server verifies keys with it, and Fayse's website issues them with it, so both always run the same code.

It uses the Go standard library alone.

```sh
go get github.com/fayseio/licensekey@latest
```

## A license key

A key is a [PASETO](https://paseto.io) `v4.public` token, written after the prefix `FYS-PRO-`:

```
FYS-PRO-v4.public.<payload and Ed25519 signature, base64url>.<footer, base64url>
```

- **The payload** is JSON, signed with Ed25519: `v` (the format's major version), `id`, `licensee`, `edition`, `server` (the one Server ID the key works on), `support`, `issued`, `expires`, `offline` (a key that never checks in: see below) and, on a trial's key alone, `trial`: once it expires, a server stops taking it at once, where a bought license lapses in stages.
- **The footer** names the key that signed it, as `{"kid":"…"}`, so a verifier knows which public key to check it with.
- **The prefix** is only a hint for people. It says nothing about the edition: only a verified payload does. `Decode` takes a key with or without it, and ignores whitespace around it.

```go
package main

import (
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/fayseio/licensekey"
	"github.com/fayseio/licensekey/testkeys"
)

func main() {
	// The public keys a verifier trusts, by ID. These are the test keys;
	// a real verifier trusts the public halves of the keys that sign real
	// licenses.
	trusted := testkeys.Public()

	// A license for one server, signed with the current test key.
	now := time.Now()
	key, err := licensekey.Encode(licensekey.License{
		ID:       "lic_example",
		Licensee: "Acme GmbH",
		Server:   "srv_example",
		Issued:   now,
		Expires:  now.AddDate(1, 0, 0),
	}, testkeys.Current)
	if err != nil {
		log.Fatal(err)
	}

	// Decode checks the signature and the format...
	license, err := licensekey.Decode(key, trusted)
	if err != nil {
		log.Fatal(err)
	}
	// ...and Check whether it works on this server, today.
	switch err := license.Check("srv_example", now); {
	case errors.Is(err, licensekey.ErrExpired):
		fmt.Println("expired")
	case err != nil:
		log.Fatal(err)
	default:
		fmt.Println(license.Licensee, license.Edition, license.Support)
		// Acme GmbH pro email
	}
}
```

`Decode` returns `ErrMalformed`, `ErrUnknownKey`, `ErrSignature` or `ErrNewerFormat`; `Check` returns `ErrWrongServer` or `ErrExpired`. A `Signer` can be a `KeySigner`, an Ed25519 private key held in memory, or a key-management service that holds one.

## The license check

The license check is how a Pro server, unless its key is `offline`, confirms its license with Fayse's website. It sends a `CheckRequest`, as JSON, to `POST /v1/check`: its license's ID, its Server ID, its Fayse version, a nonce from `NewNonce`, its Install ID, which is its own and isn't in its backups, so two servers restored from one backup share a Server ID but not an Install ID. A server that doesn't send one leaves `installId` out. It also proves it holds the license's key, below. The answer, in a `CheckResponse`, is a token signed by the same key that signs licenses:

- it's a PASETO `v4.public` token too, without a prefix, and signed with an implicit assertion of its own, so a key can't be passed off as an answer, nor an answer as a key;
- `DecodeAnswer` verifies it, and returns an `Answer`: its `Status` is `valid`, `renewed` (with a fresh key, sealed, below), `revoked`, or `moved`: the license holds, but another install of the same Server ID has it now. A status this version doesn't know is returned as it is, so a later one isn't refused; a server can't act on it, so it counts it as a check that failed, never as a license that holds;
- `Answer.Check` then makes sure it answers this request: the same nonce, server and license, and a time within five minutes (`MaxAge`) of the server's clock. Otherwise it returns `ErrWrongNonce`, `ErrWrongServer`, `ErrWrongLicense` or `ErrStale`.

### Proving the key, and sealing the fresh one

Neither the server's key nor a renewed one crosses the network as it is, so whatever reads the traffic gets no key, from a request or an answer.

- **A key's secret** is what its token's body decodes to, its payload and signature: the same however the key is written, as `Decode` takes it, with or without its display prefix and the whitespace around it, and with line breaks in its base64.
- **The proof:** a request proves the server holds a key of the license in `proof`. `CheckRequest.Prove(key)` makes it, an HMAC-SHA256 keyed with the key's secret over PASETO's pre-authentication encoding of `fayse license check proof` and the request's license ID, Server ID, Install ID and nonce, in base64url. The website, which keeps the keys it issued, checks it with `CheckRequest.ProvenBy(key)`. It doesn't match another license, server, install, nonce or key, and the key can't be got back from it.
- **The sealed key:** a renewed answer carries its fresh key in `sealed`, which `CheckRequest.Seal(fresh, key)` makes with the key the request was proven with: AES-256-GCM, keyed by HKDF-SHA256 with that key's secret and, as its info, the same encoding of `fayse license check sealed key` and the request's IDs and nonce, which is GCM's additional data too; a random 12-byte nonce, then the ciphertext and its tag, in base64url. `Answer.FreshKey(request, key)` opens it, or returns `key` from an answer that carries it as it is, as before; it opens with that key, for that request, alone, and is `ErrSealed` otherwise. A replayed request gets an answer it can't open.

### Signing keys to stop trusting

An answer can list signing keys servers should stop trusting, in `Distrust`, as their IDs: up to `MaxDistrust` (16), each 1 to 64 letters, digits, `.`, `_` and `-`. A key whose ID is anything else can't be listed. `EncodeAnswer` refuses any other list with `ErrDistrust`, and `DecodeAnswer` with `ErrMalformed`.

A server doesn't take the list as it is. `Answer.Distrusts(trusted)` returns only the keys **older than the one that signed the answer**, by their order in `trusted`, oldest first: the current key, then the next. So whoever stole the current key can't make servers stop trusting the next one, while answers signed with the next key can retire the current one. Keys the server doesn't trust, the signer's own, and newer ones are left out.

`Decode` and `DecodeAnswer` say which trusted key signed a key or an answer, in `SignedBy`, so a server can tell a key signed by a key it stopped trusting.

An answer's errors speak of the answer, not of a key, so `ErrMalformed`, `ErrUnknownKey`, `ErrSignature`, `ErrNewerFormat` and `ErrWrongServer` come wrapped: test for them with `errors.Is`, not `==`.

## The format doesn't break

Keys are sold, so a key made today must verify with every later version of this package, and a key made later must not be misread by an older one:

- a verifier ignores fields it doesn't know;
- it refuses only a newer major version, with `ErrNewerFormat`;
- a field a key doesn't carry gets its default: `edition` is `pro`, `support` is `email`, and `offline` and `trial` are false.

An answer's format grows the same way.

## Test keys and test vectors

- **`testkeys`** holds two keys for tests and development servers, `testkeys.Current` (`test-1`) and `testkeys.Next` (`test-2`). They're made from fixed seeds, so their private halves are public. A release build of Fayse trusts neither.
- **`testdata/vectors.json`** has keys, answers and proofs this package made, and what a verifier must make of each. An implementation in another language can check itself against it:
    - `keys`: the trusted public keys, by ID, in hex: the two test keys and a third, `test-3`, newer than both, which only the vectors use; and `order`, their IDs oldest first, which an answer's `distrust` list is read against;
    - `cases`: a key, the server and time to check it at, and either the license it grants, with the key that signed it (`signedBy`), or the error it gets;
    - `answers`: an answer, the request and time to check it against, and either what it says, with the key that signed it and the keys to stop trusting that a server takes from it (`distrusts`), or the error it gets. A sealed renewal also has the key it's opened with (`with`) and what it opens to (`fresh`), a key or `sealed`;
    - `proofs`: a request with its proof, the key it's checked with, and whether it's proven.

  The errors are named `malformed`, `unknown-key`, `signature`, `newer-format`, `wrong-server`, `expired`, `wrong-nonce`, `wrong-license`, `stale` and `sealed`.

## License

[Elastic License 2.0](LICENSE).
