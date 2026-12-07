// Package testkeys holds the keys that sign licenses for tests and for
// development servers (FAYS-108): fayse-dev license signs with Current. Their
// private halves are public, here, so a release build trusts neither.
package testkeys

import (
	"crypto/ed25519"
	"crypto/sha256"

	"github.com/fayseio/licensekey"
)

// Current and Next sign test licenses, as the website's current key and the
// one that will replace it do.
var (
	Current = signer("test-1")
	Next    = signer("test-2")
)

// Public is their public keys.
func Public() []licensekey.PublicKey {
	return []licensekey.PublicKey{Current.Public(), Next.Public()}
}

// signer is a key made from its ID, so it's the same everywhere.
func signer(id string) licensekey.KeySigner {
	seed := sha256.Sum256([]byte("fayse license test key " + id))
	return licensekey.KeySigner{ID: id, Key: ed25519.NewKeyFromSeed(seed[:])}
}
