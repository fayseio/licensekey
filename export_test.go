package licensekey

// SealWithNonce is Seal with its nonce fixed, so the test vectors' sealed
// answers are the same each time they're made.
func SealWithNonce(r CheckRequest, fresh, key string, nonce []byte) (string, error) {
	return r.seal(fresh, key, nonce)
}
