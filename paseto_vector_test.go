package licensekey

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
)

// PASETO's own v4.public test vector 4-S-1 (paseto-standard/test-vectors),
// so the signing is the standard's.
func TestPASETOsOwnV4PublicVector(t *testing.T) {
	secret, _ := hex.DecodeString("b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a37741eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2")
	payload := []byte(`{"data":"this is a signed message","exp":"2022-01-01T00:00:00+00:00"}`)
	want := "v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9bg_XBBzds8lTZShVlwwKSgeKpLT3yukTw6JUz3W4h_ExsQV-P0V54zemZDcAxFaSeef1QlXEFtkqxT1ciiQEDA"
	sig := ed25519.Sign(ed25519.PrivateKey(secret), pae([]byte(header), payload, nil, nil))
	got := header + base64.RawURLEncoding.EncodeToString(append(payload, sig...))
	if got != want {
		t.Errorf("token\n%s\nwant\n%s", got, want)
	}
}

// PASETO's own v4.public test vector 4-S-3, which has a footer and an
// implicit assertion, as a check's answer has (FAYS-565): sign and verify
// make and take the standard's token.
func TestPASETOsOwnV4PublicVectorWithAnImplicitAssertion(t *testing.T) {
	secret, _ := hex.DecodeString("b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a37741eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2")
	payload := []byte(`{"data":"this is a signed message","exp":"2022-01-01T00:00:00+00:00"}`)
	implicit := []byte(`{"test-vector":"4-S-3"}`)
	kid := "zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN"
	want := "v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9NPWciuD3d0o5eXJXG5pJy-DiVEoyPYWs1YSTwWHNJq6DZD3je5gf-0M4JR9ipdUSJbIovzmBECeaWmaqcaP0DQ.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9"

	signer := KeySigner{ID: kid, Key: ed25519.PrivateKey(secret)}
	got, err := sign(payload, signer, implicit)
	if err != nil || got != want {
		t.Errorf("token\n%s, %v\nwant\n%s", got, err, want)
	}
	trusted := []PublicKey{signer.Public()}
	if p, by, err := verify(want, trusted, implicit); err != nil || string(p) != string(payload) || by != signer.ID {
		t.Errorf("verified %q, by %q, %v", p, by, err)
	}
	// Without its implicit assertion, it doesn't verify.
	if _, _, err := verify(want, trusted, nil); !errors.Is(err, ErrSignature) {
		t.Errorf("without the assertion: %v", err)
	}
}
