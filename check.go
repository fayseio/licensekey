package licensekey

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// The license check (ADR 0006, decision 7; FAYS-565): every 10 days, a Pro
// server sends the website a CheckRequest, and the website answers with an
// Answer, signed by the key that signs licenses (decided by the user on
// 2026-12-08), so a server pointed at a fake website can't be told its
// license holds, and a revocation can't be kept from it.
//
// An answer is a PASETO v4.public token, as a key is, with a footer naming
// the signing key. It's signed with an implicit assertion of its own, so a
// license key can't be passed off as an answer, nor an answer as a key,
// though one key signs both, and it has no display prefix.

// CheckRequest is what a server sends to the check, POST /v1/check, as JSON.
type CheckRequest struct {
	// License is the license's ID, as its key carries it.
	License string `json:"licenseId"`
	// Server is the Server ID of the server asking.
	Server string `json:"serverId"`
	// Version is the server's version of Fayse.
	Version string `json:"version"`
	// Nonce is new for each request (NewNonce), and the answer must carry it.
	Nonce string `json:"nonce"`
	// Install is the Install ID of the server asking (FAYS-571): its own,
	// kept out of its backups, so two servers restored from one backup share
	// a Server ID but not an Install ID. Empty from a server older than it,
	// and then left out of the JSON.
	Install string `json:"installId,omitempty"`
	// Proof shows the server holds a key of the license without sending it
	// (FAYS-572): Prove's, made with the key. Empty from a server older than
	// it, and then left out of the JSON.
	Proof string `json:"proof,omitempty"`
}

// The license check's request proves the server holds a key of the license,
// and a renewed answer's key is sealed for it, without either key crossing
// the network (FAYS-572, decided by the user on 2026-12-09). Both use the key's
// secret, bound to the request by PASETO's pre-authentication encoding of a
// purpose of their own and the request's license ID, Server ID, Install ID and
// nonce.
var (
	proofPurpose = []byte("fayse license check proof")
	sealPurpose  = []byte("fayse license check sealed key")
)

// secretOf is a key's secret: what its token's body decodes to, its payload
// and signature, which are the same however the key is written, as Decode
// takes it: with or without its display prefix and the whitespace around
// it, and with line breaks in its base64. It's nil for anything not shaped
// as a key's token. It doesn't verify the key: the server proves with a key
// Decode took, and the website checks against the keys it issued.
func secretOf(key string) []byte {
	signed, _, err := parts(tokenOf(key))
	if err != nil {
		return nil
	}
	return signed
}

// bound is purpose and r's IDs and nonce, as a proof or a seal binds them.
func (r CheckRequest) bound(purpose []byte) []byte {
	return pae(purpose, []byte(r.License), []byte(r.Server), []byte(r.Install), []byte(r.Nonce))
}

// Prove makes r's proof with key, a license key as it's pasted or kept: an
// HMAC-SHA256 of r, keyed with the key's secret, in base64url, or "" for
// anything not shaped as a key's token. It shows the website the server holds the key
// without sending it: it's bound to r, and the key can't be got back from it.
func (r CheckRequest) Prove(key string) string {
	secret := secretOf(key)
	if secret == nil {
		return ""
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(r.bound(proofPurpose))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// ProvenBy says whether r's proof was made with key, for r: its license ID,
// Server ID, Install ID and nonce.
func (r CheckRequest) ProvenBy(key string) bool {
	got, err := base64.RawURLEncoding.DecodeString(r.Proof)
	want, _ := base64.RawURLEncoding.DecodeString(r.Prove(key))
	return err == nil && len(want) > 0 && hmac.Equal(got, want)
}

// Seal seals fresh, the key a renewed answer to r brings, with key, the
// license key r's proof was made with: AES-256-GCM, keyed by HKDF-SHA256 with
// key's secret and, as its info, PASETO's pre-authentication encoding of the
// seal's purpose and r's IDs and nonce, which is GCM's additional data too;
// a random 12-byte nonce, then the ciphertext and its tag, in base64url. Only
// a holder of key opens it, and only for r, so a reader of the answer, or of
// a replayed request's, gets no key. It's ErrMalformed for anything not
// shaped as a key's token.
func (r CheckRequest) Seal(fresh, key string) (string, error) {
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return r.seal(fresh, key, nonce)
}

// seal is Seal with its nonce given, which the test vectors fix.
func (r CheckRequest) seal(fresh, key string, nonce []byte) (string, error) {
	aead, err := r.sealer(key)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(aead.Seal(nonce, nonce, []byte(fresh), r.bound(sealPurpose))), nil
}

// sealer is the AEAD a renewed key for r is sealed with, from key's secret.
func (r CheckRequest) sealer(key string) (cipher.AEAD, error) {
	secret := secretOf(key)
	if secret == nil {
		return nil, ErrMalformed
	}
	k, err := hkdf.Key(sha256.New, secret, nil, string(r.bound(sealPurpose)), 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// FreshKey is the key a renewed answer to r brings: its sealed key, opened
// with key, the license key r's proof was made with, or the key it carries
// as it is, as an answer before FAYS-572 did. It's ErrSealed when the sealed
// key doesn't open with key for r.
func (a Answer) FreshKey(r CheckRequest, key string) (string, error) {
	if a.Sealed == "" {
		return a.Key, nil
	}
	aead, err := r.sealer(key)
	if err != nil {
		return "", ErrSealed
	}
	sealed, err := base64.RawURLEncoding.DecodeString(a.Sealed)
	if err != nil || len(sealed) < aead.NonceSize() {
		return "", ErrSealed
	}
	fresh, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], r.bound(sealPurpose))
	if err != nil {
		return "", ErrSealed
	}
	return string(fresh), nil
}

// CheckResponse is what the check sends back, as JSON: the signed answer.
type CheckResponse struct {
	Answer string `json:"answer"`
}

// NewNonce makes a request's nonce: 32 random bytes, in base64url.
func NewNonce() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// AnswerVersion is the answer's major version that this package writes and
// reads. An answer of a newer major version is refused, as a key's is.
const AnswerVersion = 1

// MaxAge is how far an answer's time may be from the server's clock, either
// way: an older answer may be one replayed, and the ticket's "a few minutes"
// leaves room for clocks a little apart.
const MaxAge = 5 * time.Minute

// What an answer says.
const (
	// Valid: the license holds, and no new key comes with it, as when the
	// subscription isn't renewing.
	Valid = "valid"
	// Renewed: the license holds, and Key is a fresh key for it, which the
	// server installs.
	Renewed = "renewed"
	// Revoked: the license is revoked, and Pro ends at once.
	Revoked = "revoked"
	// Moved: the license holds, but another install of the same Server ID
	// has it now, as when a backup was restored onto a second server: the
	// newest install keeps it (FAYS-571). No new key comes with it.
	Moved = "moved"
)

// Answer is what the check says, once its signature is verified.
type Answer struct {
	// Version is the answer's major version.
	Version int `json:"v"`
	// Status is Valid, Renewed, Revoked or Moved. One this version doesn't
	// know is returned as it is: the server can't act on it, so it counts as
	// a check that failed.
	Status string `json:"status"`
	// License, Server and Nonce are the request's.
	License string `json:"license"`
	Server  string `json:"server"`
	Nonce   string `json:"nonce"`
	// Time is the website's, when it answered.
	Time time.Time `json:"time"`
	// Key is the new license key, with Renewed, as it is; Sealed is it sealed
	// for the request (FAYS-572), in its place. FreshKey reads either.
	Key    string `json:"key,omitempty"`
	Sealed string `json:"sealed,omitempty"`
	// Distrust are the IDs of signing keys servers stop trusting
	// (FAYS-570): a server takes only those older than the key that signed
	// the answer, as Distrusts says. At most MaxDistrust, each a key ID.
	Distrust []string `json:"distrust,omitempty"`
	// SignedBy is the ID of the trusted key that signed it, which
	// DecodeAnswer sets from its footer. It isn't in the payload.
	SignedBy string `json:"-"`
}

// MaxDistrust is how many key IDs an answer's Distrust may list.
const MaxDistrust = 16

// ErrDistrust is an answer's Distrust that isn't a list of key IDs: more
// than MaxDistrust, or one that's empty, longer than 64, or has anything
// but letters, digits, '.', '_' and '-'.
var ErrDistrust = errors.New("licensekey: the answer's keys to stop trusting aren't key IDs")

func checkDistrust(ids []string) error {
	if len(ids) > MaxDistrust {
		return ErrDistrust
	}
	for _, id := range ids {
		if id == "" || len(id) > 64 || strings.ContainsFunc(id, func(r rune) bool { return !isKeyIDRune(r) }) {
			return ErrDistrust
		}
	}
	return nil
}

// isKeyIDRune says whether a key ID may have r: a letter, a digit, '.', '_'
// or '-'.
func isKeyIDRune(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-'
}

// Distrusts is what a server takes from a's Distrust: the keys older than
// the one that signed a, by their order in trusted, the server's keys
// oldest first, as a build lists them, current then next (decided by the
// user on 2026-12-08). So a stolen older key can't make servers stop
// trusting a newer one. Keys trusted doesn't have, the signer's own and
// newer ones are left out, as is a repeat.
func (a Answer) Distrusts(trusted []PublicKey) []string {
	signer := -1
	for i, k := range trusted {
		if k.ID == a.SignedBy {
			signer = i
		}
	}
	var out []string
	for _, id := range a.Distrust {
		for _, k := range trusted[:max(signer, 0)] {
			if k.ID == id && !slices.Contains(out, id) {
				out = append(out, id)
			}
		}
	}
	return out
}

// Why an answer isn't taken, beside ErrMalformed, ErrUnknownKey,
// ErrSignature, ErrNewerFormat and ErrWrongServer, which errors.Is finds in
// an answer's errors, though their text speaks of the answer.
var (
	ErrWrongNonce   = errors.New("licensekey: the answer is for another request")
	ErrWrongLicense = errors.New("licensekey: the answer is for another license")
	ErrStale        = errors.New("licensekey: the answer's time is more than 5 minutes from this server's clock")
	// ErrSealed is a renewed answer's sealed key that doesn't open with the
	// server's key, for its request (FAYS-572).
	ErrSealed = errors.New("licensekey: the answer's key doesn't open with this server's key, for this request")
)

// answerError is why an answer isn't taken, when it's one of the errors
// keys have: its text speaks of the answer, not of a key, and errors.Is
// still finds the error.
type answerError struct {
	err  error
	text string
}

func (e *answerError) Error() string { return e.text }

func (e *answerError) Unwrap() error { return e.err }

// answerTexts say the errors keys have of an answer.
var answerTexts = map[error]string{
	ErrMalformed:   "licensekey: this isn't a license check's answer",
	ErrUnknownKey:  "licensekey: the answer was signed by a key this server doesn't trust",
	ErrSignature:   "licensekey: the answer's signature doesn't match: it was changed, or isn't genuine",
	ErrNewerFormat: "licensekey: the answer is of a newer format than this server reads",
	ErrWrongServer: "licensekey: the answer is for another server",
}

// ofAnswer says err of an answer.
func ofAnswer(err error) error {
	if text, ok := answerTexts[err]; ok {
		return &answerError{err: err, text: text}
	}
	return err
}

// answerPurpose is an answer's implicit assertion.
var answerPurpose = []byte("fayse license check answer")

// EncodeAnswer signs a as an answer. Its Version is AnswerVersion. A
// Distrust that isn't a list of key IDs is ErrDistrust.
func EncodeAnswer(a Answer, s Signer) (string, error) {
	if err := checkDistrust(a.Distrust); err != nil {
		return "", err
	}
	a.Version = AnswerVersion
	payload, err := json.Marshal(a)
	if err != nil {
		return "", err
	}
	return sign(payload, s, answerPurpose)
}

// EncodeAnswerRaw signs a payload as an answer as it's written, with no
// check of what it says: for test vectors of answers this version wouldn't
// make, as EncodeRaw is for keys.
func EncodeAnswerRaw(payload []byte, s Signer) (string, error) {
	return sign(payload, s, answerPurpose)
}

// DecodeAnswer verifies an answer against the keys a server trusts, and
// returns what it says. It doesn't check it against the request, or its
// time: Check does.
func DecodeAnswer(answer string, trusted []PublicKey) (Answer, error) {
	payload, signedBy, err := verify(strings.TrimSpace(answer), trusted, answerPurpose)
	if err != nil {
		return Answer{}, ofAnswer(err)
	}
	var a Answer
	// Fields it doesn't know are ignored: a later answer may carry more.
	if err := json.Unmarshal(payload, &a); err != nil {
		return Answer{}, ofAnswer(ErrMalformed)
	}
	if a.Version > AnswerVersion {
		return Answer{}, ofAnswer(ErrNewerFormat)
	}
	if a.Version < 1 || a.Status == "" || a.License == "" || a.Server == "" || a.Nonce == "" || a.Time.IsZero() ||
		(a.Status == Renewed && a.Key == "" && a.Sealed == "") || checkDistrust(a.Distrust) != nil {
		return Answer{}, ofAnswer(ErrMalformed)
	}
	a.SignedBy = signedBy
	return a, nil
}

// Check says whether a answers r, at now by the server's clock.
func (a Answer) Check(r CheckRequest, now time.Time) error {
	switch {
	case a.Nonce != r.Nonce:
		return ErrWrongNonce
	case a.Server != r.Server:
		return ofAnswer(ErrWrongServer)
	case a.License != r.License:
		return ErrWrongLicense
	case a.Time.Sub(now).Abs() > MaxAge:
		return ErrStale
	}
	return nil
}
