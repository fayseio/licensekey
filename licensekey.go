// Package licensekey is the one definition of a Fayse license key (ADR
// 0006, decision 5; FAYS-108), shared by fayse-server, which verifies keys,
// and the website, which issues them, and of the license check's request and
// signed answer (check.go; FAYS-565).
//
// A key is a PASETO v4.public token (decided by the user on 2026-11-12): a
// versioned JSON payload, signed with Ed25519, and a footer naming the
// signing key, written after the display prefix FYS-PRO-. The prefix says
// nothing about the edition: only a verified payload does.
//
// The format can't change once keys are sold, so it's built to grow: a
// verifier ignores fields it doesn't know, refuses only a newer major
// version, and gives a field a key doesn't carry its default (ADR 0018,
// decision 12).
//
// The package uses the standard library alone, and is a module of its own,
// github.com/fayseio/licensekey, so fayse and the website import the same
// code (FAYS-561).
package licensekey

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Prefix starts a key as it's shown and pasted. It's only a hint for people.
const Prefix = "FYS-PRO-"

// Version is the payload's major version that this package writes and
// reads. A key of a newer major version is refused: it may mean something
// this package can't know.
const Version = 1

// header is a PASETO v4.public token's.
const header = "v4.public."

// License is what a key grants.
type License struct {
	// Version is the payload's major version.
	Version int `json:"v"`
	// ID is the license's, which the license check and support use.
	ID string `json:"id"`
	// Licensee is who bought it, as the License tab shows.
	Licensee string `json:"licensee"`
	// Edition is pro unless a key says otherwise.
	Edition string `json:"edition"`
	// Server is the Server ID the key works on, and no other.
	Server string `json:"server"`
	// Support is the support tier, email unless a key says otherwise.
	Support string    `json:"support"`
	Issued  time.Time `json:"issued"`
	Expires time.Time `json:"expires"`
	// Offline keys never check in (ADR 0006, decision 7).
	Offline bool `json:"offline"`
	// Trial keys are a trial's: once one expires, a server stops taking it at
	// once, where a bought license lapses in stages (ADR 0006, decision 8;
	// FAYS-617). A key that isn't one leaves it out, so it's written as it
	// was before trials.
	Trial bool `json:"trial,omitempty"`
	// SignedBy is the ID of the trusted key that signed it, which Decode
	// sets from its footer, so a server can tell a key signed by one it
	// stopped trusting (FAYS-570). It isn't in the payload.
	SignedBy string `json:"-"`
}

// The defaults of fields a key may not carry.
const (
	DefaultEdition = "pro"
	DefaultSupport = "email"
)

// Why a key isn't taken.
var (
	ErrMalformed   = errors.New("licensekey: this isn't a license key")
	ErrUnknownKey  = errors.New("licensekey: the key was signed by a key this server doesn't trust")
	ErrSignature   = errors.New("licensekey: the key's signature doesn't match: it was changed, or isn't genuine")
	ErrNewerFormat = errors.New("licensekey: the key is of a newer format than this server reads")
	ErrExpired     = errors.New("licensekey: the license has expired")
	ErrWrongServer = errors.New("licensekey: the license is for another server")
)

// PublicKey is a key that signs licenses, by its ID.
type PublicKey struct {
	ID  string
	Key ed25519.PublicKey
}

// Signer signs licenses: an Ed25519 private key, or a key-management
// service that holds one.
type Signer interface {
	// KeyID names the key, so a verifier knows which public key to use.
	KeyID() string
	// Sign signs message with Ed25519.
	Sign(message []byte) ([]byte, error)
}

// KeySigner is a Signer of an Ed25519 private key held in memory.
type KeySigner struct {
	ID  string
	Key ed25519.PrivateKey
}

// KeyID names the key.
func (s KeySigner) KeyID() string { return s.ID }

// Sign signs message.
func (s KeySigner) Sign(message []byte) ([]byte, error) {
	return ed25519.Sign(s.Key, message), nil
}

// Public is the signer's public key.
func (s KeySigner) Public() PublicKey {
	return PublicKey{ID: s.ID, Key: s.Key.Public().(ed25519.PublicKey)}
}

// footer is the token's footer: the signing key's ID.
type footer struct {
	KeyID string `json:"kid"`
}

// Encode signs l as a key, written with Prefix. Its Version is Version.
func Encode(l License, s Signer) (string, error) {
	l.Version = Version
	payload, err := json.Marshal(l)
	if err != nil {
		return "", err
	}
	return EncodeRaw(payload, s)
}

// EncodeRaw signs a payload as it's written, with no check of what it says:
// for test vectors of keys this version wouldn't make, as one with a field
// it doesn't know.
func EncodeRaw(payload []byte, s Signer) (string, error) {
	token, err := sign(payload, s, nil)
	if err != nil {
		return "", err
	}
	return Prefix + token, nil
}

// sign signs a payload as it is, as a PASETO v4.public token: implicit is
// the implicit assertion, which is signed but not written, and binds the
// token to what it's for. A license key has none; a check's answer has its
// own (check.go).
func sign(payload []byte, s Signer, implicit []byte) (string, error) {
	f, err := json.Marshal(footer{KeyID: s.KeyID()})
	if err != nil {
		return "", err
	}
	sig, err := s.Sign(pae([]byte(header), payload, f, implicit))
	if err != nil {
		return "", fmt.Errorf("licensekey: signing: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return "", fmt.Errorf("licensekey: signing gave %d bytes, not an Ed25519 signature", len(sig))
	}
	b64 := base64.RawURLEncoding
	return header + b64.EncodeToString(append(payload, sig...)) + "." + b64.EncodeToString(f), nil
}

// verify checks a token's signature, by one of the trusted keys and with
// the implicit assertion it was signed with, and returns its payload and
// the ID of the key that signed it.
func verify(token string, trusted []PublicKey, implicit []byte) ([]byte, string, error) {
	signed, f, err := parts(token)
	if err != nil {
		return nil, "", err
	}
	var foot footer
	if err := json.Unmarshal(f, &foot); err != nil || foot.KeyID == "" {
		return nil, "", ErrMalformed
	}
	var pub ed25519.PublicKey
	for _, k := range trusted {
		if k.ID == foot.KeyID {
			pub = k.Key
		}
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, "", ErrUnknownKey
	}
	payload, sig := signed[:len(signed)-ed25519.SignatureSize], signed[len(signed)-ed25519.SignatureSize:]
	if !ed25519.Verify(pub, pae([]byte(header), payload, f, implicit), sig) {
		return nil, "", ErrSignature
	}
	return payload, foot.KeyID, nil
}

// tokenOf is a key's token, as it's pasted or kept: without the whitespace
// around it and its display prefix.
func tokenOf(key string) string { return strings.TrimPrefix(strings.TrimSpace(key), Prefix) }

// parts splits a token into what its body and its footer decode to: the
// signed payload with its signature, and the footer.
func parts(token string) (signed, footer []byte, err error) {
	rest, ok := strings.CutPrefix(token, header)
	if !ok {
		return nil, nil, ErrMalformed
	}
	body, rawFooter, ok := strings.Cut(rest, ".")
	if !ok {
		return nil, nil, ErrMalformed
	}
	b64 := base64.RawURLEncoding
	signed, err = b64.DecodeString(body)
	if err != nil || len(signed) <= ed25519.SignatureSize {
		return nil, nil, ErrMalformed
	}
	if footer, err = b64.DecodeString(rawFooter); err != nil {
		return nil, nil, ErrMalformed
	}
	return signed, footer, nil
}

// Decode verifies a key against the keys a server trusts, and returns what
// it grants. It doesn't check the server or the dates: Check does.
func Decode(key string, trusted []PublicKey) (License, error) {
	payload, signedBy, err := verify(tokenOf(key), trusted, nil)
	if err != nil {
		return License{}, err
	}
	var l License
	// Fields it doesn't know are ignored: a later key may carry more.
	if err := json.Unmarshal(payload, &l); err != nil {
		return License{}, ErrMalformed
	}
	if l.Version > Version {
		return License{}, ErrNewerFormat
	}
	if l.Version < 1 || l.ID == "" || l.Server == "" || l.Expires.IsZero() {
		return License{}, ErrMalformed
	}
	if l.Edition == "" {
		l.Edition = DefaultEdition
	}
	if l.Support == "" {
		l.Support = DefaultSupport
	}
	l.SignedBy = signedBy
	return l, nil
}

// Check says whether the license works on server at now.
func (l License) Check(server string, now time.Time) error {
	switch {
	case l.Server != server:
		return ErrWrongServer
	case !now.Before(l.Expires):
		return ErrExpired
	}
	return nil
}

// pae is PASETO's pre-authentication encoding of pieces: how many there
// are, then each one's length and bytes, each length as 64 bits, little
// endian, with the top bit clear.
func pae(pieces ...[]byte) []byte {
	out := binary.LittleEndian.AppendUint64(nil, uint64(len(pieces))&^(1<<63))
	for _, p := range pieces {
		out = binary.LittleEndian.AppendUint64(out, uint64(len(p))&^(1<<63))
		out = append(out, p...)
	}
	return out
}
