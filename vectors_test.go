package licensekey_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fayseio/licensekey"
	"github.com/fayseio/licensekey/testkeys"
)

// The test vectors (FAYS-108) are testdata/vectors.json: keys this package
// made, and what a verifier must make of each. The website's repository
// checks itself against the same file. `go test -run TestVectors -update`
// writes it again.

var update = flag.Bool("update", false, "write testdata/vectors.json again")

type vectors struct {
	// Keys are the public keys a verifier trusts, by ID, in hex.
	Keys  map[string]string `json:"keys"`
	Cases []vector          `json:"cases"`
	// Answers are the license check's (FAYS-565).
	Answers []answerVector `json:"answers"`
}

// answerVector is a check's answer, and what a server must make of it.
type answerVector struct {
	Name   string `json:"name"`
	Answer string `json:"answer"`
	// Request and Now are what the answer is checked against: the request
	// the server sent, and its clock.
	Request licensekey.CheckRequest `json:"request"`
	Now     time.Time               `json:"now"`
	// Error is "" for an answer that's taken, or why it isn't: malformed,
	// unknown-key, signature, newer-format, wrong-nonce, wrong-server,
	// wrong-license or stale.
	Error  string             `json:"error"`
	Result *licensekey.Answer `json:"result,omitempty"`
}

type vector struct {
	Name string `json:"name"`
	Key  string `json:"key"`
	// Server and Now are what the key is checked against.
	Server string    `json:"server"`
	Now    time.Time `json:"now"`
	// Error is "" for a key that works, or why it doesn't: malformed,
	// unknown-key, signature, newer-format, expired or wrong-server.
	Error   string              `json:"error"`
	License *licensekey.License `json:"license,omitempty"`
}

var errorNames = map[error]string{
	licensekey.ErrMalformed: "malformed", licensekey.ErrUnknownKey: "unknown-key", licensekey.ErrSignature: "signature",
	licensekey.ErrNewerFormat: "newer-format", licensekey.ErrExpired: "expired", licensekey.ErrWrongServer: "wrong-server",
	licensekey.ErrWrongNonce: "wrong-nonce", licensekey.ErrWrongLicense: "wrong-license", licensekey.ErrStale: "stale",
}

func nameOf(err error) string {
	for e, name := range errorNames {
		if errors.Is(err, e) {
			return name
		}
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

var (
	issued = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	now    = time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	server = "srv_vectorsvectorsvectorsvec"
)

func license(id string) licensekey.License {
	return licensekey.License{
		ID: id, Licensee: "Acme GmbH", Edition: "pro", Server: server, Support: "email",
		Issued: issued, Expires: issued.AddDate(1, 0, 0),
	}
}

// untrusted is a key no verifier trusts.
func untrusted() licensekey.KeySigner {
	seed := sha256.Sum256([]byte("fayse license untrusted key"))
	return licensekey.KeySigner{ID: "test-9", Key: ed25519.NewKeyFromSeed(seed[:])}
}

// rawKey signs a payload as it's written, as a later release's website
// would, through a key Encode makes with the same signer.
func rawKey(t *testing.T, payload string, s licensekey.Signer) string {
	t.Helper()
	key, err := licensekey.EncodeRaw([]byte(payload), s)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func makeVectors(t *testing.T) vectors {
	t.Helper()
	enc := func(l licensekey.License, s licensekey.Signer) string {
		key, err := licensekey.Encode(l, s)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	valid := enc(license("lic_valid"), testkeys.Current)
	expired := license("lic_expired")
	expired.Expires = issued.AddDate(0, 1, 0)
	offline := license("lic_offline")
	offline.Offline = true

	answers := makeAnswers(t, valid)

	keys := map[string]string{}
	for _, k := range testkeys.Public() {
		keys[k.ID] = hex.EncodeToString(k.Key)
	}
	at := func(name, key, srv, want string) vector {
		return vector{Name: name, Key: key, Server: srv, Now: now, Error: want}
	}
	return vectors{Keys: keys, Cases: []vector{
		at("valid", valid, server, ""),
		at("valid, without its display prefix", strings.TrimPrefix(valid, licensekey.Prefix), server, ""),
		at("offline", enc(offline, testkeys.Current), server, ""),
		at("signed with the next key", enc(license("lic_next"), testkeys.Next), server, ""),
		at("expired", enc(expired, testkeys.Current), server, "expired"),
		at("for another server", valid, "srv_anotheranotheranotheran", "wrong-server"),
		at("tampered", tampered(valid), server, "signature"),
		at("signed by a key no one trusts", enc(license("lic_untrusted"), untrusted()), server, "unknown-key"),
		at("a field this version doesn't know", rawKey(t, `{"v":1,"id":"lic_more","licensee":"Acme GmbH","edition":"pro","server":"`+server+
			`","support":"email","issued":"2026-12-01T00:00:00Z","expires":"2027-12-01T00:00:00Z","offline":false,"nodes":3}`, testkeys.Current), server, ""),
		at("a field missing, which gets its default", rawKey(t, `{"v":1,"id":"lic_less","licensee":"Acme GmbH","server":"`+server+
			`","issued":"2026-12-01T00:00:00Z","expires":"2027-12-01T00:00:00Z"}`, testkeys.Current), server, ""),
		at("a newer major version", rawKey(t, `{"v":2,"id":"lic_v2","server":"`+server+`","expires":"2027-12-01T00:00:00Z"}`, testkeys.Current), server, "newer-format"),
		at("not a key", "FYS-PRO-hello", server, "malformed"),
		at("a check's answer given as a key", licensekey.Prefix+answers[0].Answer, server, "signature"),
	}, Answers: answers}
}

// makeAnswers makes the check's answers, to checkRequest(), for lic_valid,
// whose key is valid. They're answered at now.
func makeAnswers(t *testing.T, valid string) []answerVector {
	t.Helper()
	req := checkRequest()
	answered := now
	enc := func(a licensekey.Answer, s licensekey.Signer) string { return encodeAnswer(t, a, s) }
	raw := func(payload string) string { return rawAnswer(t, payload) }
	other := func(change func(*licensekey.CheckRequest)) licensekey.CheckRequest {
		r := req
		change(&r)
		return r
	}
	at := func(name, answer string, r licensekey.CheckRequest, clock time.Time, want string) answerVector {
		return answerVector{Name: name, Answer: answer, Request: r, Now: clock, Error: want}
	}
	renewed := says(licensekey.Renewed)
	renewed.Key = valid
	validAnswer := enc(says(licensekey.Valid), testkeys.Current)
	fields := `"license":"lic_valid","server":"` + server + `","nonce":"` + req.Nonce + `","time":"2027-03-01T00:00:00Z"`
	soon := answered.Add(time.Minute)

	return []answerVector{
		at("valid", validAnswer, req, soon, ""),
		at("renewed, with a new key", enc(renewed, testkeys.Current), req, soon, ""),
		at("revoked", enc(says(licensekey.Revoked), testkeys.Current), req, soon, ""),
		at("signed with the next key", enc(says(licensekey.Valid), testkeys.Next), req, soon, ""),
		at("a status this version doesn't know, returned as it is", raw(`{"v":1,"status":"moved",`+fields+`}`), req, soon, ""),
		at("a field this version doesn't know", raw(`{"v":1,"status":"valid",`+fields+`,"installId":"ins_1"}`), req, soon, ""),
		at("the clocks 5 minutes apart", validAnswer, req, answered.Add(licensekey.MaxAge), ""),
		at("answered 6 minutes ago", validAnswer, req, answered.Add(6*time.Minute), "stale"),
		at("answered 6 minutes ahead of the server's clock", validAnswer, req, answered.Add(-6*time.Minute), "stale"),
		at("for another request", validAnswer, other(func(r *licensekey.CheckRequest) { r.Nonce = "YW5vdGhlci1yZXF1ZXN0" }), soon, "wrong-nonce"),
		at("for another server", validAnswer, other(func(r *licensekey.CheckRequest) { r.Server = "srv_anotheranotheranotheran" }), soon, "wrong-server"),
		at("for another license", validAnswer, other(func(r *licensekey.CheckRequest) { r.License = "lic_another" }), soon, "wrong-license"),
		at("tampered", tampered(validAnswer), req, soon, "signature"),
		at("signed by a key no one trusts", enc(says(licensekey.Valid), untrusted()), req, soon, "unknown-key"),
		at("a license key's token given as an answer", strings.TrimPrefix(valid, licensekey.Prefix), req, soon, "signature"),
		at("a license key given as an answer", valid, req, soon, "malformed"),
		at("renewed without a key", enc(says(licensekey.Renewed), testkeys.Current), req, soon, "malformed"),
		at("a newer major version", raw(`{"v":2,"status":"valid",`+fields+`}`), req, soon, "newer-format"),
		at("not an answer", "hello", req, soon, "malformed"),
	}
}

// check is what a verifier makes of each vector's key.
func check(t *testing.T, v vectors) {
	t.Helper()
	var trusted []licensekey.PublicKey
	for id, h := range v.Keys {
		k, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		trusted = append(trusted, licensekey.PublicKey{ID: id, Key: k})
	}
	for i := range v.Cases {
		c := &v.Cases[i]
		l, err := licensekey.Decode(c.Key, trusted)
		if err == nil {
			err = l.Check(c.Server, c.Now)
		}
		if got := nameOf(err); got != c.Error {
			t.Errorf("%s: %q, want %q", c.Name, got, c.Error)
		}
		if err == nil {
			c.License = &l
		}
	}
	for i := range v.Answers {
		c := &v.Answers[i]
		a, err := licensekey.DecodeAnswer(c.Answer, trusted)
		if err == nil {
			err = a.Check(c.Request, c.Now)
		}
		if got := nameOf(err); got != c.Error {
			t.Errorf("answer %s: %q, want %q", c.Name, got, c.Error)
		}
		if err == nil {
			c.Result = &a
		}
	}
}

func TestVectors(t *testing.T) {
	path := filepath.Join("testdata", "vectors.json")
	if *update {
		writeVectors(t, path)
	}
	v := readVectors(t, path)
	licenses, answers := map[string]*licensekey.License{}, map[string]*licensekey.Answer{}
	for _, c := range v.Cases {
		licenses[c.Name] = c.License
	}
	for _, c := range v.Answers {
		answers[c.Name] = c.Result
	}
	check(t, v)
	for _, c := range v.Cases {
		if !same(c.License, licenses[c.Name]) {
			t.Errorf("%s: license %+v, the file says %+v", c.Name, c.License, licenses[c.Name])
		}
	}
	for _, c := range v.Answers {
		if !same(c.Result, answers[c.Name]) {
			t.Errorf("answer %s: %+v, the file says %+v", c.Name, c.Result, answers[c.Name])
		}
	}
	isWhatThePackageMakes(t, v)
}

// same says whether two results are the same, both none or both equal.
func same[T comparable](got, want *T) bool {
	return (got == nil) == (want == nil) && (got == nil || *got == *want)
}

func writeVectors(t *testing.T, path string) {
	t.Helper()
	v := makeVectors(t)
	check(t, v)
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readVectors(t *testing.T, path string) vectors {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// isWhatThePackageMakes checks the file is what this package makes today: a
// change to the format changes it, and the website's repository has to
// follow.
func isWhatThePackageMakes(t *testing.T, v vectors) {
	t.Helper()
	made := makeVectors(t)
	if len(made.Cases) != len(v.Cases) || len(made.Answers) != len(v.Answers) {
		t.Fatalf("the file has %d cases and %d answers, the package makes %d and %d: run go test -run TestVectors -update",
			len(v.Cases), len(v.Answers), len(made.Cases), len(made.Answers))
	}
	for i := range made.Cases {
		if made.Cases[i].Key != v.Cases[i].Key {
			t.Errorf("%s: the package makes another key than the file's: run go test -run TestVectors -update", made.Cases[i].Name)
		}
	}
	for i := range made.Answers {
		if made.Answers[i].Answer != v.Answers[i].Answer {
			t.Errorf("answer %s: the package makes another answer than the file's: run go test -run TestVectors -update", made.Answers[i].Name)
		}
	}
}
