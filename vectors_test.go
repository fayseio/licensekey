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
	"reflect"
	"slices"
	"strconv"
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
	Keys map[string]string `json:"keys"`
	// Order is the keys' IDs in the order the verifier trusts them, oldest
	// first, as a build lists them: an answer's list of keys to stop
	// trusting is read against it (FAYS-570).
	Order []string `json:"order"`
	Cases []vector `json:"cases"`
	// Answers are the license check's (FAYS-565).
	Answers []answerVector `json:"answers"`
	// Proofs are its requests' proofs (FAYS-572).
	Proofs []proofVector `json:"proofs"`
}

// proofVector is a check's request, with its proof, and whether a website
// that holds Key must take the proof.
type proofVector struct {
	Name    string                  `json:"name"`
	Key     string                  `json:"key"`
	Request licensekey.CheckRequest `json:"request"`
	Proven  bool                    `json:"proven"`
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
	// SignedBy is the key that signed an answer that's taken, and Distrusts
	// the keys a verifier stops trusting from its list (FAYS-570).
	SignedBy  string   `json:"signedBy,omitempty"`
	Distrusts []string `json:"distrusts,omitempty"`
	// With is the key a sealed renewal is opened with, and Fresh the key it
	// opens to, or "sealed" when it doesn't open (FAYS-572).
	With  string `json:"with,omitempty"`
	Fresh string `json:"fresh,omitempty"`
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
	// SignedBy is the key that signed a key that's taken (FAYS-570).
	SignedBy string `json:"signedBy,omitempty"`
}

var errorNames = map[error]string{
	licensekey.ErrMalformed: "malformed", licensekey.ErrUnknownKey: "unknown-key", licensekey.ErrSignature: "signature",
	licensekey.ErrNewerFormat: "newer-format", licensekey.ErrExpired: "expired", licensekey.ErrWrongServer: "wrong-server",
	licensekey.ErrWrongNonce: "wrong-nonce", licensekey.ErrWrongLicense: "wrong-license", licensekey.ErrStale: "stale",
	licensekey.ErrSealed: "sealed",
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

// third is a third trusted key, newer than testkeys' two, so the vectors
// show a list read against more than two keys (FAYS-570).
func third() licensekey.KeySigner {
	seed := sha256.Sum256([]byte("fayse license third test key"))
	return licensekey.KeySigner{ID: "test-3", Key: ed25519.NewKeyFromSeed(seed[:])}
}

// trustedThree is testkeys' two keys and third, oldest first.
func trustedThree() []licensekey.PublicKey {
	return append(testkeys.Public(), third().Public())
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
	trial := license("lic_trial")
	trial.Trial, trial.Expires = true, issued.AddDate(0, 0, 14)
	trialKey := enc(trial, testkeys.Current)

	answers := makeAnswers(t, valid)
	proofs := makeProofs(valid, enc(license("lic_valid"), testkeys.Next))

	keys, order := map[string]string{}, []string{}
	for _, k := range trustedThree() {
		keys[k.ID] = hex.EncodeToString(k.Key)
		order = append(order, k.ID)
	}
	at := func(name, key, srv, want string) vector {
		return vector{Name: name, Key: key, Server: srv, Now: now, Error: want}
	}
	return vectors{Keys: keys, Order: order, Cases: []vector{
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
		// A trial's key (FAYS-617), on its last day and once it has ended.
		{Name: "a trial, on its last day", Key: trialKey, Server: server, Now: trial.Expires.Add(-time.Second)},
		{Name: "a trial that ended", Key: trialKey, Server: server, Now: trial.Expires, Error: "expired"},
	}, Answers: answers, Proofs: proofs}
}

// makeProofs makes requests' proofs (FAYS-572), made with valid unless the
// vector says another key made them, and checked with valid.
func makeProofs(valid, other string) []proofVector {
	proven := func(key string, change func(*licensekey.CheckRequest)) licensekey.CheckRequest {
		r := withInstall()
		r.Proof = r.Prove(key)
		if change != nil {
			change(&r)
		}
		return r
	}
	at := func(name, key string, r licensekey.CheckRequest, want bool) proofVector {
		return proofVector{Name: name, Key: key, Request: r, Proven: want}
	}
	return []proofVector{
		at("made with the key", valid, proven(valid, nil), true),
		at("checked with the key's token, whitespace around it", " "+strings.TrimPrefix(valid, licensekey.Prefix)+"\n", proven(valid, nil), true),
		at("checked with the key written with a line break in it", broken(valid), proven(valid, nil), true),
		at("made with another key of the license", valid, proven(other, nil), false),
		at("for another license", valid, proven(valid, func(r *licensekey.CheckRequest) { r.License = "lic_another" }), false),
		at("for another server", valid, proven(valid, func(r *licensekey.CheckRequest) { r.Server = "srv_anotheranotheranotheran" }), false),
		at("for another install", valid, proven(valid, func(r *licensekey.CheckRequest) { r.Install = "ins_anotheranotheranotheran" }), false),
		at("for another nonce", valid, proven(valid, func(r *licensekey.CheckRequest) { r.Nonce = "YW5vdGhlci1yZXF1ZXN0" }), false),
		at("no proof", valid, withInstall(), false),
		at("not base64url", valid, proven(valid, func(r *licensekey.CheckRequest) { r.Proof = "not a proof!" }), false),
		at("checked with what isn't a key, the proof made with it", "", proven("", nil), false),
	}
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
	fresh, err := licensekey.Encode(license("lic_valid"), testkeys.Next)
	if err != nil {
		t.Fatal(err)
	}
	// sealed is a renewal to withInstall(), its fresh key sealed with valid,
	// opened with with, to opens.
	sealed := func(name, with, opens string) answerVector {
		a := says(licensekey.Renewed)
		if a.Sealed, err = licensekey.SealWithNonce(withInstall(), fresh, valid, []byte("fixed nonce!")); err != nil {
			t.Fatal(err)
		}
		v := at(name, enc(a, testkeys.Current), withInstall(), soon, "")
		v.With, v.Fresh = with, opens
		return v
	}

	return []answerVector{
		at("valid", validAnswer, req, soon, ""),
		at("renewed, with a new key", enc(renewed, testkeys.Current), req, soon, ""),
		at("revoked", enc(says(licensekey.Revoked), testkeys.Current), req, soon, ""),
		at("signed with the next key", enc(says(licensekey.Valid), testkeys.Next), req, soon, ""),
		// The same answer as the vector of a status this version didn't know
		// was before FAYS-571, by its token.
		at("moved, with no key", enc(says(licensekey.Moved), testkeys.Current), req, soon, ""),
		at("moved, to a request with an Install ID", enc(says(licensekey.Moved), testkeys.Current), withInstall(), soon, ""),
		at("a status this version doesn't know, returned as it is", raw(`{"v":1,"status":"paused",`+fields+`}`), req, soon, ""),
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
		// The keys to stop trusting (FAYS-570): only those older than the
		// answer's signer are taken.
		at("stop trusting the current key, signed with the next", enc(distrusting(testkeys.Current.ID), testkeys.Next), req, soon, ""),
		at("stop trusting the next key, signed with the current: newer, so left out", enc(distrusting(testkeys.Next.ID), testkeys.Current), req, soon, ""),
		at("stop trusting a key no one trusts: left out", enc(distrusting("test-9"), testkeys.Next), req, soon, ""),
		at("stop trusting both older keys, signed with a third", enc(distrusting(testkeys.Current.ID, testkeys.Next.ID), third()), req, soon, ""),
		at("a list at its limits: 16 IDs, one of 64 characters", enc(distrusting(atItsLimits()...), third()), req, soon, ""),
		at("a list of keys that aren't key IDs", raw(`{"v":1,"status":"valid",`+fields+`,"distrust":["test 1"]}`), req, soon, "malformed"),
		// A renewed key sealed for its request, with the key the request was
		// proven with (FAYS-572): it opens with that key alone.
		sealed("renewed, with its key sealed", valid, fresh),
		sealed("renewed, its sealed key opened with another key", fresh, "sealed"),
	}
}

// atItsLimits is a list of keys to stop trusting as long as it may be,
// MaxDistrust IDs, the last 64 characters long, the most an ID may be, and
// the first test-1, which a verifier takes from an answer the third key signs.
func atItsLimits() []string {
	ids := []string{testkeys.Current.ID}
	for len(ids) < licensekey.MaxDistrust-1 {
		ids = append(ids, "retired-"+strconv.Itoa(len(ids)))
	}
	return append(ids, strings.Repeat("k", 64))
}

// distrusting is a valid answer that lists ids to stop trusting.
func distrusting(ids ...string) licensekey.Answer {
	a := says(licensekey.Valid)
	a.Distrust = ids
	return a
}

// check is what a verifier makes of each vector's key.
func check(t *testing.T, v vectors) {
	t.Helper()
	var trusted []licensekey.PublicKey
	for _, id := range v.Order {
		k, err := hex.DecodeString(v.Keys[id])
		if err != nil || len(k) == 0 {
			t.Fatalf("key %s: %v", id, err)
		}
		trusted = append(trusted, licensekey.PublicKey{ID: id, Key: k})
	}
	checkKeys(t, v.Cases, trusted)
	checkAnswers(t, v.Answers, trusted)
	for _, c := range v.Proofs {
		if got := c.Request.ProvenBy(c.Key); got != c.Proven {
			t.Errorf("proof %s: proven %v, want %v", c.Name, got, c.Proven)
		}
	}
}

// checkKeys is what a verifier makes of each key.
func checkKeys(t *testing.T, cases []vector, trusted []licensekey.PublicKey) {
	t.Helper()
	for i := range cases {
		c := &cases[i]
		l, err := licensekey.Decode(c.Key, trusted)
		if err == nil {
			err = l.Check(c.Server, c.Now)
		}
		if got := nameOf(err); got != c.Error {
			t.Errorf("%s: %q, want %q", c.Name, got, c.Error)
		}
		if err == nil {
			c.License, c.SignedBy = &l, l.SignedBy
		}
	}
}

// checkAnswers is what a server makes of each answer, and of a sealed
// renewal's key.
func checkAnswers(t *testing.T, answers []answerVector, trusted []licensekey.PublicKey) {
	t.Helper()
	for i := range answers {
		c := &answers[i]
		a, err := licensekey.DecodeAnswer(c.Answer, trusted)
		if err == nil {
			err = a.Check(c.Request, c.Now)
		}
		if got := nameOf(err); got != c.Error {
			t.Errorf("answer %s: %q, want %q", c.Name, got, c.Error)
		}
		if err == nil {
			c.Result, c.SignedBy, c.Distrusts = &a, a.SignedBy, a.Distrusts(trusted)
		}
		if err == nil && c.With != "" {
			checkSealed(t, c, a)
		}
	}
}

// checkSealed opens a sealed renewal's key with the vector's key, as a
// server does, and checks what it opens to.
func checkSealed(t *testing.T, c *answerVector, a licensekey.Answer) {
	t.Helper()
	fresh, err := a.FreshKey(c.Request, c.With)
	if err != nil {
		fresh = nameOf(err)
	}
	if c.Fresh != "" && fresh != c.Fresh {
		t.Errorf("answer %s: opens to %q, want %q", c.Name, fresh, c.Fresh)
	}
	c.Fresh = fresh
}

func TestVectors(t *testing.T) {
	path := filepath.Join("testdata", "vectors.json")
	if *update {
		writeVectors(t, path)
	}
	v := readVectors(t, path)
	// What the file says, which check overwrites with what's made of it.
	file := readVectors(t, path)
	check(t, v)
	for i, c := range v.Cases {
		f := file.Cases[i]
		if !sameLicense(c.License, f.License) || c.SignedBy != f.SignedBy {
			t.Errorf("%s: %+v signed by %q, the file says %+v by %q", c.Name, c.License, c.SignedBy, f.License, f.SignedBy)
		}
	}
	for i, c := range v.Answers {
		f := file.Answers[i]
		if !sameAnswer(c.Result, f.Result) || c.SignedBy != f.SignedBy || !slices.Equal(c.Distrusts, f.Distrusts) {
			t.Errorf("answer %s: %+v signed by %q, taking %q; the file says %+v by %q, taking %q",
				c.Name, c.Result, c.SignedBy, c.Distrusts, f.Result, f.SignedBy, f.Distrusts)
		}
	}

	isWhatThePackageMakes(t, v)
}

// sameLicense says whether a key's license is the file's, which doesn't
// carry who signed it: the vector's SignedBy does.
func sameLicense(got, want *licensekey.License) bool {
	if got == nil || want == nil {
		return got == want
	}
	g := *got
	g.SignedBy = want.SignedBy
	return g == *want
}

// sameAnswer is sameLicense for an answer.
func sameAnswer(got, want *licensekey.Answer) bool {
	if got == nil || want == nil {
		return got == want
	}
	g := *got
	g.SignedBy = want.SignedBy
	return reflect.DeepEqual(g, *want)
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
	if len(made.Cases) != len(v.Cases) || len(made.Answers) != len(v.Answers) || len(made.Proofs) != len(v.Proofs) {
		t.Fatalf("the file has %d cases, %d answers and %d proofs, the package makes %d, %d and %d: run go test -run TestVectors -update",
			len(v.Cases), len(v.Answers), len(v.Proofs), len(made.Cases), len(made.Answers), len(made.Proofs))
	}
	for i := range made.Proofs {
		if made.Proofs[i].Request != v.Proofs[i].Request {
			t.Errorf("proof %s: the package makes another request than the file's: run go test -run TestVectors -update", made.Proofs[i].Name)
		}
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
