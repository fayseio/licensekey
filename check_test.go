package licensekey_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fayseio/licensekey"
	"github.com/fayseio/licensekey/testkeys"
)

// The check's helpers, which the test vectors use too.

// checkRequest is a server's request for lic_valid.
func checkRequest() licensekey.CheckRequest {
	return licensekey.CheckRequest{License: "lic_valid", Server: server, Version: "1.0.0", Nonce: "bm9uY2Utbm9uY2Utbm9uY2Utbm9uY2Utbm9uY2Utbm8"}
}

// install is the Install ID withInstall sends.
const install = "ins_vectorsvectorsvectorsvec"

// withInstall is checkRequest() from a server that sends its Install ID
// (FAYS-571).
func withInstall() licensekey.CheckRequest {
	r := checkRequest()
	r.Install = install
	return r
}

// says is the website's answer to checkRequest(), at now.
func says(status string) licensekey.Answer {
	r := checkRequest()
	return licensekey.Answer{Status: status, License: r.License, Server: r.Server, Nonce: r.Nonce, Time: now}
}

func encodeAnswer(t *testing.T, a licensekey.Answer, s licensekey.Signer) string {
	t.Helper()
	token, err := licensekey.EncodeAnswer(a, s)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// rawAnswer signs a payload as an answer as it's written, as a later
// release's website would.
func rawAnswer(t *testing.T, payload string) string {
	t.Helper()
	token, err := licensekey.EncodeAnswerRaw([]byte(payload), testkeys.Current)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// tampered is a token, a key's or an answer's, with one character of its
// payload changed, as an edited one would be.
func tampered(token string) string {
	i := strings.Index(token, "v4.public.") + len("v4.public.")
	return token[:i] + string(token[i]^1) + token[i+1:]
}

func TestAnAnswerCarriesWhatTheCheckSaid(t *testing.T) {
	key, err := licensekey.Encode(license("lic_valid"), testkeys.Current)
	if err != nil {
		t.Fatal(err)
	}
	renewed := says(licensekey.Renewed)
	renewed.Key = key
	for _, a := range []licensekey.Answer{says(licensekey.Valid), renewed, says(licensekey.Revoked), says(licensekey.Moved)} {
		got, err := licensekey.DecodeAnswer(" "+encodeAnswer(t, a, testkeys.Current)+"\n", testkeys.Public())
		a.Version, a.SignedBy = licensekey.AnswerVersion, testkeys.Current.ID
		if err != nil || !reflect.DeepEqual(got, a) {
			t.Errorf("%s: decoded %+v, %v; want %+v", a.Status, got, err, a)
		}
		if err := got.Check(checkRequest(), now.Add(time.Minute)); err != nil {
			t.Errorf("%s: %v", a.Status, err)
		}
	}
}

// The request and the response are JSON, with ADR 0031's names (decision
// 10), which the website and fayse both read.
func TestTheCheckSpeaksTheADRsJSON(t *testing.T) {
	for _, tc := range []struct {
		v    any
		want string
	}{
		{checkRequest(), `{"licenseId":"lic_valid","serverId":"` + server + `","version":"1.0.0","nonce":"bm9uY2Utbm9uY2Utbm9uY2Utbm9uY2Utbm9uY2Utbm8"}`},
		// The Install ID, from FAYS-571 on (FAYS-155).
		{withInstall(), `{"licenseId":"lic_valid","serverId":"` + server + `","version":"1.0.0","nonce":"bm9uY2Utbm9uY2Utbm9uY2Utbm9uY2Utbm9uY2Utbm8","installId":"` + install + `"}`},
		// The proof, from FAYS-572 on.
		{licensekey.CheckRequest{License: "lic_valid", Server: server, Nonce: "n", Proof: "p"}, `{"licenseId":"lic_valid","serverId":"` + server + `","version":"","nonce":"n","proof":"p"}`},
		{licensekey.CheckResponse{Answer: "v4.public.x.y"}, `{"answer":"v4.public.x.y"}`},
	} {
		got, err := json.Marshal(tc.v)
		if err != nil || string(got) != tc.want {
			t.Errorf("%s, %v; want %s", got, err, tc.want)
		}
	}
}

func TestAnAnswerAnswersItsRequestAlone(t *testing.T) {
	a, err := licensekey.DecodeAnswer(encodeAnswer(t, says(licensekey.Valid), testkeys.Current), testkeys.Public())
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		change func(*licensekey.CheckRequest)
		at     time.Time
		want   error
	}{
		"its request":                         {func(*licensekey.CheckRequest) {}, now, nil},
		"its request, the clocks 5 min apart": {func(*licensekey.CheckRequest) {}, now.Add(-licensekey.MaxAge), nil},
		"another request's nonce":             {func(r *licensekey.CheckRequest) { r.Nonce = "another" }, now, licensekey.ErrWrongNonce},
		"another server":                      {func(r *licensekey.CheckRequest) { r.Server = "srv_another" }, now, licensekey.ErrWrongServer},
		"another license":                     {func(r *licensekey.CheckRequest) { r.License = "lic_another" }, now, licensekey.ErrWrongLicense},
		"answered 6 minutes ago":              {func(*licensekey.CheckRequest) {}, now.Add(6 * time.Minute), licensekey.ErrStale},
		"answered 6 minutes ahead":            {func(*licensekey.CheckRequest) {}, now.Add(-6 * time.Minute), licensekey.ErrStale},
	} {
		r := checkRequest()
		tc.change(&r)
		err := a.Check(r, tc.at)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		if err != nil && !strings.Contains(err.Error(), "answer") {
			t.Errorf("%s: %q doesn't say it's the answer", name, err)
		}
	}
}

// One key signs keys and answers, and neither passes for the other.
func TestAKeyIsNoAnswerAndAnAnswerNoKey(t *testing.T) {
	key, err := licensekey.Encode(license("lic_valid"), testkeys.Current)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := licensekey.DecodeAnswer(strings.TrimPrefix(key, licensekey.Prefix), testkeys.Public()); !errors.Is(err, licensekey.ErrSignature) {
		t.Errorf("a key's token as an answer: %v", err)
	}
	if _, err := licensekey.DecodeAnswer(key, testkeys.Public()); !errors.Is(err, licensekey.ErrMalformed) {
		t.Errorf("a key as an answer: %v", err)
	}
	a := encodeAnswer(t, says(licensekey.Valid), testkeys.Current)
	for _, k := range []string{a, licensekey.Prefix + a} {
		if _, err := licensekey.Decode(k, testkeys.Public()); !errors.Is(err, licensekey.ErrSignature) {
			t.Errorf("an answer as a key: %v", err)
		}
	}
}

func TestAnswersThatAreNotTaken(t *testing.T) {
	for name, tc := range map[string]struct {
		answer string
		want   error
	}{
		"signed by a key no one trusts": {encodeAnswer(t, says(licensekey.Valid), untrusted()), licensekey.ErrUnknownKey},
		"tampered":                      {tampered(encodeAnswer(t, says(licensekey.Valid), testkeys.Current)), licensekey.ErrSignature},
		"renewed without a key":         {encodeAnswer(t, says(licensekey.Renewed), testkeys.Current), licensekey.ErrMalformed},
		"a newer major version":         {rawAnswer(t, `{"v":2,"status":"valid"}`), licensekey.ErrNewerFormat},
		"without its nonce":             {rawAnswer(t, `{"v":1,"status":"valid","license":"lic_valid","server":"`+server+`","time":"2027-03-01T00:00:00Z"}`), licensekey.ErrMalformed},
		"without its time":              {rawAnswer(t, `{"v":1,"status":"valid","license":"lic_valid","server":"`+server+`","nonce":"n"}`), licensekey.ErrMalformed},
		"not JSON":                      {rawAnswer(t, `valid`), licensekey.ErrMalformed},
		"not an answer":                 {"hello", licensekey.ErrMalformed},
	} {
		_, err := licensekey.DecodeAnswer(tc.answer, testkeys.Public())
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		// It says the answer's at fault, not a key, though errors.Is finds
		// the error keys have.
		if err != nil && !strings.Contains(err.Error(), "answer") {
			t.Errorf("%s: %q doesn't say it's the answer", name, err)
		}
	}

	// A status this version doesn't know is returned as it is, for the
	// server to count as a failed check.
	a, err := licensekey.DecodeAnswer(rawAnswer(t, `{"v":1,"status":"paused","license":"lic_valid","server":"`+server+
		`","nonce":"n","time":"2027-03-01T00:00:00Z","installId":"ins_1"}`), testkeys.Public())
	if err != nil || a.Status != "paused" {
		t.Errorf("a later status: %+v, %v", a, err)
	}
}

// A proof shows the request comes from a holder of the key, for that request
// alone (FAYS-572, decided by the user on 2026-12-09): it doesn't match
// another key, nor a request for another license, server, install or nonce.
func TestAProofProvesTheKeyForItsRequestAlone(t *testing.T) {
	key, err := licensekey.Encode(license("lic_valid"), testkeys.Current)
	if err != nil {
		t.Fatal(err)
	}
	other, err := licensekey.Encode(license("lic_valid"), testkeys.Next)
	if err != nil {
		t.Fatal(err)
	}
	r := withInstall()
	r.Proof = r.Prove(key)
	if !r.ProvenBy(key) || !r.ProvenBy(" "+strings.TrimPrefix(key, licensekey.Prefix)+"\n") || !r.ProvenBy(broken(key)) {
		t.Fatalf("the key's own proof: %q", r.Proof)
	}
	// Decode takes a key written so, which proves as the same key.
	if _, err := licensekey.Decode(broken(key), testkeys.Public()); err != nil {
		t.Fatalf("Decode of a key with a line break in it: %v", err)
	}
	// What isn't shaped as a key's token proves nothing, and nothing proves it.
	for _, notKey := range []string{"", "  ", licensekey.Prefix, "hello", "v4.public.short.e30"} {
		if p := r.Prove(notKey); p != "" || r.ProvenBy(notKey) {
			t.Errorf("%q: proof %q, or proven", notKey, p)
		}
	}
	if len(r.Proof) != 43 {
		t.Fatalf("the proof %q isn't an HMAC-SHA256 in base64url", r.Proof)
	}
	if r.ProvenBy(other) {
		t.Error("another key proves it")
	}
	for name, change := range map[string]func(*licensekey.CheckRequest){
		"another license": func(r *licensekey.CheckRequest) { r.License = "lic_another" },
		"another server":  func(r *licensekey.CheckRequest) { r.Server = "srv_another" },
		"another install": func(r *licensekey.CheckRequest) { r.Install = "ins_another" },
		"no install":      func(r *licensekey.CheckRequest) { r.Install = "" },
		"another nonce":   func(r *licensekey.CheckRequest) { r.Nonce = "YW5vdGhlcg" },
		"no proof":        func(r *licensekey.CheckRequest) { r.Proof = "" },
		"not base64url":   func(r *licensekey.CheckRequest) { r.Proof = "not a proof!" },
	} {
		changed := r
		change(&changed)
		if changed.ProvenBy(key) {
			t.Errorf("%s: proven", name)
		}
	}
}

// broken is key as one pasted through an email might be: a line break in its
// token, which Decode takes as the same key.
func broken(key string) string {
	i := len(licensekey.Prefix) + 40
	return key[:i] + "\r\n" + key[i:]
}

// A renewed answer's key is sealed for its request, with the key the request
// was proven with: a reader of the answer, or of a replayed request's, gets no
// key (FAYS-572, decided by the user on 2026-12-09).
func TestARenewedKeyIsSealedForItsRequest(t *testing.T) {
	key, err := licensekey.Encode(license("lic_valid"), testkeys.Current)
	if err != nil {
		t.Fatal(err)
	}
	other, err := licensekey.Encode(license("lic_valid"), testkeys.Next)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := licensekey.Encode(license("lic_valid"), testkeys.Next)
	if err != nil {
		t.Fatal(err)
	}
	r := withInstall()
	sealed, err := r.Seal(fresh, key)
	if err != nil {
		t.Fatal(err)
	}
	// What crosses the network holds neither key.
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || bytes.Contains(raw, []byte(fresh)) || bytes.Contains(raw, []byte(licensekey.Prefix)) ||
		len(raw) != 12+len(fresh)+16 {
		t.Fatalf("sealed %d bytes, %v", len(raw), err)
	}
	// Sealing with what isn't a key is refused (finding 6 of the second review).
	if _, err := r.Seal(fresh, "hello"); !errors.Is(err, licensekey.ErrMalformed) {
		t.Errorf("sealed with what isn't a key: %v", err)
	}
	if again, _ := r.Seal(fresh, key); again == sealed {
		t.Error("two seals of one key are the same: the nonce isn't random")
	}
	a := says(licensekey.Renewed)
	a.Sealed = sealed
	got, err := licensekey.DecodeAnswer(encodeAnswer(t, a, testkeys.Current), testkeys.Public())
	if err != nil || got.Key != "" {
		t.Fatalf("a sealed renewal: %+v, %v", got, err)
	}
	for _, with := range []string{key, broken(key)} {
		if opened, err := got.FreshKey(r, with); err != nil || opened != fresh {
			t.Fatalf("opened %q, %v", opened, err)
		}
	}
	for name, open := range map[string]func() (string, error){
		"with another key":    func() (string, error) { return got.FreshKey(r, other) },
		"with no key":         func() (string, error) { return got.FreshKey(r, "") },
		"for another nonce":   func() (string, error) { o := r; o.Nonce = "YW5vdGhlcg"; return got.FreshKey(o, key) },
		"for another install": func() (string, error) { o := r; o.Install = "ins_another"; return got.FreshKey(o, key) },
		"tampered":            func() (string, error) { b := got; b.Sealed = tampered(b.Sealed); return b.FreshKey(r, key) },
		"cut short":           func() (string, error) { b := got; b.Sealed = b.Sealed[:8]; return b.FreshKey(r, key) },
	} {
		if opened, err := open(); !errors.Is(err, licensekey.ErrSealed) || opened != "" {
			t.Errorf("%s: %q, %v", name, opened, err)
		}
	}
	// An answer that carries its key as it is, as before, still gives it.
	plain := says(licensekey.Renewed)
	plain.Key = fresh
	if k, err := plain.FreshKey(r, ""); err != nil || k != fresh {
		t.Errorf("a plain renewal: %q, %v", k, err)
	}
}

func TestEachRequestHasANonceOfItsOwn(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		n, err := licensekey.NewNonce()
		if err != nil {
			t.Fatal(err)
		}
		if b, err := base64.RawURLEncoding.DecodeString(n); err != nil || len(b) != 32 {
			t.Fatalf("nonce %q: %d bytes, %v", n, len(b), err)
		}
		if seen[n] {
			t.Fatalf("nonce %q twice", n)
		}
		seen[n] = true
	}
}

// An answer carries the IDs of the signing keys servers stop trusting, and a
// server takes only those older than the key that signed it, in its keys'
// order, current then next: so a stolen current key can't make servers stop
// trusting the next (FAYS-570, decided by the user on 2026-12-08).
func TestAnAnswerCarriesTheKeysToStopTrusting(t *testing.T) {
	cur, next := testkeys.Current.ID, testkeys.Next.ID
	for _, tc := range []struct {
		name     string
		signer   licensekey.KeySigner
		distrust []string
		want     []string
	}{
		{"the current key, by the next", testkeys.Next, []string{cur}, []string{cur}},
		{"the next key, by the current: newer, so left out", testkeys.Current, []string{next}, nil},
		{"the signer's own", testkeys.Next, []string{next}, nil},
		{"a key the server doesn't trust", testkeys.Next, []string{"test-9", cur, cur}, []string{cur}},
		{"none", testkeys.Next, nil, nil},
	} {
		a := says(licensekey.Valid)
		a.Distrust = tc.distrust
		got, err := licensekey.DecodeAnswer(encodeAnswer(t, a, tc.signer), testkeys.Public())
		if err != nil || got.SignedBy != tc.signer.ID || !slices.Equal(got.Distrust, tc.distrust) {
			t.Errorf("%s: decoded %+v, %v", tc.name, got, err)
		}
		if taken := got.Distrusts(testkeys.Public()); !slices.Equal(taken, tc.want) {
			t.Errorf("%s: takes %q, want %q", tc.name, taken, tc.want)
		}
	}
}

// A list that isn't of key IDs is refused, written or read.
func TestAMalformedListOfKeysIsRefused(t *testing.T) {
	long := make([]string, licensekey.MaxDistrust+1)
	for i := range long {
		long[i] = "test-1"
	}
	for _, distrust := range [][]string{{""}, {"test 1"}, {"test/1"}, {strings.Repeat("k", 65)}, long} {
		a := says(licensekey.Valid)
		a.Distrust = distrust
		if _, err := licensekey.EncodeAnswer(a, testkeys.Next); !errors.Is(err, licensekey.ErrDistrust) {
			t.Errorf("%q: %v", distrust, err)
		}
	}
	// At its limits, it's taken: the vector "a list of keys that aren't key
	// IDs" checks a malformed one is refused as it's read.
	a := says(licensekey.Valid)
	a.Distrust = atItsLimits()
	if got, err := licensekey.DecodeAnswer(encodeAnswer(t, a, testkeys.Next), testkeys.Public()); err != nil || len(got.Distrust) != licensekey.MaxDistrust {
		t.Errorf("at its limits: %+v, %v", got, err)
	}
}

// With three keys, a verifier takes every key older than the signer, and
// only those.
func TestAListIsReadAgainstEveryOlderKey(t *testing.T) {
	cur, next, newest := testkeys.Current.ID, testkeys.Next.ID, third().ID
	for _, tc := range []struct {
		name     string
		signer   licensekey.KeySigner
		distrust []string
		want     []string
	}{
		{"both older ones, by the newest", third(), []string{cur, next}, []string{cur, next}},
		{"one older and one newer, by the middle one", testkeys.Next, []string{newest, cur}, []string{cur}},
		{"any, by the oldest", testkeys.Current, []string{next, newest}, nil},
	} {
		a := says(licensekey.Valid)
		a.Distrust = tc.distrust
		got, err := licensekey.DecodeAnswer(encodeAnswer(t, a, tc.signer), trustedThree())
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if taken := got.Distrusts(trustedThree()); !slices.Equal(taken, tc.want) {
			t.Errorf("%s: takes %q, want %q", tc.name, taken, tc.want)
		}
	}
}

// Decoding a key says which trusted key signed it.
func TestAKeySaysWhichKeySignedIt(t *testing.T) {
	for _, s := range []licensekey.KeySigner{testkeys.Current, testkeys.Next} {
		key, err := licensekey.Encode(license("lic_valid"), s)
		if err != nil {
			t.Fatal(err)
		}
		if l, err := licensekey.Decode(key, testkeys.Public()); err != nil || l.SignedBy != s.ID {
			t.Errorf("%s: %+v, %v", s.ID, l, err)
		}
	}
}
